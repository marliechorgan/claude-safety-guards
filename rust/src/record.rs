//! lib/record.py: the log rows, and secrets blanked before anything is written or shown. A row that cannot be written changes
//! no answer.

use crate::re::{self, pyre};
use crate::{python_dumps, truthy, Look, Override, Verdict, Which};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pyre!(HEADER, r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}");
pyre!(NAMED, r#"(?i)(\b[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|authorization)[\w.-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"',;&|]+)"#);
pyre!(FLAG, r#"(?i)(\s--?(?:password|passwd|pass|token|secret|api-?key)\s+)("[^"]*"|'[^']*'|\S+)"#);
pyre!(USER, r#"(?:^|(?<=\s))((?:-u|--user)[=\s]+["']?[^:\s"']+:)[^\s"']+"#);
pyre!(IN_URL, r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@");
pyre!(SHAPES, r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{30,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}");
pyre!(PRIVATE_KEY, r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)");
pyre!(LONG_RUN, r"\b[A-Fa-f0-9]{32,}\b|[A-Za-z0-9+/_-]{40,}={0,2}");
pyre!(OVERRIDE_SECRET, r"(?i)(token|key|secret|passw(or)?d|auth)[=: ]+\S+");
pyre!(RULE, r"\[([A-Za-z_-]+)\]");

/// Secrets blanked, and cut to `limit` characters. Text that cannot be checked is not written at all.
pub fn redact(text: &str, limit: usize) -> String {
    let head: String = text.chars().take(limit * 8 + 4000).collect();
    let head = crate::pyutil::split_ws(&head).join(" ");
    let mut s: String = head.chars().take(limit + 1000).collect();
    let rows: [(&re::Exact, bool, &str); 8] = [
        (&HEADER, true, " ***"), (&NAMED, true, "***"), (&FLAG, true, "***"), (&USER, true, "***"), (&IN_URL, true, "***@"),
        (&SHAPES, false, "***"), (&PRIVATE_KEY, false, "***"), (&LONG_RUN, false, "***"),
    ];
    for (rx, keep, put) in rows {
        let done = re::sub(rx, &s, |c| {
            let kept = if keep { c.get(1).map_or("", |m| m.as_str()) } else { "" };
            format!("{kept}{put}")
        });
        s = match done {
            Ok(x) => x,
            Err(_) => return "(not shown: it could not be checked for secrets)".into(),
        };
    }
    s.chars().take(limit).collect()
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn folder() -> Option<PathBuf> {
    env("CLAUDE_SAFETY_LOG_DIR")
        .or_else(|| env("CLAUDE_PLUGIN_DATA"))
        .map(PathBuf::from)
        .or_else(|| env("HOME").map(|h| Path::new(&h).join(".local/state/claude-safety")))
}

/// time.strftime("%Y-%m-%dT%H:%M:%S%z")
fn now() -> String {
    let mut ts = [0u8; 40];
    // SAFETY: the buffers are this function's own, and strftime writes at most ts.len() bytes
    let n = unsafe {
        let at = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&at, &mut tm);
        libc::strftime(ts.as_mut_ptr().cast(), ts.len(), c"%Y-%m-%dT%H:%M:%S%z".as_ptr(), &tm)
    };
    String::from_utf8_lossy(&ts[..n]).into_owned()
}

/// Lines added in one write, so that two calls at once cannot mix their rows. It never waits.
fn append(dir: &Path, name: &str, lines: &str) {
    if lines.is_empty() {
        return;
    }
    let open = || {
        std::fs::OpenOptions::new().append(true).create(true).mode(0o666).custom_flags(libc::O_NONBLOCK).open(dir.join(name))
    };
    let file = open().or_else(|_| {
        std::fs::create_dir_all(dir)?;
        open()
    });
    if let Ok(mut f) = file {
        let _ = f.write_all(lines.as_bytes());
    }
}

fn text(data: &Value, key: &str) -> String {
    match data.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(v) if truthy(v) => v.to_string(),
        _ => String::new(),
    }
}

/// One line before anything is judged: a start with no row in calls-*.jsonl is a call that was killed.
pub fn started(raw: &[u8], guards: &[Which]) {
    let Some(dir) = folder() else { return };
    let Some(data @ Value::Object(_)) = crate::json::parse(&String::from_utf8_lossy(raw)) else { return };
    let ts = now();
    let names: Vec<String> = guards.iter().map(|g| format!("{}.sh", g.name())).collect();
    let row = json!({"ts": ts, "tool_use_id": text(&data, "tool_use_id"), "session_id": text(&data, "session_id"),
        "event": text(&data, "hook_event_name"), "tool": text(&data, "tool_name"), "guards": names});
    append(&dir, &format!("started-{}.jsonl", &ts[..10.min(ts.len())]), &(python_dumps(&row) + "\n"));
}

/// The release and which copy this is, read from beside the program.
fn release() -> (String, &'static str) {
    let root = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.parent()?.to_path_buf())).unwrap_or_default();
    let copy = if root.join("managed-guard").exists() { "managed" } else { "plugin" };
    if let Ok(v) = std::fs::read_to_string(root.join("VERSION")) {
        return (v.trim().chars().take(40).collect(), copy);
    }
    let v = std::fs::read(root.join(".claude-plugin/plugin.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    (v.map_or(String::new(), |v| text(&v, "version")), copy)
}

fn override_row(ts: &str, guard: Which, o: &Override) -> Value {
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    match guard {
        Which::Command => {
            let subject = re::sub(&OVERRIDE_SECRET, o.subject.as_deref().unwrap_or(""), |c| {
                format!("{}=[redacted]", c.get(1).map_or("", |m| m.as_str()))
            });
            json!({"ts": ts, "guard": guard.name(), "verdict": "override", "class": o.class, "reason": o.reason,
                "declared": cut(o.declared.as_deref().unwrap_or(""), 200), "subject": cut(&subject.unwrap_or_default(), 120)})
        }
        Which::Egress => json!({"ts": ts, "guard": guard.name(), "action": "override", "class": o.class, "reason": o.reason,
            "subject": o.subject}),
        _ => json!({"ts": ts, "guard": guard.name(), "verdict": "override", "class": o.class,
            "reason": cut(&crate::pyutil::split_ws(&o.reason).join(" "), 200), "cwd": o.cwd, "unattended": "0"}),
    }
}

/// The rows of one call: overrides and refusals in ledger.jsonl, refusals in activity-*.tsv, every verdict in calls-*.jsonl.
pub fn finished(raw: &[u8], looks: &[(Which, Look)], total_ms: u64) {
    let Some(dir) = folder() else { return };
    let data = crate::json::parse(&String::from_utf8_lossy(raw)).filter(Value::is_object).unwrap_or_else(|| Value::Object(Map::new()));
    let input = data.get("tool_input").filter(|t| t.is_object()).cloned().unwrap_or(Value::Null);
    let command = input.get("command").and_then(Value::as_str).unwrap_or("");
    let ts = now();
    let day = &ts[..10.min(ts.len())];
    let (version, copy) = release();
    let unattended = if env("CLAUDE_SAFETY_UNATTENDED").as_deref() == Some("1") { "1" } else { "0" };
    let (mut calls, mut ledger, mut activity) = (String::new(), String::new(), String::new());
    for (guard, look) in looks {
        let name = format!("{}.sh", guard.name());
        let (outcome, reason) = match &look.verdict {
            Verdict::Allow { overridden } => {
                if let Some(o) = overridden {
                    ledger += &(python_dumps(&override_row(&ts, *guard, o)) + "\n");
                }
                ("allow", "")
            }
            Verdict::Block { rule, .. } if rule == "no-payload" => ("refuse-integrity", ""),
            Verdict::Block { rule, message } if rule == "TOO_COMPLEX" && !message.contains("could not be read") => {
                ("refuse-time", message.as_str())
            }
            Verdict::Block { message, .. } => ("block", message.as_str()),
        };
        let rc = if outcome == "allow" { 0 } else { 2 };
        let mut row = json!({"ts": ts, "guard": name, "outcome": outcome, "rc": rc,
            "event": text(&data, "hook_event_name"), "tool": text(&data, "tool_name"), "session_id": text(&data, "session_id"),
            "tool_use_id": text(&data, "tool_use_id"), "cwd": text(&data, "cwd"), "unattended": unattended, "version": version,
            "copy": copy, "guard_sha": "", "second_look": look.second_look, "ms": {"first": look.first_ms, "total": total_ms},
            "override": command.trim_start().starts_with("CLAUDE_GUARD_OVERRIDE=")});
        if look.via_plain {
            row["via"] = "plain".into();
        }
        if outcome != "allow" {
            let class = re::caps(&RULE, reason, 0).ok().flatten().and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
            row["class"] = class.unwrap_or_default().into();
            let verdict = if outcome == "refuse-integrity" { "absent" } else { "block" };
            let subject = ["command", "file_path", "url", "path"].iter().map(|k| text(&input, k)).find(|s| !s.is_empty());
            let mut refused = json!({"ts": ts, "guard": name, "verdict": verdict, "rc": rc, "tool": row["tool"], "cwd": row["cwd"],
                "unattended": unattended, "subject": redact(&subject.unwrap_or_default(), 120), "reason": redact(reason, 400)});
            for k in ["via", "outcome", "class", "session_id", "tool_use_id", "event", "version", "copy", "guard_sha", "ms"] {
                if let Some(v) = row.get(k) {
                    refused[k] = v.clone();
                }
            }
            activity += &format!("{ts}\t{name}\t{verdict}\t{unattended}\n");
            ledger += &(python_dumps(&refused) + "\n");
        }
        calls += &(python_dumps(&row) + "\n");
    }
    append(&dir, &format!("activity-{day}.tsv"), &activity);
    append(&dir, "ledger.jsonl", &ledger);
    append(&dir, &format!("calls-{day}.jsonl"), &calls);
}
