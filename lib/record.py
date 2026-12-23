#!/usr/bin/env python3
"""record.py: write the log rows for one guard's verdict on one call (see CONTRACT.md, "Logging").

Used by both runners, so the rows cannot differ: guards/judge.py loads it and calls record(); guards/guard-run.sh runs
it as `python3 -I -S record.py` with the GR_* variables set in _record. Standard library only.

  activity-YYYY-MM-DD.tsv   one fixed-shape row per verdict that is not a plain allow
  ledger.jsonl              the same verdicts, with the reason and a redacted, shortened subject
  calls-YYYY-MM-DD.jsonl    one row for every call: outcome, timings, ids and version, never the command

An error while writing is ignored: a row never decides a call.
"""
import json
import os
import re
import time

SECRET_PATTERNS = [
    # Authorization-style header values
    (r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 ***"),
    # key=value and key: value where the key names a secret
    (r"(?i)(\b[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
     r"|private[_-]?key|credential|authorization)[\w.-]*[\"']?\s*[=:]\s*)"
     r"(\"[^\"]*\"|'[^']*'|[^\s\"',;&|]+)", r"\1***"),
    # a secret-named flag followed by its value: --password hunter2
    (r"(?i)(\s--?(?:password|passwd|pass|token|secret|api-?key)\s+)(\"[^\"]*\"|'[^']*'|\S+)", r"\1***"),
    # user:password given to -u / --user (curl and friends)
    (r"(?:^|(?<=\s))((?:-u|--user)[=\s]+[\"']?[^:\s\"']+:)[^\s\"']+", r"\1***"),
    # credentials inside a URL
    (r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@", r"\1***@"),
    # well-known token shapes
    (r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}", "***"),
    (r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}", "***"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "***"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "***"),
    (r"\bAIza[0-9A-Za-z_-]{30,}", "***"),
    (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "***"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", "***"),
    # any long unbroken run of hex or base64 characters
    (r"\b[A-Fa-f0-9]{32,}\b", "***"),
    (r"[A-Za-z0-9+/_-]{40,}={0,2}", "***"),
]


def redact(text, limit):
    # Cut before the patterns run: some cost the cube of the text's length (`a.a.a.` x 8,000
    # took about 3 s), and this runs inside the hook's time limit, after a guard has blocked.
    # The margin past `limit` keeps a secret that starts inside the kept part matched.
    text = " ".join(str(text)[:limit * 8 + 4000].split())[:limit + 1000]
    for pat, rep in SECRET_PATTERNS:
        text = re.sub(pat, rep, text, flags=re.S)
    return text[:limit]


def judged_line(plain):
    """The plain spelling the guard judged, shown to Claude as the first line of the refusal."""
    return "Judged as (disguise removed): %s\n" % redact(plain, 300)


def parse(text):
    try:
        d = json.loads(text or "{}")
    except (ValueError, RecursionError):
        d = {}
    return d if isinstance(d, dict) else {}


def append(logdir, name, line):
    """One write to a file opened for appending, so two calls at once cannot mix their rows. A crowded machine can refuse the file for
    a moment (too many open files): three more tries, 0.35 s together. Nobody waits for them: judge.py's writer is on its own, and
    guard-run.sh starts this in the background."""
    for wait in (0.05, 0.1, 0.2, None):
        try:
            fd = os.open(os.path.join(logdir, name), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o666)
            break
        except OSError:
            if wait is None:
                raise
            time.sleep(wait)
    try:
        os.write(fd, (line + "\n").encode("utf-8", "replace"))
    finally:
        os.close(fd)


def call_row(r, verdict, reason, data):
    m = list(r.get("marks") or []) + [None] * 5
    ms = {}
    if m[0]:
        if m[1]:
            ms["first"] = (m[1] - m[0]) // 1000000
            if m[2]:
                ms["library_wait"] = (m[2] - m[1]) // 1000000
                if m[3]:
                    ms["second"] = (m[3] - m[2]) // 1000000
        ms["total"] = ((m[4] or time.time_ns()) - m[0]) // 1000000
    if verdict == "block" and "[TOO_COMPLEX]" in reason and "in pieces (ValueError" not in reason:      # that one is a text it could not read
        outcome = "refuse-time"
    elif verdict == "absent" or (verdict == "block" and "[library-incomplete]" in reason):
        outcome = "refuse-integrity"
    else:
        outcome = verdict
    root = os.path.dirname(os.path.dirname(r.get("runner") or ""))
    copy = "managed" if os.path.exists(os.path.join(root, "managed-guard")) else "plugin"
    version = ""
    for path in (os.path.join(root, "VERSION"), os.path.join(root, ".claude-plugin", "plugin.json")):
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read(65536)
            version = str(json.loads(text).get("version") or "") if path.endswith(".json") else text.strip()[:40]
            break
        except (OSError, ValueError, AttributeError):
            continue
    guard_sha = ""
    try:
        import hashlib
        with open(r.get("guard") or "", "rb") as fh:
            guard_sha = hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError:
        pass
    ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    cmd = ti.get("command") if isinstance(ti.get("command"), str) else ""
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "guard": os.path.basename(r.get("as") or r.get("guard") or "?"),
           "outcome": outcome, "rc": int(r.get("rc") or 0),
           "event": str(data.get("hook_event_name") or ""), "tool": str(data.get("tool_name") or ""),
           "session_id": str(data.get("session_id") or ""), "tool_use_id": str(data.get("tool_use_id") or ""),
           "cwd": str(data.get("cwd") or ""),
           "unattended": "1" if os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1" else "0",
           "version": version, "copy": copy, "guard_sha": guard_sha,
           "second_look": r.get("second_look") or "", "ms": ms,
           "override": cmd.lstrip().startswith("CLAUDE_GUARD_OVERRIDE=")}
    if r.get("via"):
        row["via"] = r["via"]
    if outcome not in ("allow", "stopped"):
        found = re.search(r"\[([A-Za-z_-]+)\]", reason)
        row["class"] = found.group(1) if found else ""
    return row


def record(r):
    """Write the rows for one verdict. r holds:
    verdict      allow | block | ask | break | absent | stopped. An "allow" whose stdout denied is a block.
    rc, out, err the exit code, stdout and stderr the verdict came from; prefix is put before the reason
    data         the hook payload, parsed
    guard, as    the guard's file, and the name to record in its place when the runner itself decided
    runner       the runner's file: the release and which copy this is are read from beside it
    via, second_look, marks (up to five times in ns: start, first run, library, second run, end), logdir
    final        true for the call's final verdict, which also writes the call row
    """
    verdict, reason = r["verdict"], (r.get("err") or "").strip()
    logdir, data = r.get("logdir") or ".", r.get("data") or {}
    if verdict == "allow":
        # Exit 0 is a block when the guard denied through structured output instead.
        out = parse(r.get("out"))
        hso = out.get("hookSpecificOutput") or {}
        if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
            verdict, reason = "block", str(hso.get("permissionDecisionReason") or reason)
        elif out.get("decision") == "block":
            verdict, reason = "block", str(out.get("reason") or reason)
    if verdict == "ask":
        hso = parse(r.get("out")).get("hookSpecificOutput")
        if isinstance(hso, dict):
            reason = str(hso.get("permissionDecisionReason") or reason)
    reason = (r.get("prefix") or "") + reason
    call = call_row(r, verdict, reason, data)
    try:
        os.makedirs(logdir, exist_ok=True)
        if verdict not in ("allow", "stopped"):
            ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
            subject = ti.get("command") or ti.get("file_path") or ti.get("url") or ti.get("path") or ""
            row = {"ts": call["ts"], "guard": call["guard"], "verdict": verdict, "rc": call["rc"], "tool": call["tool"],
                   "cwd": call["cwd"], "unattended": call["unattended"], "subject": redact(subject, 120),
                   "reason": redact(reason, 400)}
            # The same call's outcome, ids and release as its row in calls-*.jsonl, so the two files join on tool_use_id.
            for k in ("via", "outcome", "class", "session_id", "tool_use_id", "event", "version", "copy", "guard_sha", "ms"):
                if k in call:
                    row[k] = call[k]
            append(logdir, "activity-%s.tsv" % row["ts"][:10],
                   "\t".join([row["ts"], row["guard"], verdict, row["unattended"]]))
            append(logdir, "ledger.jsonl", json.dumps(row, ensure_ascii=False))
        if r.get("final"):
            append(logdir, "calls-%s.jsonl" % call["ts"][:10], json.dumps(call, ensure_ascii=False))
    except OSError:
        pass


def main(env):
    """guard-run.sh's call: the settings are GR_* variables, the texts are files in its private folder GR_WORK."""
    work = env.get("GR_WORK") or ""

    def read(name):
        if not work:
            return ""
        try:
            with open(os.path.join(work, name), encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def mark(name):
        try:
            return os.stat(os.path.join(work, name)).st_mtime_ns if work else None
        except OSError:
            return None

    try:
        if env.get("GR_JUDGED") == "1":
            ti = parse(read("in2")).get("tool_input")
            plain = ti.get("command") if isinstance(ti, dict) else ""
            if plain:
                try:
                    with open(os.path.join(work, "judged"), "w", encoding="utf-8") as fh:
                        fh.write(judged_line(plain))
                except OSError:
                    pass
        record({"verdict": env.get("GR_HINT", "break"), "rc": env.get("GR_RC"), "out": read("out"),
                "err": read(env.get("GR_ERRN") or "err"), "prefix": env.get("GR_PREFIX"), "data": parse(read("in")),
                "guard": env.get("GR_GUARD"), "as": env.get("GR_AS"), "runner": env.get("GR_SELF"), "via": env.get("GR_VIA"),
                "second_look": env.get("GR_SL"), "marks": [mark("m%d" % i) for i in range(5)],
                "logdir": env.get("GR_LOGDIR"), "final": env.get("GR_FINAL") == "1"})
    finally:
        if env.get("GR_CLEAN") == "1" and work:
            import shutil
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main(os.environ)

# guard-end
