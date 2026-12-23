//! What this program answers itself. It was compared with the Python on hundreds of thousands of calls, and every difference that
//! was left sat in something odd: a number no one writes, a character that is a digit in another script, a limit that was reached.
//! So an odd call is not judged here at all: the Python judges it, as it always has. About one call in a hundred is odd.

use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};

/// The longest command answered here, in bytes.
const LONGEST: usize = 32_768;
/// Names of programs that start others: more than this many of one name is odd.
const STARTERS: [&str; 18] = [
    "env", "xargs", "eval", "sudo", "nice", "nohup", "exec", "command", "time", "timeout", "bash", "sh", "zsh", "perl", "python",
    "python3", "printf", "tr",
];
const MANY: usize = 60;

static LIMIT: AtomicBool = AtomicBool::new(false);

/// A limit was reached that the Python does not have, so what was made of the call may not be what the Python makes of it.
pub fn limit() {
    LIMIT.store(true, Ordering::Relaxed);
}

pub fn limit_reached() -> bool {
    LIMIT.load(Ordering::Relaxed)
}

/// Characters outside ASCII that Python and Rust are known to class alike: plain letters, punctuation, arrows, boxes, symbols, emoji.
fn plain_char(c: char) -> bool {
    matches!(c,
        '\u{a1}'..='\u{a9}' | '\u{ab}' | '\u{ac}' | '\u{ae}'..='\u{b1}' | '\u{b4}' | '\u{b6}'..='\u{b8}' | '\u{bb}' | '\u{bf}'..='\u{ff}'
        | '\u{100}'..='\u{12f}' | '\u{132}'..='\u{148}' | '\u{14a}'..='\u{17e}'
        | '\u{391}'..='\u{3a1}' | '\u{3a3}'..='\u{3a9}' | '\u{3b1}'..='\u{3c1}' | '\u{3c3}'..='\u{3c9}' | '\u{410}'..='\u{44f}'
        | '\u{2010}'..='\u{2027}' | '\u{2030}'..='\u{205e}' | '\u{20a0}'..='\u{20bf}' | '\u{2190}'..='\u{23ff}'
        | '\u{2500}'..='\u{2775}' | '\u{2794}'..='\u{27bf}' | '\u{fe0f}' | '\u{1f300}'..='\u{1f64f}' | '\u{1f680}'..='\u{1f6ff}'
        | '\u{1f900}'..='\u{1f9ff}')
}

/// A text without anything odd in it.
pub fn text(s: &str) -> bool {
    if s.len() > LONGEST || s.contains("\\N{") {
        return false;
    }
    let (mut digits, mut depth, mut stars, mut before, mut two_before, mut class) = (0usize, 0usize, 0usize, ' ', ' ', false);
    for c in s.chars() {
        if !(c == '\n' || c == '\t' || (' '..='~').contains(&c) || plain_char(c)) {
            return false;
        }
        digits = if c.is_ascii_digit() || c == '_' { digits + 1 } else { 0 };
        // a class that runs backwards, [z-a] or [\w-.], is an error in one Python and matches nothing in another
        if class && before == '-' && two_before > c && c != ']' {
            return false;
        }
        class = c == '[' || class && (c != ']' || matches!(before, '[' | '!' | '^' | ':' | '\\'));
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '*' | '?' if before == '/' => stars += 1,
            _ => {}
        }
        if digits > 18 || depth > MANY || stars > MANY {
            return false;
        }
        two_before = before;
        before = c;
    }
    let mut counts = [0usize; STARTERS.len()];
    for word in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if let Some(k) = STARTERS.iter().position(|x| *x == word) {
            counts[k] += 1;
            if counts[k] > MANY {
                return false;
            }
        }
    }
    true
}

/// A call without anything odd in what the guards read of it.
pub fn call(raw: &[u8]) -> bool {
    let Some(data) = std::str::from_utf8(raw).ok().and_then(|s| serde_json::from_str::<Value>(s).ok()) else { return false };
    let Some(data) = data.as_object() else { return false };
    let folder = match data.get("cwd") {
        None => true,
        Some(Value::String(s)) => s.starts_with('/') && !s.contains('\n') && text(s),
        Some(_) => false,
    };
    let Some(input) = data.get("tool_input").and_then(Value::as_object) else { return false };
    folder
        && data.get("tool_name").and_then(Value::as_str).is_some_and(|t| t.is_ascii() && !t.is_empty())
        && ["command", "file_path", "notebook_path", "path", "url", "glob", "pattern", "output_mode", "type"].iter().all(|k| match input.get(*k) {
            None => true,
            Some(Value::String(s)) => text(s),
            Some(_) => false,
        })
}

/// An entry of the settings, or a folder from the environment, that both programs read alike.
fn entry(s: &str) -> bool {
    !s.contains(['\n', '\t']) && text(s)
}

/// Settings and environment without anything odd. No settings file is fine; one that is broken is not.
pub fn surroundings() -> bool {
    let folder = |name: &str, needed: bool| match std::env::var(name) {
        Ok(v) => v.starts_with('/') && v.len() > 1 && entry(&v),
        Err(std::env::VarError::NotPresent) => !needed,
        Err(_) => false,
    };
    if !folder("HOME", true) || !folder("TMPDIR", false) {
        return false;
    }
    let Some(file) = crate::disk::settings_file() else { return true };
    let Ok(meta) = std::fs::metadata(&file) else { return false };
    if meta.len() > 1 << 20 {
        return false;
    }
    let Some(Value::Object(user)) = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return false };
    let list = |v: &Value| v.as_array().is_some_and(|a| a.iter().all(|x| x.as_str().is_some_and(entry)));
    user.iter().all(|(k, v)| match k.as_str() {
        "protected_paths" | "delete_allowed_roots" | "control_files" | "secret_patterns" | "egress_allowed_hosts" | "icloud_paths"
        | "credential_paths" => list(v),
        "allow_force_with_lease" | "protect_env_values" => v.is_boolean(),
        _ => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyday_commands_are_ordinary() {
        for s in ["ls -la", "git commit -m \"It's done \u{2014} caf\u{e9} \u{2705} \u{2192}\"", "for f in *.py; do\n\techo \"$f\"\ndone", "echo 1766512345678", "grep -E '[a-zA-Z0-9_.-]+' x", "echo $(git log x-1) ${a:-b}", "[ -f x ] && ls z-a", "cat <<'EOF'\n{\"a\": [1, 2]}\nEOF"] {
            assert!(text(s), "{s}");
        }
    }

    #[test]
    fn odd_ones_are_not() {
        let many = [
            "env -S ".repeat(61), "(".repeat(61), "/*".repeat(61), "a".repeat(LONGEST + 1), "echo 1234567890123456789".into(), "nice \u{663} x".into(), "\u{ff13}".into(),
            "x\u{b2}".into(), "\u{130}".into(), "\u{131}".into(), "\u{17f}".into(), "\u{212a}".into(), "e\u{301}".into(), "a\u{a0}b".into(), "a\u{200b}".into(), "a\u{2028}".into(),
            "cat .[z-a]".into(), "grep '[\\w-.]' x".into(), "ls a[]z-.]".into(), "ls [a-zA-Z0-9_-.]*".into(), "a\u{0}".into(), "a\r".into(), "a\u{b}".into(), "a\u{1c}".into(), "\\N{DIGIT ONE}".into(), "\u{2460}".into(), "\u{bd}".into(), "\u{aa}".into(), "\u{3c2}".into(), "\u{24b6}".into(),
        ];
        for s in many {
            assert!(!text(&s), "{:?}", &s[..s.len().min(20)]);
        }
    }

    #[test]
    fn calls() {
        let ok = |s: &str| call(s.as_bytes());
        assert!(ok(r#"{"tool_name":"Bash","cwd":"/tmp","tool_input":{"command":"ls","description":"\u0663"},"x":[1,2.5,null]}"#));
        assert!(ok(r#"{"tool_name":"Write","tool_input":{"file_path":"/a","content":"\u0663\u0000"}}"#));
        for s in ["", "{", "[]", "{}", r#"{"tool_name":"Bash"}"#, r#"{"tool_name":"Bash","tool_input":"ls"}"#, r#"{"tool_name":"Bash","tool_input":{"command":5}}"#,
            r#"{"tool_name":"Bash","cwd":"a","tool_input":{"command":"ls"}}"#, r#"{"tool_name":"Bash","cwd":5,"tool_input":{"command":"ls"}}"#, r#"{"tool_name":5,"tool_input":{}}"#,
            r#"{"tool_name":"Bash","tool_input":{"command":"ls"},"x":NaN}"#, r#"{"tool_name":"Bash","tool_input":{"command":"ls \ud83d"}}"#, r#"{"tool_name":"Read","tool_input":{"file_path":"~\u0000/x"}}"#] {
            assert!(!ok(s), "{s}");
        }
    }
}
