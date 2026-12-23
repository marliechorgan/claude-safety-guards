//! JSON as Python's json module reads it. serde_json refuses some of what Python takes: NaN and Infinity, numbers too big for a
//! float, half of a surrogate pair, and more than 127 levels. A settings file with one of those must not be dropped for the
//! defaults, and a call with one must not be refused.

use serde::Deserialize;
use serde_json::Value;

/// Levels of nesting read. Python 3.9 stops at about 1,000.
const DEEPEST: usize = 900;

pub fn parse(text: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str(text) {
        return Some(v);
    }
    let text = plain(text)?;
    let mut d = serde_json::Deserializer::from_str(&text);
    d.disable_recursion_limit();
    let v = Value::deserialize(&mut d).ok()?;
    d.end().ok().map(|()| v)
}

/// Whether a word is a number as JSON writes one: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?
fn number(word: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let word = word.strip_prefix('-').unwrap_or(word);
    let (word, power) = word.split_once(['e', 'E']).map_or((word, None), |(w, p)| (w, Some(p)));
    let (whole, part) = word.split_once('.').map_or((word, None), |(w, p)| (w, Some(p)));
    digits(whole)
        && (whole == "0" || !whole.starts_with('0'))
        && part.is_none_or(digits)
        && power.is_none_or(|p| digits(p.strip_prefix(['+', '-']).unwrap_or(p)))
}

/// The same text with 1 for a number JSON does not have and U+FFFD for half a pair; None when it is nested too deeply.
fn plain(text: &str) -> Option<String> {
    let t = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(t.len());
    let (mut i, mut depth) = (0, 0usize);
    let unit = |at: usize| {
        let hex = t.get(at..at + 6).filter(|h| h.starts_with(b"\\u") && h[2..].iter().all(u8::is_ascii_hexdigit))?;
        u16::from_str_radix(std::str::from_utf8(&hex[2..]).ok()?, 16).ok()
    };
    while i < t.len() {
        match t[i] {
            b'"' => {
                out.push(b'"');
                i += 1;
                while i < t.len() && t[i] != b'"' {
                    if t[i] != b'\\' {
                        out.push(t[i]);
                        i += 1;
                        continue;
                    }
                    let (len, keep) = match unit(i) {
                        Some(0xd800..=0xdbff) if matches!(unit(i + 6), Some(0xdc00..=0xdfff)) => (12, true),
                        Some(0xd800..=0xdfff) => (6, false),
                        Some(_) => (6, true),
                        None => (2, true),
                    };
                    let end = (i + len).min(t.len());
                    if keep {
                        out.extend(&t[i..end]);
                    } else {
                        out.extend(b"\\ufffd");
                    }
                    i = end;
                }
                if i < t.len() {
                    out.push(b'"');
                    i += 1;
                }
            }
            b'-' | b'0'..=b'9' | b'N' | b'I' => {
                let from = i;
                i += 1;
                while i < t.len() && (t[i].is_ascii_alphanumeric() || b"+-.".contains(&t[i])) {
                    i += 1;
                }
                let word = std::str::from_utf8(&t[from..i]).ok()?;
                let odd = ["NaN", "Infinity", "-Infinity"].contains(&word)
                    || (number(word) && word.parse::<f64>().is_ok_and(f64::is_infinite));
                out.extend(if odd { b"1" } else { word.as_bytes() });
            }
            c => {
                if c == b'[' || c == b'{' {
                    depth += 1;
                    if depth > DEEPEST {
                        return None;
                    }
                } else if c == b']' || c == b'}' {
                    depth = depth.saturating_sub(1);
                }
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_python_reads_is_read() {
        let deep = format!("{{\"a\":1,\"x\":{}{}}}", "[".repeat(600), "]".repeat(600));
        let long = format!("{{\"a\":1,\"x\":{}}}", "9".repeat(400));
        for text in ["{\"a\":1,\"x\":NaN}", "{\"a\":1,\"x\":[-Infinity, 1e999]}", "{\"a\":1,\"x\":\"\\ud83d \\ud83d\\ude00 \\\\ud83d\"}", &deep, &long] {
            assert_eq!(parse(text).and_then(|v| v.get("a").cloned()), Some(1.into()), "{}", &text[..text.len().min(60)]);
        }
        assert_eq!(parse("{\"x\":\"\\ud83d\\ude00\\ud83d\"}").unwrap()["x"], "\u{1f600}\u{fffd}");
    }

    #[test]
    fn what_python_refuses_is_refused() {
        let deep = "[".repeat(2000) + &"]".repeat(2000);
        for text in ["", "{", "{\"a\":1}}", "{\"a\":nan}", "{\"a\":01e999}", "{\"a\":1.e999}", "{\"a\":-.5e999}", "{\"a\":1 NaN}", "{'a':1}", "[1,]", "NaNa", "{\"a\":\"\\ud8\"}", &deep] {
            assert_eq!(parse(text), None, "{}", &text[..text.len().min(60)]);
        }
    }
}
