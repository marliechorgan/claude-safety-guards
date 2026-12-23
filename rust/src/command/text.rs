// SPDX-License-Identifier: AGPL-3.0-or-later
// Derived from guards/command-guard.sh, itself derived from the command-safety rules of Tura
// (https://github.com/Tura-AI/tura, commit a0bdd10, crates/tools/src/commands/command_safety.rs), AGPL-3.0-or-later.
//! Reading the text of a command: words, segments, substitutions, literal spellings, options.

use super::R;
use crate::pyutil::{self, isspace, isword, split_ws, strip};
use crate::re::{self, pyre};
use crate::shell::Work;
use std::collections::{HashMap, VecDeque};

/// A dict that keeps the order names were first given in.
pub struct Names<T> {
    pub all: Vec<(String, T)>,
    at: HashMap<String, usize>,
}

impl<T> Default for Names<T> {
    fn default() -> Self {
        Names { all: Vec::new(), at: HashMap::new() }
    }
}

impl<T> Names<T> {
    pub fn set(&mut self, name: &str, value: T) {
        match self.at.get(name) {
            Some(&n) => self.all[n].1 = value,
            None => {
                self.at.insert(name.to_string(), self.all.len());
                self.all.push((name.to_string(), value));
            }
        }
    }

    pub fn get(&self, name: &str) -> Option<&T> {
        self.at.get(name).map(|&n| &self.all[n].1)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut T> {
        self.at.get(name).map(|&n| &mut self.all[n].1)
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }
}

/// A word. `plain`: its only < or > was quoted or escaped, so the shell passes it on as an argument.
#[derive(Debug, Clone, PartialEq)]
pub struct Tok {
    pub s: String,
    pub plain: bool,
}

impl std::ops::Deref for Tok {
    type Target = str;
    fn deref(&self) -> &str {
        &self.s
    }
}

impl From<String> for Tok {
    fn from(s: String) -> Tok {
        Tok { s, plain: false }
    }
}

pub fn join<S: std::ops::Deref<Target = str>>(toks: &[S]) -> String {
    let mut out = String::new();
    for (i, t) in toks.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(t);
    }
    out
}

/// " ".join(shlex.quote(t) for t in toks)
pub fn join_quoted<S: std::ops::Deref<Target = str>>(toks: &[S]) -> String {
    toks.iter().map(|t| pyutil::quote(t)).collect::<Vec<_>>().join(" ")
}

pub fn lower(s: &str) -> String {
    s.to_lowercase()
}

/// Collapse . and .. and repeated slashes as text, without touching the disk.
pub fn normalize(path: &str) -> String {
    let text = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    format!("{}{}", if text.starts_with('/') { "/" } else { "" }, parts.join("/"))
}

/// The backslash escapes that printf, echo -e and $'...' decode; an unknown one stays as written.
pub fn c_unescape(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_string();
    }
    let s = pyutil::chars(text);
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != '\\' || i + 1 >= s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let e = s[i + 1];
        let run = |from: usize, most: usize, ok: fn(char) -> bool| {
            let mut n = 0;
            while n < most && s.get(from + n).is_some_and(|&c| ok(c)) {
                n += 1;
            }
            n
        };
        let hex = |c: char| c.is_ascii_hexdigit();
        let oct = |c: char| ('0'..='7').contains(&c);
        let num = |a: usize, n: usize, base: u32| {
            u32::from_str_radix(&s[a..a + n].iter().collect::<String>(), base).unwrap_or(0)
        };
        if e == 'x' {
            let n = run(i + 2, 2, hex);
            if n > 0 {
                out.push(char::from_u32(num(i + 2, n, 16)).unwrap_or('\u{fffd}'));
                i += 2 + n;
                continue;
            }
        } else if e == 'u' && run(i + 2, 4, hex) == 4 {
            out.push(char::from_u32(num(i + 2, 4, 16)).unwrap_or('\u{fffd}'));
            i += 6;
            continue;
        } else if oct(e) {
            let n = 1 + run(i + 2, if e == '0' { 3 } else { 2 }, oct);
            out.push((num(i + 1, n, 8) & 0xff) as u8 as char);
            i += 1 + n;
            continue;
        }
        match e {
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'e' => out.push('\x1b'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            '\\' | '\'' | '"' | '?' => out.push(e),
            _ => {
                out.push('\\');
                out.push(e);
            }
        }
        i += 2;
    }
    out
}

/// -[neE]+
fn echo_flag(a: &str) -> bool {
    a.len() > 1 && a.starts_with('-') && a[1..].chars().all(|c| "neE".contains(c))
}

pub fn echo_flag_or_empty(a: &str) -> bool {
    a.is_empty() || echo_flag(a)
}

pyre!(PRINTF_PART, r"%[-+ #0-9.*]*[a-zA-Z%]");

/// The text `echo ARGS` or `printf ARGS` writes, or None when it cannot be known.
pub fn echo_output(w: &mut Work, name: &str, args: &[String]) -> R<Option<String>> {
    let mut args = args;
    if name == "echo" {
        let (mut newline, mut escapes) = (true, false);
        while let Some(flag) = args.first().filter(|a| echo_flag(a)) {
            newline &= !flag.contains('n');
            if flag.contains('e') {
                escapes = true;
            }
            if flag.contains('E') {
                escapes = false;
            }
            args = &args[1..];
        }
        let text = args.join(" ");
        w.take(text.len())?;
        return Ok(Some((if escapes { c_unescape(&text) } else { text }) + if newline { "\n" } else { "" }));
    }
    if name != "printf" {
        return Ok(None);
    }
    if args.first().is_some_and(|a| a == "--") {
        args = &args[1..];
    }
    let Some(fmt) = args.first() else { return Ok(None) };
    let mut vals = args[1..].iter();
    // re.split with the conversion kept
    let mut parts: Vec<&str> = Vec::new();
    let mut last = 0;
    for m in re::all(&PRINTF_PART, fmt)? {
        parts.push(&fmt[last..m.start()]);
        parts.push(m.as_str());
        last = m.end();
    }
    parts.push(&fmt[last..]);
    let known = |c: &str| {
        let b = c.as_bytes();
        b.len() > 1 && b"sbdiu".contains(&b[b.len() - 1]) && b[1..b.len() - 1].iter().all(|x| b"-.".contains(x) || x.is_ascii_digit())
    };
    let mut convs = 0;
    for p in &parts {
        if p.starts_with('%') && *p != "%%" {
            if !known(p) {
                return Ok(None);
            }
            convs += 1;
        }
    }
    let mut out = String::new();
    loop {
        for part in &parts {
            w.take(part.len())?;
            if *part == "%%" {
                out.push('%');
            } else if part.starts_with('%') && part.len() > 1 {
                let v = vals.next().map_or("", |v| v.as_str());
                w.take(v.len())?;
                if part.ends_with('b') {
                    out.push_str(&c_unescape(v));
                } else {
                    out.push_str(v);
                }
            } else {
                out.push_str(&c_unescape(part));
            }
        }
        if vals.len() == 0 || convs == 0 {
            break;
        }
    }
    Ok(Some(out))
}

/// $'rm' is just rm; $'a b' is the one word 'a b'. Only outside quotes.
fn ansi_plain(text: &str) -> String {
    if !text.contains("$'") {
        return text.to_string();
    }
    let t = text.as_bytes();
    let n = t.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut i, mut single, mut double) = (0, false, false);
    while i < n {
        let c = t[i];
        if c == b'\\' && !single && i + 1 < n {
            out.extend(&t[i..i + 2]);
            i += 2;
            continue;
        }
        if c == b'\'' && !double {
            single = !single;
        } else if c == b'"' && !single {
            double = !double;
        } else if c == b'$' && !single && !double && t.get(i + 1) == Some(&b'\'') && (i == 0 || t[i - 1] != b'$') {
            let mut j = i + 2;
            while j < n && t[j] != b'\'' {
                j += if t[j] == b'\\' { 2 } else { 1 };
            }
            if j < n {
                let body = String::from_utf8_lossy(&t[i + 2..j]).into_owned();
                let body = if body.contains('\\') { c_unescape(&body) } else { body };
                if !body.is_empty() && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.=/~+-".contains(&b)) {
                    out.extend(body.bytes());
                } else {
                    out.extend(format!("'{}'", body.replace('\'', "'\\''")).bytes());
                }
            } else {
                out.extend(&t[i..]);
            }
            i = j + 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pyre!(IFS, r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])");
pyre!(ECHO_SUBST, r"\$\(((?:[^()$`]|\$HOME(?!\w)|\$\{HOME\})*)\)");
pyre!(ECHO_TICK, r"`((?:[^`$]|\$HOME(?!\w)|\$\{HOME\})*)`");
pyre!(ECHO_LITERAL, r"^(?:[\w./ ~@:+,=-]|\$HOME(?!\w)|\$\{HOME\})+\z");
pyre!(ANSI_WORD, r"(?<![\w!-])\$'([^']*)'");
pyre!(ANSI_BODY, r#"^(?:\\(?:x[0-9a-fA-F]{1,2}|[0-7]{1,3}|u[0-9a-fA-F]{4}|[abefnrtv\\'"])|[A-Za-z0-9_.=/-]){1,64}\z"#);

/// What a substitution of echo, printf or cat <<< writes, when it has one literal reading.
fn echoed(w: &mut Work, before: Option<char>, whole: &str, inner: &str) -> R<String> {
    let Ok(words) = pyutil::split(inner) else { return Ok(whole.into()) };
    let first = words.first().map_or("", |x| x.as_str());
    let lit = if first == "cat" && words.len() == 3 && words[1] == "<<<" {
        Some(words[2].clone() + "\n")
    } else if first == "cat" && words.len() == 2 && words[1].starts_with("<<<") {
        Some(words[1][3..].to_string() + "\n")
    } else if first == "echo" || first == "printf" {
        echo_output(w, first, &words[1..])?
    } else {
        None
    };
    let Some(lit) = lit else { return Ok(whole.into()) };
    let lit = strip(lit.trim_end_matches('\n'));
    if lit.is_empty() || !re::has(&ECHO_LITERAL, lit)? {
        return Ok(whole.into());
    }
    if before == Some('=') && lit.contains(' ') {
        return Ok(format!("'{lit}'")); // x=$(echo a b) is one value, not two words
    }
    Ok(lit.to_string())
}

fn sub_echo(w: &mut Work, rx: &re::Exact, text: &str) -> R<String> {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for c in re::all_caps(rx, text)? {
        let (Some(m), Some(inner)) = (c.get(0), c.get(1)) else { continue };
        w.take(m.as_str().len() * 2)?;
        out.push_str(&text[last..m.start()]);
        out.push_str(&echoed(w, text[..m.start()].chars().next_back(), m.as_str(), inner.as_str())?);
        last = m.end();
    }
    out.push_str(&text[last..]);
    Ok(out)
}

/// Rewrite the run-time spellings that have exactly one literal reading.
pub fn spell_out_literals(w: &mut Work, text: &str) -> R<String> {
    let mut text = text.to_string();
    for _ in 0..4 {
        w.take(text.len())?;
        if !text.contains('$') && !text.contains('`') {
            break;
        }
        let prev = text.clone();
        if text.contains("IFS") {
            text = re::sub(&IFS, &text, |_| " ".into())?;
        }
        if text.contains("$(") {
            text = sub_echo(w, &ECHO_SUBST, &text)?;
        }
        if text.contains('`') {
            text = sub_echo(w, &ECHO_TICK, &text)?;
        }
        if text.contains("$'") {
            let mut fail = None;
            text = re::sub(&ANSI_WORD, &text, |c| {
                let (whole, body) = (c.get(0).map_or("", |m| m.as_str()), c.get(1).map_or("", |m| m.as_str()));
                if !body.contains('\\') {
                    return whole.into();
                }
                match re::has(&ANSI_BODY, body) {
                    Ok(true) => crate::gitguard::unicode_escape(body).unwrap_or_else(|| whole.into()),
                    Ok(false) => whole.into(),
                    Err(e) => {
                        fail = Some(e);
                        String::new()
                    }
                }
            })?;
            if let Some(e) = fail {
                return Err(e.into());
            }
            text = ansi_plain(&text);
        }
        if text == prev {
            break;
        }
    }
    Ok(text)
}

/// Honours single and double quotes and backslash escapes. None when unbalanced.
pub fn tokenize(w: &mut Work, segment: &str) -> R<Option<Vec<Tok>>> {
    w.take(segment.len())?;
    let mut tokens = Vec::new();
    let mut current = String::new();
    let (mut single, mut double, mut escaped, mut started) = (false, false, false, false);
    let (mut quoted_op, mut bare_op) = (false, false);
    let mut it = segment.chars().peekable();
    while let Some(ch) = it.next() {
        if ch == '<' || ch == '>' {
            if single || double || escaped {
                quoted_op = true;
            } else {
                bare_op = true;
            }
        }
        if escaped {
            current.push(ch);
            escaped = false;
            started = true;
            continue;
        }
        if ch == '\\' && double && !matches!(it.peek(), Some('$' | '`' | '"' | '\\' | '\n')) {
            current.push(ch); // "\x20" keeps its backslash
            started = true;
        } else if ch == '\\' && !single {
            escaped = true;
            started = true;
        } else if ch == '\'' && !double {
            single = !single;
            started = true;
        } else if ch == '"' && !single {
            double = !double;
            started = true;
        } else if !single && !double && isspace(ch) {
            if started {
                tokens.push(Tok { s: std::mem::take(&mut current), plain: quoted_op && !bare_op });
                started = false;
            }
            quoted_op = false;
            bare_op = false;
        } else {
            current.push(ch);
            started = true;
        }
    }
    if single || double {
        return Ok(None);
    }
    if started {
        tokens.push(Tok { s: current, plain: quoted_op && !bare_op });
    }
    Ok(Some(tokens))
}

/// Split on newline ; | & && || at the top quoting level; substitutions stay whole.
pub fn split_with_connectors(w: &mut Work, text: &str) -> R<Vec<(String, &'static str)>> {
    w.take(text.len())?;
    let t = pyutil::chars(text);
    let mut segments: Vec<(String, &'static str)> = Vec::new();
    let mut current = String::new();
    let (mut single, mut double, mut escaped, mut backtick, mut comment) = (false, false, false, false, false);
    let mut paren = 0usize;
    let mut i = 0;
    let at = |i: usize| t.get(i).copied();
    while i < t.len() {
        let ch = t[i];
        if escaped {
            current.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\n' {
            comment = false;
        } else if ch == '#'
            && !(single || double || backtick || paren > 0)
            && current.chars().next_back().is_none_or(isspace)
        {
            comment = true;
        }
        if ch == '\\' && matches!(at(i + 1), Some('\n') | None) && !(single || backtick || paren > 0) {
            i += if comment { 1 } else { 2 };
            continue;
        } else if ch == '\\' && !single {
            current.push(ch);
            escaped = true;
        } else if ch == '\'' && !double && !backtick {
            single = !single;
            current.push(ch);
        } else if ch == '"' && !single && !backtick {
            double = !double;
            current.push(ch);
        } else if ch == '`' && !single && !double {
            backtick = !backtick;
            current.push(ch);
        } else if ch == '(' && !single && !double && !backtick {
            paren += 1;
            current.push(ch);
        } else if ch == ')' && !single && !double && !backtick {
            paren = paren.saturating_sub(1);
            current.push(ch);
        } else if single || double || backtick || paren > 0 {
            current.push(ch);
        } else if ch == '\n'
            && segments.last().is_some_and(|s| matches!(s.1, "|" | "&&" | "||"))
            && strip(&current).is_empty()
        {
            // a line ending in | or && continues on the next line
        } else if ch == '\n' || ch == ';' {
            segments.push((std::mem::take(&mut current), if ch == ';' { ";" } else { "\n" }));
        } else if ch == '&' && (current.ends_with(['<', '>']) || at(i + 1) == Some('>')) {
            current.push(ch); // 2>&1, >&2 and &>file are redirects
        } else if ch == '|' && current.ends_with('>') {
            current.push(ch); // >| file overrides noclobber; it is not a pipe
        } else if ch == '|' || ch == '&' {
            let mut conn = if ch == '|' { "|" } else { "&" };
            if at(i + 1) == Some(ch) {
                i += 1;
                conn = if ch == '|' { "||" } else { "&&" };
            } else if ch == '|' && at(i + 1) == Some('&') {
                i += 1; // |& is still a pipe
            }
            segments.push((std::mem::take(&mut current), conn));
        } else {
            current.push(ch);
        }
        i += 1;
    }
    segments.push((current, ""));
    Ok(segments)
}

/// text[open_paren + 1 : the bracket that closes it]
pub fn extract_paren_arg(w: &mut Work, text: &str, open_paren: usize) -> R<Option<String>> {
    let t = text.as_bytes();
    if t.get(open_paren) != Some(&b'(') {
        return Ok(None);
    }
    let mut depth = 0;
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (i, &ch) in t.iter().enumerate().skip(open_paren) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == b'\\' && (single || double) {
            escaped = true;
        } else if ch == b'\'' && !double {
            single = !single;
        } else if ch == b'"' && !single {
            double = !double;
        } else if ch == b'(' && !single && !double {
            depth += 1;
        } else if ch == b')' && !single && !double {
            depth -= 1;
            if depth == 0 {
                w.take(i - open_paren)?;
                return Ok(Some(text[open_paren + 1..i].to_string()));
            }
        }
    }
    w.take(t.len() - open_paren)?;
    Ok(None)
}

pub fn extract_substitutions(w: &mut Work, text: &str) -> R<Vec<String>> {
    let t = text.as_bytes();
    let mut bodies = Vec::new();
    let mut i = 0;
    w.take(t.len() / 4)?;
    while i < t.len() {
        if t[i] == b'$' && t.get(i + 1) == Some(&b'(') {
            let (mut depth, mut cur, mut end) = (1, i + 2, t.len());
            while cur < t.len() && depth > 0 {
                if t[cur] == b'(' {
                    depth += 1;
                } else if t[cur] == b')' {
                    depth -= 1;
                    if depth == 0 {
                        end = cur;
                    }
                }
                cur += 1;
            }
            w.take(cur - i)?;
            bodies.push(text[i + 2..end].to_string());
            i = cur;
            continue;
        }
        if t[i] == b'<' && t.get(i + 1) == Some(&b'(') {
            if let Some(inner) = extract_paren_arg(w, text, i + 1)? {
                i += inner.len() + 3;
                bodies.push(inner);
                continue;
            }
        }
        if t[i] == b'`' {
            let end = t[i + 1..].iter().position(|&c| c == b'`').map_or(t.len(), |k| k + i + 1);
            bodies.push(text[i + 1..end].to_string());
            i = end + 1;
            continue;
        }
        i += 1;
    }
    Ok(bodies)
}

const GNU_PREFIXED: [&str; 22] = [
    "rm", "rmdir", "unlink", "shred", "mv", "cp", "ln", "install", "dd", "tee", "truncate", "chmod", "chown", "chgrp", "find",
    "xargs", "sed", "tar", "env", "timeout", "nohup", "nice",
];

pub fn base_name(token: &str) -> String {
    let t = token.replace('\\', "/");
    let mut tail = lower(t.rsplit('/').next().unwrap_or(""));
    if tail.ends_with(".exe") {
        tail.truncate(tail.len() - 4);
    }
    if let Some(rest) = tail.strip_prefix('g') {
        if GNU_PREFIXED.contains(&rest) || rest == "stdbuf" {
            return rest.to_string();
        }
    }
    tail
}

fn name_chars(s: &str) -> bool {
    !s.is_empty() && s.chars().all(isword)
}

pub fn is_assignment(token: &str) -> bool {
    token.split_once('=').is_some_and(|(name, _)| name_chars(name))
}

fn is_duration(token: &str) -> bool {
    let t = token.trim_end_matches(['s', 'm', 'h', 'd']);
    !t.is_empty() && t.chars().all(|c| pyutil::isdigit(c) || c == '.')
}

/// $NAME or ${NAME}
pub fn var_ref(token: &str) -> Option<&str> {
    let rest = token.strip_prefix('$')?;
    let name = match rest.strip_prefix('{') {
        Some(r) => r.strip_suffix('}')?,
        None => rest,
    };
    name_chars(name).then_some(name)
}

fn starts_name(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
}

/// [A-Za-z_]\w*\+= at the start: the name.
pub fn plus_assigned(t: &str) -> Option<&str> {
    let (name, _) = t.split_once("+=")?;
    (starts_name(name) && name_chars(name)).then_some(name)
}

/// How often NAME= follows the start or one of these characters.
pub fn count_assigned(w: &mut Work, text: &str, name: &str, extra: &str) -> R<usize> {
    w.take(text.len() / 4)?;
    let want = format!("{name}=");
    Ok(text
        .match_indices(&want)
        .filter(|(i, _)| text[..*i].chars().next_back().is_none_or(|c| isspace(c) || ";&|(".contains(c) || extra.contains(c)))
        .count())
}

/// re.sub(r"\$(?:\{NAME\}|NAME(?!\w))", value, s); with no_up, also (?![^\s"']*\.\.) after it.
pub fn put_value(w: &mut Work, s: &str, name: &str, value: &str, no_up: bool) -> R<String> {
    if !s.contains('$') {
        return Ok(s.to_string());
    }
    w.take(s.len())?;
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let braced = after.strip_prefix('{').and_then(|x| x.strip_prefix(name)).and_then(|x| x.strip_prefix('}'));
        let bare = after.strip_prefix(name).filter(|x| !x.starts_with(isword));
        let next = braced.or(bare).filter(|x| {
            !no_up || !x[..x.find(|c: char| isspace(c) || c == '"' || c == '\'').unwrap_or(x.len())].contains("..")
        });
        match next {
            Some(n) => {
                out.push_str(value);
                w.take(value.len())?;
                rest = n;
            }
            None => {
                out.push('$');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Read a wrapper's options as getopt does.
fn skip_getopt(tokens: &mut VecDeque<Tok>, takes: &str, optional: &str, long_takes: &[&str], long_flags: &[&str]) {
    while tokens.front().is_some_and(|t| t.starts_with('-')) {
        let Some(opt) = tokens.pop_front() else { return };
        if &*opt == "--" {
            break;
        }
        if let Some(name) = opt.strip_prefix("--") {
            if name.contains('=') || long_flags.contains(&name) {
                continue;
            }
            if !name.is_empty() && long_takes.iter().any(|l| l.starts_with(name)) {
                tokens.pop_front();
            }
            continue;
        }
        let body = pyutil::chars(&opt[1..]);
        for (i, &c) in body.iter().enumerate() {
            let (t, o) = (takes.contains(c), optional.contains(c));
            if t || o {
                if t && i + 1 == body.len() {
                    tokens.pop_front();
                } else if o
                    && body.len() == 1
                    && tokens.front().is_some_and(|n| !n.starts_with('-') && (n.starts_with(['/', '=']) || !n.contains('=')))
                {
                    tokens.pop_front();
                }
                break;
            }
        }
    }
}

const SUDO_LONG_TAKES: [&str; 13] = [
    "auth-type", "close-from", "login-class", "chdir", "group", "host", "prompt", "chroot", "role", "type", "command-timeout",
    "other-user", "user",
];
const SUDO_LONG_FLAGS: [&str; 17] = [
    "askpass", "background", "bell", "preserve-env", "edit", "set-home", "help", "login", "remove-timestamp", "reset-timestamp",
    "list", "non-interactive", "preserve-groups", "stdin", "shell", "version", "validate",
];
/// Stands for the text xargs reads: unknown until run time.
const XARGS_INPUT: &str = "$XARGS_INPUT";

/// (placeholder, the command and its arguments, whether items are NUL-separated)
pub fn xargs_parse(tokens: impl IntoIterator<Item = Tok>) -> (Option<String>, Vec<Tok>, bool) {
    let mut tokens: VecDeque<Tok> = tokens.into_iter().collect();
    let (mut repl, mut null) = (None, false);
    while tokens.front().is_some_and(|t| t.starts_with('-') && &**t != "-") {
        let Some(opt) = tokens.pop_front() else { break };
        if &*opt == "--" {
            break;
        }
        if let Some(long) = opt.strip_prefix("--") {
            let (name, eq, val) = match long.split_once('=') {
                Some((n, v)) => (n, true, v),
                None => (long, false, ""),
            };
            if !name.is_empty() && "null".starts_with(name) {
                null = true;
            }
            const LONG: [&str; 7] =
                ["arg-file", "delimiter", "max-args", "max-chars", "max-lines", "max-procs", "process-slot-var"];
            if name.chars().count() >= 3 && "replace".starts_with(name) {
                repl = Some(if val.is_empty() { "{}".to_string() } else { val.to_string() });
            } else if !eq && !name.is_empty() && LONG.iter().any(|l| l.starts_with(name)) {
                tokens.pop_front();
            }
            continue;
        }
        for (k, ch) in opt.char_indices().skip(1) {
            let rest = &opt[k + ch.len_utf8()..];
            match ch {
                '0' => null = true,
                'I' | 'J' => {
                    repl = if rest.is_empty() { tokens.pop_front().map(|t| t.s) } else { Some(rest.to_string()) };
                    break;
                }
                'i' => {
                    repl = Some(if rest.is_empty() { "{}".to_string() } else { rest.to_string() });
                    break;
                }
                'a' | 'E' | 'd' | 'L' | 'n' | 'P' | 's' | 'R' | 'S' => {
                    if rest.is_empty() {
                        tokens.pop_front();
                    }
                    break;
                }
                'l' | 'e' => break,
                _ => {}
            }
        }
    }
    (repl.filter(|r| !r.is_empty()), tokens.into(), null)
}

/// f() or f(){ : [A-Za-z_][\w.:-]*\(\)\{?
fn function_head(t: &str) -> bool {
    let t = t.strip_suffix('{').unwrap_or(t);
    t.strip_suffix("()").is_some_and(|n| starts_name(n) && n.chars().all(|c| isword(c) || ".:-".contains(c)))
}

const WRAPPERS: [&str; 15] = [
    "sudo", "doas", "env", "nohup", "nice", "ionice", "time", "timeout", "stdbuf", "setsid", "command", "builtin", "exec", "xargs",
    "caffeinate",
];
const SHELL_GRAMMAR: [&str; 9] = ["!", "{", "then", "do", "else", "elif", "if", "while", "until"];

/// The command itself, without grammar words, assignments and the programs that only start another.
pub fn strip_wrappers(w: &mut Work, tokens: Vec<Tok>, perl_env: bool) -> R<Vec<Tok>> {
    let mut tokens: VecDeque<Tok> = tokens.into();
    while let Some(first) = tokens.front() {
        w.take(first.len())?;
        if SHELL_GRAMMAR.contains(&&**first) {
            tokens.pop_front();
            continue;
        }
        if &**first == "case" {
            match tokens.iter().position(|t| t.ends_with(')')) {
                Some(cut) => {
                    tokens.drain(..=cut);
                }
                None => tokens.clear(),
            }
            continue;
        }
        if (first.ends_with(')') && !first.contains('(')) || function_head(first) {
            tokens.pop_front();
            continue;
        }
        if &**first == "function" && tokens.len() > 1 {
            tokens.drain(..2);
            continue;
        }
        if is_assignment(first) {
            tokens.pop_front();
            continue;
        }
        let base = base_name(first);
        if base.starts_with("perl") {
            let words: Vec<String> = tokens.iter().map(|t| t.s.clone()).collect();
            w.take(words.iter().map(|x| x.len()).sum())?;
            if let Some((k, lone)) = crate::perl::skip(&words, perl_env) {
                if lone {
                    tokens = VecDeque::from(vec![
                        Tok::from("sh".to_string()),
                        Tok::from("-c".to_string()),
                        Tok::from(words[k..].join(" ")),
                    ]);
                } else {
                    tokens.drain(..k);
                }
                continue;
            }
        }
        if !WRAPPERS.contains(&base.as_str()) {
            return Ok(tokens.into());
        }
        tokens.pop_front();
        match base.as_str() {
            "sudo" => skip_getopt(&mut tokens, "aCcDgpRrTtUu", "h", &SUDO_LONG_TAKES, &SUDO_LONG_FLAGS),
            "doas" => skip_getopt(&mut tokens, "aCu", "", &[], &[]),
            "env" => {
                while tokens.front().is_some_and(|t| t.starts_with('-') || is_assignment(t)) {
                    let Some(opt) = tokens.pop_front() else { break };
                    if &*opt == "--" {
                        break;
                    }
                    let mut split = None;
                    if (&*opt == "-S" || &*opt == "--split-string") && !tokens.is_empty() {
                        split = tokens.pop_front().map(|t| t.s);
                    } else if let Some(v) = opt.strip_prefix("--split-string=") {
                        split = Some(v.to_string());
                    } else if opt.starts_with('-') && !opt.starts_with("--") && opt[1..].contains('S') {
                        let rest = opt[1..].split_once('S').map_or("", |x| x.1);
                        split = Some(if rest.is_empty() { tokens.pop_front().map_or(String::new(), |t| t.s) } else { rest.to_string() });
                    } else if ["-u", "-P", "-C", "--unset", "--chdir"].contains(&&*opt) {
                        tokens.pop_front();
                    }
                    if let Some(s) = split {
                        for t in tokenize(w, &s)?.unwrap_or_default().into_iter().rev() {
                            tokens.push_front(t);
                        }
                        break;
                    }
                }
            }
            "caffeinate" => {
                while tokens.front().is_some_and(|t| t.starts_with('-')) {
                    let Some(opt) = tokens.pop_front() else { break };
                    if &*opt == "--" {
                        break;
                    }
                    let body = pyutil::chars(&opt[1..]);
                    if !body.is_empty() && body.iter().position(|c| "tw".contains(*c)) == Some(body.len() - 1) {
                        tokens.pop_front();
                    }
                }
            }
            "xargs" => {
                let (repl, mut rest, _) = xargs_parse(tokens);
                if let Some(r) = repl {
                    for t in &mut rest {
                        *t = Tok::from(t.replace(&r, XARGS_INPUT));
                        w.take(t.len())?;
                    }
                } else if !rest.is_empty() {
                    rest.push(Tok::from(XARGS_INPUT.to_string()));
                }
                tokens = rest.into();
            }
            _ => {
                let takes: &[&str] = match base.as_str() {
                    "timeout" => &["-s", "--signal", "-k", "--kill-after"],
                    "stdbuf" => &["-i", "-o", "-e"],
                    "nice" => &["-n", "--adjustment"],
                    "ionice" => &["-c", "-n", "-p"],
                    _ => &[],
                };
                while tokens.front().is_some_and(|t| t.starts_with('-') || is_assignment(t) || is_duration(t)) {
                    let Some(opt) = tokens.pop_front() else { break };
                    if takes.contains(&&*opt) {
                        tokens.pop_front();
                    }
                }
            }
        }
    }
    Ok(Vec::new())
}

pub fn short_flag(args: &[String], flag: char) -> bool {
    args.iter().any(|a| {
        a.strip_prefix('-').is_some_and(|b| !b.starts_with('-') && !b.is_empty() && b.chars().all(crate::pyutil::isalpha) && b.contains(flag))
    })
}

/// Redirect operands are not command arguments; redirect targets are judged separately.
pub fn strip_redirections(args: &[Tok]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if a.plain {
            out.push(a.s.clone());
            continue;
        }
        let op = a.trim_start_matches(|c: char| pyutil::decimal(c).is_some());
        if [">", ">>", "<", "<<", "<<<", "&>", "&>>", ">&", "<&", ">|"].contains(&op) {
            skip = true;
            continue;
        }
        let after = op.strip_prefix(['<', '>']).or_else(|| op.strip_prefix("&>"));
        if after.is_some_and(|r| r.chars().next().is_some_and(|c| !isspace(c))) {
            continue;
        }
        out.push(a.s.clone());
    }
    out
}

pub fn operands(args: &[String]) -> Vec<String> {
    let (mut out, mut after) = (Vec::new(), false);
    for a in args {
        if !after && a == "--" {
            after = true;
        } else if after || !a.starts_with('-') || a == "-" {
            out.push(a.clone());
        }
    }
    out
}

/// Drop the named options and their values; `keep` keeps every other option too.
pub fn value_stripped(args: &[String], with_values: &[&str], keep: bool) -> Vec<String> {
    let (mut out, mut skip) = (Vec::new(), false);
    for a in args {
        if skip {
            skip = false;
        } else if with_values.contains(&a.as_str()) {
            skip = true;
        } else if keep || !a.starts_with('-') {
            out.push(a.clone());
        }
    }
    out
}

/// GNU mv/cp/ln can name the destination with -t DIR, and then every operand is a source.
pub fn mv_sources_dest(args: &[String]) -> (Vec<String>, Option<String>) {
    let (mut ops, mut to_dir, mut i, mut dest): (Vec<String>, bool, usize, Option<String>) = (Vec::new(), false, 0, None);
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if a == "--" {
            ops.extend_from_slice(&args[i..]);
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, val) = long.split_once('=').unwrap_or((long, ""));
            if !name.is_empty() && "target-directory".starts_with(name) {
                to_dir = true;
                if val.is_empty() {
                    dest = args.get(i).cloned();
                    i += 1;
                } else {
                    dest = Some(val.to_string());
                }
            } else if name.chars().count() > 1 && "suffix".starts_with(name) && val.is_empty() {
                i += 1;
            }
            continue;
        }
        if a.starts_with('-') && a != "-" {
            for (j, c) in a.char_indices().skip(1) {
                if c == 't' || c == 'S' {
                    let rest = &a[j + 1..];
                    if c == 't' {
                        to_dir = true;
                        dest = if rest.is_empty() { args.get(i).cloned() } else { Some(rest.to_string()) };
                    }
                    if rest.is_empty() {
                        i += 1;
                    }
                    break;
                }
            }
            continue;
        }
        ops.push(a.clone());
    }
    if !to_dir {
        dest = ops.pop();
    }
    (ops, dest)
}

pyre!(NOT_A_FILE, r"^>?&\s*(\d+|-)(?![\w./])");
pyre!(REDIRECT_WORD, r#"^(?:"[^"]*"|'[^']*'|\\.|[^\s;&|<>])+"#);

/// > and >> targets at the top quoting level, dequoted. Without `appends`, >> targets are left out.
pub fn redirect_targets(w: &mut Work, segment: &str, appends: bool) -> R<Vec<String>> {
    let mut out = Vec::new();
    if !segment.contains('>') {
        return Ok(out);
    }
    let t = segment.as_bytes();
    let (mut i, mut single, mut double, mut escaped) = (0, false, false, false);
    w.take(t.len())?;
    while i < t.len() {
        let ch = t[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if ch == b'\\' {
            escaped = true;
        } else if ch == b'\'' && !double {
            single = !single;
        } else if ch == b'"' && !single {
            double = !double;
        } else if ch == b'>' && !single && !double {
            let tail = &segment[i + 1..];
            if tail.starts_with(['>', '&']) && re::has(&NOT_A_FILE, tail)? {
                i += 1;
                continue;
            }
            let rest = tail.trim_start_matches(['>', '&', '|', ' ', '\t']);
            if let Some(m) = re::search(&REDIRECT_WORD, rest, 0)? {
                w.take(m.end())?;
                let first = tokenize(w, m.as_str())?.and_then(|v| v.into_iter().next()).map_or(m.as_str().to_string(), |x| x.s);
                if appends || !tail.starts_with('>') {
                    out.push(first);
                }
                i += 1 + (tail.len() - rest.len()) + m.end();
                continue;
            }
        }
        i += 1;
    }
    Ok(out)
}

/// The word after <<< (or glued to it).
pub fn here_string(tokens: &[Tok]) -> Option<String> {
    for (i, t) in tokens.iter().enumerate() {
        if &**t == "<<<" {
            return tokens.get(i + 1).map(|x| x.s.clone());
        }
        if let Some(rest) = t.strip_prefix("<<<") {
            return Some(rest.to_string());
        }
    }
    None
}

pub fn nested_shell_script(args: &[String]) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        let short = a.starts_with('-') && !a.starts_with("--") && a.contains('c') && a.chars().count() <= 5;
        if short || ["-c", "-lc", "-lic", "-ic", "-ec", "-xc"].contains(&a.as_str()) {
            return args.get(i + 1).cloned();
        }
    }
    None
}

/// { a; b; } and ( a; b ) as the commands inside.
pub fn unwrap_group(text: &str) -> &str {
    let mut t = strip(text);
    loop {
        if t.len() > 1 && t.starts_with('(') && t.ends_with(')') && !t.starts_with("((") {
            t = strip(&t[1..t.len() - 1]);
        } else if t.starts_with('{') && t.trim_end_matches([';', ' ', '\t']).ends_with('}') {
            let u = t.trim_end_matches([';', ' ', '\t']);
            t = strip(&u[1..u.len() - 1]);
        } else {
            return t;
        }
    }
}

/// NAME=value words of segments that hold nothing else, the last value of each name.
pub fn collect_assignments(toks: Option<Vec<Tok>>, out: &mut Names<String>) {
    let Some(tokens) = toks.filter(|t| !t.is_empty()) else { return };
    let first = base_name(&tokens[0]);
    let from = usize::from(DECLARES.contains(&first.as_str()));
    let other = first != *tokens[0];
    let toks: Vec<&Tok> = tokens[from..].iter().filter(|t| !(t.starts_with('-') && other)).collect();
    if toks.is_empty() || !toks.iter().all(|t| is_assignment(t)) {
        return;
    }
    for t in toks {
        if let Some((name, value)) = t.split_once('=') {
            let value = strip(value);
            if !value.is_empty() {
                out.set(name, value.to_string());
            }
        }
    }
}

pub const DECLARES: [&str; 5] = ["export", "readonly", "typeset", "local", "declare"];

pyre!(RANGE, r"\{[^{},]*\.\.[^{},]*\}");
pyre!(NO_COMMA, r"\{([^{},]*)\}");
pyre!(CHOICE, r"\{([^{}]*,[^{}]*)\}");
pyre!(BRACED, r"\{[^}]*\}?");

/// What {a,b} and {x..y} become; a range reads as a glob, and more than 64 spellings as one glob.
pub fn spellings(w: &mut Work, raw: &str) -> R<Vec<String>> {
    if !raw.contains(['{', '\0', '\x01']) {
        return Ok(vec![raw.to_string()]);
    }
    let mut target = re::sub(&RANGE, raw, |_| "*".into())?;
    loop {
        w.take(target.len())?;
        let next = re::sub(&NO_COMMA, &target, |c| format!("\0{}\x01", c.get(1).map_or("", |m| m.as_str())))?;
        if next == target {
            break;
        }
        target = next;
    }
    let (mut out, mut todo) = (Vec::new(), vec![target]);
    while let Some(t) = todo.pop() {
        w.take(t.len())?;
        let Some(c) = re::caps(&CHOICE, &t, 0)? else {
            out.push(t.replace('\0', "{").replace('\x01', "}"));
            continue;
        };
        let (Some(m), Some(alts)) = (c.get(0), c.get(1)) else { continue };
        for alt in alts.as_str().split(',') {
            w.take(t.len())?;
            todo.push(format!("{}{alt}{}", &t[..m.start()], &t[m.end()..]));
        }
        if out.len() + todo.len() > 64 {
            return Ok(vec![re::sub(&BRACED, raw, |_| "*".into())?]);
        }
    }
    Ok(out)
}

pub fn count_words(s: &str, word: &str) -> i64 {
    split_ws(s).iter().filter(|x| *x == word).count() as i64
}
