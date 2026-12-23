//! lib/extras.py: the further texts that are judged after the whole command was allowed.
//! Offsets are byte offsets; every character looked for is ASCII.

use crate::pyutil::{basename, isspace, strip};
use crate::re::{self, re, Give};
use std::collections::{BTreeSet, HashSet};

type R<T> = Result<T, Give>;

re!(MISREAD, r##"(?s)<<|(?:[$<>]\(|`|\$\{).*?['"`#\\\n]|\#[^\n#;|&]*[;|&]"##);
re!(OPERATOR, r##"(?<![\w"'\\])(?:\d|''|""|'\d*[<>;|&()]+\d*'|"\d*[<>;|&()]+\d*"|\\[<>;|&()])+"##);
const S: &str = r"[\s\x1c-\x1f]";
static TESTS: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
    let starters = [
        r"if|elif|while|until|then|do|else|command|exec|nohup|noglob|!",
        r"time(?:\s+-p)?",
        r"env(?:\s+-i)?",
        r"nice(?:\s+(?:-n\s*)?-?\d+)?",
        r"sudo(?:\s+-[nEHSk]+|\s+-[ug]\s*[\w.#-]+)*",
        r"g?timeout(?:\s+-[ks]\s*\w+)*\s+[\d.]+[smhd]?",
        r"caffeinate(?:\s+-[dimsu]+)*",
        r"stdbuf(?:\s+-[ioe]\s*[\dLKM]+)+",
        r"ionice(?:\s+-[cn]\s*\d+)*",
    ]
    .join("|");
    let value = r##"[A-Za-z_]\w*=(?:[^\s'"`$\\;&|()<>]|'[^']*'|"[^"`$\\]*")*"##;
    let p = format!(
        r"^(?:[\s!]*(?:(?:(?:[\w.~+-]*/)*(?:{starters})|{value})\s+)*\\?(?:[\w.~+-]*/)*(?:g?find|bfs|test|expr|\[)\s)"
    );
    re::build(&re::as_python(&p.replace(r"\s'", r"\s\x1c-\x1f'").replace(r"[\s!]", r"[\s\x1c-\x1f!]").replace(r"\s+", &format!("{S}+")).replace(r"\s*", &format!("{S}*")).replace(r"\s)", &format!("{S})")), true))
});
re!(ENDS, r##"(?s)\$'(?:[^'\\]|\\.)*'|\\.|'[^']*'|"(?:[^"\\]|\\.)*"|([;|&\n()`]|(?<![^\s\x1c-\x1f])[{}](?![^\s\x1c-\x1f]))"##);
re!(PART, r##"'[^']*'|"[^"]*"|\\.|\d"##);
re!(LINE_END, r"(?<!\\)(?:\\\\)*\n");
const MAX_PIECES: usize = 40_000;
const ROOM: usize = 200_000;
re!(NAMED, r"^(?:[\s\x1c-\x1f]*(?:export[\s\x1c-\x1f]+)?[A-Za-z_]\w*=[^\s\x1c-\x1f]*[\s\x1c-\x1f]*)\z");
re!(OVERRIDE, r##"(?s)^(?:[\s\x1c-\x1f]*CLAUDE_GUARD_OVERRIDE=(?:'[^']*'|"(?:[^"\\]|\\.)*"|[^\s\x1c-\x1f'"]*)[\s\x1c-\x1f]+)"##);
re!(CUT, r"\\.|&&|\|\||;|(?<!>)\|&?|(?<![<>&])&(?![>&])");
re!(STARTS, r##"(^|[^<\\])<<-?[ \t]*(?:\\?[\w.-]+|'[^'\n]*'|"[^"$`\n]*")(?=[\s\x1c-\x1f;|&<>)]|(?=\n?\z))"##);
re!(STRING, r##"(?<!<)<<<[ \t]*(?:[\w.:/+-]+|'[^']*'|"[^"$`]*")(?=[\s\x1c-\x1f;|&<>)]|(?=\n?\z))"##);
re!(FOLDER, r"^(?:[\s\x1c-\x1f]*(?:builtin[\s\x1c-\x1f]+|command[\s\x1c-\x1f]+)?(?:cd|pushd|popd|chdir)\b)");
re!(VALUE, r##"(?<![\w$'"])([A-Za-z_]\w*=)("?)\$\((?!\()"##);
re!(INNER, r"\$\(|[<>]\(|[()]|\\*`");

// ---- Which here-document bodies are certainly text ----
// These two patterns are re.A in the Python: \w \d \s are ASCII there, so they are written out here.
struct Here {
    code: fancy_regex::Regex,
    quoted: fancy_regex::Regex,
}

static HERE: std::sync::LazyLock<Here> = std::sync::LazyLock::new(|| {
    let w = "[A-Za-z0-9_]";
    let var = r"\$(?:[A-Za-z_]\w*|[0-9@*?$!#-](?![\w{\[(])|\{[!#]?\w+(?:\[[\w@*]+\])?(?:(?::?[-=+?]|[:%#/^,])[\w./:@*,^%#+=-]*)?\})";
    let sum = r"\$\(\([\w +*/%<>-]*\)\)";
    let plain = r"\(\([\w +*/=%:.-]*\)\)|`[\w +*/=%:.-]*`|\$\{\w+[\w +*/=%:.-]*\}";
    let a = r"[\w \t+*/%=!&|^~,?:.-]|[<>](?![<>(])|\$(?=\w)|\$\((?!\()(?:[\w ./:,@%+=*~|-]|<(?![<(])|\$(?=\w))*\)";
    let arith = format!(r"(?:\$?\(\((?:{a}|\((?:{a}|\((?:{a})*\))*\))*\)\)|for[ \t]+\(\((?:;|{a})*\)\))");
    let test = r##"\[\[[ \t](?:[^\s'"`#<>\\$()]|[ \t]|[()]|\$(?![({'"])|\$\{\w+\}|\\[.\w+*?$^|/-])*[ \t]\]\](?=[\s;|&)]|(?=\n?\z))"##;
    let words = r##"\$\{\w+:?[-=+?](?:"[\w ./:,@%+=-]*"|(?:[\w ./:,@%+=!?*-]|[<>](?![<(]))*)\}"##;
    let feed = r##"(?<=[ \t])[<>]\((?:[\w ./:,@%+=*~|-]|\$(?=\w)|"[\w ./$-]*")*\)"##;
    let after_pipe = plain.split_once('|').map_or("", |x| x.1);
    let code = [
        r"(?P<blank>[ \t]+)|(?P<newline>\n)|(?P<joined>\\\n)|(?P<word>",
        &[&arith, test, words, feed].join("|"),
        r"|\\[!-~]|'[^']*'|\$'(?:[^'\\]|\\[^'])*'|",
        var,
        "|",
        sum,
        "|",
        plain,
        r##"|[^\s\\'"$`#;|&()<>]+)|(?P<space>\\[ ])|(?P<open>")|(?P<sub>\$\((?!\())"##,
        r"|(?P<comment>\#)|(?P<text><<<(?!<))|(?P<here><<(?P<dash>-?)[ \t]*(?:(?P<quote>['\x22])(?P<in>\w[\w.-]*)(?P=quote)",
        r"|(?P<bare>(?!\d+[<>])\w[\w.-]*))(?=[ \t\n;|&>]))|(?P<operator>[;|&]|(?<![<>])(?<![\s;|&]=)\((?!\()|\)|<(?![<(])|>(?!\())",
    ]
    .concat();
    let quoted = [
        r##"(?P<word>[^"\\$`]+|\\(?:.|\n)|"##,
        var,
        "|",
        sum,
        "|",
        after_pipe,
        r"|\$(?=\(\()",
        &arith,
        "|",
        words,
        r##"|\$(?=["\s]))|(?P<close>")|(?P<sub>\$\((?!\())"##,
    ]
    .concat();
    let ascii = |p: &str| {
        // inside a class \w becomes the ranges; outside, the class
        let mut out = String::new();
        let mut in_class = false;
        let mut it = p.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\\' {
                let n = it.next().unwrap_or('\\');
                match n {
                    'w' if in_class => out.push_str("A-Za-z0-9_"),
                    'w' => out.push_str(w),
                    'd' if in_class => out.push_str("0-9"),
                    'd' => out.push_str("[0-9]"),
                    's' if in_class => out.push_str(r" \t\n\r\f\x0b"),
                    's' => out.push_str(r"[ \t\n\r\f\x0b]"),
                    _ => {
                        out.push('\\');
                        out.push(n);
                    }
                }
                continue;
            }
            if c == '[' {
                if in_class {
                    out.push_str(r"\[");
                    continue;
                }
                in_class = true;
                out.push('[');
                if it.peek() == Some(&'^') {
                    out.push('^');
                    it.next();
                }
                continue;
            }
            if c == ']' {
                in_class = false;
            }
            out.push(c);
        }
        out
    };
    Here { code: re::build(&format!(r"\G(?:{})", ascii(&code))), quoted: re::build(&format!(r"\G(?:{})", ascii(&quoted))) }
});

re!(HERE_RUNS, r"\\|`|\$\(");
re!(HERE_SHELLS, r"^(?:(?:ba|z|k|da|a|fi|c|tc|mk)?sh)\z");
re!(CASE_OR_HASH, r"\bcase\b|#|<<");
re!(CASE_WORD, r"\bcase\b");
re!(TICK_OR_SUB, r"`|\$\(");
re!(UNESCAPE, r"(?s)\\.");
re!(TICK_ESC, r"\\([`$\\])");
re!(WORD_CUT, r"[\s\x1c-\x1f|;&()]+");
re!(SEPARATORS, r"[\n;|&`()#]");
re!(QUOTED_PART, r##"\\.|'[^']*'|"(?:[^"\\]|\\.)*""##);
re!(ANSI_QUOTE, r##"(?s)\\.|"(?:[^"\\]|\\.)*"|\$'((?:[^'\\]|\\.)*)'|'[^']*'"##);
re!(ANY_ESC, r"\\.");
re!(NAME_EQ, r"^(?:[\s\x1c-\x1f]*(?:export[\s\x1c-\x1f]+|local[\s\x1c-\x1f]+|readonly[\s\x1c-\x1f]+)?\w+=[^\s\x1c-\x1f]*)\z");
re!(HEREDOC_OP, r"(?<!<)<<(?!<)");
re!(EXEC_OK, r"[\s\x1c-\x1f]-(?:exec|ok)(?:dir)?[\s\x1c-\x1f]");
re!(
    STRINGS,
    r##"(?s)\\.|\$'(?:[^'\\]|\\.)*'|'[^']*'|\$\$|<<<|<<|`|(?:(?<=[\s\x1c-\x1f;|&()])|^)\#|\bcase\b|\$?\(|\$\{|[)}"']"##
);
re!(IN_STRING, r##"(?s)\\.|\$\$|\$\(|\$\{|["`]"##);

/// The work this file may do over one command, in characters read. The Python is held to 10 s of processor time.
pub struct Work(u64);

impl Work {
    pub fn new() -> Work {
        Work(400_000_000)
    }
    pub fn take(&mut self, n: usize) -> R<()> {
        self.0 = self.0.checked_sub(n as u64 + 1).ok_or(Give)?;
        Ok(())
    }
}

impl Default for Work {
    fn default() -> Work {
        Work::new()
    }
}

/// The index after the ) that closes a $( whose text starts at i; None when there is none.
fn here_close(w: &mut Work, text: &str, mut i: usize, comments: bool) -> R<Option<usize>> {
    let b = text.as_bytes();
    let n = b.len();
    let (mut depth, mut double, mut outer) = (1i64, false, Vec::new());
    let start = i;
    let found = loop {
        // the next of: $(  \  '  "  (  )  or a # after a blank or operator
        let mut hit = None;
        while i < n {
            match b[i] {
                b'$' if b.get(i + 1) == Some(&b'(') => {
                    hit = Some((b'$', 2));
                    break;
                }
                c @ (b'\\' | b'\'' | b'"' | b'(' | b')') => {
                    hit = Some((c, 1));
                    break;
                }
                b'#' if text[..i].chars().next_back().is_some_and(|p| isspace(p) || ";|&(".contains(p)) => {
                    hit = Some((b'#', 1));
                    break;
                }
                _ => i += 1,
            }
        }
        let Some((c, len)) = hit else { break None };
        i += len;
        match c {
            b'\\' => i += text.get(i..).and_then(|t| t.chars().next()).map_or(1, char::len_utf8),
            b'"' => double = !double,
            b'\'' if !double => match text.get(i..).and_then(|t| t.find('\'')) {
                Some(k) => i += k + 1,
                None => break None,
            },
            b'#' => {
                if comments && !double {
                    i = text[i..].find('\n').map_or(n, |k| i + k + 1);
                }
            }
            b'$' if double => {
                outer.push(depth);
                depth = 1;
                double = false;
            }
            _ if c != b')' && !double => depth += 1,
            _ if !double => {
                depth -= 1;
                if depth == 0 {
                    match outer.pop() {
                        None => break Some(i),
                        Some(d) => {
                            depth = d;
                            double = true;
                        }
                    }
                }
            }
            _ => {}
        }
    };
    w.take(i.min(n).saturating_sub(start))?;
    Ok(found)
}

/// Whether bash 3.2 runs nothing else in text[start:end], the inside of a $( ) that holds a here-document.
fn here_agree(w: &mut Work, text: &str, start: usize, end: usize, quoted: bool) -> R<bool> {
    for way in [false, true] {
        let i = here_close(w, text, start, way)?;
        if !here_agrees(text, end, quoted, i) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn here_agrees(text: &str, end: usize, quoted: bool, i: Option<usize>) -> bool {
    let Some(i) = i else { return true };
    if i == end {
        return true;
    }
    if i > end || !quoted {
        return false;
    }
    let mut inside = true;
    for c in text[i..end].chars() {
        if c == '"' {
            inside = !inside;
        } else if "\\`$".contains(c) || (!inside && !(crate::pyutil::isalnum(c) || " .,:-_/".contains(c))) {
            return false;
        }
    }
    inside
}

/// (the command in the `...` whose text starts at i, the index after it).
fn here_tick(text: &str, i: usize) -> R<(String, usize)> {
    let b = text.as_bytes();
    let mut j = i;
    while j < b.len() && b[j] != b'`' {
        j += if b[j] == b'\\' { 1 + text[j + 1..].chars().next().map_or(1, char::len_utf8) } else { 1 };
    }
    let body = &text[i..j.min(b.len())];
    let run = re::sub(&TICK_ESC, body, |c| c.get(1).map_or("", |m| m.as_str()).to_string())?;
    Ok((run, (j + 1).min(b.len())))
}

fn dedup(v: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    v.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

/// The commands in $(...) and `...` in a body whose end word is not quoted.
fn here_runs(w: &mut Work, body: &str) -> R<Vec<String>> {
    let mut found: Vec<String> = Vec::new();
    let (mut i, mut line, mut tries) = (0usize, -1i64, 0);
    loop {
        let Some(m) = re::search(&HERE_RUNS, body, i)? else { return Ok(dedup(found)) };
        w.take(m.end() - i.min(m.end()))?;
        i = m.end();
        match m.as_str() {
            "\\" => i += body.get(i..).and_then(|t| t.chars().next()).map_or(1, char::len_utf8),
            "`" => {
                let (run, next) = here_tick(body, i)?;
                found.push(run);
                i = next;
            }
            _ => {
                if body[i..].starts_with('(') {
                    continue; // $(( 1 + $(cmd) )): go on inside it
                }
                tries += 1;
                let j = if tries < 40 { here_close(w, body, i, false)? } else { None };
                match j {
                    Some(j) if !re::has(&CASE_OR_HASH, &body[i..j])? => {
                        found.push(body[i..j - 1].to_string());
                        i = j;
                    }
                    _ if i as i64 > line => {
                        // its end is not certain: the rest of its line, and once the rest of the body
                        let mut rest = Vec::new();
                        if line < 0 {
                            rest.push(body[i..].to_string());
                        }
                        let l = body[i..].find('\n').map_or(body.len(), |k| i + k);
                        line = l as i64;
                        match here_close(w, &body[i..l], 0, false)? {
                            Some(end) => found.push(body[i..i + end - 1].to_string()),
                            None => found.push(body[i..l].to_string()),
                        }
                        for r in &rest {
                            w.take(r.len())?;
                        }
                        found.extend(rest);
                    }
                    _ => {}
                }
            }
        }
        w.take(found.len())?;
    }
}

struct Doc {
    quoted: bool,
    body: usize,
    end: usize,
    after: usize,
}

struct Read {
    docs: Vec<Doc>,
    comments: Vec<usize>,
    doubt: Option<usize>,
    reach: usize,
}

/// (the documents, places where a comment starts, where doubt starts or None).
fn here_documents(w: &mut Work, text: &str, quotes: &mut Vec<(usize, usize)>) -> R<(Vec<Doc>, BTreeSet<usize>, Option<usize>)> {
    let (mut docs, mut comments, mut start) = (Vec::new(), BTreeSet::new(), 0);
    loop {
        let mut words = Vec::new();
        let r = here_read(w, text, start, &mut words)?;
        docs.extend(r.docs);
        comments.extend(r.comments);
        quotes.extend(words.into_iter().filter(|q: &(usize, usize)| r.doubt.is_none_or(|d| q.1 <= d)));
        let next = match r.doubt {
            None => None,
            Some(d) => here_after(w, text, d, r.reach)?,
        };
        match next {
            None => return Ok((docs, comments, r.doubt)),
            Some(s) => start = s,
        }
        w.take(1)?;
    }
}

fn ticks(text: &str) -> bool {
    text.matches('`').count() % 2 == 1
}

/// Where reading may start afresh after a doubt: on the next line, if the doubtful lines close by every count.
fn here_after(w: &mut Work, text: &str, doubt: usize, reach: usize) -> R<Option<usize>> {
    let at = text[..doubt.min(text.len())].rfind('\n').map_or(0, |k| k + 1);
    let mut end = doubt.max(reach);
    for _ in 0..30 {
        let Some(k) = text.get(end..).and_then(|t| t.find('\n')) else { return Ok(None) };
        end += k;
        let part = &text[at..end];
        w.take(part.len())?;
        if part.contains("<<") || re::has(&CASE_WORD, part)? {
            return Ok(None);
        }
        let unescaped = re::sub(&UNESCAPE, part, |_| String::new())?;
        let count = |s: &str, c: char| s.matches(c).count();
        if !part.ends_with('\\')
            && !ticks(part)
            && [('(', ')'), ('[', ']'), ('{', '}')].iter().all(|&(a, b)| count(part, a) == count(part, b))
            && ![part, unescaped.as_str()].iter().any(|x| "'\"".chars().any(|q| count(x, q) % 2 == 1))
            && closed(part).1
        {
            return Ok(Some(end + 1));
        }
        end += 1;
    }
    Ok(None)
}

enum Open {
    Double { at: usize, had: usize },
    Sub { start: usize, quoted: bool, had: usize, at: usize },
}

struct Waiting {
    start: usize,
    word: String,
    bare: bool,
    dash: bool,
}

/// here_documents() from one place on, up to the first doubt, and how far it was read.
fn here_read(w: &mut Work, text: &str, mut i: usize, quotes: &mut Vec<(usize, usize)>) -> R<Read> {
    let here = &*HERE;
    let n = text.len();
    let mut docs: Vec<Doc> = Vec::new();
    let mut comments = Vec::new();
    let mut waiting: Vec<Waiting> = Vec::new();
    let mut before = "newline";
    let (mut brackets, mut depth) = (0i64, 0i64);
    let mut clear = 0;
    let mut test = false;
    let mut stack: Vec<Open> = Vec::new();
    let b = text.as_bytes();
    while i < n {
        let quoted = matches!(stack.last(), Some(Open::Double { .. }));
        let pat = if quoted { &here.quoted } else { &here.code };
        let Some(c) = re::caps(pat, text, i)? else { break };
        let m = c.get(0).ok_or(Give)?;
        let names: &[&str] = if quoted {
            &["word", "close", "sub"]
        } else {
            &["blank", "newline", "joined", "word", "space", "open", "sub", "comment", "text", "here", "operator"]
        };
        let mut kind = names.iter().copied().find(|k| c.name(k).is_some()).ok_or(Give)?;
        let at = i;
        i = m.end();
        let mt = m.as_str();
        w.take(mt.len())?;
        if !waiting.is_empty() && kind != "newline" && kind != "joined" && (kind == "sub" || mt.contains('\n')) {
            i = at;
            break;
        }
        if kind == "joined" && !stack.is_empty() {
            i = at;
            break;
        }
        if quoted {
            if kind == "close" {
                if let Some(Open::Double { at: start, .. }) = stack.pop() {
                    let inside = re::sub(&UNESCAPE, &text[start..i], |_| String::new())?;
                    w.take(i - start)?;
                    if !re::has(&TICK_OR_SUB, &inside)? {
                        quotes.push((start, i));
                    }
                }
                before = "word";
            } else if kind == "sub" {
                stack.push(Open::Sub { start: i, quoted: true, had: docs.len(), at });
                before = "newline";
            }
            continue;
        }
        if kind == "open" {
            stack.push(Open::Double { at, had: docs.len() });
        } else if kind == "sub" {
            stack.push(Open::Sub { start: i, quoted: false, had: docs.len(), at });
            before = "newline";
            continue;
        } else if kind == "comment" {
            let end = text[at..].find('\n').map_or(n, |k| at + k);
            w.take(end - at)?;
            if stack.is_empty()
                && (before == "newline" || (before == "blank" && !(!waiting.is_empty() || depth != 0 || brackets != 0 || test)))
            {
                comments.push(at);
                i = end;
                continue;
            }
            if at >= clear && (text[at..end].contains(['\'', '"', '`', '$', '\\', '(', ')', '{', '}', '[', ']']) || text[at..end].contains("<<")) {
                break;
            }
            kind = "word";
            clear = end;
        } else if kind == "here" {
            if !(before == "blank" || before == "newline" || before == "operator") || brackets != 0 || (at >= 1 && b[at - 1] == b'(') {
                i = at;
                break;
            }
            let quoted_word = c.name("in");
            let word = quoted_word.or_else(|| c.name("bare")).ok_or(Give)?.as_str().to_string();
            waiting.push(Waiting { start: at, word, bare: quoted_word.is_some(), dash: c.name("dash").is_some_and(|d| !d.as_str().is_empty()) });
            kind = "word";
        } else if kind == "newline" {
            let mut done = Vec::new();
            let strip_tabs = |l: &'_ str, dash: bool| -> usize { if dash { l.len() - l.trim_start_matches('\t').len() } else { 0 } };
            for h in &waiting {
                let body = i;
                while i < n {
                    let e = text[i..].find('\n').map_or(n, |k| i + k);
                    let line = &text[i..e];
                    let line = &line[strip_tabs(line, h.dash)..];
                    w.take(e - i)?;
                    if line == h.word {
                        done.push(Doc { quoted: h.bare, body, end: i, after: (e + 1).min(n) });
                        i = (e + 1).min(n);
                        break;
                    }
                    if !h.bare && line.ends_with('\\') {
                        // joined to this line: is that the end word?
                        let from = (e + 1).min(n);
                        let to = text.get(e + 1..).and_then(|t| t.find('\n')).map_or(n, |k| e + 1 + k);
                        let after = &text[from..to];
                        let after = &after[strip_tabs(after, h.dash)..];
                        if h.word == after || h.word == format!("{}{}", &line[..line.len() - 1], after) {
                            break;
                        }
                    }
                    if !stack.is_empty() && line.starts_with(&h.word) && line.contains(')') {
                        break;
                    }
                    i = e + 1;
                }
            }
            if done.len() < waiting.len() {
                i = waiting[0].start; // one of them has no certain end
                break;
            }
            docs.extend(done);
            waiting.clear();
        } else if kind == "operator" {
            let c0 = mt;
            if (!stack.is_empty() && c0 == "(") || (!waiting.is_empty() && (c0 == "(" || c0 == ")")) {
                i = at;
                break;
            }
            if stack.is_empty() && (c0 == "(" || c0 == ")") {
                depth = 0.max(depth + if c0 == "(" { 1 } else { -1 });
            }
            if !stack.is_empty() && c0 == ")" {
                let (start, inner, had) = match stack.pop() {
                    Some(Open::Sub { start, quoted, had, .. }) => (start, quoted, had),
                    _ => return Err(Give),
                };
                if docs.len() > had && !here_agree(w, text, start, i, inner)? {
                    stack.push(Open::Sub { start, quoted: inner, had, at: start });
                    break;
                }
            }
        } else if kind == "word" {
            let word = mt;
            if word.starts_with('\'') {
                quotes.push((at, i));
            }
            kind = if word.starts_with('$') { "other" } else { "word" };
            if !stack.is_empty() && re::has(&CASE_WORD, word)? {
                i = at;
                break;
            }
            if word == "[[" || word == "]]" {
                test = word == "[[";
            }
            if !word.starts_with(['\\', '\'', '$', '<', '>', '(']) && !word.starts_with("[[ ") && !word.starts_with("[[\t") {
                for c in word.chars().filter(|&c| c == '[' || c == ']') {
                    brackets = 0.max(brackets + if c == '[' { 1 } else { -1 });
                }
            }
        }
        if kind != "blank" || before != "newline" {
            before = if kind != "operator" || ";|&".contains(mt) { kind } else { "other" };
        }
    }
    if i >= n && stack.is_empty() && waiting.is_empty() {
        return Ok(Read { docs, comments, doubt: None, reach: i });
    }
    let reach = i;
    if let Some(first) = stack.first() {
        let (had, at) = match first {
            Open::Double { at, had } => (*had, *at),
            Open::Sub { had, at, .. } => (*had, *at),
        };
        docs.truncate(had);
        i = i.min(at);
    }
    let doubt = waiting.iter().map(|x| x.start).fold(i, usize::min);
    Ok(Read { docs, comments, doubt: Some(doubt), reach })
}

// ---- The further texts ----
/// (the line with the quote it leaves open closed, whether its quotes and brackets were closed already).
pub fn closed(row: &str) -> (String, bool) {
    let mut quote = None;
    let (mut depth, mut tick) = (0i64, 0usize);
    let mut over = false;
    let mut it = row.chars();
    while let Some(c) = it.next() {
        if c == '\\' && quote != Some('\'') {
            if it.next().is_none() {
                over = true;
            }
        } else if let Some(q) = quote {
            if c == q {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth < 0 {
                break;
            }
        } else if c == '`' {
            tick += 1;
        }
    }
    let good = quote.is_none() && depth == 0 && tick % 2 == 0 && !over;
    if depth < 0 {
        return (closed(&row.replace(['(', ')'], " ")).0, false);
    }
    let mut out = row.to_string();
    if over {
        out.push('\\');
    }
    if let Some(q) = quote {
        out.push(q);
    }
    (out, good)
}

/// A line whose quotes pair up but whose brackets do not, with the brackets outside its quotes blanked. Else "".
fn unbracketed(row: &str) -> R<String> {
    let mut parts: Vec<(&str, bool)> = Vec::new();
    let mut last = 0;
    for m in re::all(&QUOTED_PART, row)? {
        parts.push((&row[last..m.start()], false));
        parts.push((m.as_str(), true));
        last = m.end();
    }
    parts.push((&row[last..], false));
    if parts.iter().any(|(x, q)| !q && x.contains(['\'', '"', '`'])) {
        return Ok(String::new());
    }
    Ok(parts.iter().map(|(x, q)| if *q { x.to_string() } else { x.replace(['(', ')'], " ") }).collect())
}

/// $'it\'s' as 'it'"'"'s'.
fn plain_quotes(text: String) -> R<String> {
    if !text.contains("$'") || !text.contains("\\'") {
        return Ok(text);
    }
    let mut fail = false;
    let out = re::sub(&ANSI_QUOTE, &text, |c| {
        let whole = c.get(0).map_or("", |m| m.as_str());
        match c.get(1) {
            Some(g) if g.as_str().contains("\\'") => {
                let inner = re::sub(&ANY_ESC, g.as_str(), |e| {
                    let e = e.get(0).map_or("", |m| m.as_str());
                    if e == "\\'" { "'\"'\"'".to_string() } else { e.to_string() }
                });
                match inner {
                    Ok(i) => format!("'{i}'"),
                    Err(_) => {
                        fail = true;
                        String::new()
                    }
                }
            }
            _ => whole.to_string(),
        }
    })?;
    if fail {
        return Err(Give);
    }
    Ok(out)
}

/// A part cut at every bracket and backtick, each (text, whether it follows one).
pub fn bits(w: &mut Work, part: &str) -> R<Vec<(String, bool)>> {
    w.take(part.len())?;
    let found = re::split(&INNER, part)?;
    let mut out = Vec::new();
    for (k, bit) in found.iter().enumerate() {
        if !strip(bit).is_empty() && !(k + 1 < found.len() && re::has(&NAME_EQ, bit)?) {
            out.push((closed(bit).0, k > 0));
        }
    }
    Ok(out)
}

/// The assignments on one line whose value is a substitution with a separator in it, whole.
fn values(w: &mut Work, row: &str) -> R<Vec<String>> {
    let mut out = Vec::new();
    for c in re::all_caps(&VALUE, row)? {
        let m = c.get(0).ok_or(Give)?;
        let Some(end) = here_close(w, row, m.end(), false)? else { return Ok(out) };
        if re::search(&CUT, &row[..end], m.end())?.is_some() {
            let g1 = c.get(1).ok_or(Give)?;
            let quote = c.get(2).is_some_and(|q| !q.as_str().is_empty());
            let text = format!("{}{}{}", g1.as_str(), &row[g1.end()..end], if quote { "\"" } else { "" });
            w.take(text.len())?;
            out.push(text);
        }
    }
    Ok(out)
}

/// The commands on one line, each (text, whether it is inside brackets), cut at ; & and | whatever is quoted.
fn pieces(w: &mut Work, row: &str, mut depth: i64) -> R<Vec<(String, bool)>> {
    let mut out: Vec<(String, bool)> = Vec::new();
    if row.contains("<<<") {
        out.extend(here_runs(w, row)?.iter().map(|r| (closed(r).0, true)));
    }
    let row = re::sub(&STRING, row, |_| " ".to_string())?.replace("<<<", "< < <");
    out.extend(values(w, &row)?.into_iter().map(|v| (v, depth > 0)));
    let mut ms: Vec<Option<(usize, usize, bool)>> =
        re::all(&CUT, &row)?.iter().map(|m| Some((m.start(), m.end(), m.as_str().starts_with('\\')))).collect();
    ms.push(None);
    let mut k = 0;
    let (mut seen, mut odd) = (0usize, false); // whether row[:k] holds an odd number of backticks
    for m in ms {
        if matches!(m, Some((_, _, true))) {
            continue; // \; is a plain character
        }
        odd ^= row[seen..k].matches('`').count() % 2 == 1;
        seen = k;
        let inside = depth > 0 || odd;
        let part = &row[k..m.map_or(row.len(), |m| m.0)];
        k = m.map_or(0, |m| m.1);
        if m.is_none() {
            k = seen;
        }
        w.take(part.len())?;
        out.extend(here_runs(w, part)?.iter().map(|r| (closed(r).0, true)));
        let count = |c: char| part.matches(c).count() as i64;
        let paired = count('(') == count(')') && !ticks(part) && !(part.contains('#') && re::has(&INNER, part)?) && !part.contains("\\`");
        if paired && closed(part).1 {
            out.push((part.to_string(), inside));
        } else {
            out.extend(bits(w, part)?.into_iter().map(|(bit, after)| (bit, inside || after)));
        }
        depth = 0.max(depth + count('(') - count(')'));
        if out.len() > 4 * MAX_PIECES {
            return Err(Give);
        }
    }
    out.retain(|(t, _)| !strip(t).is_empty());
    Ok(out)
}

/// A cd inside brackets ends with them.
fn scoped(w: &mut Work, items: Vec<(String, bool)>) -> R<Vec<Vec<String>>> {
    let mut common = Vec::new();
    let mut folder = Vec::with_capacity(items.len());
    for (x, inside) in &items {
        w.take(x.len())?;
        let f = *inside && re::has(&FOLDER, x)?;
        folder.push(*inside && re::has(&FOLDER, x)?);
        if !f {
            common.push(x.clone());
        }
    }
    let mut names = Vec::new();
    for x in &common {
        if re::has(&NAMED, x)? {
            names.push(x.clone());
        }
    }
    let mut own = vec![common];
    let mut run: Vec<String> = Vec::new();
    let mut has_folder = false;
    for (k, (x, inside)) in items.into_iter().chain([(String::new(), false)]).enumerate() {
        if inside {
            has_folder |= folder.get(k).copied().unwrap_or(false);
            run.push(x);
        } else {
            if has_folder {
                let mut v = names.clone();
                w.take(v.iter().map(String::len).sum())?;
                v.append(&mut run);
                own.push(v);
            }
            run.clear();
            has_folder = false;
        }
    }
    Ok(own)
}

/// (where a " surely ends a string, [(start, end)] of what surely stands inside quotes).
fn strings(text: &str) -> R<(HashSet<usize>, Vec<(usize, usize)>)> {
    let mut ends = HashSet::new();
    let mut inner = Vec::new();
    let mut open: Vec<char> = Vec::new();
    let (mut at, mut begun, mut braces) = (0usize, 0usize, 0i64);
    loop {
        let inside = open.last() == Some(&'"');
        let pat: &re::Exact = if inside { &IN_STRING } else { &STRINGS };
        let Some(m) = re::search(pat, text, at)? else { return Ok((ends, inner)) };
        at = m.end();
        let word = m.as_str();
        if matches!(word, "$$" | "<<" | "`" | "#" | "case" | "'") || (!inside && braces != 0 && word.ends_with(['\'', '"'])) {
            return Ok((ends, inner));
        }
        if inside && matches!(word, "\"" | "$(" | "${") {
            inner.push((begun, m.start()));
        }
        if word == "\"" {
            if inside {
                open.pop();
                ends.insert(m.start());
            } else {
                open.push('"');
            }
        } else if word == "$(" || word == "(" {
            open.push(')');
        } else if word == "${" {
            open.push('}');
            braces += 1;
        } else if word == ")" || word == "}" {
            let w = word.chars().next().unwrap_or(')');
            if open.last() == Some(&w) {
                open.pop();
                if word == "}" {
                    braces -= 1;
                }
            } else if word == ")" {
                return Ok((ends, inner));
            }
        } else if !inside && word.ends_with('\'') && !word.starts_with('\\') {
            inner.push((m.start() + word.find('\'').unwrap_or(0) + 1, m.end() - 1));
        }
        if open.last() == Some(&'"') && matches!(word, "\"" | ")" | "}") {
            begun = at;
        }
    }
}

/// The text with each quoted or escaped operator that is a word of its own as the word _.
pub fn plain_words(w: &mut Work, text: &str) -> R<String> {
    w.take(text.len())?;
    let found = re::all(&OPERATOR, text)?;
    if found.is_empty() {
        return Ok(text.to_string());
    }
    let mut ends: Vec<usize> = Vec::new();
    for c in re::all_caps(&ENDS, text)? {
        if c.get(1).is_some_and(|g| !g.as_str().is_empty()) {
            ends.push(c.get(0).ok_or(Give)?.end());
        }
    }
    ends.extend(re::all(&LINE_END, text)?.iter().map(|m| m.end()));
    ends.sort_unstable();
    let (ending, inner) = strings(text)?;
    let begins: Vec<usize> = inner.iter().map(|x| x.0).collect();
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for m in found {
        out.push_str(&text[last..m.start()]);
        last = m.end();
        let g = m.as_str();
        let one = (|| -> R<bool> {
            // true: keep as written
            let kind: HashSet<char> = g.chars().filter(|c| "<>;|&()".contains(*c)).collect();
            if kind.is_empty() {
                return Ok(true);
            }
            for q in re::all(&PART, g)? {
                if q.as_str().starts_with('"') && ending.contains(&(m.start() + q.start())) {
                    return Ok(true);
                }
            }
            let k = begins.partition_point(|&x| x <= m.start());
            if k > 0 && m.start() < inner[k - 1].1 {
                let (a, bb) = inner[k - 1];
                let before = m.start() == a || (m.start() > 0 && b" \t\n;|&(".contains(&b[m.start() - 1]));
                let after = m.end() >= bb || b.get(m.end()).is_some_and(|c| b" \t\n;|&)".contains(c));
                if !(before && after) {
                    return Ok(true);
                }
            }
            let k = ends.partition_point(|&x| x <= m.start());
            let mine = &text[if k > 0 { ends[k - 1] } else { 0 }..m.start()];
            if !re::has(&TESTS, mine)? {
                return Ok(false);
            }
            if kind.iter().all(|c| *c == '(' || *c == ')') {
                return Ok(true);
            }
            Ok(kind.len() == 1 && kind.contains(&';') && re::has(&EXEC_OK, mine)?)
        })();
        let keep = one?;
        let k = ends.partition_point(|&x| x <= m.start());
        w.take((m.start() - if k > 0 { ends[k - 1] } else { 0 }) / 8)?;
        out.push_str(if keep { g } else { "_" });
    }
    out.push_str(&text[last..]);
    Ok(out)
}

/// Whether a command holds something that a guard may read wrongly.
pub fn misread(w: &mut Work, command: &str) -> R<bool> {
    w.take(command.len())?;
    Ok(re::has(&MISREAD, command)? || plain_words(w, command)? != command)
}

#[derive(Debug, Clone)]
pub struct Further {
    pub first: String,
    pub lines: Vec<String>,
    pub whole: bool,
    /// made up here by making words plain: one that cannot be read is left out
    pub added: bool,
}

/// The further texts to judge: none for most commands.
pub fn further(w: &mut Work, command: &str) -> R<Vec<Further>> {
    let mut found = if re::has(&MISREAD, command)? { by_lines(w, command)?.ok_or(Give)? } else { Vec::new() };
    let m = re::search(&OVERRIDE, command, 0)?;
    let (first, text) = match &m {
        Some(m) => (m.as_str().to_string(), &command[m.end()..]),
        None => (":\n".to_string(), command),
    };
    let words = plain_words(w, text)?;
    if words != text {
        let whole = if m.is_some() { format!("{first}{words}") } else { words.clone() };
        let more = if re::has(&MISREAD, &words)? { by_lines(w, &whole)?.unwrap_or_default() } else { Vec::new() };
        let one = Further { first: first.clone(), lines: words.split('\n').map(String::from).collect(), whole: true, added: false };
        for mut one in std::iter::once(one).chain(more) {
            w.take(found.len())?;
            if !found.iter().any(|x| x.lines == one.lines) {
                one.added = true;
                found.push(one);
            }
        }
    }
    Ok(found)
}

/// The command's lines, closed in themselves, and the same lines cut in pieces. None: more pieces than are read.
fn by_lines(w: &mut Work, command: &str) -> R<Option<Vec<Further>>> {
    let m = re::search(&OVERRIDE, command, 0)?;
    let (first, text) = match &m {
        Some(m) => (m.as_str().to_string(), &command[m.end()..]),
        None => (":\n".to_string(), command),
    };
    let mut quotes = Vec::new();
    let (docs, comments, doubt) = here_documents(w, text, &mut quotes)?;
    // (start, end, what stands there in the lines, what stands there in the pieces)
    let mut edits: Vec<(usize, usize, String, String)> = Vec::new();
    let mut runs: Vec<String> = Vec::new();
    for &at in &comments {
        let end = text[at..].find('\n').map_or(text.len(), |k| at + k);
        edits.push((at, end, String::new(), String::new()));
    }
    for d in &docs {
        // the words of the line the here-document is opened on: what stands before its body
        let ls = text.as_bytes()[..d.body.saturating_sub(1)].iter().rposition(|&c| c == b'\n').map_or(0, |k| k + 1);
        w.take(d.body - ls)?;
        let mut shell = false;
        for word in re::split(&WORD_CUT, &text[ls..d.body])? {
            shell = shell || re::has(&HERE_SHELLS, basename(word))?;
        }
        if !shell {
            edits.push((d.body, d.after, String::new(), String::new()));
            if !d.quoted {
                runs.extend(here_runs(w, &text[d.body..d.end])?);
            }
        }
    }
    for &(start, end) in &quotes {
        w.take(end - start)?;
        if doubt.is_none_or(|d| end <= d) && re::has(&SEPARATORS, &text[start..end])? {
            let q = &text[start..start + 1];
            edits.push((start, end, text[start..end].replace('\n', " "), format!("{q}_{q}")));
        }
    }
    edits.sort();
    let (mut lines, mut cut, mut k) = (String::new(), String::new(), 0);
    for (start, end, row, piece) in edits {
        if start >= k {
            lines.push_str(&text[k..start]);
            lines.push_str(&row);
            cut.push_str(&text[k..start]);
            cut.push_str(&piece);
            k = end;
        }
    }
    let finish = |w: &mut Work, mut x: String| -> R<String> {
        x.push_str(&text[k.min(text.len())..]);
        for r in &runs {
            w.take(r.len())?;
            x.push('\n');
            x.push_str(r);
        }
        let x = plain_quotes(x.replace("\r\n", "\n"))?;
        Ok(x.replace("\\''", "\"'\"'"))
    };
    let lines = finish(w, lines)?;
    let cut = finish(w, cut)?;
    let mut found: Vec<Further> = Vec::new();
    for joined in [true, false] {
        for (source, whole) in [(&lines, true), (&cut, false)] {
            let one = if joined { source.replace("\\\n", "") } else { source.clone() };
            w.take(one.len())?;
            let mut rows = Vec::new();
            for r in one.split('\n').filter(|r| !strip(r).is_empty()) {
                if r.contains("<<") {
                    let r = re::sub(&STARTS, r, |c| format!("{} ", c.get(1).map_or("", |m| m.as_str())))?;
                    rows.push(re::sub(&HEREDOC_OP, &r, |_| "< <".to_string())?);
                } else {
                    rows.push(r.to_string());
                }
            }
            let mut items: Vec<(String, bool)> = Vec::new();
            let mut depth = 0i64;
            for r in &rows {
                w.take(r.len())?;
                let good = !whole || closed(r).1;
                if !whole {
                    items.extend(pieces(w, r, depth)?);
                } else if good {
                    items.push((r.clone(), depth > 0));
                } else {
                    let x = unbracketed(r)?;
                    if !strip(&x).is_empty() {
                        items.push((x, true));
                    }
                }
                depth = 0.max(depth + r.matches('(').count() as i64 - r.matches(')').count() as i64);
                if items.len() > MAX_PIECES {
                    return Ok(None);
                }
            }
            if items.len() > MAX_PIECES {
                return Ok(None);
            }
            for part in scoped(w, items)? {
                w.take(found.len())?;
                if !part.is_empty() && !found.iter().any(|x| x.lines == part) {
                    found.push(Further { first: first.clone(), lines: part, whole, added: false });
                }
            }
        }
    }
    Ok(Some(found))
}

/// What follows an override at the start of the command, or None when it has none.
pub fn after_override(command: &str) -> R<Option<&str>> {
    Ok(re::search(&OVERRIDE, command, 0)?.map(|m| &command[m.end()..]))
}

pub fn is_named(x: &str) -> R<bool> {
    re::has(&NAMED, x)
}

/// The lines as one text, or as a few when there are too many for one.
pub fn texts(w: &mut Work, first: &str, lines: &[String]) -> R<Vec<String>> {
    let total: usize = lines.iter().map(|l| l.chars().count()).sum::<usize>() + lines.len();
    w.take(total)?;
    if total < ROOM {
        return Ok(vec![format!("{first}{}", lines.join("\n"))]);
    }
    let mut names = Vec::new();
    for x in lines {
        if is_named(x)? {
            names.push(x.clone());
        }
    }
    let mut out: Vec<Vec<String>> = vec![Vec::new()];
    let mut size = 0;
    for x in lines {
        if size > ROOM / 2 {
            size = names.iter().map(|n: &String| n.chars().count()).sum();
            w.take(size)?;
            out.push(names.clone());
        }
        out.last_mut().ok_or(Give)?.push(x.clone());
        size += x.chars().count() + 1;
    }
    Ok(out.into_iter().map(|x| format!("{first}{}", x.join("\n"))).collect())
}
