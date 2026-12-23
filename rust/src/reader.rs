//! The shell reader that guards/config-guard.sh and guards/credential-guard.sh both hold: words, here-documents, variables,
//! wrappers, statements. The Python has it twice, word for word; here it is once, and each guard says what a statement means.

use crate::disk;
use crate::gitguard::Fail;
use crate::perl;
use crate::pyutil::{self, basename, isspace, normpath, strip};
use crate::re::{self, exact};
use crate::shell::Work;
use crate::{Settings, Turn};
use std::collections::HashMap;
use std::rc::Rc;

/// Why reading stopped.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Stop {
    /// Unsplit: the text cannot be split into words (an open quote, $( or backtick). Not a fault of the reader.
    Unsplit,
    /// Any other exception of the Python: the reader itself failed.
    Raised,
    /// A limit: the call is refused.
    TooComplex(&'static str),
}

pub type R<T> = Result<T, Stop>;

pub const TOO_MUCH: Stop = Stop::TooComplex("it takes more work to read than the check allows");

impl From<re::Give> for Stop {
    fn from(_: re::Give) -> Stop {
        TOO_MUCH
    }
}

impl From<Fail> for Stop {
    fn from(f: Fail) -> Stop {
        match f {
            Fail::Unsure => Stop::Raised,
            Fail::TooComplex(why) => Stop::TooComplex(why),
        }
    }
}

exact!(HEREDOC, r#"<<(-?)[ \t]*(['"]?)\\?([A-Za-z_][\w.-]*)\2"#);
exact!(DIGIT, r"^\d\Z");
exact!(OVERRIDE, r#"^\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|"([^"]*)"|(\S+))\s+"#);
exact!(QUOTES, r#"["'\\]"#);
exact!(SLASHES, r"/(\./)*/*");
exact!(pub PLAIN_WORDS, r"[\s;|&<>()`=,:@]+");

const OPS: [&str; 10] = ["&&", "||", ";;", "|&", ";", "&", "|", "\n", "(", ")"];
const REDIRS: [&str; 10] = [">>", ">|", ">&", ">", "<<<", "<<-", "<<", "<>", "<&", "<"];
pub const SHELLS: [&str; 6] = ["sh", "bash", "zsh", "dash", "ksh", "fish"];
pub const WRAPPERS: [&str; 26] = [
    "sudo", "doas", "command", "builtin", "exec", "nohup", "nice", "time", "stdbuf", "caffeinate", "unbuffer", "timeout", "gtimeout",
    "chronic", "ionice", "setsid", "then", "do", "else", "elif", "if", "while", "until", "!", "{", "}",
];
/// Where Python ends a recursion: its own functions, counted a little high, so that this reads at least as far.
const FRAMES: usize = 1_100;

/// Each wrapper's short options that take a value.
fn wrapper_takes(name: &str) -> &'static str {
    match name {
        "sudo" => "aCcDghpRrTtUu",
        "doas" => "aCu",
        "nice" => "n",
        "stdbuf" => "ioe",
        "ionice" => "cnp",
        "timeout" | "gtimeout" => "sk",
        "caffeinate" => "tw",
        "exec" => "a",
        _ => "",
    }
}

fn wrapper_long_takes(name: &str) -> &'static [&'static str] {
    match name {
        "sudo" => &[
            "auth-type", "close-from", "login-class", "chdir", "group", "host", "prompt", "chroot", "role", "type", "command-timeout",
            "other-user", "user",
        ],
        "nice" => &["adjustment"],
        "timeout" | "gtimeout" => &["signal", "kill-after"],
        "stdbuf" => &["input", "output", "error"],
        _ => &[],
    }
}

// ---------------------------------------------------------------- characters and names

/// Python's \w: a letter, a number or _. Rust's is_alphanumeric takes in some marks and circled letters too.
pub fn word_char(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    c.is_alphanumeric()
        && !unicode_normalization::char::is_combining_mark(c)
        && !matches!(c, '\u{24b6}'..='\u{24e9}' | '\u{1f130}'..='\u{1f149}' | '\u{1f150}'..='\u{1f169}' | '\u{1f170}'..='\u{1f189}')
}

/// Python's \d
fn digit(c: char) -> R<bool> {
    if c.is_ascii() {
        return Ok(c.is_ascii_digit());
    }
    let mut b = [0u8; 4];
    Ok(c.is_numeric() && DIGIT.has(c.encode_utf8(&mut b))?)
}

/// How many bytes of s, from byte i, are \d*
fn digits(s: &str, i: usize) -> R<usize> {
    let mut n = 0;
    for c in s[i..].chars() {
        if !digit(c)? {
            break;
        }
        n += c.len_utf8();
    }
    Ok(n)
}

/// -?\d*-?\Z
pub fn descriptor(s: &str) -> R<bool> {
    let s = s.strip_prefix('-').unwrap_or(s);
    let rest = &s[digits(s, 0)?..];
    Ok(rest.is_empty() || rest == "-")
}

/// [A-Za-z_]\w*\+?= at the start (without `plus`, [A-Za-z_]\w*=)
pub fn assigns(s: &str, plus: bool) -> bool {
    if !s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return false;
    }
    let rest = s.trim_start_matches(word_char);
    rest.starts_with('=') || (plus && rest.starts_with("+="))
}

pub fn has_space(s: &str) -> bool {
    s.contains(isspace)
}

fn letters(s: &str, digits: bool) -> &str {
    let rest = s.trim_start_matches(|c: char| c.is_ascii_alphabetic() || (digits && c.is_ascii_digit()));
    &s[..s.len() - rest.len()]
}

/// -[A-Za-z]*[set] at the start of s (`digits`: -[A-Za-z0-9]*[set])
pub fn flag_with(s: &str, set: &str, digits: bool) -> bool {
    s.strip_prefix('-').is_some_and(|r| letters(r, digits).contains(|c| set.contains(c)))
}

/// -[A-Za-z]*[set] and nothing after it
pub fn flag_ending(s: &str, set: &str, digits: bool) -> bool {
    s.strip_prefix('-').is_some_and(|r| letters(r, digits).len() == r.len() && r.ends_with(|c| set.contains(c)))
}

/// -[A-Za-z]*[set][A-Za-z]* and nothing after it
pub fn flag_holding(s: &str, set: &str) -> bool {
    s.strip_prefix('-').is_some_and(|r| letters(r, false).len() == r.len() && r.contains(|c| set.contains(c)))
}

/// INTERPRETER.match
pub fn interpreter(name: &str) -> R<bool> {
    if ["node", "nodejs", "deno", "bun", "perl", "ruby"].contains(&name) {
        return Ok(true);
    }
    python(name)
}

/// (python|pypy)[\d.]*\Z
pub fn python(name: &str) -> R<bool> {
    let Some(rest) = name.strip_prefix("python").or_else(|| name.strip_prefix("pypy")) else { return Ok(false) };
    for c in rest.chars() {
        if c != '.' && !digit(c)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn fold(p: &str) -> String {
    p.to_lowercase()
}

/// os.path.join
pub fn join(a: &str, b: &str) -> String {
    if b.starts_with('/') {
        b.into()
    } else if a.is_empty() || a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

/// os.path.dirname
pub fn dirname(p: &str) -> &str {
    let head = &p[..p.rfind('/').map_or(0, |k| k + 1)];
    let bare = head.trim_end_matches('/');
    if bare.is_empty() { head } else { bare }
}

/// {a or b for a, b in STR_LIT.findall(code)}, in order: '([^'\n]*)'|"([^"\n]*)"
pub fn string_literals(code: &str) -> Vec<&str> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\'' || b[i] == b'"' {
            let end = b[i + 1..].iter().position(|&c| c == b[i] || c == b'\n').map(|k| i + 1 + k);
            if let Some(j) = end.filter(|&j| b[j] == b[i]) {
                out.push(&code[i + 1..j]);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// The first of a list, each kept once.
pub fn once(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    items.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

/// What both nets under the reader do first: quotes out, /./ and // to /, lower case.
pub fn flat_text(text: &str) -> R<String> {
    Ok(SLASHES.sub(&QUOTES.sub(text, |_| String::new())?, |_| "/".into())?.to_lowercase())
}

/// The override at the start of a command: (its reason, what comes after it).
pub fn override_of(cmd: &str) -> R<Option<(String, &str)>> {
    let Some(c) = OVERRIDE.caps(cmd)? else { return Ok(None) };
    let reason = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)).map_or("", |m| m.as_str());
    Ok(Some((strip(reason).to_string(), &cmd[c.get(0).map_or(0, |m| m.end())..])))
}

// ---------------------------------------------------------------- words

#[derive(Debug, Clone, Default)]
pub struct Word {
    pub text: String,
    pub raw: String,
    pub subs: Vec<String>,
    pub quoted: bool,
}

pub type W = Rc<Word>;

/// A word made up by a guard: its text alone.
pub fn word(text: &str) -> W {
    Rc::new(Word { text: text.into(), raw: text.into(), ..Word::default() })
}

pub fn texts(words: &[W]) -> Vec<String> {
    words.iter().map(|w| w.text.clone()).collect()
}

pub fn joined(words: &[W]) -> String {
    words.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ")
}

pub enum Tok {
    Word(W),
    Op(&'static str),
    Redir(&'static str, String),
}

pub struct Redir {
    pub op: &'static str,
    pub fd: String,
    pub to: W,
}

/// Index just past the matching ) of a $( or ( whose text starts at i. All that is looked for is ASCII, so bytes will do.
fn read_subst(s: &[u8], mut i: usize) -> R<usize> {
    let (mut depth, mut single, mut double) = (1, false, false);
    while i < s.len() {
        let ch = s[i];
        if ch == b'\\' && !single {
            i += 2;
            continue;
        }
        if ch == b'\'' && !double {
            single = !single;
        } else if ch == b'"' && !single {
            double = !double;
        } else if !single && !double {
            if ch == b'(' {
                depth += 1;
            } else if ch == b')' {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
        }
        i += 1;
    }
    Err(Stop::Unsplit)
}

/// The character at byte i.
fn char_at(s: &str, i: usize) -> &str {
    let n = s[i..].chars().next().map_or(0, char::len_utf8);
    &s[i..i + n]
}

const BREAKS: &[u8] = b" \t\n;&|()<>";
const BEFORE: &[u8] = b" \t\n;&|()";

pub fn tokenize(s: &str) -> R<Vec<Tok>> {
    let b = s.as_bytes();
    let n = b.len();
    let find = |c: u8, from: usize| b.get(from..).and_then(|r| r.iter().position(|&x| x == c)).map(|k| k + from).ok_or(Stop::Unsplit);
    let two = |i: usize, t: &[u8]| b.get(i..i + 2) == Some(t);
    let mut toks = Vec::new();
    let mut i = 0;
    while i < n {
        let ch = b[i];
        if ch == b' ' || ch == b'\t' {
            i += 1;
            continue;
        }
        if two(i, b"\\\n") {
            i += 2;
            continue;
        }
        let fresh = i == 0 || BEFORE.contains(&b[i - 1]);
        if ch == b'#' && fresh {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // REDIR: (\d*|&)(>>|>\||>&|>|<<<|<<-|<<|<>|<&|<)
        let lead = if ch == b'&' { 1 } else if ch.is_ascii_digit() || ch >= 0x80 { digits(s, i)? } else { 0 };
        if lead == 0 || fresh {
            if let Some(op) = REDIRS.iter().find(|o| b[i + lead..].starts_with(o.as_bytes())) {
                let end = i + lead + op.len();
                if !(*op == "<" && b.get(end) == Some(&b'(')) {
                    toks.push(Tok::Redir(op, s[i..i + lead].to_string()));
                    i = end;
                    continue;
                }
            }
        }
        if two(i, b"<(") || two(i, b">(") {
            let j = read_subst(b, i + 2)?;
            toks.push(Tok::Word(Rc::new(Word {
                text: "\0procsub".into(),
                raw: s[i..j].into(),
                subs: vec![s[i + 2..j - 1].into()],
                quoted: false,
            })));
            i = j;
            continue;
        }
        if let Some(op) = OPS.iter().find(|o| b[i..].starts_with(o.as_bytes())) {
            toks.push(Tok::Op(op));
            i += op.len();
            continue;
        }
        let mut w = Word::default();
        let start = i;
        while i < n {
            let ch = b[i];
            if BREAKS.contains(&ch) {
                break;
            }
            match ch {
                b'\\' => {
                    if i + 1 < n && b[i + 1] != b'\n' {
                        let c = char_at(s, i + 1);
                        w.text.push_str(c);
                        i += 1 + c.len();
                    } else {
                        i += 2;
                    }
                }
                b'\'' => {
                    let j = find(b'\'', i + 1)?;
                    w.text.push_str(&s[i + 1..j]);
                    w.quoted = true;
                    i = j + 1;
                }
                b'$' if two(i, b"$'") => {
                    let mut j = i + 2;
                    while j < n && b[j] != b'\'' {
                        if b[j] == b'\\' && j + 1 < n {
                            let c = char_at(s, j + 1);
                            w.text.push_str(match c {
                                "n" => "\n",
                                "t" => "\t",
                                c => c,
                            });
                            j += 1 + c.len();
                            continue;
                        }
                        let c = char_at(s, j);
                        w.text.push_str(c);
                        j += c.len();
                    }
                    if j >= n {
                        return Err(Stop::Unsplit);
                    }
                    w.quoted = true;
                    i = j + 1;
                }
                b'"' => {
                    let mut j = i + 1;
                    while j < n && b[j] != b'"' {
                        if b[j] == b'\\' && j + 1 < n {
                            let c = char_at(s, j + 1);
                            if matches!(c, "$" | "`" | "\"" | "\\") {
                                w.text.push_str(c);
                            } else if c != "\n" {
                                w.text.push('\\');
                                w.text.push_str(c);
                            }
                            j += 1 + c.len();
                            continue;
                        }
                        if two(j, b"$(") {
                            let k = read_subst(b, j + 2)?;
                            w.subs.push(s[j + 2..k - 1].into());
                            w.text.push_str(&s[j..k]);
                            j = k;
                            continue;
                        }
                        if b[j] == b'`' {
                            let k = find(b'`', j + 1)?;
                            w.subs.push(s[j + 1..k].into());
                            w.text.push_str(&s[j..k + 1]);
                            j = k + 1;
                            continue;
                        }
                        let c = char_at(s, j);
                        w.text.push_str(c);
                        j += c.len();
                    }
                    if j >= n {
                        return Err(Stop::Unsplit);
                    }
                    w.quoted = true;
                    i = j + 1;
                }
                b'$' if two(i, b"$(") => {
                    let k = read_subst(b, i + 2)?;
                    w.subs.push(s[i + 2..k - 1].into());
                    w.text.push_str(&s[i..k]);
                    i = k;
                }
                b'`' => {
                    let k = find(b'`', i + 1)?;
                    w.subs.push(s[i + 1..k].into());
                    w.text.push_str(&s[i..k + 1]);
                    i = k + 1;
                }
                _ => {
                    let c = char_at(s, i);
                    w.text.push_str(c);
                    i += c.len();
                }
            }
        }
        w.raw = s[start..i.min(n)].into();
        toks.push(Tok::Word(Rc::new(w)));
    }
    Ok(toks)
}

/// Here-document bodies out of the text: (shell text without them, the bodies in order).
pub fn split_heredocs(s: &str) -> R<(String, Vec<String>)> {
    if !s.contains("<<") {
        return Ok((s.into(), Vec::new()));
    }
    let lines: Vec<&str> = s.split('\n').collect();
    let (mut out, mut bodies) = (Vec::new(), Vec::new());
    let mut k = 0;
    while k < lines.len() {
        let line = lines[k];
        out.push(line);
        k += 1;
        if !line.contains("<<") {
            continue;
        }
        for m in HEREDOC.all_caps(line)? {
            if line[m.get(0).map_or(0, |m| m.start())..].starts_with("<<<") {
                continue;
            }
            let tabs = m.get(1).is_some_and(|m| m.as_str() == "-");
            let delim = m.get(3).map_or("", |m| m.as_str());
            let mut body = Vec::new();
            while k < lines.len() {
                let b = lines[k];
                k += 1;
                if (if tabs { b.trim_start_matches('\t') } else { b }) == delim {
                    break;
                }
                body.push(b);
            }
            bodies.push(body.join("\n"));
        }
    }
    Ok((out.join("\n"), bodies))
}

/// The operands of a command: no options, no values of the options in `with_value`.
pub fn operands(args: &[W], with_value: &[&str]) -> Vec<W> {
    let (mut out, mut skip) = (Vec::new(), false);
    for a in args {
        if skip {
            skip = false;
        } else if with_value.contains(&a.text.as_str()) {
            skip = true;
        } else if a.text == "--" || (a.text.starts_with('-') && a.text.len() > 1 && !a.quoted) {
            continue;
        } else {
            out.push(a.clone());
        }
    }
    out
}

// ---------------------------------------------------------------- the state both guards read with

pub type Env = HashMap<String, Rc<str>>;

#[derive(Clone, Default)]
pub struct Ctx {
    pub cwds: Vec<String>,
    pub env: Env,
    pub pending_cd: Option<Vec<String>>,
    /// credential-guard: inside a $(...) whose text is used, not printed
    pub used: bool,
    /// credential-guard: after set -x or set -v
    pub trace: bool,
}

/// What comes before the command a statement runs.
pub enum Front {
    /// The statement hands this text to a shell.
    Shell(String),
    /// The command starts at this word; the assignments before it, and those given to env.
    At(usize, Vec<W>, Vec<W>),
}

pub struct Reader {
    pub work: Work,
    globs: i64,
    frames: usize,
    pub perl_env: bool,
    pub turn: Turn,
    pub home: String,
    /// The session's folder.
    pub session: String,
    tmpdir: String,
    /// A folder that stands for one mktemp made.
    pub mktemp: String,
    value_cap: usize,
    expand_left: i64,
    real: HashMap<String, Option<String>>,
}

impl Reader {
    pub fn new(cmd: &str, cwd: Option<&str>, settings: &Settings, turn: Turn, mktemp: &str) -> R<Reader> {
        let cap = settings.max_command.unwrap_or(crate::MAX_COMMAND).min(crate::MAX_COMMAND);
        let temp = disk::gettempdir();
        let mut r = Reader {
            work: Work::default(),
            globs: 50_000_000,
            frames: 0,
            perl_env: perl::env_named(cmd),
            turn,
            home: disk::expanduser("~"),
            session: normpath(&disk::expanduser(cwd.filter(|c| !c.is_empty()).unwrap_or("/"))),
            tmpdir: std::env::var("TMPDIR").ok().filter(|t| !t.is_empty()).unwrap_or_else(|| temp.clone()),
            mktemp: String::new(),
            value_cap: cap,
            expand_left: 64 * cap as i64,
            real: HashMap::new(),
        };
        r.mktemp = join(&r.realpath(&temp)?, mktemp);
        Ok(r)
    }

    pub fn start(&self) -> Ctx {
        Ctx { cwds: vec![self.session.clone()], ..Ctx::default() }
    }

    /// A subshell: it sees the parent's folder and variables, and its cd does not leak back.
    pub fn child(&mut self, ctx: &Ctx, used: bool) -> R<Ctx> {
        self.work.take(ctx.env.len() * 8 + ctx.cwds.iter().map(String::len).sum::<usize>())?;
        Ok(Ctx { cwds: ctx.cwds.clone(), env: ctx.env.clone(), pending_cd: None, used: ctx.used || used, trace: ctx.trace })
    }

    /// The folders a relative name may start from.
    pub fn folders(&mut self, ctx: &Ctx) -> R<Vec<String>> {
        self.work.take(ctx.cwds.iter().map(String::len).sum())?;
        Ok(if ctx.cwds.is_empty() { vec![self.session.clone()] } else { ctx.cwds.clone() })
    }

    /// Into a function that may call itself: n of Python's calls deep. What it gives back is for leave().
    pub fn enter(&mut self, n: usize) -> R<usize> {
        let before = self.frames;
        if before + n > FRAMES {
            return Err(Stop::Raised);
        }
        self.frames += n;
        Ok(before)
    }

    pub fn leave(&mut self, before: usize) {
        self.frames = before;
    }

    /// fnmatch.fnmatch
    pub fn glob(&mut self, name: &str, pattern: &str) -> R<bool> {
        self.globs -= 8;
        crate::fnmatch::matches(pattern, name, &mut self.globs).ok_or(TOO_MUCH)
    }

    pub fn realpath(&mut self, p: &str) -> R<String> {
        if !self.real.contains_key(p) {
            self.work.take(400 + p.len())?;
            self.real.insert(p.into(), disk::realpath(p));
        }
        self.real.get(p).cloned().flatten().ok_or(Stop::Raised)
    }

    /// The folder's real path and the name as it is.
    pub fn real_parent(&mut self, p: &str) -> R<String> {
        let folder = self.realpath(dirname(p))?;
        Ok(join(&folder, basename(p)))
    }

    pub fn isdir(&mut self, p: &str) -> R<bool> {
        self.work.take(100 + p.len())?;
        Ok(disk::isdir(p))
    }

    fn value(&mut self, name: &str, env: &Env, got: &mut usize) -> R<Option<Rc<str>>> {
        let val: Rc<str> = match (env.get(name), name) {
            (Some(v), _) => v.clone(),
            (None, "HOME") => self.home.as_str().into(),
            (None, "PWD") => self.session.as_str().into(),
            (None, "TMPDIR") => self.tmpdir.as_str().into(),
            _ => return Ok(None),
        };
        // a=x; a=$a$a; ... doubles a value per step: past the cap it is unknown, as a $(...) is
        let n = val.chars().count();
        *got += n;
        self.expand_left -= n as i64;
        if self.expand_left < 0 {
            return Err(Stop::TooComplex("its variables expand to more text than this guard reads"));
        }
        Ok((*got <= self.value_cap).then_some(val))
    }

    /// One pass of re.sub over the variables: ${NAME} and $NAME, or (`or_else`) ${NAME:-...}. None: one of them is unknown.
    fn substitute(&mut self, t: &str, env: &Env, got: &mut usize, or_else: bool) -> R<Option<String>> {
        let mut out = String::with_capacity(t.len());
        let mut last = 0;
        let mut i = 0;
        while let Some(k) = t[i..].find('$') {
            let at = i + k;
            let braced = t[at + 1..].starts_with('{');
            let from = at + if braced { 2 } else { 1 };
            let len = t[from..].len() - t[from..].trim_start_matches(word_char).len();
            let after = from + len;
            let end = match (braced, or_else) {
                _ if len == 0 => None,
                (true, false) => t[after..].starts_with('}').then_some(after + 1),
                (false, false) => Some(after),
                (true, true) if t[after..].starts_with(":-") => {
                    let end = t[after..].find('}').map(|n| after + n + 1);
                    if end.is_none() {
                        self.work.take(t.len() - after)?;
                    }
                    end
                }
                _ => None,
            };
            let Some(end) = end else {
                i = at + 1;
                continue;
            };
            let Some(val) = self.value(&t[from..after], env, got)? else { return Ok(None) };
            out.push_str(&t[last..at]);
            out.push_str(&val);
            last = end;
            i = end;
        }
        out.push_str(&t[last..]);
        Ok(Some(out))
    }

    /// $NAME, ${NAME}, ~ and $HOME expanded; None when anything stays unknown.
    pub fn var_value(&mut self, text: &str, env: &Env) -> R<Option<String>> {
        self.work.take(text.len())?;
        let mut t = match text.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{}{rest}", self.home),
            _ => text.to_string(),
        };
        if t.contains('$') {
            let mut got = 0;
            for or_else in [false, true] {
                match self.substitute(&t, env, &mut got, or_else)? {
                    Some(x) => t = x,
                    None => return Ok(None),
                }
            }
        }
        Ok((!t.contains(['$', '`', '\0'])).then_some(t))
    }

    /// Assignments, wrappers and their options, taken off the front of a statement.
    pub fn front(&mut self, words: &[W]) -> R<Front> {
        let (mut k, mut given, mut env_given) = (0, Vec::new(), Vec::new());
        while k < words.len() {
            let t = words[k].text.as_str();
            if assigns(t, true) && !words[k].raw.starts_with(['\'', '"']) {
                given.push(words[k].clone());
                k += 1;
                continue;
            }
            if t.to_lowercase().contains("perl") {
                self.work.take(words[k..].iter().map(|w| w.text.len() + 1).sum())?;
                if let Some((n, lone)) = perl::skip(&texts(&words[k..]), self.perl_env) {
                    if lone {
                        return Ok(Front::Shell(joined(&words[k + n..]))); // one word with a shell character: /bin/sh -c
                    }
                    k += n;
                    continue;
                }
            }
            let name = basename(t);
            if WRAPPERS.contains(&name) {
                k += 1;
                while k < words.len() && words[k].text.starts_with('-') && words[k].text.len() > 1 {
                    let opt = words[k].text.as_str();
                    k += 1;
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if !opt.contains('=') && wrapper_long_takes(name).iter().any(|l| l.starts_with(long)) {
                            k += 1;
                        }
                        continue;
                    }
                    let takes = wrapper_takes(name);
                    if let Some(j) = opt[1..].find(|c| takes.contains(c)) {
                        // the letters that take a value are ASCII, so the last one is one byte long
                        if j + 2 == opt.len() {
                            k += 1;
                        }
                    }
                }
                if (name == "timeout" || name == "gtimeout") && k < words.len() {
                    k += 1; // the duration
                }
                continue;
            }
            if name == "env" {
                k += 1;
                while k < words.len() && (words[k].text.starts_with('-') || assigns(&words[k].text, false)) {
                    let opt = words[k].text.as_str();
                    let mut split = None;
                    if (opt == "-S" || opt == "--split-string") && k + 1 < words.len() {
                        split = Some(words[k + 1].text.as_str());
                        k += 1;
                    } else if let Some(v) = opt.strip_prefix("--split-string=") {
                        split = Some(v);
                    } else if flag_with(opt, "S", false) && !opt.contains('\n') {
                        let mut v = opt.split_once('S').map_or("", |x| x.1);
                        if v.is_empty() && k + 1 < words.len() {
                            v = words[k + 1].text.as_str();
                            k += 1;
                        }
                        split = Some(v);
                    }
                    if let Some(split) = split {
                        // env splits this string into the command it runs, ahead of any words after it
                        let mut all = vec![split.to_string()];
                        all.extend(words[k + 1..].iter().map(|w| pyutil::quote(&w.text)));
                        return Ok(Front::Shell(all.join(" ")));
                    }
                    if ["-u", "--unset", "-C", "--chdir", "-P"].contains(&opt) && k + 1 < words.len() {
                        k += 1;
                    } else if opt.contains('=') && !opt.starts_with('-') {
                        env_given.push(words[k].clone());
                    }
                    k += 1;
                }
                continue;
            }
            break;
        }
        Ok(Front::At(k.min(words.len()), given, env_given))
    }

    /// The command word and its arguments; a command word held in a variable this command set is the command it names.
    pub fn head(&mut self, rest: &[W], ctx: &Ctx) -> R<W> {
        let head = rest[0].clone();
        if head.text.contains('$') && head.subs.is_empty() {
            if let Some(v) = self.var_value(&head.text, &ctx.env)?.filter(|v| !v.is_empty() && !has_space(v)) {
                return Ok(word(&v));
            }
        }
        Ok(head)
    }
}

/// name, value of NAME=value
pub fn assignment(text: &str) -> (&str, &str) {
    text.split_once('=').unwrap_or((text, ""))
}

// ---------------------------------------------------------------- statements

/// A guard built on this reader.
pub trait Scan {
    fn r(&mut self) -> &mut Reader;

    /// How many findings there are.
    fn found(&self) -> usize;

    /// Judge one statement. `pipe_start` is the first finding of the pipeline it stands in, `piped` what the stage before it printed.
    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        words: &[W],
        redirs: &[Redir],
        ctx: &mut Ctx,
        stdin: Option<Rc<str>>,
        piped: Option<Vec<String>>,
        depth: usize,
        pipe_start: &mut usize,
    ) -> R<()>;

    /// Whether the text of a $( ) in a here-string (`procsub`: in a <( )) for this command is used, not printed.
    fn feeds(&self, _words: &[W], _procsub: bool) -> bool {
        false
    }

    /// Scan a text in a subshell.
    fn sub(&mut self, text: &str, ctx: &Ctx, used: bool, depth: usize) -> R<()> {
        let mut c = self.r().child(ctx, used)?;
        self.scan(text, &mut c, depth)
    }

    fn scan(&mut self, text: &str, ctx: &mut Ctx, depth: usize) -> R<()> {
        let before = self.r().enter(4)?;
        let done = match self.scan_text(text, ctx, depth) {
            Err(Stop::Unsplit) => {
                let further = self.r().turn.further;
                if strip(text).contains('\n') && !text.contains("<<") && !further {
                    self.scan_lines(text, ctx, depth)
                } else if depth == 0 || further {
                    Err(Stop::Unsplit) // the pieces have to notice that a text was not read to its end
                } else {
                    Ok(())
                }
            }
            done => done,
        };
        self.r().leave(before);
        done
    }

    /// Lines are joined until they can be split. A line that never can is left out, and those after it are read all the same.
    fn scan_lines(&mut self, text: &str, ctx: &mut Ctx, depth: usize) -> R<()> {
        let rows: Vec<&str> = text.split('\n').collect();
        let mut k = 0;
        'rows: while k < rows.len() {
            for n in k + 1..=rows.len().min(k + 40) {
                let chunk = rows[k..n].join("\n");
                self.r().work.take(chunk.len() * 2)?;
                match tokenize(&split_heredocs(&chunk)?.0) {
                    Err(Stop::Unsplit) => continue,
                    Err(e) => return Err(e),
                    Ok(_) => {}
                }
                match self.scan_text(&chunk, ctx, depth) {
                    Ok(()) | Err(Stop::Unsplit) => {} // an inner text of it
                    Err(e) => return Err(e),
                }
                k = n;
                continue 'rows;
            }
            k += 1;
        }
        Ok(())
    }

    fn scan_text(&mut self, text: &str, ctx: &mut Ctx, depth: usize) -> R<()> {
        if depth > 8 || text.is_empty() {
            return Ok(());
        }
        self.r().work.take(text.len() * 4)?;
        let (shell, bodies) = split_heredocs(text)?;
        let toks = tokenize(&shell)?;
        let mut bodies = bodies.into_iter();
        let mut st = Statement { pipe_start: self.found(), ..Statement::default() };
        let mut saved: Vec<(Vec<String>, usize)> = Vec::new();
        let mut k = 0;
        while k < toks.len() {
            match &toks[k] {
                Tok::Op(op) => {
                    self.flush(&mut st, ctx, Some(op), depth)?;
                    if *op == "(" {
                        self.r().work.take(ctx.cwds.iter().map(String::len).sum())?;
                        saved.push((ctx.cwds.clone(), self.found())); // a subshell's cd does not outlive it
                    } else if *op == ")" {
                        if let Some((cwds, start)) = saved.pop() {
                            ctx.cwds = cwds;
                            st.pipe_start = start;
                        }
                    }
                }
                Tok::Redir(op, _) if *op == "<<" || *op == "<<-" => {
                    k += 1; // the delimiter word
                    st.stdin = bodies.next().map(Rc::from);
                }
                Tok::Redir(op, fd) => {
                    let next = match toks.get(k + 1) {
                        Some(Tok::Word(w)) => Some(w.clone()),
                        _ => None,
                    };
                    if *op == "<<<" {
                        if let Some(w) = next {
                            st.stdin = Some(w.text.as_str().into());
                            for sub in &w.subs {
                                let used = self.feeds(&st.words, false);
                                self.sub(sub, ctx, used, depth + 1)?;
                            }
                        }
                        k += 1;
                    } else if let Some(to) = next {
                        st.redirs.push(Redir { op, fd: fd.clone(), to });
                        k += 1;
                    }
                }
                Tok::Word(w) if w.text == "\0procsub" => {
                    for sub in &w.subs {
                        let used = self.feeds(&st.words, true);
                        self.sub(sub, ctx, used, depth + 1)?;
                    }
                }
                Tok::Word(w) => st.words.push(w.clone()),
            }
            k += 1;
        }
        self.flush(&mut st, ctx, None, depth)
    }

    fn flush(&mut self, st: &mut Statement, ctx: &mut Ctx, op: Option<&str>, depth: usize) -> R<()> {
        let words = std::mem::take(&mut st.words);
        let redirs = std::mem::take(&mut st.redirs);
        let stdin = st.stdin.take();
        let piped = st.piped.take();
        if !words.is_empty() || !redirs.is_empty() {
            self.statement(&words, &redirs, ctx, stdin.clone(), piped, depth, &mut st.pipe_start)?;
        }
        if let Some(new) = ctx.pending_cd.take() {
            // after && the cd is certain; after ; or a newline it is certain only when the folder exists and can be
            // entered, since otherwise a failed cd leaves the old folder in place
            let mut certain = op == Some("&&");
            if !certain {
                certain = true;
                for x in &new {
                    self.r().work.take(100 + x.len())?;
                    if !x.starts_with(self.r().mktemp.as_str()) && !disk::enterable(x) {
                        certain = false;
                        break;
                    }
                }
            }
            ctx.cwds = if certain {
                new
            } else {
                let mut all = self.r().folders(ctx)?;
                all.extend(new);
                self.r().work.take(all.iter().map(|x| x.len() + 20).sum())?;
                once(all)
            };
        }
        if matches!(op, Some("|" | "|&")) {
            let mut printed = texts(words.get(1..).unwrap_or(&[]));
            printed.extend(stdin.iter().map(|s| s.to_string()));
            self.r().work.take(printed.iter().map(String::len).sum())?;
            if words.first().is_some_and(|w| interpreter(basename(&w.text)) == Ok(true)) {
                // code piped into a shell: what it prints is in its string literals
                let more: Vec<String> =
                    printed.iter().flat_map(|src| string_literals(src)).filter(|x| has_space(x)).map(String::from).collect();
                printed.extend(more);
            }
            st.piped = Some(printed);
        } else {
            st.pipe_start = self.found();
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Statement {
    words: Vec<W>,
    redirs: Vec<Redir>,
    stdin: Option<Rc<str>>,
    piped: Option<Vec<String>>,
    pipe_start: usize,
}
