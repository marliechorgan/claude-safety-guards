//! Programs in other languages (lib/unmask.py, "programs in other languages"): the commands that a program for python, perl,
//! ruby, node or php hands to a shell. The program is read, never run. Text is held as characters and every pattern of the
//! Python is written out by hand here, each walking forward only, so nothing is compiled and no input meets a backtrack limit.

use super::*;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// Items of one list; a longer one is unknown.
const CODE_LIST: usize = 1000;
/// How deep expressions may nest. Past this the program is not read: gave up.
const CODE_DEPTH: usize = 60;
/// Characters put together before their size is asked about. Python runs out of time or memory far below this.
const CODE_JOINED: usize = 1 << 26;
const UNKNOWN_TEXT: &str = "{_}";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lang {
    Python,
    Perl,
    Ruby,
    Node,
    Php,
}
use Lang::*;

/// The language that a command of this name runs.
pub(crate) fn lang_of(name: &str) -> Option<Lang> {
    [("python", Python), ("perl", Perl), ("ruby", Ruby), ("node", Node), ("php", Php)].into_iter().find(|(p, _)| name.starts_with(p)).map(|(_, l)| l)
}

/// The calls that start a command, by the module they belong to ("" is a call with no owner), and those whose name says enough.
fn code_calls(lang: Lang) -> &'static [(&'static str, &'static [&'static str])] {
    const SYS: &[&str] = &["system", "exec"];
    const SYS_SPAWN: &[&str] = &["system", "exec", "spawn"];
    match lang {
        Python => &[
            ("os", &["system", "popen", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle",
                     "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp", "popen2", "popen3", "popen4"]),
            ("subprocess", &["run", "call", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput"]),
            ("commands", &["getoutput", "getstatusoutput"]),
            ("pty", &["spawn"]),
            ("asyncio", &["create_subprocess_shell", "create_subprocess_exec"]),
            ("*", &["Popen", "check_call", "check_output", "getoutput", "getstatusoutput", "create_subprocess_shell", "create_subprocess_exec"]),
        ],
        Node => &[
            ("child_process", &["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"]),
            ("*", &["execSync", "execFileSync", "spawnSync"]),
        ],
        Ruby => &[
            ("", SYS_SPAWN),
            ("Kernel", SYS_SPAWN),
            ("Process", &["exec", "spawn"]),
            ("IO", &["popen"]),
            ("PTY", &["spawn"]),
            ("Open3", &["capture2", "capture2e", "capture3", "popen2", "popen2e", "popen3"]),
        ],
        Perl => &[("", SYS), ("CORE", SYS), ("CORE::GLOBAL", SYS)],
        Php => &[("", &["system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec"])],
    }
}

fn calls_of(lang: Lang, module: &str) -> &'static [&'static str] {
    code_calls(lang).iter().find(|(m, _)| *m == module).map_or(&[], |(_, c)| c)
}

const CODE_SAME: [&str; 11] = ["dedent", "cleandoc", "str", "String", "bytes", "expanduser", "expandvars", "fspath", "Path", "b", "u"];
const CODE_SKIP: [&str; 12] = ["await", "new", "not", "my", "our", "local", "const", "let", "var", "typeof", "return", "async"];
const CODE_ENDS: [&str; 12] = ["or", "and", "if", "unless", "while", "until", "do", "for", "foreach", "then", "rescue", "end"];

/// Whether a program can hold a call at all: most hold none and are not read.
fn any_call(text: &str) -> bool {
    const ANY: [&str; 14] = ["system", "popen", "Popen", "exec", "spawn", "subprocess", "getoutput", "getstatusoutput", "check_", "child_process",
                             "passthru", "Open3", "`", "qx"];
    ANY.iter().any(|x| text.contains(x)) || text.contains("%x")
}

/// The program given as an option (-c, -e, -r, --eval) in the words after the interpreter's name, None when it is read from
/// standard input, "" when it is in a file.
fn code_scripts(lang: Lang, args: &[String]) -> Option<String> {
    let (flags, glued) = match lang {
        Python => ("c", "mWX"),
        Perl => ("eE", "MmIiFxdD"),
        Ruby => ("e", "rIC"),
        Node => ("ep", "r"),
        Php => ("r", "dcfz"),
    };
    let next = |i: usize| args.get(i).cloned().unwrap_or_default();
    let mut found: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if let Some(long) = a.strip_prefix("--") {
            let (key, val) = match long.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long, None),
            };
            if matches!(key, "eval" | "print" | "run") && matches!(lang, Node | Php) {
                if let Some(v) = val {
                    found.push(v.to_string());
                } else {
                    found.push(next(i));
                    i += 1;
                }
            }
            continue;
        }
        let c = chars(a);
        if c.len() < 2 || c[0] != '-' {
            return if !found.is_empty() {
                Some(found.join("\n"))
            } else if a == "-" || a == "/dev/stdin" {
                None
            } else {
                Some(String::new())
            };
        }
        for k in 1..c.len() {
            let rest = &c[k + 1..];
            if flags.contains(c[k]) {
                if rest.is_empty() {
                    found.push(next(i));
                    i += 1;
                } else {
                    found.push(st(rest));
                }
                break;
            }
            if glued.contains(c[k]) {
                i += usize::from(rest.is_empty() && lang != Perl);
                break;
            }
            if !isalpha(c[k]) {
                break;
            }
        }
        if !found.is_empty() && lang == Python {
            break; // what follows -c TEXT belongs to the program
        }
    }
    if found.is_empty() {
        None
    } else {
        Some(found.join("\n"))
    }
}

// ---------------------------------------------------------------- the patterns, by hand
/// [^\W\d]
fn name_start(c: char) -> bool {
    isword(c) && decimal(c).is_none()
}

/// The index after \w* from i
fn word_end(t: &C, mut i: usize) -> usize {
    while i < t.len() && isword(t[i]) {
        i += 1;
    }
    i
}

/// [^\W\d]\w* at i: the index after it
fn ident(t: &C, i: usize) -> Option<usize> {
    t.get(i).copied().filter(|c| name_start(*c)).map(|_| word_end(t, i + 1))
}

fn line_end(t: &C, i: usize) -> usize {
    find(t, '\n', i).unwrap_or(t.len())
}

/// `lit` at i with no word character after it
fn whole(t: &C, i: usize, lit: &str) -> bool {
    starts(t, i, lit) && !t.get(i + lit.len()).is_some_and(|c| isword(*c))
}

/// [^\\q]*(?:\\.[^\\q]*)*q, and with `row` a line break outside an escape ends the search
fn end_quote(t: &C, mut i: usize, q: char, row: bool) -> Option<usize> {
    while i < t.len() {
        let c = t[i];
        if c == '\\' {
            i += 2;
        } else if c == q {
            return Some(i + 1);
        } else if row && c == '\n' {
            return None;
        } else {
            i += 1;
        }
    }
    None
}

/// The index after the first qqq that no backslash stands before
fn end_triple(t: &C, mut i: usize, q: char) -> Option<usize> {
    while i < t.len() {
        if t[i] == '\\' {
            i += 2;
        } else if t[i] == q && at(t, i + 1) == q && at(t, i + 2) == q {
            return Some(i + 3);
        } else {
            i += 1;
        }
    }
    None
}

/// The next { or } from i that stands in no quotes and behind no backslash: how the depth changes there, and the index after what was found
fn next_brace(t: &C, mut i: usize) -> Option<(i64, usize)> {
    while i < t.len() {
        match t[i] {
            '{' => return Some((1, i + 1)),
            '}' => return Some((-1, i + 1)),
            '\\' if i + 1 < t.len() => return Some((0, i + 2)),
            q @ ('\'' | '"') => {
                let mut j = i + 1;
                while j < t.len() && !matches!(t[j], '\\' | '\n') && t[j] != q {
                    j += 1;
                }
                if j < t.len() && t[j] == q {
                    return Some((0, j + 1));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// \{\w+\} at i: the index after it
fn braced(t: &C, i: usize) -> Option<usize> {
    if at(t, i) != '{' {
        return None;
    }
    let e = word_end(t, i + 1);
    (e > i + 1 && at(t, e) == '}').then_some(e + 1)
}

/// The next hole of a string from i (or an escape that is no hole): where it begins and ends.
fn next_hole(lang: Lang, t: &C, i: usize) -> Option<(usize, usize)> {
    let mut i = i;
    while i < t.len() {
        let c = t[i];
        let end = match lang {
            Python => match c {
                '{' | '}' if at(t, i + 1) == c => Some(i + 2),
                '{' => Some(i + 1),
                _ => None,
            },
            _ if c == '\\' && i + 1 < t.len() => Some(i + 2),
            Node => (c == '$' && at(t, i + 1) == '{').then_some(i + 2),
            Ruby => (c == '#' && at(t, i + 1) == '{').then_some(i + 2),
            Perl if c == '$' => env_home(t, i).or_else(|| braced(t, i + 1)).or_else(|| ident(t, i + 1)),
            Php if c == '$' => braced(t, i + 1).or_else(|| ident(t, i + 1)),
            Php if c == '{' && at(t, i + 1) == '$' => {
                let e = word_end(t, i + 2);
                (e > i + 2 && at(t, e) == '}').then_some(e + 1)
            }
            _ => None,
        };
        if let Some(e) = end {
            return Some((i, e));
        }
        i += 1;
    }
    None
}

/// \$ENV\{['"]?HOME['"]?\} at i
fn env_home(t: &C, i: usize) -> Option<usize> {
    if !starts(t, i, "$ENV{") {
        return None;
    }
    let quote = |j: usize| j + usize::from(matches!(at(t, j), '\'' | '"'));
    let j = quote(i + 5);
    if !starts(t, j, "HOME") {
        return None;
    }
    let j = quote(j + 4);
    (at(t, j) == '}').then_some(j + 1)
}

/// [$@]?\w+(?:\.\w+)*\Z
fn is_word(t: &C) -> bool {
    let mut i = usize::from(matches!(at(t, 0), '$' | '@'));
    loop {
        let e = word_end(t, i);
        if e == i {
            return false;
        }
        if e == t.len() {
            return true;
        }
        if t[e] != '.' {
            return false;
        }
        i = e + 1;
    }
}

/// \bHOME\b|\bhomedir\b|Dir\.home\b|\.home\(\) between a and b
fn says_home(t: &C, a: usize, b: usize) -> bool {
    let (b, t) = (b.min(t.len()), sl(t, 0, b));
    (a..b).any(|i| {
        let begins = i == 0 || !isword(t[i - 1]);
        begins && (whole(t, i, "HOME") || whole(t, i, "homedir")) || whole(t, i, "Dir.home") || starts(t, i, ".home()")
    })
}

/// shell['"]?\s*(?:=>|[:=])\s*(?!false|False|0|None|null). The last \s* gives a blank back when what follows it is one of
/// the words, and = with > after it always passes: so `shell: false` counts and `shell:false` does not, as in the Python.
fn says_shell(t: &C) -> bool {
    let mut i = 0;
    while i + 5 < t.len() {
        if !starts(t, i, "shell") {
            i += 1;
            continue;
        }
        i += 5;
        let mut j = i + usize::from(matches!(t[i], '\'' | '"'));
        while j < t.len() && isspace(t[j]) {
            j += 1;
        }
        if matches!(at(t, j), ':' | '=') && !["false", "False", "0", "None", "null"].iter().any(|w| starts(t, j + 1, w)) {
            return true;
        }
    }
    false
}

struct Here {
    /// The quote before the word, if any
    quote: char,
    word: String,
    end: usize,
}

/// <<([~-]?)(["'`]?)([^\W\d]\w*)\2, and for php <<<()[ \t]*(["']?)([^\W\d]\w*)\2
fn here_word(t: &C, i: usize, lang: Lang) -> Option<Here> {
    let mut j = i + 2;
    if lang == Php {
        if !starts(t, i, "<<<") {
            return None;
        }
        j = i + 3;
        while matches!(at(t, j), ' ' | '\t') {
            j += 1;
        }
    } else if matches!(at(t, j), '~' | '-') {
        j += 1;
    }
    let q = at(t, j);
    let quote = if q == '\'' || q == '"' || (q == '`' && lang != Php) { q } else { '\0' };
    j += usize::from(quote != '\0');
    let e = ident(t, j)?;
    if quote != '\0' && at(t, e) != quote {
        return None;
    }
    Some(Here { quote, word: st(&t[j..e]), end: e + usize::from(quote != '\0') })
}

// ---------------------------------------------------------------- values
/// A text and how many characters it has.
#[derive(Debug)]
struct Tx {
    s: String,
    n: usize,
}

/// What an expression gives: unknown, a text or a list.
#[derive(Clone, Debug)]
enum V {
    No,
    S(Rc<Tx>),
    L(Rc<Vec<V>>),
}

fn text(s: String) -> V {
    let n = s.chars().count();
    V::S(Rc::new(Tx { s, n }))
}

fn list(v: Vec<V>) -> V {
    V::L(Rc::new(v))
}

impl V {
    fn known(&self) -> bool {
        !matches!(self, V::No)
    }
    fn s(&self) -> Option<&Rc<Tx>> {
        match self {
            V::S(t) => Some(t),
            _ => None,
        }
    }
    fn l(&self) -> Option<&Rc<Vec<V>>> {
        match self {
            V::L(l) => Some(l),
            _ => None,
        }
    }
}

/// The first that is known.
fn first_known(vs: &[V]) -> V {
    vs.iter().find(|v| v.known()).cloned().unwrap_or(V::No)
}

/// Text put together from pieces. Its length is known before it is built, so one that is too long is never built.
#[derive(Default)]
struct Parts {
    out: Vec<Part>,
    n: usize,
}

enum Part {
    Own(String),
    Tx(Rc<Tx>),
}

impl Parts {
    fn own(&mut self, s: impl Into<String>) {
        let s = s.into();
        self.n = self.n.saturating_add(s.chars().count());
        self.out.push(Part::Own(s));
    }
    fn tx(&mut self, t: &Rc<Tx>) {
        self.n = self.n.saturating_add(t.n);
        self.out.push(Part::Tx(t.clone()));
    }
    /// A value that is a text, or the mark for what is not known.
    fn value(&mut self, v: &V) {
        match v {
            V::S(t) => self.tx(t),
            _ => self.own(UNKNOWN_TEXT),
        }
    }
    fn build(&self) -> String {
        self.out.iter().map(|p| match p {
            Part::Own(s) => s.as_str(),
            Part::Tx(t) => t.s.as_str(),
        }).collect()
    }
}

// ---------------------------------------------------------------- tokens
/// A piece of a string: its text, or the source of a hole.
#[derive(Debug)]
enum Piece {
    T(Rc<Tx>),
    Hole(String),
}

#[derive(Clone, Debug)]
enum Body {
    None,
    Pieces(Rc<Vec<Piece>>),
    Words(V),
}

/// kind: 'n' name, 's' string, 'w' words, 'x' text run by a shell, 'v' number, 'o' operator, 'l' end of line, NUL past the end.
/// The token's own text is the program's from `a` to `b` (nothing for a string).
#[derive(Clone, Debug)]
struct T {
    k: char,
    at: usize,
    a: usize,
    b: usize,
    body: Body,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Find {
    Row,
    End,
    Triple,
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Raw,
    Few,
    Full,
}

/// One item of a call or a list: its name, if it has one, and the value of each branch.
type Item = (Option<String>, Vec<V>);

/// One program, cut into tokens, with the texts its variables are given. An index into the tokens may be negative and then counts
/// from the end, as in the Python; one before the first token is a fault, which gives up.
struct Code<'c> {
    ctx: &'c mut Ctx,
    lang: Lang,
    text: Vec<char>,
    toks: Vec<T>,
    pairs: HashMap<isize, isize>,
    vars: HashMap<String, Vec<(usize, V)>>,
    depth: usize,
    mods: HashMap<String, String>,
    /// another name for a call: from os import system as s
    calls: HashMap<String, String>,
    /// how often the end of a string was not found
    lost: HashMap<(Find, char), u32>,
    /// the variables all of whose values have been given out
    told: HashSet<String>,
    /// from here on no comment ends any more
    open_comment: usize,
}

impl<'c> Code<'c> {
    fn new(ctx: &'c mut Ctx, lang: Lang, text: &str) -> R<Code<'c>> {
        let mut c = Code {
            ctx,
            lang,
            text: chars(text),
            toks: Vec::new(),
            pairs: HashMap::new(),
            vars: HashMap::new(),
            depth: 0,
            mods: code_calls(lang).iter().map(|(m, _)| (m.to_string(), m.to_string())).collect(),
            calls: HashMap::new(),
            lost: HashMap::new(),
            told: HashSet::new(),
            open_comment: usize::MAX,
        };
        c.read()?;
        Ok(c)
    }

    // ---- tokens
    /// Where a string that starts at `i` and ends with q ends (the index after it). Looking is paid for. A quote that never
    /// closes from one place on does not close from a later one either, so after three such places no more is looked for.
    fn find(&mut self, kind: Find, q: char, i: usize) -> R<Option<usize>> {
        if self.lost.get(&(kind, q)).is_some_and(|n| *n > 2) {
            return Ok(None);
        }
        let found = match kind {
            Find::Row => end_quote(&self.text, i, q, true),
            Find::End => end_quote(&self.text, i, q, false),
            Find::Triple => end_triple(&self.text, i, q),
        };
        let stop = match (found, kind) {
            (Some(e), _) => e,
            (None, Find::Row) => line_end(&self.text, i),
            (None, _) => {
                *self.lost.entry((kind, q)).or_insert(0) += 1;
                self.text.len()
            }
        };
        self.ctx.scan(stop.saturating_sub(i))?;
        Ok(found)
    }

    fn add(&mut self, k: char, at: usize, a: usize, b: usize) {
        self.toks.push(T { k, at, a, b, body: Body::None });
    }

    fn add_body(&mut self, k: char, body: Body, at: usize) {
        self.toks.push(T { k, at, a: 0, b: 0, body });
    }

    /// The token's own text is `lit`. A string's is a list in the Python, which equals no text: here a string's is empty.
    fn same(&self, t: &T, lit: &str) -> bool {
        t.b - t.a == lit.len() && (!lit.is_empty() || matches!(t.body, Body::None)) && starts(&self.text, t.a, lit)
    }

    fn among(&self, t: &T, lits: &[&str]) -> bool {
        lits.iter().any(|l| self.same(t, l))
    }

    /// Whether the token before is a value, so that a / or a << after it is an operator.
    fn value_before(&self) -> bool {
        let Some(t) = self.toks.last() else { return false };
        match t.k {
            's' | 'v' | 'w' | 'x' => true,
            'n' => !self.among(t, &CODE_ENDS) && !self.among(t, &CODE_SKIP) && !self.among(t, &["split", "in", "print", "puts"]),
            'o' => self.among(t, &[")", "]", "}"]),
            _ => false,
        }
    }

    /// The end of a comment (or a line that goes on) at i.
    fn note_end(&mut self, i: usize) -> Option<usize> {
        let t = &self.text;
        let (c, d) = (t[i], at(t, i + 1));
        let first = i == 0 || t[i - 1] == '\n';
        // from i to the first `\n=word`, or to the end
        let block = |word: &str| (i + 1..t.len()).find(|&j| t[j] == '\n' && whole(t, j + 1, word)).map_or(t.len(), |j| j + 1 + word.len());
        match self.lang {
            Python | Ruby if c == '\\' && d == '\n' => Some(i + 2),
            Python if c == '#' => Some(line_end(t, i)),
            Ruby if c == '#' => Some(line_end(t, i)),
            Ruby if first && whole(t, i, "=begin") => Some(block("=end")),
            Ruby if first && starts(t, i, "__END__") => Some(t.len()),
            Perl if c == '$' && d == '#' => Some(i + 2),
            Perl if c == '#' => Some(line_end(t, i)),
            Perl if first && c == '=' && d.is_ascii_lowercase() => Some(block("=cut")),
            Perl if first && (starts(t, i, "__END__") || starts(t, i, "__DATA__")) => Some(t.len()),
            Php if c == '#' && d != '[' => Some(line_end(t, i)),
            Node | Php if c == '/' && d == '/' => Some(line_end(t, i)),
            Node | Php if c == '/' && d == '*' && i < self.open_comment => {
                let end = (i + 2..t.len()).find(|&j| t[j] == '*' && at(t, j + 1) == '/').map(|j| j + 2);
                if end.is_none() {
                    self.open_comment = i;
                }
                end
            }
            _ => None,
        }
    }

    /// The end of a name at i.
    fn name_end(&self, i: usize) -> Option<usize> {
        let t = &self.text;
        let sigil = |set: &str, i: usize| usize::from(i < t.len() && set.contains(t[i]));
        match self.lang {
            Python => ident(t, i),
            Node => {
                if t[i] != '$' && !name_start(t[i]) {
                    return None;
                }
                let mut j = i + 1;
                while j < t.len() && (t[j] == '$' || isword(t[j])) {
                    j += 1;
                }
                Some(j)
            }
            Ruby => {
                let j = i + sigil("@$", i);
                ident(t, if j > i { j + sigil("@$", j) } else { j })
            }
            Perl => {
                let Some(mut e) = ident(t, i + sigil("$@", i)) else {
                    return if sigil("$@", i) == 1 { braced(t, i + 1) } else { None };
                };
                while starts(t, e, "::") {
                    let more = word_end(t, e + 2);
                    if more == e + 2 {
                        break;
                    }
                    e = more;
                }
                Some(e)
            }
            Php => ident(t, i + sigil("$", i)),
        }
    }

    fn op_end(&self, i: usize) -> usize {
        const OPS: [&str; 18] = ["->", "::", "?.", "=>", "===", "==", "!==", "!=", "<=", ">=", "=~", "||", "&&", "**", "+=", ".=", "??", "++"];
        OPS.iter().find(|o| starts(&self.text, i, o)).map_or(i + 1, |o| i + o.len())
    }

    fn read(&mut self) -> R<()> {
        let n = self.text.len();
        let lang = self.lang;
        let mut opened: Vec<isize> = Vec::new();
        let (mut skip, mut i) = (0, 0);
        // the end of the line that the last here-document was named on: one line can name very many
        let mut line = 0;
        self.ctx.scan(n)?;
        while i < n {
            let at = i;
            let c = self.text[i];
            if matches!(c, ' ' | '\t' | '\r' | '\x0c') {
                while i < n && matches!(self.text[i], ' ' | '\t' | '\r' | '\x0c') {
                    i += 1;
                }
                continue;
            }
            if let Some(e) = self.note_end(i) {
                i = e;
                continue;
            }
            if c == '\n' {
                i += 1;
                self.add('l', at, at, i);
                if skip > i {
                    // the bodies of the here-documents of this line
                    (i, skip) = (skip, 0);
                }
                continue;
            }
            if let Some(e) = self.name_end(i) {
                i = e;
                if i < n {
                    let quote = self.text[i];
                    if lang == Python && matches!(quote, '\'' | '"') {
                        let v = st(&self.text[at..i]).to_lowercase();
                        if matches!(v.as_str(), "r" | "b" | "u" | "f" | "br" | "rb" | "fr" | "rf") {
                            i = self.string(quote, i, &v)?;
                            continue;
                        }
                    }
                    if lang == Perl && i - at <= 2 {
                        let v = st(&self.text[at..i]);
                        if matches!(v.as_str(), "q" | "qq" | "qw" | "qx" | "s" | "tr" | "y" | "m" | "qr") && !self.after_dot() {
                            if let Some(j) = self.marked(&v, i)? {
                                i = j;
                                continue;
                            }
                        }
                    }
                }
                self.add('n', at, at, i);
                continue;
            }
            if decimal(c).is_some() {
                i += 1;
                while i < n && (self.text[i] == '.' || isword(self.text[i])) {
                    i += 1;
                }
                self.add('v', at, at, i);
                continue;
            }
            i = self.op_end(i);
            let one = i == at + 1;
            if one && matches!(c, '\'' | '"' | '`') && (c != '`' || lang != Python) {
                i = self.string(c, at, "")?;
                continue;
            }
            if one && c == '%' && lang == Ruby && !self.value_before() {
                let how = match self.text.get(i) {
                    Some('q') => Some("q"),
                    Some('Q') => Some("qq"),
                    Some('w' | 'W') => Some("qw"),
                    Some('x') => Some("qx"),
                    Some('r') => Some("qr"),
                    _ => None,
                };
                let j = match how {
                    Some(h) => self.marked(h, i + 1)?,
                    None if matches!(self.text.get(i), Some('(' | '{' | '[')) => self.marked("qq", i)?,
                    None => None,
                };
                if let Some(j) = j {
                    i = j;
                    continue;
                }
            }
            if one && c == '/' && lang != Python && !self.value_before() {
                if let Some(j) = self.find(Find::Row, '/', i)? {
                    self.add('v', at, 0, 0);
                    i = j;
                    continue;
                }
            }
            if one && c == '<' && starts(&self.text, at, "<<") && matches!(lang, Ruby | Perl | Php) {
                if let Some(h) = here_word(&self.text, at, lang) {
                    if line < h.end {
                        line = line_end(&self.text, h.end);
                    }
                    let body = if line < n { line + 1 } else { 0 };
                    let after = self.here(&h, at, skip.max(body))?;
                    if after > 0 {
                        (i, skip) = (h.end, after);
                        continue;
                    }
                }
            }
            if one && matches!(c, '(' | '[' | '{') {
                opened.push(self.toks.len() as isize);
            } else if one && matches!(c, ')' | ']' | '}') {
                if let Some(o) = opened.pop() {
                    self.pairs.insert(o, self.toks.len() as isize);
                }
            }
            self.add('o', at, at, i);
        }
        Ok(())
    }

    fn after_dot(&self) -> bool {
        self.toks.last().is_some_and(|t| self.among(t, &[".", "->", "&.", "{", "$"]))
    }

    /// Read the string whose quote is at `at`. One that never ends is skipped to the end of its line.
    fn string(&mut self, q: char, at: usize, prefix: &str) -> R<usize> {
        let lang = self.lang;
        let triple = lang == Python && starts(&self.text, at, &String::from_iter([q; 3]));
        let width = if triple { 3 } else { 1 };
        let start = at + width;
        let stop = if triple {
            self.find(Find::Triple, q, start)?
        } else if lang == Node && q == '`' {
            self.template(start)?
        } else {
            self.find(if matches!(lang, Python | Node) { Find::Row } else { Find::End }, q, start)?
        };
        let Some(stop) = stop else { return Ok(line_end(&self.text, at)) };
        let body = sl(&self.text, start, stop - width).to_vec();
        let pieces = if matches!(lang, Python | Node) {
            self.pieces(&body, if prefix.contains('r') { How::Raw } else { How::Full }, prefix.contains('f') || q == '`')?
        } else {
            self.pieces(&body, if q == '\'' { How::Few } else { How::Full }, q != '\'')?
        };
        self.add_body(if q == '`' && lang != Node { 'x' } else { 's' }, pieces, at);
        Ok(stop)
    }

    /// The end of a node `...` string, which may hold ${ } with quotes and braces of its own.
    fn template(&mut self, begun: usize) -> R<Option<usize>> {
        let mut i = begun;
        while i < self.text.len() {
            let c = self.text[i];
            if c == '`' {
                break;
            }
            i = if c == '\\' {
                i + 2
            } else if starts(&self.text, i, "${") {
                self.hole_end(i + 2)?
            } else {
                i + 1
            };
        }
        self.ctx.scan(i - begun)?;
        Ok((i < self.text.len()).then_some(i + 1))
    }

    /// The index after the } that closes a hole whose text starts at i.
    fn hole_end(&mut self, begun: usize) -> R<usize> {
        let (mut i, mut depth) = (begun, 1);
        while depth != 0 {
            let Some((by, e)) = next_brace(&self.text, i) else {
                i = self.text.len();
                break;
            };
            i = e;
            depth += by;
        }
        self.ctx.scan(i - begun)?;
        Ok(i)
    }

    /// Read q(..), qq{..}, qw[..], qx(..), or a pattern (s/../../, tr, m, qr) whose mark stands at i: the index after it.
    fn marked(&mut self, how: &str, i: usize) -> R<Option<usize>> {
        let mut m = i;
        while m < self.text.len() && isspace(self.text[m]) {
            m += 1;
        }
        let c = at(&self.text, m);
        if !matches!(c, '{' | '(' | '[' | '<' | '/' | '|' | '!' | ',')
            || c == ',' && matches!(how, "q" | "s" | "y" | "m")
            || matches!(how, "s" | "tr" | "y" | "m" | "qr") && self.value_before()
            || c == '<' && matches!(how, "s" | "y" | "m")
        {
            return Ok(None);
        }
        let start = m + 1;
        let close = match c {
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            _ => '\0',
        };
        let j = if close != '\0' {
            let (mut depth, mut j) = (1, start);
            while depth != 0 {
                if j >= self.text.len() {
                    self.ctx.scan(self.text.len() - start)?;
                    return Ok(None);
                }
                let x = self.text[j];
                j += if x == '\\' { 2 } else { 1 };
                depth += if x == c { 1 } else if x == close { -1 } else { 0 };
            }
            self.ctx.scan(j - start)?;
            j
        } else {
            let mut j = self.find(if how.starts_with('q') && how != "qr" { Find::End } else { Find::Row }, c, start)?;
            if let (Some(k), "s" | "tr" | "y") = (j, how) {
                j = self.find(Find::Row, c, k)?;
            }
            let Some(j) = j else { return Ok(None) };
            j
        };
        let body = sl(&self.text, start, j - 1).to_vec();
        match how {
            "qw" => {
                let words = split_ws(&st(&body)).into_iter().map(text).collect();
                self.add_body('w', Body::Words(list(words)), i);
            }
            "q" | "qq" | "qx" => {
                let pieces = self.pieces(&body, if how == "q" { How::Few } else { How::Full }, how != "q")?;
                self.add_body(if how == "qx" { 'x' } else { 's' }, pieces, i);
            }
            _ => self.add('v', i, 0, 0),
        }
        Ok(Some(j))
    }

    /// Read a here-document of ruby, perl or php whose body starts at `start`: the index after its end word, or 0.
    fn here(&mut self, h: &Here, at: usize, start: usize) -> R<usize> {
        let n = self.text.len();
        let word = chars(&h.word);
        let mut i = start;
        while start > 0 && i < n {
            let e = line_end(&self.text, i);
            let row = &self.text[i..e];
            let lead = row.iter().take_while(|c| isspace(**c)).count();
            let bare = &row[lead..];
            let bare = &bare[..bare.iter().rposition(|c| !isspace(*c)).map_or(0, |k| k + 1)];
            if bare == word || self.lang == Php && bare.starts_with(&word) && !bare.get(word.len()).is_some_and(|c| isalnum(*c)) {
                let quoted = h.quote == '\'';
                let body = self.text[start..i].to_vec();
                let pieces = self.pieces(&body, if quoted { How::Raw } else { How::Full }, !quoted)?;
                self.add_body(if h.quote == '`' { 'x' } else { 's' }, pieces, at);
                self.ctx.scan(i - start)?;
                return Ok((i + lead + word.len()).max(1));
            }
            i = e + 1;
        }
        self.ctx.scan(i - start)?;
        Ok(0)
    }

    // ---- strings
    /// The body of a string as texts and holes: `how` is raw, few (only \\ and the quote) or full.
    fn pieces(&mut self, body: &C, how: How, holes: bool) -> R<Body> {
        let mut out = Vec::new();
        let put = |out: &mut Vec<Piece>, s: String| {
            let n = s.chars().count();
            out.push(Piece::T(Rc::new(Tx { s, n })));
        };
        if !holes {
            put(&mut out, self.unescape(body, how));
            return Ok(Body::Pieces(Rc::new(out)));
        }
        let (mut i, mut last) = (0, 0);
        while let Some((a, e)) = next_hole(self.lang, body, i) {
            i = e;
            if body[a] == '\\' {
                continue;
            }
            put(&mut out, self.unescape(sl(body, last, a), how));
            let v = st(&body[a..e]);
            if v == "{{" || v == "}}" {
                put(&mut out, v[..1].to_string());
            } else if v.ends_with('{') {
                let (begun, mut depth) = (i, 1);
                while depth != 0 {
                    let Some((by, e)) = next_brace(body, i) else {
                        i = body.len() + 1;
                        break;
                    };
                    i = e;
                    depth += by;
                }
                self.ctx.scan(i - begun)?;
                out.push(Piece::Hole(strip(&st(sl(body, begun, i - 1))).to_string()));
            } else if v.contains("ENV") {
                out.push(Piece::Hole(v));
            } else {
                out.push(Piece::Hole(format!("${}", v.trim_matches(['$', '{', '}']))));
            }
            last = i;
        }
        put(&mut out, self.unescape(sl(body, last, body.len()), how));
        Ok(Body::Pieces(Rc::new(out)))
    }

    fn unescape(&self, t: &C, how: How) -> String {
        if how == How::Raw || !t.contains(&'\\') {
            return st(t);
        }
        let lang = self.lang;
        let n = t.len();
        let hex = |a: usize, most: usize| (a..n.min(a + most)).take_while(|&k| t[k].is_ascii_hexdigit()).count();
        let mut out = String::with_capacity(n);
        let mut i = 0;
        while i < n {
            let begun = i;
            if t[i] != '\\' || i + 1 >= n {
                out.push(t[i]);
                i += 1;
                continue;
            }
            // \\(\r?\n|x[hex]{1,2}|[ux]\{[hex]{1,6}\}|u[hex]{4}|U[hex]{8}|[0-7]{1,3}|.)
            let c = t[i + 1];
            let a = i + 2;
            let mut code = None;
            i = a;
            match c {
                '\r' if at(t, a) == '\n' => i = a + 1,
                'x' if hex(a, 2) > 0 => {
                    i = a + hex(a, 2);
                    code = Some((a, i, 16));
                }
                'x' | 'u' if at(t, a) == '{' && hex(a + 1, 6) > 0 && at(t, a + 1 + hex(a + 1, 6)) == '}' => {
                    i = a + hex(a + 1, 6) + 2;
                    code = Some((a + 1, i - 1, 16));
                }
                'u' if hex(a, 4) == 4 => {
                    i = a + 4;
                    code = Some((a, i, 16));
                }
                'U' if hex(a, 8) == 8 => {
                    i = a + 8;
                    code = Some((a, i, 16));
                }
                '0'..='7' => {
                    while i < n && i < a + 2 && matches!(t[i], '0'..='7') {
                        i += 1;
                    }
                    code = Some((a - 1, i, 8));
                }
                _ => {}
            }
            let written = &t[begun..i];
            if how == How::Few {
                if matches!(c, '\\' | '\'') {
                    out.push(c);
                } else {
                    out.extend(written);
                }
            } else if t[i - 1] == '\n' && code.is_none() {
                match lang {
                    Perl => out.push('\n'),
                    Php => out.extend(written),
                    _ => {}
                }
            } else if let Some((a, b, base)) = code {
                let v = t[a..b].iter().fold(0u32, |v, d| (v << if base == 16 { 4 } else { 3 }) | d.to_digit(base).unwrap_or(0));
                if v < 0x11_0000 {
                    // Python keeps half of a pair; Rust has no such character
                    out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                } else {
                    out.extend(written);
                }
            } else {
                let simple = match c {
                    'a' => '\x07',
                    'b' => '\x08',
                    'e' | 'E' if !matches!(lang, Python | Node) => '\x1b',
                    'f' => '\x0c',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'v' => '\x0b',
                    '\\' => '\\',
                    _ => '\0',
                };
                if simple != '\0' {
                    out.push(simple);
                } else if matches!(c, '\'' | '"' | '`' | '$') || !matches!(lang, Python | Php) {
                    out.push(c);
                } else {
                    out.extend(written);
                }
            }
        }
        out
    }

    /// The text of a string, with the holes whose value is known filled in.
    fn fill(&mut self, body: &Body, at: usize) -> R<V> {
        let Body::Pieces(pieces) = body else { return Err(E::Bail) };
        let mut out = Parts::default();
        for p in pieces.iter() {
            match p {
                Piece::T(t) => out.tx(t),
                Piece::Hole(name) => {
                    let c = chars(name);
                    if says_home(&c, 0, c.len()) {
                        out.own("$HOME");
                    } else if let V::S(t) = self.lookup(name, at) {
                        out.tx(&t);
                    } else if is_word(&c) {
                        out.own(format!("{{{}}}", name.trim_start_matches(['$', '@'])));
                    } else {
                        out.own(UNKNOWN_TEXT);
                    }
                }
            }
        }
        self.fits(out)
    }

    fn fits(&mut self, parts: Parts) -> R<V> {
        self.ctx.tick((parts.n >> 10) + 1)?;
        if parts.n > MAX_DECODED {
            return Ok(V::No);
        }
        Ok(V::S(Rc::new(Tx { s: parts.build(), n: parts.n })))
    }

    // ---- values
    /// What a variable holds at a place: the last value given to it before, else the first one after.
    fn lookup(&self, name: &str, at: usize) -> V {
        let Some(given) = self.vars.get(name).filter(|g| !g.is_empty()) else { return V::No };
        let mut k = given.len() - 1;
        while k > 0 && given[k].0 > at && k + 40 > given.len() {
            k -= 1;
        }
        given[if given[k].0 <= at { k } else { 0 }].1.clone()
    }

    fn tok(&self, i: isize) -> R<T> {
        let n = self.toks.len() as isize;
        if i < 0 || i >= n {
            return Ok(T { k: '\0', at: self.text.len(), a: 0, b: 0, body: Body::None });
        }
        self.toks.get(i as usize).cloned().ok_or(E::Bail)
    }

    /// Token i is `lit`, whatever its kind.
    fn is(&self, i: isize, lit: &str) -> R<bool> {
        Ok(self.same(&self.tok(i)?, lit))
    }

    fn is_in(&self, i: isize, lits: &[&str]) -> R<bool> {
        Ok(self.among(&self.tok(i)?, lits))
    }

    fn is_op(&self, i: isize, lit: &str) -> R<bool> {
        let t = self.tok(i)?;
        Ok(t.k == 'o' && self.same(&t, lit))
    }

    fn word(&self, t: &T) -> String {
        st(&self.text[t.a..t.b])
    }

    fn name_at(&self, i: isize) -> String {
        match self.toks.get(usize::try_from(i).unwrap_or(usize::MAX)) {
            Some(t) if t.k == 'n' => self.word(t),
            _ => String::new(),
        }
    }

    fn count(&self) -> isize {
        self.toks.len() as isize
    }

    fn closing(&self, i: isize) -> isize {
        self.pairs.get(&i).copied().unwrap_or(self.count())
    }

    fn join(&mut self, a: &V, b: &V) -> R<V> {
        match (a, b) {
            (V::L(x), V::L(y)) if x.len() + y.len() <= CODE_LIST => Ok(list(x.iter().chain(y.iter()).cloned().collect())),
            (V::L(_), _) | (_, V::L(_)) | (V::No, V::No) => Ok(V::No),
            _ => {
                let mut p = Parts::default();
                p.value(a);
                p.value(b);
                self.fits(p)
            }
        }
    }

    /// ([value of each branch], index of the token that ends it) of the expression at i. `line`: a line end ends it. `every`: of
    /// a variable by itself, every value the program gives it, not only the one it has there.
    fn expr(&mut self, mut i: isize, line: bool, every: bool) -> R<(Vec<V>, isize)> {
        let lang = self.lang;
        let mut found = Vec::new();
        let mut cur: Option<V> = None;
        let mut glue = false;
        let plus = if matches!(lang, Perl | Php) { "." } else { "+" };
        let (name, j) = self.chain(i)?;
        if !name.is_empty() && self.stops(j, line)? {
            if !every || self.told.contains(&name) {
                return Ok((vec![self.lookup(&name, self.tok(i)?.at)], j));
            }
            let all = self.vars.get(&name).map_or(Vec::new(), |g| g.iter().map(|(_, v)| v.clone()).collect());
            self.told.insert(name);
            return Ok((all, j));
        }
        loop {
            let t = self.tok(i)?;
            if t.k == '\0' || t.k == 'o' && self.among(&t, &[",", ")", "]", "}", ";"]) {
                break;
            }
            if t.k == 'l' {
                if line && !glue && !(lang != Python && self.is_in(i + 1, &[".", "+", "?."])?) {
                    break;
                }
                i += 1;
                continue;
            }
            let have = cur.is_some();
            if t.k == 'n' && self.among(&t, &CODE_SKIP) || t.k == 'o' && !have && self.among(&t, &["*", "**", "&", "\\", "@", "!", "-"]) {
                i += 1;
                continue;
            }
            if line && have && t.k == 'n' && lang != Python && self.among(&t, &CODE_ENDS) {
                break;
            }
            if t.k == 'o' && self.same(&t, plus) {
                glue = true;
                i += 1;
                continue;
            }
            if t.k == 'o' && have && matches!(lang, Python | Ruby) && self.same(&t, "%") {
                let (right, e) = self.primary(i + 1)?;
                i = e;
                let made = match cur.take() {
                    Some(V::S(s)) => match right {
                        V::L(l) => self.percent(&s, &l)?,
                        one => self.percent(&s, &[one])?,
                    },
                    _ => V::No,
                };
                cur = Some(made);
                continue;
            }
            if t.k == 'o' && !self.among(&t, &["(", "[", "{"]) || t.k == 'n' && self.among(&t, &["if", "else", "or", "and", "in", "is", "unless"]) {
                found.extend(cur.take());
                glue = false;
                i += 1;
                continue;
            }
            let (value, e) = self.primary(i)?;
            i = e;
            cur = Some(match cur.take() {
                None if glue && value.s().is_some() => self.join(&text(UNKNOWN_TEXT.into()), &value)?,
                None => value,
                Some(c) if glue || c.s().is_some() && value.s().is_some() && matches!(lang, Python | Ruby) => self.join(&c, &value)?,
                Some(c) => {
                    found.push(c);
                    value
                }
            });
            glue = false;
        }
        found.extend(cur);
        Ok((found, i))
    }

    /// Whether an expression ends at token i.
    fn stops(&self, mut i: isize, line: bool) -> R<bool> {
        while self.tok(i)?.k == 'l' && !(line && !self.is(i + 1, ".")?) {
            i += 1;
        }
        let t = self.tok(i)?;
        Ok(matches!(t.k, '\0' | 'l') || t.k == 'o' && self.among(&t, &[",", ")", "]", "}", ";"]))
    }

    /// The value at i as one value: the first branch that is known.
    fn one(&mut self, i: isize, line: bool) -> R<V> {
        Ok(first_known(&self.expr(i, line, false)?.0))
    }

    /// ("a.b.c", the index after it) for the name that starts at i, or ("", i).
    fn chain(&self, mut i: isize) -> R<(String, isize)> {
        let t = self.tok(i)?;
        if t.k != 'n' {
            return Ok((String::new(), i));
        }
        let mut name = self.word(&t);
        i += 1;
        let dots: &[&str] = if matches!(self.lang, Perl | Php) { &["->", "::"] } else { &[".", "?.", "::"] };
        loop {
            let t = self.tok(i)?;
            if t.k != 'o' || !self.among(&t, dots) {
                break;
            }
            let after = self.tok(i + 1)?;
            if after.k != 'n' {
                break;
            }
            name.push('.');
            name.extend(&self.text[after.a..after.b]);
            i += 2;
        }
        Ok((name, i))
    }

    /// ([(name or None, [values])], the index after the closing bracket) for the brackets that open at i.
    fn items(&mut self, mut i: isize, every: bool) -> R<(Vec<Item>, isize)> {
        let end = self.closing(i);
        let mut out: Vec<Item> = Vec::new();
        i += 1;
        while i < end && out.len() <= CODE_LIST {
            let t = self.tok(i)?;
            if t.k == 'l' || t.k == 'o' && self.same(&t, ",") {
                i += 1;
                continue;
            }
            let mut name = None;
            if t.k == 'n' && (self.lang == Python && self.is(i + 1, "=")? || self.lang == Ruby && self.is(i + 1, ":")?) {
                name = Some(self.word(&t));
                i += 2;
            }
            let (values, j) = self.expr(i, false, every && out.is_empty())?;
            out.push((name, values));
            i = j.max(i + 1);
            if i < end && self.is_in(i, &[")", "]", "}", ";"])? {
                i += 1; // a bracket that pairs with nothing
            }
        }
        Ok((out, end + 1))
    }

    /// (value, the index after it) of one operand with the calls on it.
    fn primary(&mut self, mut i: isize) -> R<(V, isize)> {
        self.depth += 1;
        if self.depth > CODE_DEPTH {
            return Err(E::Bail);
        }
        self.ctx.tick(1)?;
        let t = self.tok(i)?;
        let begun = i;
        let mut value = V::No;
        let mut base = String::new();
        match t.k {
            's' => {
                value = self.fill(&t.body, t.at)?;
                i += 1;
            }
            'v' => {
                if t.b > t.a {
                    value = text(self.word(&t));
                }
                i += 1;
            }
            'w' => {
                if let Body::Words(V::L(l)) = &t.body {
                    if !l.is_empty() {
                        value = V::L(l.clone());
                    }
                }
                i += 1;
            }
            'x' | 'l' => i += 1,
            'o' if self.among(&t, &["(", "["]) => {
                let (items, e) = self.items(i, false)?;
                i = e;
                let mut l = firsts(&items);
                if l.len() <= CODE_LIST {
                    value = if l.len() == 1 && self.same(&t, "(") && !self.is(i - 2, ",")? { l.remove(0) } else { list(l) };
                }
            }
            'o' => i = if self.same(&t, "{") { self.closing(i) + 1 } else { i + 1 },
            'n' => {
                (base, i) = self.chain(i)?;
                let (before, last) = base.rsplit_once('.').unwrap_or(("", &base));
                let next = self.tok(i)?;
                if next.k == 's' && self.lang == Node {
                    value = self.fill(&next.body, t.at)?; // String.raw`...`
                    i += 1;
                } else if next.k == 'o' && self.same(&next, "(") {
                    let held = if before.is_empty() { V::No } else { self.lookup(before, t.at) };
                    let (items, e) = self.items(i, false)?;
                    i = e;
                    value = if held.known() { self.method(held, last, &items)? } else { self.function(last, &items)? };
                } else {
                    value = self.lookup(&base, t.at);
                }
            }
            _ => {}
        }
        let dots: &[&str] = if matches!(self.lang, Perl | Php) { &["->"] } else { &[".", "?."] };
        loop {
            let t = self.tok(i)?;
            let j = if t.k == 'l' && self.lang != Python && self.is_in(i + 1, &[".", "?."])? { i + 1 } else { i };
            let dot = self.tok(j)?;
            if dot.k == 'o' && self.among(&dot, dots) && self.tok(j + 1)?.k == 'n' {
                let name = self.name_at(j + 1);
                i = j + 2;
                let mut items = Vec::new();
                if self.is_op(i, "(")? {
                    (items, i) = self.items(i, false)?;
                }
                value = self.method(value, &name, &items)?;
            } else if t.k == 'o' && (self.same(&t, "[") || self.same(&t, "{") && base == "$ENV") {
                i = self.closing(i) + 1;
                if value.s().is_none() {
                    value = V::No;
                }
            } else if t.k == 'o' && self.same(&t, "(") {
                i = self.closing(i) + 1;
                value = V::No;
            } else {
                break;
            }
        }
        if !value.known() && !base.is_empty() {
            let end = self.tok(i)?.at;
            if end < t.at + 60 && says_home(&self.text, t.at, end) {
                value = text("$HOME".into());
            }
        }
        self.depth -= 1;
        Ok((value, i.max(begun + 1)))
    }

    /// What a call by name gives, for the few that only pass their text on.
    fn function(&mut self, name: &str, items: &[Item]) -> R<V> {
        let args = firsts(items);
        if CODE_SAME.contains(&name) {
            return Ok(args.into_iter().next().unwrap_or(V::No));
        }
        if name == "array" {
            return Ok(if args.len() <= CODE_LIST { list(args) } else { V::No });
        }
        let Some(first) = args.first().cloned() else { return Ok(V::No) };
        if name == "join" || name == "implode" {
            if matches!(self.lang, Perl | Php) {
                return match &args[1..] {
                    [V::L(l)] => self.glue(&first, l),
                    more => self.glue(&first, more),
                };
            }
            return self.glue(&text("/".into()), &args);
        }
        let V::S(t) = &first else { return Ok(V::No) };
        match name {
            "sprintf" | "format" => self.percent(t, &args[1..]),
            "split" => Ok(words(t)),
            _ => Ok(V::No),
        }
    }

    fn glue(&mut self, between: &V, parts: &[V]) -> R<V> {
        let V::S(b) = between else { return Ok(V::No) };
        if parts.iter().any(|p| p.l().is_some()) || !parts.iter().any(V::known) {
            return Ok(V::No);
        }
        let mut out = Parts::default();
        for (k, p) in parts.iter().enumerate() {
            if k > 0 {
                out.tx(b);
            }
            out.value(p);
        }
        self.fits(out)
    }

    /// What a method of a known text or list gives. One that is not known here is taken to leave it as it is.
    fn method(&mut self, value: V, name: &str, items: &[Item]) -> R<V> {
        let args = firsts(items);
        let t = match &value {
            V::No => return Ok(V::No),
            V::L(l) => {
                if name != "join" {
                    return Ok(value);
                }
                let between = args.into_iter().next().unwrap_or_else(|| text(if self.lang == Ruby { " " } else { "," }.into()));
                return self.glue(&between, l);
            }
            V::S(t) => t.clone(),
        };
        if name == "join" && !args.is_empty() {
            return match &args[0] {
                V::L(l) => self.glue(&value, l),
                _ => Ok(V::No),
            };
        }
        if name == "format" && self.lang == Python {
            return self.format(&t, &args, items);
        }
        if let ("replace" | "replaceAll" | "gsub", [V::S(a), V::S(b), ..]) = (name, &args[..]) {
            if a.n > 0 {
                if t.n * (b.n + 1) >= 1 << 24 {
                    return Ok(V::No);
                }
                let mut p = Parts::default();
                p.own(t.s.replace(&a.s, &b.s));
                return self.fits(p);
            }
        }
        if name == "split" {
            return Ok(words(&t));
        }
        Ok(value)
    }

    /// Python's "..{}..{name}..".format(...): \{\{|\}\}|\{(\w*)[^{}]*\}
    fn format(&mut self, t: &Tx, args: &[V], items: &[Item]) -> R<V> {
        let mut named: HashMap<&str, V> = HashMap::new();
        for (n, vs) in items {
            if let Some(n) = n {
                named.insert(n, first_known(vs));
            }
        }
        let c = chars(&t.s);
        let mut out = Parts::default();
        let (mut i, mut last, mut count) = (0, 0, 0);
        while i < c.len() {
            if matches!(c[i], '{' | '}') && at(&c, i + 1) == c[i] {
                out.own(st(&c[last..i + 1]));
                i += 2;
                last = i;
                continue;
            }
            let shut = if c[i] == '{' { (i + 1..c.len()).find(|&j| matches!(c[j], '{' | '}')).filter(|&j| c[j] == '}') } else { None };
            let Some(shut) = shut else {
                i += 1;
                continue;
            };
            let mut key = st(&c[i + 1..word_end(&c, i + 1)]);
            if key.is_empty() {
                key = count.to_string();
                count += 1;
            }
            let v = match place(&key)? {
                Some(k) if k < args.len() => args[k].clone(),
                _ => named.get(key.as_str()).cloned().unwrap_or(V::No),
            };
            out.own(st(&c[last..i]));
            out.value(&v);
            i = shut + 1;
            last = i;
        }
        out.own(st(&c[last..]));
        self.fits(out)
    }

    /// text % values: %s, %d and %(name)s. A value that is not known is {_}.
    /// %(?:\((\w+)\)|<(\w+)>)?[-+ 0#]*[\d.]*([sdrifgx%])
    fn percent(&mut self, t: &Tx, values: &[V]) -> R<V> {
        let c = chars(&t.s);
        let mut left = values.iter();
        let mut out = Parts::default();
        let (mut i, mut last) = (0, 0);
        while i < c.len() {
            if c[i] != '%' {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            let shut = match at(&c, j) {
                '(' => ')',
                '<' => '>',
                _ => '\0',
            };
            let named = shut != '\0' && {
                let e = word_end(&c, j + 1);
                let ok = e > j + 1 && at(&c, e) == shut;
                if ok {
                    j = e + 1;
                }
                ok
            };
            while matches!(at(&c, j), '-' | '+' | ' ' | '0' | '#') {
                j += 1;
            }
            while j < c.len() && (c[j] == '.' || decimal(c[j]).is_some()) {
                j += 1;
            }
            if !matches!(at(&c, j), 's' | 'd' | 'r' | 'i' | 'f' | 'g' | 'x' | '%') {
                i += 1;
                continue;
            }
            out.own(st(&c[last..i]));
            if c[j] == '%' {
                out.own("%");
            } else {
                let v = if named { None } else { left.next() };
                out.value(v.unwrap_or(&V::No));
            }
            i = j + 1;
            last = i;
        }
        out.own(st(&c[last..]));
        self.fits(out)
    }

    // ---- names
    /// Go through the program once and keep what each variable is given and what each call is also called.
    fn note(&mut self) -> R<()> {
        let python = self.lang == Python;
        let (mut level, mut i) = (0i64, 0isize);
        while i < self.count() {
            let t = self.tok(i)?;
            if t.k == 'o' {
                level += i64::from(self.among(&t, &["(", "[", "{"])) - i64::from(self.among(&t, &[")", "]", "}"]));
            } else if t.k == 's' && self.lang == Node && is_child_process(&t.body) {
                self.required(i)?;
            } else if t.k == 'n' {
                // at the first token i - 1 is the last one, as in the Python
                let before = self.tok(i - 1)?;
                if python && self.among(&t, &["import", "from"]) && (matches!(before.k, 'l' | '\0') || before.k == 'o' && self.among(&before, &[";", ":"])) {
                    i = self.imported(i)?;
                    continue;
                }
                if self.among(&t, &["for", "foreach"]) {
                    self.loops(i)?;
                } else if i == 0 || !self.among(&before, &[".", "->", "?."]) {
                    self.given(i, t.at, python && level > 0)?;
                }
            }
            i += 1;
        }
        Ok(())
    }

    fn given(&mut self, i: isize, at: usize, inside: bool) -> R<()> {
        let (name, mut j) = self.chain(i)?;
        if self.lang == Python && !inside && self.is(j, ":")? && self.tok(j + 1)?.k == 'n' {
            j = self.chain(j + 1)?.1; // c: str = "..."
        }
        let t = self.tok(j)?;
        if t.k != 'o' {
            return Ok(());
        }
        let old = self.vars.get(&name).and_then(|g| g.last()).cloned();
        if !inside && self.same(&t, "=") {
            if let Some(call) = self.call_named(j + 1)? {
                self.calls.insert(name, call);
                return Ok(());
            }
            let mut values = self.expr(j + 1, true, false)?.0;
            values.retain(V::known);
            if values.is_empty() && old.is_some() {
                values.push(V::No);
            }
            if !values.is_empty() {
                self.vars.entry(name).or_default().extend(values.into_iter().map(|v| (at, v)));
            }
            return Ok(());
        }
        let shift = self.same(&t, "<") && self.is(j + 1, "<")?;
        let (owner, last) = name.rsplit_once('.').unwrap_or(("", &name));
        if let (Some((place, held)), true) = (&old, shift || self.among(&t, &["+=", ".="])) {
            let value = self.one(j + if shift { 2 } else { 1 }, true)?;
            let mut grown = self.join(held, &value)?;
            if grown.s().is_some_and(|g| g.n > MAX_VAR) {
                grown = V::No;
            }
            self.set_last(&name, *place, grown);
        } else if self.same(&t, "(") && matches!(last, "append" | "push" | "extend") {
            let Some((place, held @ V::L(_))) = self.vars.get(owner).and_then(|g| g.last()).cloned() else { return Ok(()) };
            let mut more = firsts(&self.items(j, false)?.0);
            if last == "extend" {
                if let Some(V::L(l)) = more.first() {
                    more = l.to_vec();
                }
            }
            let grown = self.join(&held, &list(more))?;
            self.set_last(owner, place, grown);
        }
        Ok(())
    }

    fn set_last(&mut self, name: &str, at: usize, v: V) {
        if let Some(l) = self.vars.get_mut(name).and_then(|g| g.last_mut()) {
            *l = (at, v);
        }
    }

    /// for c in ["..", ".."]: c is given each of them.
    fn loops(&mut self, i: isize) -> R<()> {
        let at = self.tok(i)?.at;
        let mut j = i + 1;
        while j < i + 5 {
            let t = self.tok(j)?;
            if !(self.same(&t, "(") || t.k == 'n' && self.among(&t, &CODE_SKIP)) {
                break;
            }
            j += 1;
        }
        let (name, mut j) = self.chain(j)?;
        if !name.is_empty() && self.is_in(j, &["in", "of"])? {
            j += 1;
        } else if self.lang != Perl || !self.is(j, "(")? {
            return Ok(());
        }
        let value = if self.is(j, "(")? { list(firsts(&self.items(j, false)?.0)) } else { self.one(j, false)? };
        if let V::L(l) = value {
            self.vars.entry(name).or_default().extend(l.iter().filter(|v| v.known()).map(|v| (at, v.clone())));
        }
        Ok(())
    }

    /// import a as b, c / from m import x as y, z: the index of the line end after it.
    fn imported(&mut self, mut i: isize) -> R<isize> {
        let mut names: Vec<String> = Vec::new();
        let mut module = String::new();
        let source = self.is(i, "from")?;
        if source {
            (module, i) = self.chain(i + 1)?;
            if !self.is(i, "import")? {
                return Ok(i);
            }
        }
        i += 1;
        let inside = self.is(i, "(")?;
        let stop = if inside { self.closing(i) } else { self.count() };
        i += isize::from(inside);
        while i < stop {
            let t = self.tok(i)?;
            if !inside && (t.k == 'l' || self.same(&t, ";")) {
                break;
            }
            let (mut name, mut j) = self.chain(i)?;
            if name.is_empty() {
                // a string here is written out as a list in the Python: no name of anything
                name = if matches!(t.body, Body::None) { self.word(&t) } else { "[]".into() };
                j = i + 1;
            }
            names.push(name);
            i = j;
        }
        let calls = calls_of(Python, &module);
        for (k, w) in names.iter().enumerate() {
            if k > 0 && names[k - 1] == "as" {
                continue;
            }
            let other = match names.get(k + 1..k + 3) {
                Some([a, b]) if a == "as" => b,
                _ => w,
            };
            if source && w == "*" {
                self.calls.extend(calls.iter().map(|c| (c.to_string(), c.to_string())));
            } else if source && calls.contains(&w.as_str()) {
                self.calls.insert(other.clone(), w.clone());
            } else if !source && w != "*" && code_calls(Python).iter().any(|(m, _)| m == w) {
                self.mods.insert(other.clone(), w.clone());
            }
        }
        Ok(i)
    }

    /// The names a node program gives child_process or its calls: `i` is the string that names the module.
    fn required(&mut self, i: isize) -> R<()> {
        let calls = calls_of(Node, "child_process");
        let mut k = i - 1;
        if self.is(k, "(")? && self.is_in(k - 1, &["require", "import"])? {
            k -= 2;
            while self.is_in(k, &["await", "("])? {
                k -= 1;
            }
            if !self.is(k, "=")? {
                return Ok(());
            }
            let (call, name) = (self.name_at(i + 3), self.name_at(k - 1));
            if self.is(i + 2, ".")? && calls.contains(&call.as_str()) && !name.is_empty() {
                self.calls.insert(name, call); // const run = require("child_process").exec
                return Ok(());
            }
        } else if !self.is(k, "from")? {
            return Ok(());
        }
        let mut names: Vec<String> = Vec::new(); // from the last to the first
        let mut back = 0;
        while k > 0 && back < 60 {
            k -= 1;
            back += 1;
            let t = self.tok(k)?;
            let has = |x: &str| names.iter().any(|w| w == x);
            if self.among(&t, &["const", "let", "var", "import", ";"]) || t.k == 'l' && (has("{") || !has("}")) {
                break;
            }
            if t.k != 'l' {
                names.push(if matches!(t.k, 'n' | 'o') { self.word(&t) } else { String::new() });
            }
        }
        names.reverse();
        let open = names.iter().position(|w| w == "{");
        let shut = names.iter().position(|w| w == "}");
        let inner = match (open, shut) {
            (Some(a), Some(b)) if a < b => &names[a + 1..b],
            _ => &[],
        };
        let renames = |w: Option<&String>| w.is_some_and(|w| w == ":" || w == "as");
        for (n, w) in inner.iter().enumerate() {
            if calls.contains(&w.as_str()) && (n == 0 || !renames(inner.get(n - 1))) {
                let other = inner.get(n + 2).filter(|_| renames(inner.get(n + 1))).unwrap_or(w);
                self.calls.insert(other.clone(), w.clone());
            }
        }
        for w in &names[..open.unwrap_or(names.len())] {
            if !matches!(w.as_str(), "" | "*" | "as" | "," | "{") {
                self.mods.insert(w.clone(), "child_process".into());
            }
        }
        Ok(())
    }

    /// The call that `name = os.system` or `name = promisify(exec)` gives another name to, or None.
    fn call_named(&self, i: isize) -> R<Option<String>> {
        let (mut name, mut j) = self.chain(i)?;
        if name.rsplit('.').next() == Some("promisify") && self.is(j, "(")? {
            (name, j) = self.chain(j + 1)?;
            if name == "require" && self.is(j, "(")? {
                let last = self.name_at(self.closing(j) + 2);
                return Ok(calls_of(Node, "child_process").contains(&last.as_str()).then_some(last));
            }
        }
        if name.is_empty() || !self.stops(j, true)? {
            return Ok(None);
        }
        let (owner, last) = name.rsplit_once('.').unwrap_or(("", &name));
        Ok(self.known_call(owner, last))
    }

    /// The call that owner.name is, or None.
    fn known_call(&self, owner: &str, name: &str) -> Option<String> {
        let has = |module: &str| calls_of(self.lang, module).contains(&name);
        if owner.is_empty() {
            return self.calls.get(name).cloned().or_else(|| (has("") || has("*")).then(|| name.to_string()));
        }
        let last = owner.rsplit('.').next().unwrap_or("");
        let module = self.mods.get(owner).filter(|m| !m.is_empty()).or_else(|| self.mods.get(last)).map_or("", |m| m.as_str());
        let known = !module.is_empty() && module != "*" && has(module) || self.lang == Node && owner != "this" && has("*");
        known.then(|| name.to_string())
    }

    // ---- calls
    /// The text of each command the program hands to a shell, in order and each once.
    fn commands(&mut self) -> R<Vec<String>> {
        self.note()?;
        let mut out: Vec<Rc<Tx>> = Vec::new();
        for i in 0..self.count() {
            let t = self.tok(i)?;
            if t.k == 'x' {
                if let V::S(s) = self.fill(&t.body, t.at)? {
                    out.push(s);
                }
            }
            if t.k != 'n' {
                continue;
            }
            let v = self.word(&t);
            let (mut owner, mut name) = (String::new(), v.as_str());
            if self.lang == Perl {
                if let Some((o, n)) = v.rsplit_once("::") {
                    (owner, name) = (o.to_string(), n);
                }
            }
            if i > 0 {
                let before = self.tok(i - 1)?;
                let dot = self.same(&before, ".");
                if i > 1 && (dot && !matches!(self.lang, Perl | Php) || self.among(&before, &["->", "::", "?."])) {
                    owner = self.owner(i - 2)?;
                } else if self.among(&before, &["def", "function", "sub", "$", "@"]) {
                    continue;
                }
            }
            if !self.calls.contains_key(name) && !code_calls(self.lang).iter().any(|(_, c)| c.contains(&name)) {
                continue;
            }
            let Some(call) = self.known_call(&owner, name) else { continue };
            let j = i + 1;
            let next = self.tok(j)?;
            let (items, end) = if next.k == 'o' && self.same(&next, "(") {
                self.items(j, true)?
            } else if matches!(self.lang, Ruby | Perl)
                && (matches!(next.k, 's' | 'w') || self.same(&next, "[") || next.k == 'n' && !self.among(&next, &CODE_ENDS))
            {
                self.bare(j)?
            } else {
                continue;
            };
            self.started(&call, &items, j, end, &mut out)?;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        Ok(out.iter().filter(|t| seen.insert(&t.s) && !strip(&t.s).is_empty() && !t.s.contains('\0')).map(|t| t.s.clone()).collect())
    }

    /// The name in front of the dot, or the module of require("m") and __import__("m") there.
    fn owner(&self, i: isize) -> R<String> {
        let t = self.tok(i)?;
        if t.k == 'n' {
            return Ok(self.word(&t));
        }
        if self.same(&t, ")") {
            for a in ((i - 4).max(-1) + 1..i).rev() {
                if self.pairs.get(&a) != Some(&i) || !self.is_in(a - 1, &["require", "__import__", "import_module", "import"])? {
                    continue;
                }
                let named = self.tok(a + 1)?;
                if let ('s', Body::Pieces(p)) = (named.k, &named.body) {
                    let s: String = p.iter().filter_map(|p| if let Piece::T(t) = p { Some(t.s.as_str()) } else { None }).collect();
                    return Ok(s.replace("node:", ""));
                }
            }
        }
        Ok("?".into())
    }

    /// The arguments of a call without brackets, up to the end of the line.
    fn bare(&mut self, mut i: isize) -> R<(Vec<Item>, isize)> {
        let mut out: Vec<Item> = Vec::new();
        loop {
            let (values, j) = self.expr(i, true, out.is_empty())?;
            out.push((None, values));
            i = j.max(i + 1);
            if !self.is_op(j, ",")? {
                return Ok((out, i));
            }
            while self.tok(i)?.k == 'l' {
                i += 1;
            }
        }
    }

    /// The value of an option such as input= or {input: ..} between two tokens.
    fn option(&mut self, i: isize, end: isize, names: &[&str]) -> R<V> {
        for j in i..end.min(self.count()) {
            let t = self.tok(j)?;
            if t.k == 'n' && self.among(&t, names) && self.is_in(j + 1, &["=", ":", "=>"])? {
                return self.one(j + 2, false);
            }
        }
        Ok(V::No)
    }

    /// The command lines one call starts, as shell text.
    fn started(&mut self, call: &str, items: &[Item], i: isize, end: isize, out: &mut Vec<Rc<Tx>>) -> R<()> {
        let source = sl(&self.text, self.tok(i)?.at, self.tok(end.min(self.count()))?.at).to_vec();
        let mut rest: Vec<&Vec<V>> = items.iter().filter(|(n, _)| n.is_none()).map(|(_, vs)| vs).collect();
        let call_is = |heads: &[&str]| heads.iter().any(|h| call.starts_with(h));
        if !rest.is_empty()
            && (self.lang == Python && call_is(&["spawnl", "spawnv", "spawnp"]) || self.lang == Ruby && (self.is(i, "{")? || self.is(i + 1, "{")?))
        {
            // the way to start it; in ruby the variables for the command: system({"A" => "b"}, "...")
            rest.remove(0);
        }
        if rest.is_empty() {
            rest = items.iter().filter(|(n, _)| matches!(n.as_deref(), Some("args" | "cmd" | "command"))).map(|(_, vs)| vs).collect();
        }
        if rest.is_empty() {
            return Ok(());
        }
        let one: Vec<V> = rest.iter().map(|vs| first_known(vs)).collect();
        let by_shell = says_shell(&source);
        let mut found: Vec<V> = Vec::new();
        if call_is(&["execv", "spawnv", "posix_spawn", "pcntl_exec"]) || self.lang == Node && call_is(&["spawn", "execFile"]) {
            let given = one.get(1).and_then(V::l).map_or(Vec::new(), |l| l.iter().skip(usize::from(self.lang == Python)).cloned().collect());
            for v in rest[0] {
                let args = !given.is_empty() || by_shell || v.s().is_none();
                let words = if args { [&[v.clone()], &given[..]].concat() } else { Vec::new() };
                if by_shell {
                    let mut p = Parts::default();
                    for (k, w) in words.iter().filter(|w| w.l().is_none()).enumerate() {
                        if k > 0 {
                            p.own(" ");
                        }
                        p.value(w);
                    }
                    if p.n > CODE_JOINED {
                        return Err(E::Bail);
                    }
                    found.push(text(p.build()));
                } else {
                    found.push(if args { list(words) } else { v.clone() });
                }
            }
        } else if call_is(&["execl", "spawnl"]) {
            found.push(list(one.iter().enumerate().filter(|(k, _)| *k != 1).map(|(_, v)| v.clone()).collect()));
        } else if call == "create_subprocess_exec" || matches!(self.lang, Ruby | Perl) && one.len() > 1 && call != "popen" {
            let n = one.len() - usize::from(one.last().is_some_and(|v| !v.known()));
            found.push(list(one[..n].to_vec()));
        } else {
            for v in rest[0] {
                found.push(v.clone());
                if let (V::L(l), true) = (v, by_shell) {
                    found.extend(l.first().cloned());
                }
            }
        }
        let given = self.option(i, end, &["input", "stdin_data"])?;
        let source = st(&source);
        for v in found {
            let (simple, line) = match v {
                V::No => continue,
                V::S(t) => (false, t),
                V::L(l) => {
                    let simple = l.iter().all(|w| w.s().is_some_and(|w| quote_min(&w.s, false) == w.s));
                    let line = argv(&l)?;
                    let n = line.chars().count();
                    (simple, Rc::new(Tx { s: line, n }))
                }
            };
            if line.s.is_empty() {
                continue;
            }
            let one_line = !line.s.contains('\n');
            if given.s().is_none() && one_line && !line.s.contains('\\') && (simple || source.contains(&line.s)) {
                continue; // one line, spelled out in the call: every guard reads that by itself
            }
            match &given {
                V::S(g) if one_line => {
                    let mark = mark_for("END_OF_INPUT", &g.s);
                    let s = format!("{} <<'{mark}'\n{}\n{mark}", line.s, g.s);
                    out.push(Rc::new(Tx { n: 0, s }));
                }
                _ => out.push(line),
            }
        }
        Ok(())
    }
}

/// `mark`, longer until the text does not hold it.
fn mark_for(mark: &str, text: &str) -> String {
    let mut mark = mark.to_string();
    // the marks of every length are the same start and a row of _, so the longest such row in the text says how many
    let most = text.match_indices(mark.as_str()).map(|(i, m)| text[i + m.len()..].bytes().take_while(|b| *b == b'_').count() + 1).max();
    mark.push_str(&"_".repeat(most.unwrap_or(0)));
    mark
}

/// The position that a number names, None when it is no number; a digit that is none of 0 to 9 is a fault in the Python.
fn place(key: &str) -> R<Option<usize>> {
    if key.chars().count() > 3 || !key.chars().all(isdigit) {
        return Ok(None);
    }
    key.chars().try_fold(0, |n, c| decimal(c).map(|d| n * 10 + d as usize)).map(Some).ok_or(E::Bail)
}

fn is_child_process(body: &Body) -> bool {
    match body {
        Body::Pieces(p) => matches!(p.first(), Some(Piece::T(t)) if t.s == "child_process" || t.s == "node:child_process"),
        _ => false,
    }
}

fn firsts(items: &[Item]) -> Vec<V> {
    items.iter().filter(|(n, _)| n.is_none()).map(|(_, vs)| first_known(vs)).collect()
}

fn words(t: &Tx) -> V {
    let found = split_ws(&t.s);
    if found.len() > CODE_LIST {
        return V::No;
    }
    list(found.into_iter().map(text).collect())
}

/// A list of arguments as shell text, "" when it is not known. Of a shell's, what stands before the unknown is enough.
fn argv(words: &[V]) -> R<String> {
    let known: Vec<&Rc<Tx>> = words.iter().map_while(V::s).collect();
    if known.len() < words.len() && (known.len() < 3 || !SHELLS.contains(&basename(&known[0].s))) {
        return Ok(String::new());
    }
    if known.iter().map(|w| w.n).sum::<usize>() > CODE_JOINED {
        return Err(E::Bail);
    }
    let spelled = known.iter().map(|w| {
        let parts: Vec<String> = w.s.split("$HOME").map(|p| if p.is_empty() { String::new() } else { quote_min(p, false) }).collect();
        let all = parts.join("\"$HOME\"");
        if all.is_empty() { "''".into() } else { all }
    });
    Ok(spelled.collect::<Vec<String>>().join(" "))
}

/// The commands that a program given to python, perl, ruby, node or php hands to a shell, as shell text.
pub(crate) fn code_commands(ctx: &mut Ctx, lang: Lang, args: &[String], stdin: impl FnOnce(&mut Ctx) -> R<Option<String>>) -> R<Rc<Vec<String>>> {
    let text = match code_scripts(lang, args) {
        Some(t) => t,
        None => stdin(ctx)?.unwrap_or_default(),
    };
    if text.is_empty() || !any_call(&text) {
        return Ok(Rc::default());
    }
    if let Some(p) = ctx.programs.iter().find(|p| p.lang == lang && p.text == text) {
        return Ok(p.commands.clone());
    }
    // reading programs has a budget of its own: a long one leaves the rest of the command its share
    let mut reader = ctx.reader.take().unwrap_or_else(|| Box::new(Ctx::new(false, false)));
    let commands = Rc::new(Code::new(&mut reader, lang, &text)?.commands()?);
    ctx.reader = Some(reader);
    ctx.programs.push(Program { lang, text, commands: commands.clone() });
    Ok(commands)
}

/// A program that was read, and the commands it starts.
#[derive(Clone)]
pub(crate) struct Program {
    pub lang: Lang,
    pub text: String,
    pub commands: Rc<Vec<String>>,
}

/// Those commands re-spelled, each in a shell of its own, as one text: "" for none. One that cannot be read to its end (an open
/// quote) is also written as the shell gets it, so that the guards read it line by line. `run` is run_text() for such a shell.
pub(crate) fn run_commands(ctx: &mut Ctx, commands: &[String], mut run: impl FnMut(&mut Ctx, &str) -> R<Option<String>>) -> R<String> {
    let mut outs = Vec::new();
    for text in commands {
        ctx.code = true;
        if ctx.show_code == Show::No {
            return Ok(String::new());
        }
        let unread = std::mem::take(&mut ctx.unread);
        let r = run(ctx, text)?;
        if ctx.unread || r.is_none() {
            let mark = mark_for("END_OF_COMMAND", text);
            outs.push(format!("bash <<'{mark}'\n{text}\n{mark}"));
        }
        outs.push(r.unwrap_or_else(|| ":".into()));
        ctx.unread |= unread;
    }
    let out = outs.join("\n");
    if !outs.is_empty() {
        ctx.shown.push(out.clone());
    }
    Ok(out)
}
