//! lib/unmask.py: re-spell a shell command plainly, so a disguised command shows what it really runs.
//! It reads text and returns text; it never runs or opens anything it is given.

pub(crate) use crate::pyutil::*;
use std::collections::HashMap;
use std::rc::Rc;

mod code;
mod eval;
mod parse;
mod render;
mod scan;

pub(crate) use code::*;
pub(crate) use eval::*;
pub(crate) use parse::*;
pub(crate) use render::*;
pub(crate) use scan::*;

pub const MAX_INPUT: usize = 256 * 1024;
pub(crate) const MAX_DECODED: usize = MAX_INPUT;
const BUDGET: u64 = 400_000;
const MAX_TEXT_DEPTH: usize = 6;
pub(crate) const MAX_NEST: usize = 24;
const MAX_WORDS: usize = 4096;
const MAX_UNROLL: usize = 16;
const MAX_VAR: usize = 8192;
/// Characters of programs in other languages repeated beside their commands.
const MAX_SHOWN: usize = 2000;
/// How deep the readers may call each other. Python stops at about 1,000 frames and gives up; this gives up no later.
const MAX_REC: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum E {
    /// ParseFail: not a command list the parser is sure about.
    Parse,
    /// Bail, RecursionError or any other fault: the whole answer is "gave up".
    Bail,
}

pub(crate) type R<T> = Result<T, E>;

// ---------------------------------------------------------------- values
/// kind: 'r' literal as written, 'q' literal to be quoted as little as possible, 'u' literal from an unquoted
/// expansion, 'x' not resolved.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Seg {
    pub k: char,
    pub sp: String,
    pub v: String,
}

pub(crate) fn seg(k: char, sp: impl Into<String>, v: impl Into<String>) -> Seg {
    Seg { k, sp: sp.into(), v: v.into() }
}

/// q(t) is the segment ("q", t, t).
pub(crate) fn q(t: impl Into<String>) -> Seg {
    let t = t.into();
    Seg { k: 'q', sp: t.clone(), v: t }
}

pub(crate) type Word = Vec<Seg>;
/// None is a word break.
pub(crate) type Items = Vec<Option<Seg>>;

#[derive(Debug)]
pub(crate) enum Val {
    S(Word),
    A(Vec<Word>),
}

/// A name that is present with None has an unknown value.
pub(crate) type Env = HashMap<String, Option<Rc<Val>>>;

/// How the commands of programs in other languages are shown: not at all, beside the program or instead of it (plain()).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Show {
    No,
    Beside,
    Instead,
}

pub(crate) struct Ctx {
    ticks: u64,
    pub funcs: HashMap<String, Rc<Node>>,
    pub depth: usize,
    pub nest: usize,
    pub rec: usize,
    pub pending: Vec<String>,
    pub pos: Option<Vec<Word>>,
    pub arg0: Option<Word>,
    pub fdepth: usize,
    pub consumed: bool,
    pub gave_up: bool,
    /// xargs that run xargs, one inside the other: Python's own stack ends a little above 300 of them
    pub xargs: usize,
    pub unread: bool,
    pub exit_traps: Vec<Vec<String>>,
    pub big_stream: bool,
    /// the programs in other languages that were read, in order
    pub programs: Vec<Program>,
    /// counts the work of reading those programs
    pub reader: Option<Box<Ctx>>,
    /// there are commands that such a program starts
    pub code: bool,
    pub show_code: Show,
    /// what was shown, wherever it stands
    pub shown: Vec<String>,
    // one reading of the whole command
    pub reading: bool,
    pub differs: bool,
    pub perl_env: bool,
    pub perl_unwrapped: bool,
}

impl Ctx {
    fn new(reading: bool, perl_env: bool) -> Ctx {
        Ctx {
            ticks: 0,
            funcs: HashMap::new(),
            depth: 0,
            nest: 0,
            rec: 0,
            pending: Vec::new(),
            pos: None,
            arg0: None,
            fdepth: 0,
            consumed: false,
            gave_up: false,
            xargs: 0,
            unread: false,
            exit_traps: vec![Vec::new()],
            big_stream: false,
            programs: Vec::new(),
            reader: None,
            code: false,
            show_code: Show::No,
            shown: Vec::new(),
            reading,
            differs: false,
            perl_env,
            perl_unwrapped: false,
        }
    }

    pub fn tick(&mut self, n: usize) -> R<()> {
        self.ticks = self.ticks.saturating_add(n as u64);
        if self.ticks > BUDGET {
            return Err(E::Bail);
        }
        Ok(())
    }

    /// Plain reading of literal text costs a sixteenth of a step per character.
    pub fn scan(&mut self, n: usize) -> R<()> {
        let n = n.saturating_mul(1 + self.nest + self.depth);
        self.tick((n >> 4) + 1)
    }

    pub fn enter(&mut self) -> R<()> {
        self.rec += 1;
        if self.rec > MAX_REC {
            return Err(E::Bail);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- entry points
fn norm(s: &str) -> String {
    s.chars().filter(|c| !" \t\r\n;".contains(*c)).collect()
}

struct State {
    gave_up: bool,
    unsure: bool,
}

fn plain(command: &str, state: &mut State, reading: bool, differs: &mut bool, perl_env: bool, show: Show, programs: Vec<Program>) -> R<String> {
    if strip(command).is_empty() {
        return Ok(String::new());
    }
    if command.len() > MAX_INPUT && command.chars().count() > MAX_INPUT {
        state.gave_up = true;
        return Ok(String::new());
    }
    if command.contains('\0') {
        state.gave_up = true;
        return Ok(String::new());
    }
    let env_named = perl_env || crate::perl::env_named(command);
    let mut ctx = Ctx::new(reading, env_named);
    ctx.show_code = show;
    ctx.programs = programs;
    let cs = chars(command);
    let parsed = Parser::new(&mut ctx, cs).and_then(|mut p| p.parse_all(&mut ctx));
    let out = match parsed {
        Ok(lst) => r_scope(&mut ctx, &mut Env::new(), &lst),
        Err(E::Parse) => {
            state.gave_up = ctx.gave_up;
            state.unsure = true;
            *differs |= ctx.differs;
            return Ok(String::new());
        }
        Err(e) => Err(e),
    };
    state.gave_up = ctx.gave_up;
    *differs |= ctx.differs;
    let mut out = out?;
    if !ctx.pending.is_empty() {
        out.push('\n');
        out.push_str(&ctx.pending.concat());
        ctx.pending.clear();
    }
    let shown = std::mem::take(&mut ctx.shown);
    for (k, extra) in shown.iter().enumerate() {
        if shown[..k].contains(extra) {
            continue;
        }
        ctx.scan(out.chars().count())?;
        // x=$(python3 ...) and the like stay as written: what runs in there comes last
        if !out.contains(extra) {
            out.push('\n');
            out.push_str(extra);
        }
    }
    let out = strip(&out).to_string();
    if ctx.perl_unwrapped && !ctx.perl_env && crate::perl::env_named(&out) {
        return plain(command, state, reading, differs, true, show, if show == Show::No { Vec::new() } else { ctx.programs });
    }
    if out.len() > 2 * MAX_INPUT && out.chars().count() > 2 * MAX_INPUT {
        state.gave_up = true;
        return Ok(String::new());
    }
    let same = out.is_empty() || norm(&out) == norm(drop_trailing_backslash(command));
    if ctx.code && show == Show::No {
        // Read once more, now with the commands that a python, perl, ruby, node or php program starts. Such a program was judged
        // as written, so a long one is left out of the plain spelling, to save time, unless something else was re-spelled.
        let long = ctx.programs.iter().map(|p| p.text.chars().count()).sum::<usize>() > MAX_SHOWN;
        let show = if same && long { Show::Instead } else { Show::Beside };
        return plain(command, state, reading, differs, perl_env, show, ctx.programs);
    }
    if same {
        state.unsure = ctx.unread;
        return Ok(String::new());
    }
    Ok(keep_override_prefix(command, out))
}

/// The CLAUDE_GUARD_OVERRIDE=<one word><blank> text at the start of the command, byte for byte.
fn override_prefix(command: &str) -> Option<String> {
    let c = chars(command);
    let n = c.len();
    let mut i = 0;
    while i < n && isspace(c[i]) {
        i += 1;
    }
    let key = "CLAUDE_GUARD_OVERRIDE=";
    if !starts(&c, i, key) {
        return None;
    }
    let j = i + key.len();
    if j >= n {
        return None;
    }
    let end = if c[j] == '\'' {
        find(&c, '\'', j + 1)? + 1
    } else if c[j] == '"' {
        let mut k = j + 1;
        while k < n && c[k] != '"' {
            k += if c[k] == '\\' { 2 } else { 1 };
        }
        if k >= n {
            return None;
        }
        k + 1
    } else {
        let mut k = j;
        while k < n && !isspace(c[k]) {
            if ";&|<>()`$\\\"'".contains(c[k]) {
                return None;
            }
            k += 1;
        }
        if k == j {
            return None;
        }
        k
    };
    if end >= n || !isspace(c[end]) {
        return None;
    }
    Some(st(&c[i..end + 1]))
}

fn keep_override_prefix(command: &str, out: String) -> String {
    let Some(prefix) = override_prefix(command) else { return out };
    if out.is_empty() {
        return out;
    }
    let mut core = prefix.clone();
    core.pop();
    let mut rest = out.trim_start_matches(isspace);
    while let Some(after) = rest.strip_prefix(&core) {
        if !after.starts_with(isspace) {
            break;
        }
        let mut it = after.chars();
        it.next();
        rest = it.as_str().trim_start_matches([' ', '\t']);
    }
    if rest.is_empty() {
        return String::new();
    }
    prefix + rest
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Status {
    Plain,
    Nothing,
    Unsure,
    GaveUp,
}

fn status_of(command: &str, reading: bool, differs: &mut bool) -> (String, Status) {
    let mut state = State { gave_up: false, unsure: false };
    match plain(command, &mut state, reading, differs, false, Show::No, Vec::new()) {
        Err(_) => (String::new(), Status::GaveUp),
        Ok(text) => {
            if state.gave_up {
                (text, Status::GaveUp)
            } else if !text.is_empty() {
                (text, Status::Plain)
            } else {
                (String::new(), if state.unsure { Status::Unsure } else { Status::Nothing })
            }
        }
    }
}

/// (plain form, status). Both ways of reading a comment before a line break are judged when they differ.
pub fn plain_status(command: &str) -> (String, Status) {
    let mut differs = false;
    let (text, status) = status_of(command, false, &mut differs);
    if !differs || status == Status::GaveUp {
        return (text, status);
    }
    let (other, status2) = status_of(command, true, &mut differs);
    if status2 == Status::GaveUp {
        return (if other.is_empty() { text } else { other }, status2);
    }
    if !text.is_empty() && !other.is_empty() && other != text {
        return (format!("{text}\n{other}"), Status::Plain);
    }
    if !text.is_empty() || !other.is_empty() {
        return (if text.is_empty() { other } else { text }, Status::Plain);
    }
    let unsure = status == Status::Unsure || status2 == Status::Unsure;
    (String::new(), if unsure { Status::Unsure } else { Status::Nothing })
}
