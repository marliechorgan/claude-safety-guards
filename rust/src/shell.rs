//! What the simpler Bash guards share: the work budget, "could not read this part", the split into simple commands
//! and the unwrapping of env, sudo, timeout and the rest. Each guard keeps its own table of wrappers.

use crate::gitguard::{Fail, TOO_MUCH};
use crate::perl;
use crate::pyutil::{self, basename, chars};
use std::collections::HashMap;

/// Characters read by one guard over one command. The Python is held to 5 s of processor time.
pub const WORK: i64 = 60_000_000;

pub struct Work(i64);

impl Default for Work {
    fn default() -> Work {
        Work(WORK)
    }
}

impl Work {
    pub fn take(&mut self, n: usize) -> Result<(), Fail> {
        self.0 -= n as i64 + 1;
        if self.0 < 0 {
            return Err(TOO_MUCH);
        }
        Ok(())
    }
}

/// What a guard does about a part of a command that could not be split into words.
#[derive(Clone, Copy, Debug)]
pub enum OnUnread {
    /// 0.7.0: the part is left out and the rest is judged.
    JudgeTheRest,
    /// The call is refused.
    Refuse,
}

/// The simple commands of a text, and how much of it could not be read. The commands cannot be reached without
/// saying what the unread part means, so a guard cannot forget it.
#[must_use = "a part that could not be read has to be decided on"]
pub struct Read<T> {
    read: Vec<T>,
    unread: usize,
}

impl<T> Read<T> {
    pub fn all(read: Vec<T>) -> Read<T> {
        Read { read, unread: 0 }
    }

    pub fn partly(read: Vec<T>, unread: usize) -> Read<T> {
        Read { read, unread }
    }

    pub fn decide(self, on: OnUnread) -> Result<Vec<T>, Fail> {
        match on {
            OnUnread::Refuse if self.unread > 0 => Err(Fail::TooComplex("a part of it could not be read")),
            OnUnread::Refuse | OnUnread::JudgeTheRest => Ok(self.read),
        }
    }
}

/// Lex the whole text; where it cannot be split (an unclosed quote), line by line, as the shell runs complete lines
/// before it reaches a broken one.
pub fn whole_or_lines<T>(
    work: &mut Work,
    text: &str,
    lex: impl Fn(&str, &mut Vec<T>) -> Result<(), Fail>,
) -> Result<Read<T>, Fail> {
    work.take(text.len() * 4)?;
    let mut out = Vec::new();
    match lex(&text.replace('\n', " ; "), &mut out) {
        Ok(()) => Ok(Read::all(out)),
        Err(Fail::Unsure) => {
            let (mut out, mut unread) = (Vec::new(), 0);
            for line in text.split('\n') {
                work.take(line.len() * 4)?;
                let mut one = Vec::new();
                match lex(line, &mut one) {
                    Ok(()) => out.append(&mut one),
                    Err(Fail::Unsure) => unread += 1,
                    Err(e) => return Err(e),
                }
            }
            Ok(Read::partly(out, unread))
        }
        Err(e) => Err(e),
    }
}

/// The words of each simple command (redirections and their targets left out).
pub fn lex_words(text: &str, out: &mut Vec<Vec<String>>) -> Result<(), Fail> {
    let c = chars(text);
    let mut lex = pyutil::Shlex::new(&c, true);
    let mut seg = Vec::new();
    let mut skip = false;
    while let Some(tok) = lex.token()? {
        if skip {
            skip = false;
            continue;
        }
        if !tok.is_empty() && tok.chars().all(|c| "();<>|&".contains(c)) {
            if tok.chars().any(|c| "();|".contains(c)) || tok == "&" || tok == "&&" {
                if !seg.is_empty() {
                    out.push(std::mem::take(&mut seg));
                }
                seg.clear();
            } else {
                skip = true;
            }
            continue;
        }
        seg.push(tok);
    }
    if !seg.is_empty() {
        out.push(seg);
    }
    Ok(())
}

pub const SHELLS: [&str; 5] = ["bash", "sh", "zsh", "dash", "ksh"];
const KEYWORDS: [&str; 12] = ["if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "coproc"];

pub fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

/// ASSIGN.match: NAME= at the start.
pub fn assignment(w: &str) -> Option<(&str, &str)> {
    let (k, v) = w.split_once('=')?;
    is_name(k).then_some((k, v))
}

/// -[A-Za-z0-9]+
pub fn cluster(a: &str) -> bool {
    a.len() > 1 && a.starts_with('-') && a.bytes().skip(1).all(|c| c.is_ascii_alphanumeric())
}

pub fn takes_next(opt: &str, takes: &[&str]) -> bool {
    if takes.contains(&opt) {
        return true;
    }
    if cluster(opt) {
        let body = &opt[1..];
        for (k, c) in body.chars().enumerate() {
            if takes.iter().any(|t| t.len() == 2 && t.starts_with('-') && t[1..].starts_with(c)) {
                return k + 1 == body.len();
            }
        }
    }
    false
}

/// -[A-Za-z]*S.*
fn env_split_flag(w: &str) -> bool {
    let Some(rest) = w.strip_prefix('-') else { return false };
    let run = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_alphabetic()).len();
    rest[..run].rfind('S').is_some_and(|k| !rest[k + 1..].contains('\n'))
}

pub type Table = fn(&str) -> Option<&'static [&'static str]>;

/// The wrapper table of listen-bind-guard, icloud-walk-guard and their likes.
pub fn wrappers(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "sudo" => &[
            "-a", "-c", "-u", "-g", "-h", "-p", "-C", "-D", "-R", "-r", "-t", "-U", "-T", "--user", "--group", "--host",
            "--prompt", "--chdir", "--chroot", "--role", "--type", "--other-user", "--close-from", "--login-class",
            "--auth-type", "--command-timeout",
        ],
        "doas" => &["-a", "-u", "-C"],
        "env" => &["-u", "-C", "-P", "--unset", "--chdir"],
        "exec" => &["-a"],
        "nice" => &["-n"],
        "caffeinate" => &["-t", "-w"],
        "stdbuf" => &["-i", "-o", "-e"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after"],
        "xargs" => &["-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"],
        "npx" => &["-p", "--package"],
        "command" | "nohup" | "builtin" | "bunx" | "pnpx" => &[],
        _ => return None,
    })
}

/// Env assignments, keywords and wrapper commands taken off. (assignments in order, words)
pub fn unwrap(
    work: &mut Work,
    words: &[String],
    table: Table,
    perl_env: bool,
) -> Result<(Vec<(String, String)>, Vec<String>), Fail> {
    let mut words: Vec<String> = words.to_vec();
    let mut env: Vec<(String, String)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut i = 0;
    work.take(words.len())?;
    while i < words.len() {
        work.take(1)?;
        let w = words[i].clone();
        if let Some((k, v)) = assignment(&w) {
            match at.get(k) {
                Some(&n) => env[n].1 = v.to_string(),
                None => {
                    at.insert(k.to_string(), env.len());
                    env.push((k.to_string(), v.to_string()));
                }
            }
            i += 1;
        } else if KEYWORDS.contains(&w.as_str()) {
            i += 1;
        } else if let Some(takes) = table(basename(&w)) {
            let name = basename(&w).to_string();
            i += 1;
            while i < words.len() && words[i].starts_with('-') && words[i] != "--" {
                let w = words[i].clone();
                if name == "env" && w.starts_with("--split-string=") {
                    let split = pyutil::split(w.split_once('=').map_or("", |x| x.1))?;
                    work.take(w.len() + words.len())?;
                    words.splice(i..i + 1, split);
                    break;
                }
                if name == "env" && (w == "--split-string" || env_split_flag(&w)) {
                    let tail = if w.starts_with("--") { "" } else { &w[w.find('S').map_or(w.len(), |k| k + 1)..] };
                    let src = if tail.is_empty() { words.get(i + 1).cloned().unwrap_or_default() } else { tail.to_string() };
                    let split = pyutil::split(&src)?;
                    work.take(src.len() + words.len())?;
                    let upto = (i + if tail.is_empty() { 2 } else { 1 }).min(words.len());
                    words.splice(i..upto, split);
                    break;
                }
                i += if takes_next(&w, takes) { 2 } else { 1 };
            }
            if i < words.len() && words[i] == "--" {
                i += 1;
            }
            if name == "timeout" && i < words.len() {
                i += 1;
            }
        } else {
            let Some((k, lone)) = perl::skip(&words[i..], perl_env) else { break };
            let rest: Vec<String> =
                if lone { vec!["sh".into(), "-c".into(), words[i + k..].join(" ")] } else { words[i + k..].to_vec() };
            work.take(words.len())?;
            words.truncate(i);
            words.extend(rest);
        }
    }
    let rest = words.split_off(i.min(words.len()));
    Ok((env, rest))
}
