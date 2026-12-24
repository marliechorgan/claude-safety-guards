//! guards/git-guard.sh: the Python inside it.

use crate::perl;
use crate::pyutil::{self, basename, chars, isword, quote, st, strip};
use crate::re::{self, re};
use crate::shell::{OnUnread, Read};
use std::collections::HashMap;
use std::rc::Rc;

/// Why judging stopped without an answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Fail {
    /// Where the Python raises: unsure what the command does, so it is allowed.
    Unsure,
    /// A limit: the command is refused.
    TooComplex(&'static str),
}

type R<T> = Result<T, Fail>;

impl From<re::Give> for Fail {
    fn from(_: re::Give) -> Fail {
        Fail::TooComplex("it takes more work to read than the check allows")
    }
}
impl From<pyutil::ValueError> for Fail {
    fn from(_: pyutil::ValueError) -> Fail {
        Fail::Unsure
    }
}

/// What the disk says. The only thing outside the call and the settings that judging reads.
pub trait Facts {
    /// Whether refs/heads/NAME exists in the repository at cwd; None when it cannot be told.
    fn branch_exists(&self, cwd: &str, name: &str) -> Result<Option<bool>, ()>;
    /// os.path.realpath: links followed as far as the path exists.
    fn realpath(&self, path: &str) -> String;
}

const NESTED_TOO_DEEP: Fail = Fail::TooComplex("it is nested too deeply to judge");
pub(crate) const TOO_MUCH: Fail = Fail::TooComplex("it takes more work to read than the check allows");
/// Characters read, over one command. The Python is held to 5 s of processor time.
const WORK: i64 = 60_000_000;
const MAX_LIFT_DEPTH: usize = 300;

const SHELLS: [&str; 5] = ["bash", "sh", "zsh", "dash", "ksh"];
const KEYWORDS: [&str; 11] = ["if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"];
const CHANGED: &str = "$__changed";
const PATCH: &str = "$__patch";
const UNPATCH: &str = "$__unpatch";
const INTERPRETERS: [&str; 5] = ["python", "perl", "ruby", "node", "php"];
const GIT_OPTS_WITH_ARG: [&str; 7] = ["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"];
const WHOLE_TREE: [&str; 11] = [".", "*", "**", ":", ":/", ":/*", ":/.", ":(top)", ":(top).", ":(top)*", ":(glob)*"];

const EXEC_CALLS: [&str; 39] = [
    "os.system(", "os.popen(", "subprocess.call(", "subprocess.run(", "subprocess.popen(", "subprocess.check_call(",
    "subprocess.check_output(", "commands.getoutput(", "commands.getstatusoutput(", ".exec(", ".execsync(", ".spawn(",
    ".spawnsync(", ".execfile(", ".execfilesync(", "system(", "shell_exec(", "passthru(", "proc_open(", "popen(",
    "exec(", "execsync(", "execfile(", "execfilesync(", "spawn(", "spawnsync(", "capture2(", "capture2e(",
    "capture3(", "popen2(", "popen2e(", "popen3(", "os.execv(", "os.execvp(", "os.execl(", "os.execlp(", "os.execv(",
    "os.execvp(", "os.execl(",
];

/// The options of a wrapper that consume the next word; None when the word is no wrapper.
fn wrapper_opts(name: &str) -> Option<&'static [&'static str]> {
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
        "xargs" => &[
            "-I", "-J", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-R", "-S", "--max-args", "--max-procs",
            "--delimiter", "--arg-file", "--max-lines", "--max-chars", "--process-slot-var",
        ],
        "npx" => &["-p", "--package"],
        "command" | "nohup" | "builtin" | "bunx" | "pnpx" => &[],
        _ => return None,
    })
}

fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

/// ASSIGN.match: NAME= at the start.
fn assignment(w: &str) -> Option<(&str, &str)> {
    let (k, v) = w.split_once('=')?;
    if is_name(k) {
        Some((k, v))
    } else {
        None
    }
}

/// -[A-Za-z0-9]+
fn cluster(a: &str) -> bool {
    a.len() > 1 && a.starts_with('-') && a.bytes().skip(1).all(|c| c.is_ascii_alphanumeric())
}

fn short_has(arg: &str, letter: char) -> bool {
    cluster(arg) && arg[1..].contains(letter)
}

fn long_is(arg: &str, full: &str, shortest: &str) -> bool {
    let name = arg.split('=').next().unwrap_or("");
    name.len() >= shortest.len() && full.starts_with(name)
}

fn whole_tree(p: &str) -> bool {
    WHOLE_TREE.contains(&p) || p == ":(glob)**"
}

fn is_whole(path: &str, cwd: &str) -> bool {
    let mut p = strip(path);
    if p.ends_with(CHANGED) {
        return true;
    }
    while p.starts_with("./") && p.len() > 2 {
        p = &p[2..];
    }
    let mut p = p.trim_end_matches('/');
    if p.is_empty() {
        p = "/";
    }
    if whole_tree(p) || p == "./" {
        return true;
    }
    !cwd.is_empty() && p.starts_with('/') && pyutil::normpath(p) == pyutil::normpath(cwd)
}

fn split_dashdash(args: &[String]) -> (&[String], &[String]) {
    match args.iter().position(|a| a == "--") {
        Some(i) => (&args[..i], &args[i + 1..]),
        None => (args, &[]),
    }
}

/// fnmatch.fnmatchcase("git", pattern)
fn matches_git(pattern: &str) -> bool {
    fn go(p: &[char], s: &[char], budget: &mut u32) -> bool {
        if *budget == 0 {
            return true; // too many stars to try: taken to be git, which is the refusing side
        }
        *budget -= 1;
        let Some(&c) = p.first() else { return s.is_empty() };
        match c {
            '*' => (0..=s.len()).any(|k| go(&p[1..], &s[k..], budget)),
            '?' => !s.is_empty() && go(&p[1..], &s[1..], budget),
            '[' => {
                let mut j = 1;
                if p.get(j) == Some(&'!') {
                    j += 1;
                }
                if p.get(j) == Some(&']') {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    return s.first() == Some(&'[') && go(&p[1..], &s[1..], budget);
                }
                let Some(&x) = s.first() else { return false };
                let neg = p[1] == '!';
                let set = &p[if neg { 2 } else { 1 }..j];
                let mut hit = false;
                let mut k = 0;
                while k < set.len() {
                    if k + 2 < set.len() && set[k + 1] == '-' {
                        hit |= set[k] <= x && x <= set[k + 2];
                        k += 3;
                    } else {
                        hit |= set[k] == x;
                        k += 1;
                    }
                }
                hit != neg && go(&p[j + 1..], &s[1..], budget)
            }
            _ => s.first() == Some(&c) && go(&p[1..], &s[1..], budget),
        }
    }
    let mut p = chars(pattern);
    p.dedup_by(|a, b| *a == '*' && *b == '*');
    go(&p, &['g', 'i', 't'], &mut 10_000)
}

fn is_git(word: &str) -> bool {
    let name = basename(word).to_lowercase();
    name == "git" || (name.contains(['*', '?', '[']) && matches_git(&name))
}

fn takes_next(opt: &str, takes: &[&str]) -> bool {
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
    match rest[..run].rfind('S') {
        Some(k) => !rest[k + 1..].contains('\n'),
        None => false,
    }
}

type Assigns = HashMap<String, String>;

struct Segment {
    words: Vec<String>,
    sep: String,
    here: Vec<String>,
    to: Vec<String>,
}

re!(pub HEREDOC, r##"(?<!<)<<-?[\s\x1c-\x1f]*(['"]?)([\w.-]+)\1"##);
re!(HEREDOC_STRIP, r##"(?<!<)<<-?[\s\x1c-\x1f]*(['"]?)[\w.-]+\1"##);
re!(DASH_ARG, r"[\s\x1c-\x1f]-([\s\x1c-\x1f]|(?=\n?\z))");
re!(pub LINE_WORDS, r"[\s\x1c-\x1f|;&()]+");
re!(C_ESCAPE, r"(?s)\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)");
re!(PRINTF_PARTS, r"%[-+ #0-9.*]*[a-zA-Z%]");
re!(PRINTF_CONV, r"^(?:%[-0-9.]*[sbdiu])\z");
re!(pub SHELL_C, r"^(?:-[a-z]*c[a-z]*)\z");
re!(SHELL_N, r"^(?:-[A-Za-z]*n[A-Za-z]*)\z");
re!(SHELL_O, r"^(?:[-+][A-Za-z]*[oO])\z");
re!(AWK_PRINT, r"^(?:[\s\x1c-\x1f]*\{[\s\x1c-\x1f]*print\b[^{}]*\}[\s\x1c-\x1f]*)\z");
re!(BRACED_VAR, r"\$\{(\w+)\}");
re!(LITERAL_RE, r##"(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"##);
re!(UNQUOTE, r##"\\([\\'"])"##);
re!(FROM_IMPORT, r"\bfrom[\s\x1c-\x1f]+([\w.]+)[\s\x1c-\x1f]+import[\s\x1c-\x1f]+\(?([^\n);]*)");
re!(IMPORT_AS, r"\bimport[\s\x1c-\x1f]+([\w.]+)[\s\x1c-\x1f]+as[\s\x1c-\x1f]+(\w+)");
re!(REQUIRE_SOME, r##"\{([^{}]*)\}[\s\x1c-\x1f]*=[\s\x1c-\x1f]*require\([\s\x1c-\x1f]*['"]([\w:/.-]+)['"][\s\x1c-\x1f]*\)"##);
re!(IMPORT_SOME, r##"\bimport[\s\x1c-\x1f]*\{([^{}]*)\}[\s\x1c-\x1f]*from[\s\x1c-\x1f]*['"]([\w:/.-]+)['"]"##);
re!(REQUIRE_ALL, r##"\b(\w+)[\s\x1c-\x1f]*=[\s\x1c-\x1f]*require\([\s\x1c-\x1f]*['"]([\w:/.-]+)['"][\s\x1c-\x1f]*\)"##);
re!(IMPORT_ALL, r##"\bimport[\s\x1c-\x1f]+(?:\*[\s\x1c-\x1f]+as[\s\x1c-\x1f]+)?(\w+)[\s\x1c-\x1f]+from[\s\x1c-\x1f]*['"]([\w:/.-]+)['"]"##);
re!(DUNDER_IMPORT, r##"__import__\([\s\x1c-\x1f]*(['"])([\w.]+)\1[\s\x1c-\x1f]*\)"##);
re!(BARE_VAR, r"^(?:[$@]?\w+)\z");
re!(BARE_CALL, r"\b(?:system|exec|spawn|shell_exec|passthru|popen)[ \t]+(?=[^\s\x1c-\x1f])");
re!(BARE_HELD, r"^(?:[$@]?\w+[\s\x1c-\x1f]*)\z");
re!(QX, r"(?:\bqx|%x)[\s\x1c-\x1f]*([({\[<|!/])");
re!(QUOTE_LIKE, r"(?<![\w$@.])(qq|qw|q|%[qQwW])[\s\x1c-\x1f]*([({\[<|!/])");
re!(BACKTICKS, r"`([^`]+)`");
re!(KNOWN_VAR, r"\$(?:\{([A-Za-z_]\w*)(?:\[[@*]\])?\}|([A-Za-z_]\w*))");
re!(LONE_VAR, r"^(?:\$\{?\w+\}?)\z");
re!(CONFIG_PARAM, r"'([^'=]+)'='([^']*)'|'([^'=]+)=([^']*)'");
re!(OVERRIDE, r##"^(?:[\s\x1c-\x1f]*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|"([^"]*)"|([^\s\x1c-\x1f;&|]+))[\s\x1c-\x1f]+[^\s\x1c-\x1f])"##);

fn group<'t>(c: &fancy_regex::Captures<'t, str>, i: usize) -> &'t str {
    c.get(i).map_or("", |m| m.as_str())
}

/// Python's unicode_escape codec over text first encoded as latin-1 with backslashreplace. None where it raises.
pub(crate) fn unicode_escape(body: &str) -> Option<String> {
    let s = chars(body);
    let n = s.len();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < n {
        let c = s[i];
        if c != '\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let Some(&e) = s.get(i + 1) else { return None };
        // a character above latin-1 became \uXXXX or \UXXXXXXXX before decoding, so a backslash before it
        // pairs with that backslash, and the rest stays as text
        if e as u32 > 0xff {
            out.push('\\');
            let v = e as u32;
            if v > 0xffff {
                out.push_str(&format!("U{v:08x}"));
            } else {
                out.push_str(&format!("u{v:04x}"));
            }
            i += 2;
            continue;
        }
        i += 2;
        let simple = match e {
            '\n' => {
                continue;
            }
            '\\' => Some('\\'),
            '\'' => Some('\''),
            '"' => Some('"'),
            'a' => Some('\x07'),
            'b' => Some('\x08'),
            'f' => Some('\x0c'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'v' => Some('\x0b'),
            _ => None,
        };
        if let Some(x) = simple {
            out.push(x);
            continue;
        }
        let hex = |from: usize, len: usize| -> Option<u32> {
            if from + len > n {
                return None;
            }
            let mut v = 0u32;
            for &d in &s[from..from + len] {
                v = v.checked_mul(16)? + d.to_digit(16)?;
            }
            Some(v)
        };
        match e {
            '0'..='7' => {
                let mut v = e.to_digit(8)?;
                let mut k = 0;
                while k < 2 && s.get(i).is_some_and(|d| ('0'..='7').contains(d)) {
                    v = v * 8 + s[i].to_digit(8)?;
                    i += 1;
                    k += 1;
                }
                out.push(char::from_u32(v)?);
            }
            'x' | 'u' | 'U' => {
                let len = match e {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let v = hex(i, len)?;
                if v > 0x10ffff {
                    return None;
                }
                i += len;
                out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
            }
            'N' => return None,
            _ => {
                out.push('\\');
                out.push(e);
            }
        }
    }
    Some(out)
}

fn c_unescape(text: &str) -> R<String> {
    if !text.contains('\\') {
        return Ok(text.to_string());
    }
    Ok(re::sub(&C_ESCAPE, text, |c| {
        let e = group(c, 1);
        let first = e.chars().next().unwrap_or('\\');
        let ch = if (first == 'x' || first == 'u') && e.len() > 1 {
            char::from_u32(u32::from_str_radix(&e[1..], 16).unwrap_or(0xfffd)).unwrap_or('\u{fffd}')
        } else if ('0'..='7').contains(&first) {
            char::from_u32(u32::from_str_radix(e, 8).unwrap_or(0) & 0xff).unwrap_or('\0')
        } else {
            match first {
                'a' => '\x07',
                'b' => '\x08',
                'e' => '\x1b',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\x0b',
                '\\' => '\\',
                '\'' => '\'',
                '"' => '"',
                '?' => '?',
                _ => return group(c, 0).to_string(),
            }
        };
        if ch == '\0' { "\n".to_string() } else { ch.to_string() }
    })?)
}

fn git_sub(words: &[String]) -> (String, &[String]) {
    let mut i = 1;
    if words.is_empty() || !is_git(&words[0]) {
        return (String::new(), &[]);
    }
    while i < words.len() && words[i].starts_with('-') {
        i += if GIT_OPTS_WITH_ARG.contains(&words[i].as_str()) { 2 } else { 1 };
    }
    if i < words.len() {
        (words[i].to_lowercase(), &words[i + 1..])
    } else {
        (String::new(), &[])
    }
}

/// The stand-in for what a git command prints, or None when it is not everything uncommitted.
fn git_output(words: &[String]) -> Option<&'static str> {
    let (sub, args) = git_sub(words);
    let (before, after) = split_dashdash(args);
    let opts: Vec<&str> = before.iter().map(String::as_str).filter(|a| a.starts_with('-')).collect();
    let digits = |a: &str| !a.is_empty() && a.chars().all(|c| c.is_numeric());
    let named = before.iter().filter(|a| !a.starts_with('-') && *a != "HEAD" && *a != "@" && !digits(a));
    let kinds: Vec<&str> = opts.iter().filter(|a| a.starts_with("--diff-filter=")).map(|a| a.split_once('=').map_or("", |x| x.1)).collect();
    if !named.into_iter().all(|a| is_whole(a, ""))
        || (!after.is_empty() && !after.iter().any(|a| is_whole(a, "")))
        || opts.iter().any(|a| a.starts_with("-S") || a.starts_with("-G") || a.starts_with("--output"))
        || kinds.iter().any(|k| k.chars().any(|c| c.is_ascii_uppercase()) && !k.contains('M'))
    {
        return None;
    }
    let has = |x: &str| opts.contains(&x);
    match sub.as_str() {
        "rev-parse" => has("--show-toplevel").then_some(CHANGED),
        "ls-tree" => (has("--name-only") && opts.iter().any(|a| *a == "-r" || short_has(a, 'r'))).then_some(CHANGED),
        "diff" | "diff-files" | "diff-index" => {
            if has("--name-only") || has("--name-status") || has("--numstat") {
                Some(CHANGED)
            } else if has("--cached") || has("--staged") {
                None
            } else if has("-R") {
                Some(UNPATCH)
            } else {
                Some(PATCH)
            }
        }
        "ls-files" => {
            let other = opts.iter().any(|a| {
                ["--deleted", "--others", "--unmerged", "--killed", "--ignored"].contains(a) || "douki".chars().any(|c| short_has(a, c))
            });
            (!other || opts.iter().any(|a| *a == "--modified" || short_has(a, 'm'))).then_some(CHANGED)
        }
        "status" => Some(CHANGED),
        _ => None,
    }
}

fn keeps_every_name(name: &str, args: &[String]) -> R<bool> {
    if name == "sed" {
        return Ok(args.len() == 1 && args[0].starts_with('s'));
    }
    if name == "awk" || name == "gawk" {
        return Ok(args.len() == 1 && re::has(&AWK_PRINT, &args[0])?);
    }
    Ok(["sort", "uniq", "tr", "cut", "tac", "paste"].contains(&name))
}

fn restored_over_itself(words: &[String], to: &[String]) -> R<Option<String>> {
    let (sub, args) = git_sub(words);
    let plain = |x: &str| -> R<String> {
        let x = re::sub(&BRACED_VAR, x, |c| format!("${}", group(c, 1)))?;
        Ok(x.strip_prefix("./").map_or(x.clone(), String::from))
    };
    if sub == "show" || sub == "cat-file" {
        if let Some(last) = to.last() {
            let want = plain(last)?;
            for a in args {
                if let Some((_, rest)) = a.split_once(':') {
                    if plain(rest)? == want {
                        return Ok(Some(last.clone()));
                    }
                }
            }
        }
    }
    Ok(None)
}

fn lex_segments(text: &str, out: &mut Vec<Segment>) -> R<()> {
    let c = chars(text);
    let mut lex = pyutil::Shlex::new(&c, true);
    let (mut seg, mut here, mut to) = (Vec::new(), Vec::new(), Vec::new());
    let mut skip = false;
    let mut sep = String::new();
    let mut op = String::new();
    while let Some(tok) = lex.token()? {
        if skip {
            skip = false;
            if tok != "<(" {
                if op == ">" || op == ">|" {
                    to.push(tok);
                } else if op == "<<<" || tok == CHANGED || tok == PATCH || tok == UNPATCH {
                    here.push(tok);
                }
                continue;
            }
        }
        if !tok.is_empty() && tok.chars().all(|c| "();<>|&".contains(c)) {
            if tok.chars().any(|c| "();|".contains(c)) || tok == "&" || tok == "&&" {
                if !seg.is_empty() {
                    out.push(Segment {
                        words: std::mem::take(&mut seg),
                        sep: sep.clone(),
                        here: std::mem::take(&mut here),
                        to: std::mem::take(&mut to),
                    });
                }
                seg.clear();
                here.clear();
                to.clear();
                sep = tok;
            } else {
                skip = true;
                op = tok;
            }
            continue;
        }
        seg.push(tok);
    }
    if !seg.is_empty() {
        out.push(Segment { words: seg, sep, here, to });
    }
    Ok(())
}

fn reads_program_from_stdin(words: &[String]) -> R<bool> {
    let digits = |a: &str| !a.is_empty() && a.chars().all(|c| c.is_numeric());
    let args: Vec<&str> = words[1..].iter().map(String::as_str).filter(|a| !digits(a)).collect();
    for a in &args {
        if *a == "-c" || re::has(&SHELL_C, a)? {
            return Ok(false);
        }
    }
    for a in &args {
        if re::has(&SHELL_N, a)? {
            return Ok(false);
        }
    }
    if args.contains(&"-s") {
        return Ok(true);
    }
    let mut skip = false;
    let mut positional = Vec::new();
    for a in args {
        if skip {
            skip = false;
        } else if re::has(&SHELL_O, a)? || a == "--rcfile" || a == "--init-file" {
            skip = true;
        } else if a == "-" || !a.starts_with(['-', '+']) {
            positional.push(a);
        }
    }
    Ok(positional.iter().all(|x| ["-", "/dev/stdin", "/dev/fd/0"].contains(x)))
}

fn paren_arg(text: &[char], open_at: usize) -> Option<(usize, usize)> {
    let mut depth = 0i64;
    let mut q = None;
    let mut i = open_at;
    while i < text.len() {
        let c = text[i];
        if let Some(x) = q {
            if c == '\\' {
                i += 1;
            } else if c == x {
                q = None;
            }
        } else if c == '\'' || c == '"' {
            q = Some(c);
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Some((open_at + 1, i));
            }
        }
        i += 1;
    }
    None
}

fn first_argument(arg: &str) -> &str {
    let mut depth = 0i64;
    let mut q = None;
    let mut it = arg.char_indices();
    while let Some((i, c)) = it.next() {
        if let Some(x) = q {
            if c == '\\' {
                it.next();
            } else if c == x {
                q = None;
            }
        } else if "'\"`".contains(c) {
            q = Some(c);
        } else if "([{".contains(c) {
            depth += 1;
        } else if ")]}".contains(c) {
            depth -= 1;
        } else if c == ',' && depth == 0 {
            return &arg[..i];
        }
    }
    arg
}

fn string_literals(text: &str) -> R<Vec<String>> {
    let mut out = Vec::new();
    for m in re::all(&LITERAL_RE, text)? {
        let m = m.as_str();
        out.push(re::sub(&UNQUOTE, &m[1..m.len() - 1], |c| group(c, 1).to_string())?);
    }
    Ok(out)
}

fn interpreter_scripts(name: &str, args: &[String]) -> Vec<String> {
    let flags = if name.starts_with("python") {
        "c"
    } else if name.starts_with("perl") {
        "eE"
    } else if name.starts_with("ruby") {
        "e"
    } else if name.starts_with("node") {
        "ep"
    } else {
        "r"
    };
    let glued = if name.starts_with("perl") {
        "MmIiFxdD"
    } else if name.starts_with("ruby") {
        "rIC"
    } else if name.starts_with("python") {
        "mWX"
    } else if name.starts_with("node") {
        "r"
    } else {
        ""
    };
    let mut scripts = Vec::new();
    let mut i = 0;
    let next = |i: usize| args.get(i).cloned().unwrap_or_default();
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if let Some(long) = a.strip_prefix("--") {
            let (key, eq, val) = match long.split_once('=') {
                Some((k, v)) => (k, true, v),
                None => (long, false, ""),
            };
            if ((key == "eval" || key == "print") && name.starts_with("node")) || (key == "eval" && name.starts_with("ruby")) {
                scripts.push(if eq { val.to_string() } else { next(i) });
                i += usize::from(!eq);
            }
            continue;
        }
        if !(a.starts_with('-') && a.chars().count() > 1) {
            break;
        }
        let body: Vec<char> = a.chars().skip(1).collect();
        for (k, &ch) in body.iter().enumerate() {
            let rest: String = body[k + 1..].iter().collect();
            if flags.contains(ch) {
                let empty = rest.is_empty();
                scripts.push(if empty { next(i) } else { rest });
                i += usize::from(empty);
                break;
            }
            if glued.contains(ch) {
                if rest.is_empty() && "WXrIC".contains(ch) && i < args.len() {
                    i += 1;
                }
                break;
            }
            if !crate::pyutil::isalpha(ch) {
                break;
            }
        }
    }
    scripts
}

fn alias_exec(module: &str) -> &'static [&'static str] {
    match module {
        "os" => &["system", "popen"],
        "subprocess" => &["run", "call", "popen", "check_call", "check_output", "getoutput", "getstatusoutput"],
        "commands" => &["getoutput", "getstatusoutput"],
        "child_process" => &["exec", "execsync", "execfile", "execfilesync", "spawn", "spawnsync"],
        _ => &[],
    }
}

fn alias_markers(text: &str) -> R<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let module = |m: &str| alias_exec(&m.to_lowercase().replace("node:", ""));
    let one = |out: &mut Vec<String>, m: &str, name: &str, alias: &str| {
        if module(m).contains(&name.to_lowercase().as_str()) {
            out.push(alias.to_lowercase() + "(");
        }
    };
    let whole = |out: &mut Vec<String>, m: &str, alias: &str| {
        out.extend(module(m).iter().map(|n| format!("{}.{n}(", alias.to_lowercase())));
    };
    for c in re::all_caps(&FROM_IMPORT, text)? {
        for part in group(&c, 2).split(',') {
            let w = pyutil::split_ws(part);
            if w.len() == 1 && w[0] == "*" {
                out.extend(alias_exec(&group(&c, 1).to_lowercase()).iter().map(|n| format!("{n}(")));
            } else if !w.is_empty() {
                let alias = if w.len() >= 3 && w[1] == "as" { &w[2] } else { &w[0] };
                one(&mut out, group(&c, 1), &w[0], alias);
            }
        }
        if out.len() > 2000 {
            return Err(TOO_MUCH);
        }
    }
    for c in re::all_caps(&IMPORT_AS, text)? {
        whole(&mut out, group(&c, 1), group(&c, 2));
        if out.len() > 2000 {
            return Err(TOO_MUCH);
        }
    }
    for c in re::all_caps(&REQUIRE_SOME, text)? {
        for part in group(&c, 1).split(',') {
            let w: Vec<&str> = part.split(':').map(strip).collect();
            if !w[0].is_empty() {
                one(&mut out, group(&c, 2), w[0], w[w.len() - 1]);
            }
        }
    }
    for c in re::all_caps(&IMPORT_SOME, text)? {
        for part in group(&c, 1).split(',') {
            let w = pyutil::split_ws(part);
            if !w.is_empty() {
                let alias = if w.len() >= 3 && w[1] == "as" { &w[2] } else { &w[0] };
                one(&mut out, group(&c, 2), &w[0], alias);
            }
        }
    }
    for c in re::all_caps(&REQUIRE_ALL, text)? {
        whole(&mut out, group(&c, 2), group(&c, 1));
    }
    for c in re::all_caps(&IMPORT_ALL, text)? {
        whole(&mut out, group(&c, 2), group(&c, 1));
    }
    if out.len() > 2000 {
        return Err(TOO_MUCH);
    }
    Ok(out)
}

fn closer(c: &str) -> &str {
    match c {
        "(" => ")",
        "{" => "}",
        "[" => "]",
        "<" => ">",
        other => other,
    }
}

fn quote_likes(text: &str) -> R<Vec<String>> {
    let mut found = Vec::new();
    let mut size = 0;
    for c in re::all_caps(&QUOTE_LIKE, text)? {
        let end_of = c.get(0).map_or(0, |m| m.end());
        if let Some(k) = text[end_of..].find(closer(group(&c, 2))) {
            if end_of + k > 0 {
                let body = &text[end_of..end_of + k];
                size += body.len();
                if size > 1 << 22 {
                    return Err(TOO_MUCH);
                }
                if group(&c, 1).to_lowercase().ends_with('w') {
                    found.extend(pyutil::split_ws(body));
                } else {
                    found.push(body.to_string());
                }
            }
        }
    }
    Ok(found)
}

fn picks(words: &[String]) -> bool {
    for (k, w) in words.iter().enumerate() {
        if ["=", "==", "!=", "=~"].contains(&w.as_str()) && k > 0 && k + 1 < words.len() {
            let (a, b) = (&words[k - 1], &words[k + 1]);
            if a.contains(CHANGED) != b.contains(CHANGED) {
                let other = if a.contains(CHANGED) { b } else { a };
                if !["", "\"\"", "''"].contains(&other.as_str()) {
                    return true;
                }
            }
        }
    }
    false
}

/// The class of a refusal and its two lines of text.
pub struct Hit {
    pub cls: &'static str,
    pub what: String,
    pub instead: String,
}

pub fn message(cls: &'static str) -> Hit {
    const SAVE: &str = "commit or stash the work first (`git stash push -u -m 'before cleanup'`)";
    let (what, instead): (&str, String) = match cls {
        "reset-hard" => (
            "`git reset --hard` throws away every uncommitted change in the working tree and index.",
            format!("{SAVE}, then reset; or use `git reset --keep`, which refuses to overwrite uncommitted changes."),
        ),
        "clean-force" => (
            "`git clean -f` deletes untracked files, and git has no copy to bring them back from.",
            format!("run `git clean -n` to list what would go, then {SAVE}, or remove the specific files by name."),
        ),
        "discard-worktree" => (
            "this overwrites the uncommitted changes in every file with the committed version.",
            format!("{SAVE}, or restore the specific files you mean by name (a list git makes of every changed file is not naming them)."),
        ),
        "stash-drop" => (
            "this deletes stashed work, which is often the only copy of it.",
            "leave the stash in place; inspect it with `git stash show -p`, or use it with `git stash apply`.".into(),
        ),
        "force-push" => (
            "a force push replaces the remote branch and can discard commits someone else pushed.",
            format!("use `git push --force-with-lease`, which refuses if the remote moved since you last fetched; {SAVE} if local work is involved."),
        ),
        "force-push-lease" => (
            "even with a lease, a force push replaces the remote branch's history, and this machine's safety config blocks it (allow_force_with_lease is false).",
            "push to a new branch name instead, or ask the user to run the push themselves.".into(),
        ),
        "branch-force-delete" => (
            "this deletes the branch even when its commits are merged nowhere else.",
            "use `git branch -d`, which refuses to delete unmerged work, or merge or push the branch first.".into(),
        ),
        "branch-reset" => (
            "this points an existing branch somewhere else, so commits only that branch held are cut loose.",
            "create a new branch with `git checkout -b NAME` or `git switch -c NAME`, which refuse if NAME exists; to move an existing branch, merge or push its commits first.".into(),
        ),
        "ref-delete" => (
            "`git update-ref -d` deletes a ref directly, skipping every safety check.",
            "use `git branch -d` or `git tag -d` after confirming the commits are reachable elsewhere.".into(),
        ),
        _ => (
            "this rewrites commits across the history; the old commits survive only in reflogs and backups.",
            "ask the user first. They can run it themselves on a fresh clone, after the work is committed and pushed.".into(),
        ),
    };
    Hit { cls, what: what.to_string(), instead }
}

fn branch_reset_target(sub: &str, args: &[String]) -> Option<Option<String>> {
    // None: not such a command; Some(None): the name is not a plain word
    let (before, _) = split_dashdash(args);
    let some = |v: String| Some((!v.is_empty()).then_some(v));
    let next = |k: usize| before.get(k + 1).cloned().unwrap_or_default();
    if sub == "checkout" || sub == "switch" {
        let (letter, long, takes) = if sub == "checkout" { ('B', None, "bBU") } else { ('C', Some("--force-create"), "cC") };
        for (k, a) in before.iter().enumerate() {
            if let Some(l) = long {
                if a == l || a.starts_with(&format!("{l}=")) {
                    let val = match a.split_once('=') {
                        Some((_, v)) => v.to_string(),
                        None => next(k),
                    };
                    return some(val);
                }
            }
            if a.starts_with('-') && !a.starts_with("--") {
                let c: Vec<char> = a.chars().collect();
                for at in 1..c.len() {
                    if c[at] == letter {
                        let glued: String = c[at + 1..].iter().collect();
                        return some(if glued.is_empty() { next(k) } else { glued });
                    }
                    if takes.contains(c[at]) || !crate::pyutil::isalpha(c[at]) {
                        break;
                    }
                }
            }
        }
        return None;
    }
    if sub == "branch" {
        let opts: Vec<&String> = before.iter().filter(|a| a.starts_with('-')).collect();
        let pos: Vec<&String> = before.iter().filter(|a| !a.starts_with('-')).collect();
        if opts.iter().any(|a| {
            ["--delete", "--list", "--show-current", "--edit-description"].contains(&a.as_str())
                || short_has(a, 'd')
                || short_has(a, 'D')
                || short_has(a, 'l')
        }) {
            return None;
        }
        let force = opts.iter().any(|a| *a == "--force" || short_has(a, 'f'));
        let moves = opts.iter().any(|a| {
            *a == "--move" || *a == "--copy" || short_has(a, 'm') || short_has(a, 'c') || short_has(a, 'M') || short_has(a, 'C')
        });
        if force && !moves {
            if let Some(p) = pos.first() {
                return Some(Some((*p).clone()));
            }
        }
    }
    None
}

/// One command's judging.
pub struct Guard<'a> {
    facts: &'a dyn Facts,
    lease_ok: bool,
    perl_env: bool,
    nested: usize,
    lifted: HashMap<String, Rc<String>>,
    lift_depth: usize,
    work: i64,
}

type Config = HashMap<String, String>;
type Sink<'s> = dyn FnMut(&mut Guard, Assigns, Vec<String>) -> R<Option<&'static str>> + 's;

impl<'a> Guard<'a> {
    pub fn new(facts: &'a dyn Facts, lease_ok: bool, perl_env: bool) -> Guard<'a> {
        Guard { facts, lease_ok, perl_env, nested: 0, lifted: HashMap::new(), lift_depth: 0, work: WORK }
    }

    fn take(&mut self, n: usize) -> R<()> {
        self.work -= n as i64 + 1;
        if self.work < 0 {
            return Err(TOO_MUCH);
        }
        Ok(())
    }

    /// The stand-in for what the command inside $( ) or <( ) prints, or None.
    fn stand_in(&mut self, text: &str) -> Option<&'static str> {
        if !text.to_lowercase().contains("git") || self.nested >= 8 {
            return None;
        }
        self.nested += 1;
        let depth = self.lift_depth;
        let r = self.stand_in_body(text);
        self.lift_depth = depth;
        self.nested -= 1;
        r.unwrap_or(None)
    }

    fn stand_in_body(&mut self, text: &str) -> R<Option<&'static str>> {
        let parts = self.segments(text)?.decide(OnUnread::JudgeTheRest)?;
        let mut chain: Vec<(Vec<String>, Vec<String>)> = Vec::new();
        for k in 0..parts.len() {
            let p = &parts[k];
            if p.sep != "|" && p.sep != "|&" {
                chain.clear();
            }
            let words = self.unwrap(&p.words)?.1;
            chain.push((words, p.here.clone()));
            if k + 1 == parts.len() || (parts[k + 1].sep != "|" && parts[k + 1].sep != "|&") {
                for t in self.produced_by(&chain)? {
                    for x in [CHANGED, PATCH, UNPATCH] {
                        if t == x {
                            return Ok(Some(x));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Rewrite what the shell rewrites before it runs a word.
    fn lift(&mut self, text: &str) -> R<Rc<String>> {
        if let Some(v) = self.lifted.get(text) {
            return Ok(v.clone());
        }
        self.lift_depth += 1;
        if self.lift_depth > MAX_LIFT_DEPTH {
            return Err(NESTED_TOO_DEEP);
        }
        self.take(text.len())?;
        let t = chars(text);
        let n = t.len();
        let mut out = String::with_capacity(text.len());
        let mut extra: Vec<String> = Vec::new();
        let (mut i, mut dq) = (0, false);
        while i < n {
            let c = t[i];
            if c == '\\' && i + 1 < n {
                out.push(t[i]);
                out.push(t[i + 1]);
                i += 2;
            } else if c == '\'' && !dq {
                let j = pyutil::find(&t, '\'', i + 1).map_or(n, |j| j + 1);
                out.extend(&t[i..j]);
                i = j;
            } else if c == '$' && pyutil::at(&t, i + 1) == '\'' && !dq {
                let mut j = i + 2;
                let mut body = String::new();
                while j < n && t[j] != '\'' {
                    let len = if t[j] == '\\' { 2 } else { 1 };
                    let piece = pyutil::sl(&t, j, j + len);
                    body.extend(piece);
                    j += piece.len();
                }
                self.take(body.len())?;
                let body = unicode_escape(&body).unwrap_or(body);
                out.push('\'');
                out.push_str(&body.replace('\'', "'\\''"));
                out.push('\'');
                i = j + 1;
            } else if c == '"' {
                dq = !dq;
                out.push(c);
                i += 1;
            } else if pyutil::starts(&t, i, "$(") || (!dq && pyutil::starts(&t, i, "<(")) {
                let (mut depth, mut j) = (1usize, i + 2);
                while j < n && depth > 0 {
                    if t[j] == '(' {
                        depth += 1;
                    } else if t[j] == ')' {
                        depth -= 1;
                    }
                    j += 1;
                }
                self.take(j - i)?;
                if depth > 0 {
                    out.push(c);
                    i += 1;
                    continue;
                }
                let inner = st(pyutil::sl(&t, i + 2, j - 1));
                let what = self.stand_in(&inner);
                if c == '<' && what.is_none() {
                    out.push(c);
                    i += 1;
                    continue;
                }
                extra.push(inner);
                out.push_str(what.unwrap_or("$__sub"));
                i = j;
            } else if c == '`' && pyutil::find(&t, '`', i + 1).is_some() {
                let j = pyutil::find(&t, '`', i + 1).unwrap_or(n);
                let inner = st(&t[i + 1..j]);
                let what = self.stand_in(&inner);
                extra.push(inner);
                out.push_str(what.unwrap_or("$__sub"));
                i = j + 1;
            } else {
                out.push(c);
                i += 1;
            }
        }
        for e in extra {
            let l = self.lift(&e)?;
            self.take(l.len())?;
            out.push_str(" ; ");
            out.push_str(&l);
        }
        self.lift_depth -= 1;
        let out = Rc::new(out);
        self.lifted.insert(text.to_string(), out.clone());
        Ok(out)
    }

    /// Drop heredoc bodies (text, not commands) unless the line feeds them to a shell.
    fn unheredoc(&mut self, cmd: &str) -> R<String> {
        self.take(cmd.len())?;
        let lines: Vec<&str> = cmd.split('\n').collect();
        let mut out: Vec<String> = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            i += 1;
            if line.trim_start_matches(pyutil::isspace).starts_with('#') {
                continue;
            }
            out.push(line.to_string());
            if !line.contains("<<") {
                continue;
            }
            let Some(m) = re::caps(&HEREDOC, line, 0)? else { continue };
            let end_word = group(&m, 2);
            let mut body = Vec::new();
            while i < lines.len() && strip(lines[i]) != end_word {
                self.take(lines[i].len())?;
                body.push(lines[i]);
                i += 1;
            }
            i += 1;
            self.take(line.len())?;
            let names: Vec<&str> = re::split(&LINE_WORDS, line)?.iter().map(|w| basename(w)).collect();
            if names.iter().any(|n| SHELLS.contains(n)) {
                out.extend(body.iter().map(|s| s.to_string()));
            } else {
                let interp = names.iter().find(|n| INTERPRETERS.iter().any(|p| n.starts_with(p)));
                if let Some(interp) = interp {
                    if !body.is_empty() {
                        let flag = if interp.starts_with("php") {
                            "-r"
                        } else if interp.starts_with("python") {
                            "-c"
                        } else {
                            "-e"
                        };
                        let head = re::sub(&HEREDOC_STRIP, line, |_| String::new())?;
                        let head = re::sub(&DASH_ARG, &head, |_| " ".to_string())?;
                        let joined = body.join("\n");
                        self.take(joined.len())?;
                        if let Some(last) = out.last_mut() {
                            *last = format!("{} {flag} {}", head.trim_end_matches(pyutil::isspace), quote(&joined));
                        }
                    }
                }
            }
        }
        Ok(out.join("\n"))
    }

    fn segments(&mut self, cmd: &str) -> R<Read<Segment>> {
        let un = self.unheredoc(cmd)?;
        let text = self.lift(&un)?;
        self.take(text.len() * 4)?;
        let mut out = Vec::new();
        match lex_segments(&text.replace('\n', " ; "), &mut out) {
            Ok(()) => Ok(Read::all(out)),
            Err(Fail::Unsure) => {
                // The shell runs complete lines before it reaches a broken one, so judge line by line.
                let (mut out, mut unread) = (Vec::new(), 0);
                for line in text.split('\n') {
                    self.take(line.len() * 4)?;
                    let mut one = Vec::new();
                    match lex_segments(line, &mut one) {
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

    /// Strip env assignments, keywords and wrapper commands.
    fn unwrap(&mut self, words: &[String]) -> R<(Assigns, Vec<String>)> {
        let mut words: Vec<String> = words.to_vec();
        let mut env = Assigns::new();
        let mut i = 0;
        self.take(words.len())?;
        while i < words.len() {
            self.take(1)?;
            let w = words[i].clone();
            if let Some((k, v)) = assignment(&w) {
                env.insert(k.to_string(), v.to_string());
                i += 1;
            } else if KEYWORDS.contains(&w.as_str()) || w == "coproc" {
                i += 1;
            } else if let Some(takes) = wrapper_opts(basename(&w)) {
                let name = basename(&w).to_string();
                i += 1;
                while i < words.len() && words[i].starts_with('-') && words[i] != "--" {
                    let w = words[i].clone();
                    if name == "env" && w.starts_with("--split-string=") {
                        let split = pyutil::split(w.split_once('=').map_or("", |x| x.1))?;
                        self.take(w.len() + words.len())?;
                        words.splice(i..i + 1, split);
                        break;
                    }
                    if name == "env" && (w == "--split-string" || env_split_flag(&w)) {
                        let tail = if w.starts_with("--") { "" } else { &w[w.find('S').map_or(w.len(), |k| k + 1)..] };
                        let src = if tail.is_empty() { words.get(i + 1).cloned().unwrap_or_default() } else { tail.to_string() };
                        let split = pyutil::split(&src)?;
                        self.take(src.len() + words.len())?;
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
                let Some((k, lone)) = perl::skip(&words[i..], self.perl_env) else { break };
                let rest: Vec<String> = if lone {
                    vec!["sh".into(), "-c".into(), words[i + k..].join(" ")]
                } else {
                    words[i + k..].to_vec()
                };
                self.take(words.len())?;
                words.truncate(i);
                words.extend(rest);
            }
        }
        let rest = words.split_off(i.min(words.len()));
        Ok((env, rest))
    }

    /// The text `echo ARGS` or `printf ARGS` writes, or None when it cannot be known.
    fn echo_output(&mut self, name: &str, args: &[String]) -> R<Option<String>> {
        let mut args: &[String] = args;
        if name == "echo" {
            let (mut newline, mut escapes) = (true, false);
            while let Some(a) = args.first() {
                if !(a.len() > 1 && a.starts_with('-') && a.chars().skip(1).all(|c| "neE".contains(c))) {
                    break;
                }
                newline = newline && !a.contains('n');
                if a.contains('e') {
                    escapes = true;
                }
                if a.contains('E') {
                    escapes = false;
                }
                args = &args[1..];
            }
            let text = args.join(" ");
            self.take(text.len())?;
            let mut t = if escapes { c_unescape(&text)? } else { text };
            if newline {
                t.push('\n');
            }
            return Ok(Some(t));
        }
        if name != "printf" {
            return Ok(None);
        }
        if args.first().is_some_and(|a| a == "--") {
            args = &args[1..];
        }
        let Some(fmt) = args.first() else { return Ok(None) };
        let vals = &args[1..];
        self.take(fmt.len())?;
        let mut parts: Vec<&str> = Vec::new();
        let mut last = 0;
        for m in re::all(&PRINTF_PARTS, fmt)? {
            parts.push(&fmt[last..m.start()]);
            parts.push(m.as_str());
            last = m.end();
        }
        parts.push(&fmt[last..]);
        let mut any_conv = false;
        for p in parts.iter().filter(|p| p.starts_with('%') && **p != "%%") {
            any_conv = true;
            if !re::has(&PRINTF_CONV, p)? {
                return Ok(None);
            }
        }
        let mut out = String::new();
        let mut at = 0;
        loop {
            for part in &parts {
                self.take(part.len())?;
                if *part == "%%" {
                    out.push('%');
                } else if part.starts_with('%') && part.len() > 1 {
                    let v = vals.get(at).map(String::as_str).unwrap_or("");
                    at += 1;
                    self.take(v.len())?;
                    if part.ends_with('b') {
                        out.push_str(&c_unescape(v)?);
                    } else {
                        out.push_str(v);
                    }
                } else {
                    out.push_str(&c_unescape(part)?);
                }
            }
            if at >= vals.len() || !any_conv {
                break;
            }
        }
        Ok(Some(out))
    }

    /// The text a pipeline stage writes, when its own words say what it is.
    fn stage_text(&mut self, words: &[String], here: &[String]) -> R<Option<String>> {
        if words.is_empty() {
            return Ok(None);
        }
        let name = basename(&words[0]);
        if name == "echo" || name == "printf" {
            return self.echo_output(name, &words[1..]);
        }
        if name == "cat" && !here.is_empty() {
            return Ok(Some(here.join(" ") + "\n"));
        }
        Ok(git_output(words).map(String::from))
    }

    fn produced_by(&mut self, chain: &[(Vec<String>, Vec<String>)]) -> R<Vec<String>> {
        let (mut saved, mut trimmed) = (false, false);
        for (words, here) in chain.iter().rev() {
            self.take(words.len())?;
            if let Some(text) = self.stage_text(words, here)? {
                let lost = (saved && (text == PATCH || text == UNPATCH)) || (trimmed && text != CHANGED);
                return Ok(if lost { Vec::new() } else { vec![text] });
            }
            let name = words.first().map_or("", |w| basename(w));
            let args: &[String] = if words.is_empty() { &[] } else { &words[1..] };
            if keeps_every_name(name, args)? {
                trimmed = true;
                continue;
            }
            saved = saved || (name == "tee" && args.iter().any(|a| !(a.starts_with('-') || a.starts_with("/dev/"))));
            if name == "tee" || (name == "cat" && args.iter().all(|a| a.starts_with('-'))) {
                continue;
            }
            break;
        }
        Ok(Vec::new())
    }

    fn undoes_everything(&mut self, words: &[String], texts: &[String]) -> bool {
        let (sub, mut args) = git_sub(words);
        if sub != "apply" {
            let name = basename(&words[0]);
            if name != "patch" && name != "gpatch" {
                return false;
            }
            args = &words[1..];
            if args.iter().any(|a| a.starts_with("-d") || a.starts_with("--di")) {
                return false;
            }
        }
        const PARTLY: [&str; 9] = ["--check", "--stat", "--numstat", "--summary", "--cached", "--dry-run", "--include", "--exclude", "--directory"];
        if args.iter().any(|a| PARTLY.iter().any(|p| a.starts_with(p)) || a.starts_with("--output")) {
            return false;
        }
        let back = args.iter().any(|a| long_is(a, "--reverse", "--rev") || short_has(a, 'R'));
        let want = if back { PATCH } else { UNPATCH };
        texts.iter().chain(args).any(|x| x == want)
    }

    /// Call markers found in the script, and the commands they would run.
    pub(crate) fn script_commands(&mut self, name: &str, script: &str) -> R<Vec<String>> {
        self.take(script.len() * 4)?;
        let script = re::sub(&DUNDER_IMPORT, script, |c| group(c, 2).to_string())?;
        let s = chars(&script);
        let mut out: Vec<String> = Vec::new();
        // where each letter of the squeezed text came from: one letter can become two in lower case
        let squeezed: String = s.iter().filter(|&&c| !pyutil::isspace(c)).collect();
        let squeezed = chars(&squeezed.to_lowercase());
        let index: Vec<usize> =
            (0..s.len()).filter(|&i| !pyutil::isspace(s[i])).flat_map(|i| std::iter::repeat_n(i, s[i].to_lowercase().count())).collect();
        let mut markers: Vec<String> = EXEC_CALLS[..36].iter().map(|m| m.to_string()).collect();
        markers.extend(alias_markers(&script)?);
        for marker in markers {
            self.take(squeezed.len() / 8 + marker.len())?;
            let m = chars(&marker);
            let mut from = 0;
            while let Some(at) = find_chars(&squeezed, &m, from) {
                from = at + 1;
                self.take(64)?;
                let Some(&here) = index.get(at) else { return Err(Fail::Unsure) };
                let before = if here > 0 { s[here - 1] } else { ' ' };
                if crate::pyutil::isalnum(m[0]) && isword(before) {
                    continue;
                }
                let Some(&open) = index.get(at + m.len() - 1) else { return Err(Fail::Unsure) };
                let found = paren_arg(&s, open);
                self.take(found.map_or(s.len() - open.min(s.len()), |f| f.1 - open))?;
                if let Some((a, b)) = found {
                    let arg = st(&s[a..b]);
                    let held = self.held(&script, arg)?;
                    let mut lits = string_literals(&held)?;
                    lits.extend(quote_likes(&held)?);
                    self.add(&mut out, lits)?;
                }
            }
        }
        // system "cmd", exec $cmd, spawn q(cmd): perl and ruby call without parentheses
        for m in re::all(&BARE_CALL, &script)? {
            let mut end = m.end();
            let b = script.as_bytes();
            while end < b.len() && b[end] != b';' && b[end] != b'\n' {
                end += 1;
            }
            let rest = &script[m.end()..end];
            self.take(rest.len() * 2)?;
            let held = if re::has(&BARE_HELD, rest)? { self.held(&script, rest.to_string())? } else { rest.to_string() };
            let mut lits = string_literals(&held)?;
            lits.extend(quote_likes(&held)?);
            self.add(&mut out, lits)?;
        }
        for c in re::all_caps(&QX, &script)? {
            let from = c.get(0).map_or(0, |m| m.end());
            if let Some(k) = script[from..].find(closer(group(&c, 1))) {
                if from + k > 0 {
                    self.take(k)?;
                    out.push(script[from..from + k].to_string());
                }
            }
        }
        if ["perl", "ruby", "php"].iter().any(|p| name.starts_with(p)) {
            for c in re::all_caps(&BACKTICKS, &script)? {
                out.push(group(&c, 1).to_string());
            }
        }
        Ok(out)
    }

    fn add(&mut self, out: &mut Vec<String>, lits: Vec<String>) -> R<()> {
        if !lits.is_empty() {
            self.take(lits.iter().map(|l| l.len() * 4 + 8).sum())?;
            out.push(lits.join(" "));
            out.push(lits.concat());
            if lits.len() > 1 {
                out.push(lits.iter().map(|x| quote(x)).collect::<Vec<_>>().join(" "));
            }
        }
        Ok(())
    }

    /// os.system(c), run(args, shell=True): c stands for the value the script gave it.
    fn held(&mut self, script: &str, arg: String) -> R<String> {
        let var = strip(first_argument(&arg)).to_string();
        if re::has(&BARE_VAR, &var)? {
            // a pattern is built for each call; its cost is charged so many calls cannot run without end
            self.take(20_000 + script.len())?;
            let lit = r##"(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"##;
            let escaped = var.replace('$', r"\$");
            let pattern = format!(
                r"(?<![\w$@]){escaped}[\s\x1c-\x1f]*=[\s\x1c-\x1f]*({lit}(?:[\s\x1c-\x1f]*[+.][\s\x1c-\x1f]*{lit})*|\[[^\]]*\]|\([^)]*\))"
            );
            if pattern.len() > 4000 {
                return Err(TOO_MUCH);
            }
            let p = re::build(&pattern);
            let vals: Vec<&str> = re::all_caps(&p, script)?.iter().map(|c| group(c, 1)).collect();
            if !vals.is_empty() {
                let joined = vals.join(" ");
                self.take(joined.len())?;
                return Ok(joined);
            }
        }
        Ok(arg)
    }

    /// (placeholder or None, command words, NUL-separated) when seg is [wrappers] xargs [options] CMD...
    fn xargs_parts(&mut self, seg: &[String]) -> R<Option<(Option<String>, Vec<String>, bool)>> {
        let Some(at) = seg.iter().take(12).position(|w| basename(w) == "xargs") else { return Ok(None) };
        if !self.unwrap(&seg[..at])?.1.is_empty() {
            return Ok(None);
        }
        let rest = &seg[at + 1..];
        let mut k = 0;
        let (mut repl, mut null): (Option<String>, bool) = (None, false);
        const LONGS: [&str; 7] = ["arg-file", "delimiter", "max-args", "max-chars", "max-lines", "max-procs", "process-slot-var"];
        while k < rest.len() && rest[k].starts_with('-') && rest[k] != "-" {
            let opt = rest[k].clone();
            k += 1;
            if opt == "--" {
                break;
            }
            if let Some(long) = opt.strip_prefix("--") {
                let (key, eq, val) = match long.split_once('=') {
                    Some((a, b)) => (a, true, b),
                    None => (long, false, ""),
                };
                if !key.is_empty() && "null".starts_with(key) {
                    null = true;
                }
                if key.len() >= 3 && "replace".starts_with(key) {
                    repl = Some(if val.is_empty() { "{}".into() } else { val.into() });
                } else if !eq && !key.is_empty() && LONGS.iter().any(|l| l.starts_with(key)) && k < rest.len() {
                    k += 1;
                }
                continue;
            }
            let body: Vec<char> = opt.chars().skip(1).collect();
            for (j, &ch) in body.iter().enumerate() {
                let tail: String = body[j + 1..].iter().collect();
                if ch == '0' {
                    null = true;
                }
                if ch == 'I' || ch == 'J' {
                    repl = if !tail.is_empty() {
                        Some(tail)
                    } else if k < rest.len() {
                        k += 1;
                        Some(rest[k - 1].clone())
                    } else {
                        None
                    };
                    break;
                }
                if ch == 'i' {
                    repl = Some(if tail.is_empty() { "{}".into() } else { tail });
                    break;
                }
                if "aEdLnPsRS".contains(ch) {
                    if tail.is_empty() && k < rest.len() {
                        k += 1;
                    }
                    break;
                }
                if ch == 'l' || ch == 'e' {
                    break;
                }
            }
            self.take(body.len())?;
        }
        Ok(Some((repl, rest[k..].to_vec(), null)))
    }

    /// The commands xargs would run for echo/printf text (at most 16, as the Python keeps).
    fn xargs_runs(&mut self, parts: &(Option<String>, Vec<String>, bool), texts: &[String]) -> R<Vec<Vec<String>>> {
        let (repl, cmd, null) = parts;
        let mut runs: Vec<Vec<String>> = Vec::new();
        for text in texts {
            self.take(text.len())?;
            if runs.len() >= 16 {
                break;
            }
            if let Some(repl) = repl.as_ref().filter(|r| !r.is_empty()) {
                let raw: Vec<&str> = text.split(if *null { '\0' } else { '\n' }).collect();
                for x in raw {
                    let item = if *null { x.trim_matches('\n') } else { strip(x) };
                    if item.is_empty() || runs.len() >= 16 {
                        continue;
                    }
                    let mut run = Vec::new();
                    for w in cmd {
                        self.take(w.len() + (w.len() / repl.len()) * item.len())?;
                        run.push(w.replace(repl.as_str(), item));
                    }
                    runs.push(run);
                }
            } else if *null {
                let items: Vec<String> =
                    text.split('\0').map(|x| x.trim_matches('\n')).filter(|x| !x.is_empty()).map(String::from).collect();
                if !items.is_empty() {
                    let mut run = cmd.clone();
                    run.extend(items);
                    runs.push(run);
                }
            } else {
                let t = text.replace('\0', "\n");
                let items = pyutil::split(&t).unwrap_or_else(|_| pyutil::split_ws(text));
                if !items.is_empty() {
                    let mut run = cmd.clone();
                    run.extend(items);
                    runs.push(run);
                }
            }
        }
        runs.truncate(16);
        Ok(runs)
    }

    /// Every simple command, handed to `sink` in order; a class from the sink ends the walk.
    fn commands(&mut self, cmd: &str, depth: usize, sink: &mut Sink) -> R<Option<&'static str>> {
        let mut chain: Vec<(Vec<String>, Vec<String>)> = Vec::new();
        let mut prev: Vec<String> = Vec::new();
        let mut known = Assigns::new();
        let parts_of = self.segments(cmd)?.decide(OnUnread::JudgeTheRest)?;
        let fed_loop = parts_of
            .iter()
            .any(|p| p.words.last().is_some_and(|w| w == "done") && p.here.iter().any(|h| h == CHANGED));
        macro_rules! yield_ {
            ($env:expr, $words:expr) => {
                if let Some(hit) = sink(self, $env, $words)? {
                    return Ok(Some(hit));
                }
            };
        }
        macro_rules! recurse {
            ($text:expr) => {{
                let text = $text;
                self.take(text.len())?;
                if let Some(hit) = self.commands(&text, depth + 1, sink)? {
                    return Ok(Some(hit));
                }
            }};
        }
        for p in &parts_of {
            let (seg, here) = (&p.words, &p.here);
            let (env, mut words) = self.unwrap(seg)?;
            if words.is_empty() {
                if !env.is_empty() {
                    known.extend(env.clone());
                    yield_!(env, Vec::new());
                }
                continue;
            }
            if ["export", "declare", "typeset", "readonly", "local"].contains(&words[0].as_str())
                && words[1..].iter().all(|w| assignment(w).is_some() || w.starts_with('-'))
            {
                let assigned: Assigns =
                    words[1..].iter().filter_map(|w| assignment(w)).map(|(k, v)| (k.to_string(), v.to_string())).collect();
                known.extend(assigned.clone());
                yield_!(assigned, Vec::new());
                continue;
            }
            let piped = if p.sep == "|" || p.sep == "|&" { std::mem::take(&mut chain) } else { Vec::new() };
            self.take(piped.len() + words.len())?;
            chain = piped.clone();
            chain.push((words.clone(), here.clone()));
            let before = std::mem::replace(&mut prev, words.clone());
            let head: Vec<String> = if words[0].starts_with('$') {
                self.expand_known(&words[..1], &known)?
            } else {
                words[..1].to_vec()
            };
            let name = head.first().map_or(String::new(), |h| basename(h).to_string());
            let mut texts: Vec<String> = here.iter().map(|t| strip(t).to_string()).collect();
            texts.extend(self.produced_by(&piped)?.iter().map(|t| strip(t).to_string()));
            let changed_in = texts.iter().any(|t| t == CHANGED);
            if ["read", "mapfile", "readarray"].contains(&name.as_str()) && (fed_loop || changed_in) {
                let a: Assigns =
                    words[1..].iter().filter(|w| !w.starts_with('-')).map(|w| (w.clone(), CHANGED.to_string())).collect();
                yield_!(a, Vec::new());
            }
            let checkout = |last: String| vec!["git".to_string(), "checkout".into(), "--".into(), last];
            if self.undoes_everything(&words, &texts) {
                yield_!(Assigns::new(), checkout(".".into()));
            }
            if let Some(x) = restored_over_itself(&words, &p.to)? {
                yield_!(Assigns::new(), checkout(x));
            }
            if changed_in && words.iter().any(|a| a == "--stdin" || a.starts_with("--pathspec-from-file")) {
                let mut w = words.clone();
                w.push(CHANGED.into());
                yield_!(env.clone(), w);
            }
            if !head.is_empty() && head != words[..1] {
                let mut w = head.clone();
                w.extend_from_slice(&words[1..]);
                words = w;
            }
            if depth < 4 {
                if let Some(parts) = self.xargs_parts(seg)? {
                    if !parts.1.is_empty() {
                        let texts = self.produced_by(&piped)?;
                        for run in self.xargs_runs(&parts, &texts)? {
                            recurse!(run.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" "));
                        }
                    }
                }
            }
            if depth < 4 && p.sep == "<(" {
                let sourced = before.first().is_some_and(|b| {
                    let n = basename(b);
                    SHELLS.contains(&n) || n == "source" || n == "."
                });
                if sourced {
                    if let Some(text) = self.stage_text(&words, here)? {
                        recurse!(text.replace('\0', "\n"));
                    }
                }
            }
            if depth < 4 && SHELLS.contains(&name.as_str()) {
                let mut found = false;
                for j in 1..words.len().saturating_sub(1) {
                    let w = &words[j];
                    if w == "-c" || re::has(&SHELL_C, w)? {
                        recurse!(words[j + 1].clone());
                        found = true;
                        break;
                    }
                }
                if !found && reads_program_from_stdin(&words)? {
                    let texts = if here.is_empty() { self.produced_by(&piped)? } else { vec![here.join(" ")] };
                    for text in texts {
                        recurse!(text.replace('\0', "\n"));
                    }
                }
            } else if depth < 4 && name == "eval" {
                recurse!(words[1..].join(" "));
                continue;
            } else if depth < 4 && INTERPRETERS.iter().any(|i| name.starts_with(i)) {
                let mut scripts = interpreter_scripts(&name, &words[1..]);
                if scripts.is_empty() && words[1..].iter().all(|a| a.starts_with('-')) {
                    scripts = if here.is_empty() {
                        self.produced_by(&piped)?.iter().map(|t| t.replace('\0', "\n")).collect()
                    } else {
                        vec![here.join(" ")]
                    };
                }
                for script in scripts {
                    for inner in self.script_commands(&name, &script)? {
                        recurse!(inner);
                    }
                }
            } else if depth < 4 && name == "find" {
                for j in 0..words.len() {
                    if ["-exec", "-execdir", "-ok", "-okdir"].contains(&words[j].as_str()) {
                        let run: Vec<String> = words[j + 1..]
                            .iter()
                            .filter(|x| *x != ";" && *x != "+")
                            .map(|x| x.replace("{}", "x"))
                            .collect();
                        self.take(words.len() - j)?;
                        if !run.is_empty() {
                            recurse!(run.iter().map(|x| quote(x)).collect::<Vec<_>>().join(" "));
                        }
                    }
                }
            }
            yield_!(env, words);
        }
        Ok(None)
    }

    /// Fill in variables this command set earlier.
    fn expand_known(&mut self, words: &[String], known: &Assigns) -> R<Vec<String>> {
        let mut out = Vec::new();
        for w in words {
            self.take(w.len())?;
            if !w.contains('$') {
                out.push(w.clone());
                continue;
            }
            let mut size = 0usize;
            let new = re::sub(&KNOWN_VAR, w, |c| {
                let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
                let v = known.get(name).map_or(group(c, 0), String::as_str);
                size = size.saturating_add(v.len());
                // past the work that is left, what is added no longer matters: the call is refused below
                if size > 1 << 24 {
                    String::new()
                } else {
                    v.to_string()
                }
            })?;
            if size > 1 << 24 {
                return Err(TOO_MUCH);
            }
            self.take(new.len())?;
            if new != *w && re::has(&LONE_VAR, w)? {
                out.extend(pyutil::split_ws(&new));
            } else {
                out.push(new);
            }
        }
        Ok(out)
    }

    pub fn find(&mut self, cmd: &str, cwd: &str, depth: usize) -> R<Option<&'static str>> {
        let mut known = Assigns::new();
        let mut moved = false;
        let cwd_owned = cwd.to_string();
        let mut sink = |g: &mut Guard, env: Assigns, words: Vec<String>| -> R<Option<&'static str>> {
            if words.is_empty() {
                known.extend(env);
                return Ok(None);
            }
            let words = g.expand_known(&words, &known)?;
            if words.is_empty() {
                return Ok(None);
            }
            let name = basename(&words[0]).to_lowercase();
            if name == "for" && words.len() > 1 {
                known.remove(&words[1]);
                for w in words.iter().skip(3) {
                    if is_whole(w, &cwd_owned) {
                        known.insert(words[1].clone(), w.clone());
                    }
                }
            } else if (name == "case" && words.iter().skip(1).take(1).any(|w| w.contains(CHANGED))) || picks(&words) {
                g.take(known.len())?;
                known.retain(|_, v| v != CHANGED);
            }
            if name == "cd" || name == "pushd" || name == "popd" {
                moved = true;
            }
            if name == "git-filter-repo" || name == "git-filter-branch" {
                Ok(Some("history-rewrite"))
            } else if is_git(&words[0]) || words[0].starts_with('$') {
                g.judge_git(&env, &words, &cwd_owned, depth, moved)
            } else {
                Ok(None)
            }
        };
        self.commands(cmd, 0, &mut sink)
    }

    fn judge_git(&mut self, env: &Assigns, words: &[String], cwd: &str, depth: usize, moved: bool) -> R<Option<&'static str>> {
        let mut config = Config::new();
        let count = env.get("GIT_CONFIG_COUNT").map(String::as_str).filter(|s| !s.is_empty()).unwrap_or("0");
        let count = strip(count);
        let digits = count.strip_prefix(['+', '-']).unwrap_or(count);
        let ok = !digits.is_empty()
            && !digits.starts_with('_')
            && !digits.ends_with('_')
            && !digits.contains("__")
            && digits.chars().all(|c| crate::pyutil::decimal(c).is_some() || c == '_');
        if ok && !count.starts_with('-') {
            let digits = crate::pyutil::plain_digits(digits);
            let n: u64 = digits.replace('_', "").parse().map_err(|_| TOO_MUCH)?;
            if n > 100_000 {
                return Err(TOO_MUCH);
            }
            for i in 0..n {
                self.take(32)?;
                let key = env.get(&format!("GIT_CONFIG_KEY_{i}")).map(String::as_str).unwrap_or("").to_lowercase();
                let val = env.get(&format!("GIT_CONFIG_VALUE_{i}")).cloned().unwrap_or_default();
                config.insert(key, val);
            }
        }
        if let Some(p) = env.get("GIT_CONFIG_PARAMETERS") {
            self.take(p.len())?;
            for c in re::all_caps(&CONFIG_PARAM, p)? {
                let first = c.get(1);
                let key = first.map_or(group(&c, 3), |m| m.as_str()).to_lowercase();
                let val = if first.is_some() { group(&c, 2) } else { group(&c, 4) };
                config.insert(key, val.to_string());
            }
        }
        if moved || ["GIT_DIR", "GIT_WORK_TREE"].iter().any(|k| env.get(*k).is_some_and(|v| !v.is_empty())) {
            config.insert("__elsewhere".into(), "1".into());
        }
        let mut i = 1;
        while i < words.len() {
            let w = words[i].as_str();
            self.take(w.len())?;
            if GIT_OPTS_WITH_ARG.contains(&w) {
                if w == "-c" && i + 1 < words.len() {
                    let (k, v) = words[i + 1].split_once('=').unwrap_or((&words[i + 1], ""));
                    config.insert(k.to_lowercase(), v.to_string());
                } else if w == "-C" || w == "--git-dir" || w == "--work-tree" {
                    config.insert("__elsewhere".into(), "1".into());
                }
                i += 2;
            } else if w.starts_with("--git-dir=") || w.starts_with("--work-tree=") {
                config.insert("__elsewhere".into(), "1".into());
                i += 1;
            } else if w.starts_with('-') {
                i += 1;
            } else {
                break;
            }
        }
        if i >= words.len() {
            return Ok(None);
        }
        let sub = words[i].to_lowercase();
        let args = &words[i + 1..];
        if sub.starts_with('$') {
            for verb in ["reset", "clean", "checkout", "restore", "switch", "stash", "push", "branch", "update-ref"] {
                if let Some(cls) = self.judge(verb, args, &config, cwd)? {
                    return Ok(Some(cls));
                }
            }
            return Ok(None);
        }
        if let Some(alias) = config.get(&format!("alias.{sub}")).cloned() {
            if depth < 3 {
                self.take(alias.len() + words.len())?;
                if let Some(shell) = alias.strip_prefix('!') {
                    return self.find(shell, cwd, depth + 1);
                }
                let mut w = words[..i].to_vec();
                w.extend(pyutil::split(&alias)?);
                w.extend_from_slice(args);
                return self.judge_git(env, &w, cwd, depth + 1, moved);
            }
        }
        self.judge(&sub, args, &config, cwd)
    }

    fn branch_exists(&mut self, name: Option<&str>, config: &Config, cwd: &str) -> R<Option<bool>> {
        let Some(name) = name else { return Ok(None) };
        if cwd.is_empty()
            || config.get("__elsewhere").is_some_and(|v| !v.is_empty())
            || name.is_empty()
            || !name.chars().all(|c| isword(c) || "./-".contains(c))
            || name.contains("..")
        {
            return Ok(None);
        }
        self.take(2_000)?;
        self.facts.branch_exists(cwd, name).map_err(|()| Fail::Unsure)
    }

    /// The class of a destructive git subcommand, or None.
    fn judge(&mut self, sub: &str, args: &[String], config: &Config, cwd: &str) -> R<Option<&'static str>> {
        self.take(args.iter().map(|a| a.len() + 8).sum::<usize>())?;
        let opts: Vec<&str> = args.iter().map(String::as_str).filter(|a| a.starts_with('-')).collect();
        let (before, after) = split_dashdash(args);
        let paths: Vec<&str> = after
            .iter()
            .chain(before.iter().filter(|a| !a.starts_with('-')))
            .map(String::as_str)
            .collect();
        let before: Vec<&str> = before.iter().map(String::as_str).collect();
        let has = |v: &[&str], long: &[&str], short: char| v.iter().any(|a| long.contains(a) || short_has(a, short));
        let interactive = has(&before, &["-p", "--patch"], 'p');
        let whole = || paths.iter().any(|p| is_whole(p, cwd));

        if sub == "reset" && opts.iter().any(|a| long_is(a, "--hard", "--ha")) {
            return Ok(Some("reset-hard"));
        }
        if sub == "clean" {
            let dry = has(&opts, &["--dry-run"], 'n');
            let force = opts.iter().any(|a| long_is(a, "--force", "--f") || short_has(a, 'f'))
                || config
                    .get("clean.requireforce")
                    .is_some_and(|v| ["false", "no", "off", "0"].contains(&v.to_lowercase().as_str()));
            if force && !dry {
                return Ok(Some("clean-force"));
            }
        }
        if sub == "checkout" {
            if has(&before, &["--force"], 'f') {
                return Ok(Some("discard-worktree"));
            }
            if !interactive && whole() {
                return Ok(Some("discard-worktree"));
            }
        }
        if sub == "restore" && !interactive && whole() {
            let staged = has(&before, &["--staged"], 'S');
            let worktree = has(&before, &["--worktree"], 'W');
            if worktree || !staged {
                return Ok(Some("discard-worktree"));
            }
        }
        if sub == "switch" && has(&before, &["--discard-changes", "--force"], 'f') {
            return Ok(Some("discard-worktree"));
        }
        if sub == "checkout-index"
            && !opts.iter().any(|a| a.starts_with("--prefix"))
            && has(&opts, &["--force"], 'f')
            && (has(&opts, &["--all"], 'a') || whole())
        {
            return Ok(Some("discard-worktree"));
        }
        if sub == "read-tree" && opts.contains(&"--reset") && opts.iter().any(|a| short_has(a, 'u')) {
            return Ok(Some("discard-worktree"));
        }
        if sub == "stash" {
            let first = args.iter().find(|a| !a.starts_with('-'));
            if first.is_some_and(|a| a == "drop" || a == "clear") {
                return Ok(Some("stash-drop"));
            }
        }
        if sub == "push" {
            if before.iter().any(|a| *a == "--force" || *a == "--mirror" || short_has(a, 'f')) {
                return Ok(Some("force-push"));
            }
            if before.iter().any(|a| !a.starts_with('-') && a.starts_with('+')) {
                return Ok(Some("force-push"));
            }
            if before.iter().any(|a| long_is(a, "--force-with-lease", "--force-w")) && !self.lease_ok {
                return Ok(Some("force-push-lease"));
            }
        }
        if sub == "branch" {
            let delete = has(&opts, &["--delete"], 'd');
            let force = has(&opts, &["--force"], 'f');
            if opts.iter().any(|a| short_has(a, 'D')) || (delete && force) {
                return Ok(Some("branch-force-delete"));
            }
        }
        if let Some(target) = branch_reset_target(sub, args) {
            if self.branch_exists(target.as_deref(), config, cwd)? != Some(false) {
                return Ok(Some("branch-reset"));
            }
        }
        if sub == "update-ref" && has(&opts, &["-d"], 'd') {
            return Ok(Some("ref-delete"));
        }
        if sub == "filter-branch" || sub == "filter-repo" {
            return Ok(Some("history-rewrite"));
        }
        Ok(None)
    }
}

fn find_chars(s: &[char], m: &[char], from: usize) -> Option<usize> {
    let first = *m.first()?;
    let mut i = from;
    while i + m.len() <= s.len() {
        if s[i] == first && s[i..i + m.len()] == *m {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The reason an override at the start of the command gives, or "".
pub fn override_reason(cmd: &str) -> Result<String, re::Give> {
    let Some(c) = re::caps(&OVERRIDE, cmd, 0)? else { return Ok(String::new()) };
    for i in 1..=3 {
        let g = group(&c, i);
        if !g.is_empty() {
            return Ok(strip(g).to_string());
        }
    }
    Ok(String::new())
}
