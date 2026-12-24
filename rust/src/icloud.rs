//! guards/icloud-walk-guard.sh: the Python inside it.

use crate::fnmatch;
use crate::gitguard::{unicode_escape, Fail, Hit, HEREDOC, LINE_WORDS, SHELL_C, TOO_MUCH};
use crate::pyutil::{self, basename, chars, normpath, quote, st, strip};
use crate::re::{self, re};
use crate::shell::{self, assignment, OnUnread, Read, Work, SHELLS};
use crate::{Facts, Settings};
use std::collections::{HashMap, HashSet};

type R<T> = Result<T, Fail>;

/// Put in front of a word whose first character was quoted: '~' is not home.
const MARK: char = '\u{e000}';
const PUNCT: &str = "();<>|&";
const DATA_VOL: &str = "/System/Volumes/Data";
const DEFAULT_AREAS: [&str; 3] = ["~/Desktop", "~/Documents", "~/Library/Mobile Documents"];
const ACTIONS: [&str; 13] = [
    "-print", "-print0", "-printf", "-fprint", "-fprint0", "-fprintf", "-ls", "-fls", "-exec", "-execdir", "-ok", "-okdir", "-delete",
];
const PATTERN_FLAGS: [&str; 4] = ["-e", "-f", "--regexp", "--file"];

re!(GLOBCH, r"[*?\[]");
re!(VAR, r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))");
re!(DIGITS, r"^(?:[0-9]+)\z");
re!(TAIL_STARS, r"(/\*\*|/\*|/)+(?=\n?\z)");
re!(LEAD_STARS, r"^(\*\*/)+");
re!(FIND_PRE, r"^(?:-[HLPEXdsx]+)\z");
re!(FIND_O, r"^(?:-O[0-9]?)\z");
re!(PLAIN_WORD, r"^(?:[A-Za-z0-9_@%+=:,./-]+)\z");
re!(TILDE_WORD, r"^(?:~(/[A-Za-z0-9_@%+=:,./-]*)?)\z");
re!(SHELL_QUOTES, r#"["`\\]"#);

fn lift(w: &mut Work, text: &str, depth: usize) -> R<String> {
    if depth > 300 {
        return Err(Fail::TooComplex("it is nested too deeply to judge"));
    }
    w.take(text.len())?;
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
                let piece = pyutil::sl(&t, j, j + if t[j] == '\\' { 2 } else { 1 });
                body.extend(piece);
                j += piece.len();
            }
            w.take(body.len())?;
            let body = unicode_escape(&body).unwrap_or(body);
            out.push('\'');
            out.push_str(&body.replace('\'', "'\\''"));
            out.push('\'');
            i = j + 1;
        } else if c == '"' {
            dq = !dq;
            out.push(c);
            i += 1;
        } else if pyutil::starts(&t, i, "$(") {
            let (mut level, mut j) = (1usize, i + 2);
            while j < n && level > 0 {
                if t[j] == '(' {
                    level += 1;
                } else if t[j] == ')' {
                    level -= 1;
                }
                j += 1;
            }
            w.take(j - i)?;
            if level > 0 {
                out.push(c);
                i += 1;
                continue;
            }
            extra.push(st(pyutil::sl(&t, i + 2, j - 1)));
            out.push_str("$__sub");
            i = j;
        } else if c == '`' && pyutil::find(&t, '`', i + 1).is_some() {
            let j = pyutil::find(&t, '`', i + 1).unwrap_or(n);
            extra.push(st(&t[i + 1..j]));
            out.push_str("$__sub");
            i = j + 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    for e in extra {
        let l = lift(w, &e, depth + 1)?;
        w.take(l.len())?;
        out.push_str(" ; ");
        out.push_str(&l);
    }
    Ok(out)
}

fn unheredoc(w: &mut Work, cmd: &str) -> R<String> {
    w.take(cmd.len())?;
    let lines: Vec<&str> = cmd.split('\n').collect();
    let mut out: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if line.trim_start_matches(pyutil::isspace).starts_with('#') {
            continue;
        }
        out.push(line);
        if !line.contains("<<") {
            continue;
        }
        let Some(m) = re::caps(&HEREDOC, line, 0)? else { continue };
        let end_word = m.get(2).map_or("", |m| m.as_str());
        let mut body = Vec::new();
        while i < lines.len() && strip(lines[i]) != end_word {
            w.take(lines[i].len())?;
            body.push(lines[i]);
            i += 1;
        }
        i += 1;
        w.take(line.len())?;
        if re::split(&LINE_WORDS, line)?.iter().any(|x| SHELLS.contains(&basename(x))) {
            out.extend(body);
        }
    }
    Ok(out.join("\n"))
}

/// The stand-in a quoted or escaped operator character becomes.
fn stand_in(c: char) -> Option<char> {
    PUNCT.find(c).and_then(|k| char::from_u32(0xe010 + k as u32))
}

fn mark_literals(w: &mut Work, text: &str) -> R<String> {
    w.take(text.len())?;
    let t = chars(text);
    let n = t.len();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut q) = (0, None);
    while i < n {
        let c = t[i];
        if q == Some('\'') {
            out.push(stand_in(c).unwrap_or(c));
            if c == '\'' {
                q = None;
            }
            i += 1;
        } else if c == '\\' && i + 1 < n {
            if let Some(p) = stand_in(t[i + 1]) {
                out.push(p);
                i += 2;
                continue;
            }
            if t[i + 1] == '$' || (t[i + 1] == '~' && q.is_none()) {
                out.push(MARK);
            }
            out.push(t[i]);
            out.push(t[i + 1]);
            i += 2;
        } else if q == Some('"') {
            out.push(c);
            if c == '"' {
                q = None;
            }
            i += 1;
        } else if c == '\'' || c == '"' {
            q = Some(c);
            out.push(c);
            let next = pyutil::at(&t, i + 1);
            if (c == '\'' && (next == '~' || next == '$')) || (c == '"' && next == '~') {
                out.push(MARK);
            }
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

fn segments(w: &mut Work, cmd: &str) -> R<Read<Vec<String>>> {
    let marked = mark_literals(w, &cmd.replace("\\\n", " "))?;
    let un = unheredoc(w, &marked)?;
    let text = lift(w, &un, 0)?;
    shell::whole_or_lines(w, &text, shell::lex_words)
}

fn unstand(word: &str) -> String {
    word.chars()
        .map(|c| match (c as u32).checked_sub(0xe010) {
            Some(k) if (k as usize) < PUNCT.len() => PUNCT.as_bytes()[k as usize] as char,
            _ => c,
        })
        .collect()
}

fn unmark(s: &str) -> String {
    s.chars().filter(|&c| c != MARK).collect()
}

fn fold(s: &str) -> String {
    s.to_lowercase()
}

fn under(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{}/", b.trim_end_matches('/')))
}

fn parts(p: &str) -> Vec<&str> {
    p.split('/').filter(|c| !c.is_empty()).collect()
}

/// (positionals, (option, value), flags, what follows an option in `rest`)
type Opts = (Vec<String>, Vec<(String, String)>, Vec<String>, Vec<String>);

/// (short options that take a value, long ones that do, long ones the guard reads)
fn option_table(prog: &str) -> (&'static str, &'static [&'static str], &'static [&'static str]) {
    match prog {
        "du" => ("BIdt", &["exclude", "max-depth", "threshold", "block-size", "exclude-from"], &["exclude", "max-depth"]),
        "rg" => (
            "ABCEMTdefgjmrt",
            &[
                "glob", "iglob", "type", "type-not", "regexp", "file", "max-count", "max-depth", "maxdepth", "context",
                "after-context", "before-context", "threads", "max-columns", "replace", "encoding", "sort", "sortr",
                "type-add", "type-clear", "pre", "pre-glob", "colors", "color", "max-filesize", "path-separator",
                "ignore-file", "engine", "field-match-separator", "field-context-separator", "context-separator",
                "dfa-size-limit", "regex-size-limit",
            ],
            &["glob", "iglob", "max-depth", "maxdepth", "regexp", "file", "files", "type-list"],
        ),
        "grep" => (
            "ABCDdefm",
            &[
                "regexp", "file", "max-count", "context", "after-context", "before-context", "exclude", "include",
                "exclude-dir", "include-dir", "exclude-from", "directories", "devices", "label", "color", "colour",
                "binary-files", "group-separator",
            ],
            &["exclude-dir", "recursive", "dereference-recursive", "directories", "regexp", "file"],
        ),
        "fd" => (
            "dEetSocjC",
            &[
                "max-depth", "maxdepth", "min-depth", "exact-depth", "exclude", "type", "extension", "size",
                "changed-within", "changed-before", "changed-after", "newer", "older", "owner", "format", "batch-size",
                "ignore-file", "color", "ignore-contain", "threads", "max-results", "base-directory", "path-separator",
                "search-path", "and",
            ],
            &["exclude", "max-depth", "maxdepth", "exact-depth", "search-path", "base-directory", "exec", "exec-batch"],
        ),
        "tree" => (
            "LPIHTo",
            &["charset", "filelimit", "sort", "timefmt", "gitfile", "hintro", "houtro", "infofile", "scheme", "authority", "compress"],
            &[],
        ),
        _ => ("", &[], &["recursive"]),
    }
}

fn parse_opts(w: &mut Work, args: &[String], prog: &str, rest: &[&str]) -> R<Opts> {
    let (shorts, longs, read) = option_table(prog);
    let used: HashSet<&str> = read.iter().chain(longs.iter()).copied().collect();
    let (mut pos, mut vals, mut flags, mut tail) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut i = 0;
    let mut ended = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        w.take(a.len() * 2)?;
        if ended || a == "-" || !a.starts_with('-') {
            pos.push(a.clone());
            continue;
        }
        if a == "--" {
            ended = true;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, eq, v) = match long.split_once('=') {
                Some((n, v)) => (n, true, v),
                None => (long, false, ""),
            };
            let mut name = name.to_string();
            if !used.contains(name.as_str()) {
                let hits: Vec<&&str> = used.iter().filter(|u| u.starts_with(&name)).collect();
                if name.chars().count() >= 3 && hits.len() == 1 {
                    name = hits[0].to_string();
                }
            }
            let flag = format!("--{name}");
            if rest.contains(&flag.as_str()) {
                tail = args[i..].to_vec();
                break;
            }
            if eq {
                vals.push((flag, v.to_string()));
            } else if longs.contains(&name.as_str()) && i < args.len() {
                vals.push((flag, args[i].clone()));
                i += 1;
            } else {
                flags.push(flag);
            }
            continue;
        }
        let c = chars(a);
        let mut j = 1;
        while j < c.len() {
            w.take(1)?;
            let flag = format!("-{}", c[j]);
            if rest.contains(&flag.as_str()) {
                let glued = st(&c[j + 1..]);
                if !glued.is_empty() {
                    tail.push(glued);
                }
                tail.extend_from_slice(&args[i..]);
                i = args.len();
                break;
            }
            if shorts.contains(c[j]) {
                let mut v = st(&c[j + 1..]);
                if v.is_empty() && i < args.len() {
                    v = args[i].clone();
                    i += 1;
                }
                vals.push((flag, v));
                break;
            }
            flags.push(flag);
            j += 1;
        }
    }
    Ok((pos, vals, flags, tail))
}

fn num(v: &str) -> R<Option<i64>> {
    Ok(if re::has(&DIGITS, v)? { Some(v.parse().unwrap_or(i64::MAX / 4)) } else { None })
}

fn smallest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(a), Some(b)) => Some(a.min(b)),
    }
}

/// What keeps a folder out of a walk.
enum Covers {
    Nothing,
    Find(Vec<(bool, String, bool)>),
    Name(Vec<String>, bool),
    Gitignore(Vec<String>, bool),
}

struct Plan {
    starts: Vec<String>,
    covers: Covers,
    depth: Option<i64>,
    cwd: Option<String>,
}

fn tilde(p: &str, home: &str) -> String {
    if home != "/" && (p == home || p.starts_with(&format!("{home}/"))) {
        return format!("~{}", &p[home.len()..]);
    }
    p.to_string()
}

fn resolve_abs(text: &str, cwd: Option<&str>) -> Option<String> {
    if text.is_empty() || text.contains('$') || text.contains('`') || text.starts_with('~') {
        return None;
    }
    let full = if text.starts_with('/') { text.to_string() } else { format!("{}/{text}", cwd.filter(|c| !c.is_empty())?) };
    let p = normpath(&full);
    Some(if p.starts_with("//") { format!("/{}", p.trim_start_matches('/')) } else { p })
}

struct Walk<'a> {
    w: Work,
    matching: i64,
    expand_left: i64,
    value_cap: usize,
    home: String,
    areas: Vec<String>,
    facts: &'a dyn Facts,
}

type Known = HashMap<String, Option<String>>;

impl Walk<'_> {
    fn glob(&mut self, pattern: &str, name: &str) -> R<bool> {
        fnmatch::matches(pattern, name, &mut self.matching).ok_or(TOO_MUCH)
    }

    /// Ok(None): a value that is unknown.
    fn expand_value(&mut self, w: &str, known: &Known, pwd: &str) -> R<Option<String>> {
        self.w.take(w.len())?;
        if w.starts_with(MARK) {
            return Ok(Some(unmark(w))); // was quoted: a literal word
        }
        let w = unmark(w);
        let mut got = 0usize;
        let mut unknown = false;
        let mut out = String::new();
        let mut last = 0;
        if w.contains('$') {
            for c in re::all_caps(&VAR, &w)? {
                let m = c.get(0).ok_or(TOO_MUCH)?;
                let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
                let val = if name == "HOME" {
                    self.home.clone()
                } else if name == "PWD" && !pwd.is_empty() {
                    pwd.to_string()
                } else {
                    match known.get(name) {
                        Some(Some(v)) => v.clone(),
                        Some(None) => {
                            unknown = true;
                            break;
                        }
                        None => m.as_str().to_string(),
                    }
                };
                let n = val.chars().count();
                got += n;
                self.expand_left -= n as i64;
                if self.expand_left < 0 {
                    return Err(Fail::TooComplex("its variables expand to more text than this guard reads"));
                }
                if got > self.value_cap {
                    unknown = true;
                    break;
                }
                out.push_str(&w[last..m.start()]);
                out.push_str(&val);
                last = m.end();
            }
        }
        if unknown {
            return Ok(None);
        }
        out.push_str(&w[last..]);
        Ok(Some(match out.strip_prefix("~/") {
            _ if out == "~" => self.home.clone(),
            Some(rest) => format!("{}/{rest}", self.home),
            None => out,
        }))
    }

    fn expand_word(&mut self, w: &str, known: &Known, pwd: &str) -> R<String> {
        Ok(self.expand_value(w, known, pwd)?.unwrap_or_else(|| unmark(w)))
    }

    fn remember(&mut self, known: &mut Known, k: &str, v: &str, pwd: &str) -> R<()> {
        let value = self.expand_value(v, known, pwd)?;
        known.insert(k.to_string(), value);
        Ok(())
    }

    fn covered(&mut self, covers: &Covers, printed: &str, rel: &[&str]) -> R<bool> {
        self.w.take(printed.len())?;
        let last = rel.last().copied().unwrap_or("");
        match covers {
            Covers::Nothing => Ok(false),
            Covers::Find(pats) => {
                for (path, pat, ic) in pats {
                    let target = if *path { printed } else { last };
                    let hit = if *ic { self.glob(&fold(pat), &fold(target))? } else { self.glob(pat, target)? };
                    if hit {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Covers::Name(pats, ic) => {
                let f = |s: &str| if *ic { fold(s) } else { s.to_string() };
                for pat in pats {
                    let p = pat.trim_end_matches('/');
                    if !p.is_empty() && (self.glob(&f(p), &f(last))? || self.glob(&f(p), &f(printed))?) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Covers::Gitignore(pats, ic) => {
                let f = |s: &str| if *ic { fold(s) } else { s.to_string() };
                let comps = parts(printed);
                for pat in pats {
                    let p = re::sub(&TAIL_STARS, pat, |_| String::new())?;
                    let p = re::sub(&LEAD_STARS, &p, |_| String::new())?;
                    let anchored = p.starts_with('/');
                    let p = p.trim_start_matches('/');
                    if p.is_empty() {
                        continue;
                    }
                    if !p.contains('/') && !anchored {
                        if self.glob(&f(p), &f(last))? {
                            return Ok(true);
                        }
                    } else if anchored {
                        if self.glob(&f(p), &f(&rel.join("/")))? {
                            return Ok(true);
                        }
                    } else {
                        for j in 0..comps.len() {
                            let t = comps[j..].join("/");
                            self.w.take(t.len())?;
                            if self.glob(&f(p), &f(&t))? {
                                return Ok(true);
                            }
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    fn find_excludes(&mut self, expr: &[String], known: &Known, pwd: &str) -> R<Vec<(bool, String, bool)>> {
        let mut out = Vec::new();
        let pruning = !expr.iter().any(|t| t == "-depth" || t == "-delete");
        fn find_name(t: &str) -> Option<(bool, bool)> {
            // (matched against the whole path, case ignored)
            match t {
                "-path" | "-wholename" => Some((true, false)),
                "-ipath" | "-iwholename" => Some((true, true)),
                "-name" => Some((false, false)),
                "-iname" => Some((false, true)),
                _ => None,
            }
        }
        for (k, t) in expr.iter().enumerate() {
            self.w.take(1)?;
            let grabbed: Option<(usize, usize)> = if t == "-prune" && pruning {
                let (mut level, mut j) = (0i64, k as i64 - 1);
                while j >= 0 {
                    self.w.take(1)?;
                    let x = expr[j as usize].as_str();
                    if x == ")" {
                        level += 1;
                    } else if x == "(" {
                        level -= 1;
                        if level < 0 {
                            break;
                        }
                    } else if level == 0 && (x == "-o" || x == "-or") {
                        break;
                    }
                    j -= 1;
                }
                let from = (j + 1) as usize;
                (self.clauses(&expr[from.min(k)..k])? <= 1).then_some((from.min(k), k))
            } else if t == "-exclude" {
                if expr.get(k + 1).is_some_and(|x| x == "(") {
                    let (mut level, mut j) = (0i64, k + 1);
                    while j < expr.len() {
                        self.w.take(1)?;
                        level += i64::from(expr[j] == "(") - i64::from(expr[j] == ")");
                        j += 1;
                        if level == 0 {
                            break;
                        }
                    }
                    Some((k + 2, (j - 1).max(k + 2)))
                } else {
                    Some((k + 1, k + 3))
                }
            } else {
                None
            };
            let Some((a, b)) = grabbed else { continue };
            let tokens = &expr[a.min(expr.len())..b.min(expr.len())];
            for (i, t) in tokens.iter().enumerate().take(tokens.len().saturating_sub(1)) {
                if let Some((path, ic)) = find_name(t) {
                    if !(i > 0 && (tokens[i - 1] == "!" || tokens[i - 1] == "-not")) {
                        let pat = self.expand_word(&tokens[i + 1], known, pwd)?;
                        out.push((path, pat, ic));
                    }
                }
            }
        }
        Ok(out)
    }

    fn clauses(&mut self, tokens: &[String]) -> R<usize> {
        let (mut n, mut level, mut i) = (0usize, 0i64, 0usize);
        while i < tokens.len() {
            self.w.take(1)?;
            let t = tokens[i].as_str();
            if t == "(" {
                n += usize::from(level == 0);
                level += 1;
            } else if t == ")" {
                level -= 1;
            } else if level != 0 || ["-a", "-and", "!", "-not"].contains(&t) {
            } else if t == "-type" {
                i += 1;
            } else if ["-path", "-wholename", "-ipath", "-iwholename", "-name", "-iname"].contains(&t) {
                n += 1;
                i += 1;
            } else {
                n += 1;
            }
            i += 1;
        }
        Ok(n)
    }

    fn plan(&mut self, prog: &str, args: &[String], cwd: Option<&str>, known: &Known, pwd: &str) -> R<Option<Plan>> {
        let cwd_own = cwd.map(String::from);
        let or_here = |v: Vec<String>| if v.is_empty() { vec![".".to_string()] } else { v };
        if prog == "find" || prog == "bfs" {
            let (_, starts, expr) = parse_find(args)?;
            let pats = self.find_excludes(&expr, known, pwd)?;
            let mut depth = None;
            for (k, t) in expr.iter().enumerate().take(expr.len().saturating_sub(1)) {
                if t == "-maxdepth" {
                    depth = smallest(depth, num(&expr[k + 1])?);
                }
            }
            return Ok(Some(Plan { starts: or_here(starts), covers: Covers::Find(pats), depth, cwd: cwd_own }));
        }
        let rest: &[&str] = if prog == "fd" { &["--exec", "--exec-batch", "-x", "-X"] } else { &[] };
        let (pos, vals, flags, _) = parse_opts(&mut self.w, args, prog, rest)?;
        let (mut depth, mut pats, mut starts, mut ic) = (None, Vec::<String>::new(), Vec::<String>::new(), false);
        let flag = |x: &str| flags.iter().any(|f| f == x);
        let has_pattern = vals.iter().any(|(o, _)| PATTERN_FLAGS.contains(&o.as_str()));
        let after_first = || pos.get(1..).map_or(Vec::new(), <[String]>::to_vec);
        let plan = |starts: Vec<String>, covers, depth, cwd| Ok(Some(Plan { starts: or_here(starts), covers, depth, cwd }));
        match prog {
            "ls" => {
                if (!flag("-R") && !flag("--recursive")) || flag("-d") {
                    return Ok(None);
                }
                plan(pos, Covers::Nothing, None, cwd_own)
            }
            "grep" => {
                let recursive = ["-r", "-R", "--recursive", "--dereference-recursive"].iter().any(|x| flag(x))
                    || vals.iter().any(|(o, v)| (o == "-d" || o == "--directories") && v == "recurse");
                if !recursive {
                    return Ok(None);
                }
                pats.extend(vals.iter().filter(|(o, _)| o == "--exclude-dir").map(|(_, v)| unmark(v)));
                let starts = if has_pattern { pos.clone() } else { after_first() };
                plan(starts, Covers::Name(pats, false), None, cwd_own)
            }
            "du" => {
                pats.extend(vals.iter().filter(|(o, _)| o == "-I" || o == "--exclude").map(|(_, v)| unmark(v)));
                plan(pos, Covers::Name(pats, false), None, cwd_own)
            }
            "tree" => {
                for (o, v) in &vals {
                    if o == "-I" {
                        pats.extend(unmark(v).split('|').filter(|x| !x.is_empty()).map(String::from));
                    }
                    if o == "-L" {
                        depth = smallest(depth, num(v)?);
                    }
                }
                let ic = flag("--ignore-case");
                plan(pos, Covers::Name(pats, ic), depth, cwd_own)
            }
            "rg" => {
                for (o, v) in &vals {
                    let v = unmark(v);
                    if ["-g", "--glob", "--iglob"].contains(&o.as_str()) {
                        if let Some(p) = v.strip_prefix('!') {
                            pats.push(p.to_string());
                            ic = ic || o == "--iglob";
                        }
                    }
                    if ["-d", "--max-depth", "--maxdepth"].contains(&o.as_str()) {
                        depth = smallest(depth, num(&v)?);
                    }
                }
                let has = has_pattern || flag("--files") || flag("--type-list");
                let starts = if has { pos.clone() } else { after_first() };
                plan(starts, Covers::Gitignore(pats, ic), depth, cwd_own)
            }
            "fd" => {
                let mut cwd = cwd_own;
                for (o, v) in &vals {
                    let v = unmark(v);
                    let o = o.as_str();
                    if o == "-E" || o == "--exclude" {
                        pats.push(v.clone());
                    }
                    if ["-d", "--max-depth", "--maxdepth", "--exact-depth"].contains(&o) {
                        depth = smallest(depth, num(&v)?);
                    }
                    if o == "--search-path" {
                        starts.push(v.clone());
                    }
                    if o == "-C" || o == "--base-directory" {
                        let e = self.expand_word(&v, known, pwd)?;
                        cwd = resolve_abs(&e, cwd.as_deref()).filter(|r| !r.is_empty());
                    }
                }
                if starts.is_empty() {
                    starts = after_first();
                }
                plan(starts, Covers::Gitignore(pats, false), depth, cwd)
            }
            _ => Ok(None),
        }
    }

    fn routes(&mut self, area: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for a in [area.to_string(), self.facts.realpath(area)] {
            let data = if a.starts_with(DATA_VOL) { a.clone() } else { format!("{DATA_VOL}{a}") };
            for b in [a, data] {
                if !out.contains(&b) {
                    out.push(b);
                }
            }
        }
        out
    }

    /// The walks of one command that reach a synced folder: (inside, start word, area, printed route path).
    fn check_walk(&mut self, prog: &str, args: &[String], cwd: Option<&str>, known: &Known, pwd: &str) -> R<Vec<(bool, String, String, String)>> {
        let Some(p) = self.plan(prog, args, cwd, known, pwd)? else { return Ok(Vec::new()) };
        let areas = self.areas.clone();
        let routes: Vec<(String, Vec<String>)> = areas.iter().map(|a| (a.clone(), self.routes(a))).collect();
        let mut found = Vec::new();
        let mut seen: HashSet<(bool, String, String)> = HashSet::new();
        for tok in &p.starts {
            let mut typed = self.expand_word(tok, known, pwd)?;
            let mut g = 0i64;
            if re::has(&GLOBCH, &typed)? {
                // a glob start: its fixed prefix is the start, one level per glob part
                let ps: Vec<&str> = typed.split('/').collect();
                let mut k = 0;
                for (n, c) in ps.iter().enumerate() {
                    if re::has(&GLOBCH, c)? {
                        k = n;
                        break;
                    }
                }
                g = (ps.len() - k) as i64;
                let head = ps[..k].join("/");
                typed = if !head.is_empty() { head } else if typed.starts_with('/') { "/".into() } else { ".".into() };
            }
            // the shell drops a NUL that a substitution prints
            typed = typed.replace('\0', "");
            if typed.is_empty() {
                continue;
            }
            let Some(absp) = resolve_abs(&typed, p.cwd.as_deref()) else { continue };
            let segs: Vec<&str> = typed.split('/').collect();
            let after = &segs[1.min(segs.len())..];
            let clean = !segs.contains(&"..") && !after.contains(&"") && !after.contains(&".");
            let mut cands = vec![absp.clone()];
            let real = self.facts.realpath(&absp);
            if real != absp {
                cands.push(real);
            }
            let mut done: HashSet<String> = HashSet::new();
            for sp in &cands {
                let mut hit: HashSet<String> = HashSet::new();
                let base = if clean { typed.trim_end_matches('/') } else { sp.trim_end_matches('/') };
                let sf = fold(sp);
                let ns = parts(sp).len();
                for (area, rs) in &routes {
                    if done.contains(area) {
                        continue;
                    }
                    for r in rs {
                        self.w.take(sp.len() + r.len())?;
                        let rf = fold(r);
                        if under(&sf, &rf) {
                            if p.depth.is_some_and(|d| d.saturating_add(g) <= 1) {
                                continue;
                            }
                            if seen.insert((true, tok.clone(), area.clone())) {
                                hit.insert(area.clone());
                                found.push((true, tok.clone(), area.clone(), r.clone()));
                            }
                        } else if under(&rf, &sf) {
                            let all = parts(r);
                            let rel = &all[ns.min(all.len())..];
                            let d = rel.len() as i64;
                            if p.depth.is_some_and(|depth| depth.saturating_add(g) <= d + 1) {
                                continue;
                            }
                            let mut covered = false;
                            for k in (g + 1)..=d {
                                let k = k as usize;
                                if self.covered(&p.covers, &format!("{base}/{}", rel[..k].join("/")), &rel[..k])? {
                                    covered = true;
                                    break;
                                }
                            }
                            if covered {
                                continue;
                            }
                            if seen.insert((false, tok.clone(), r.clone())) {
                                hit.insert(area.clone());
                                found.push((false, tok.clone(), area.clone(), format!("{base}/{}", rel.join("/"))));
                            }
                        }
                    }
                }
                done.extend(hit);
            }
            if found.len() > 10_000 {
                return Err(TOO_MUCH);
            }
        }
        Ok(found)
    }

    fn q(&self, t: &str) -> R<String> {
        let t = unmark(t);
        let t = if t.starts_with('/') { tilde(&t, &self.home) } else { t };
        if t == "(" || t == ")" {
            return Ok(format!("\\{t}"));
        }
        if t == "!" || re::has(&PLAIN_WORD, &t)? || t == "~" || (t.starts_with("~/") && re::has(&TILDE_WORD, &t)?) {
            return Ok(t);
        }
        if let Some(rest) = t.strip_prefix("~/") {
            return Ok(format!("~/{}", quote(rest)));
        }
        if t.contains('$') && !re::has(&SHELL_QUOTES, &t)? {
            return Ok(format!("\"{t}\""));
        }
        Ok(quote(&t))
    }

    fn quoted(&mut self, words: &[String]) -> R<Vec<String>> {
        self.w.take(words.iter().map(String::len).sum())?;
        words.iter().map(|t| self.q(t)).collect()
    }

    /// The same search with the synced folders left out, for the refusal's advice.
    fn hint_above(&mut self, prog: &str, args: &[String], found: &[(bool, String, String, String)]) -> R<String> {
        let above: Vec<_> = found.iter().filter(|f| !f.0).take(64).collect();
        let (mut printed, mut names): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
        for f in &above {
            if !printed.contains(&f.3) {
                printed.push(f.3.clone());
            }
            let n = basename(f.2.trim_end_matches('/')).to_string();
            if !names.contains(&n) {
                names.push(n);
            }
        }
        const SAME: &str = "run the same search with the synced folders left out: `";
        let paths = |me: &Walk| -> R<String> {
            let v: R<Vec<String>> = printed.iter().map(|x| Ok(format!("-path {}", me.q(x)?))).collect();
            Ok(v?.join(" -o "))
        };
        let extra: Vec<String> = match prog {
            "find" | "bfs" => {
                let (pre, starts, expr) = parse_find(args)?;
                if expr.iter().any(|t| t == "-delete" || t == "-depth") {
                    let s = self.quoted(&starts)?.join(" ");
                    return Ok(format!(
                        "-prune does not work together with -delete or -depth, so list first with the pruned form `{prog} {s} ( {} ) -prune -o -print` and act on the files it names",
                        paths(self)?
                    ));
                }
                let mut group: Vec<String> = Vec::new();
                for (k, x) in printed.iter().enumerate() {
                    if k > 0 {
                        group.push("-o".into());
                    }
                    group.extend(["-path".into(), x.clone()]);
                }
                if printed.len() > 1 {
                    group.insert(0, "(".into());
                    group.push(")".into());
                }
                let mut body = expr.clone();
                if body.iter().any(|t| t == "-o" || t == "-or") {
                    body.insert(0, "(".into());
                    body.push(")".into());
                }
                if !body.iter().any(|t| ACTIONS.contains(&t.as_str()) || t == "-quit" || t == "-prune") {
                    body.push("-print".into());
                }
                let mut all = vec![prog.to_string()];
                all.extend(pre);
                all.extend(starts);
                all.extend(group);
                all.extend(["-prune".into(), "-o".into()]);
                all.extend(body);
                return Ok(format!("{SAME}{}`", self.quoted(&all)?.join(" ")));
            }
            "du" => names.iter().flat_map(|n| ["-I".to_string(), n.clone()]).collect(),
            "rg" => names.iter().flat_map(|n| ["--glob".to_string(), format!("!{n}")]).collect(),
            "grep" => names.iter().map(|n| format!("--exclude-dir={n}")).collect(),
            "fd" => names.iter().flat_map(|n| ["-E".to_string(), n.clone()]).collect(),
            "tree" => vec!["-I".to_string(), names.join("|")],
            _ => {
                let first: Vec<String> = above.iter().take(1).map(|f| f.1.clone()).collect();
                let s = self.quoted(&first)?.join(" ");
                return Ok(format!(
                    "`ls -R` cannot skip folders, so list one level with `ls`, or use `find {s} ( {} ) -prune -o -print`",
                    paths(self)?
                ));
            }
        };
        let mut all = vec![prog.to_string()];
        all.extend(extra);
        all.extend_from_slice(args);
        Ok(format!("{SAME}{}`", self.quoted(&all)?.join(" ")))
    }

    fn judge(&mut self, words: &[String], cwd: Option<&str>, known: &Known, pwd: &str, depth: usize) -> R<Option<Hit>> {
        // each level of find -exec is one deeper; Python gives up near a thousand
        if depth > 300 {
            return Err(Fail::TooComplex("it is nested too deeply to judge"));
        }
        let given = basename(&words[0]).to_lowercase(); // FIND runs find on the default, case-blind Mac volume
        let prog = match given.as_str() {
            "gfind" => "find",
            "gdu" => "du",
            "ggrep" | "egrep" | "fgrep" | "rgrep" => "grep",
            "gls" => "ls",
            "fdfind" => "fd",
            other => other,
        };
        if !["find", "bfs", "du", "rg", "grep", "fd", "tree", "ls"].contains(&prog) {
            return Ok(None);
        }
        let mut args: Vec<String> = words[1..].to_vec();
        if given == "rgrep" {
            args.insert(0, "-r".into());
        }
        self.w.take(args.iter().map(|a| a.len() + 1).sum())?;
        let found = self.check_walk(prog, &args, cwd, known, pwd)?;
        if found.is_empty() {
            if prog == "find" || prog == "bfs" {
                for (k, t) in args.iter().enumerate() {
                    if ["-exec", "-execdir", "-ok", "-okdir"].contains(&t.as_str()) {
                        let mut sub = &args[k + 1..];
                        if let Some(e) = sub.iter().position(|x| x == ";" || x == "+") {
                            sub = &sub[..e];
                        }
                        if !sub.is_empty() {
                            if let Some(h) = self.judge(sub, cwd, known, pwd, depth + 1)? {
                                return Ok(Some(h));
                            }
                        }
                    }
                }
            }
            return Ok(None);
        }
        let (mut areas, mut starts): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
        for f in found.iter().take(64) {
            let a = tilde(&f.2, &self.home);
            if !areas.contains(&a) {
                areas.push(a);
            }
            let s = format!("`{}`", unmark(&f.1));
            if !starts.contains(&s) {
                starts.push(s);
            }
        }
        const WHY: &str = " With iCloud Desktop and Documents sync, a file or package that has been evicted to the cloud is downloaded when a walk goes into it, so one wide search can pull tens of gigabytes back onto the disk.";
        let many = areas.len() > 1;
        let (cls, what, instead) = if found.iter().any(|f| !f.0) {
            let what = format!(
                "`{prog}` starting at {} would walk into the iCloud-synced folder{} {} without keeping out of {}.",
                starts.join(", "),
                if many { "s" } else { "" },
                areas.join(", "),
                if many { "them" } else { "it" }
            );
            let instead = format!(
                "{}. Or start in a narrower folder that is not synced (a project folder, /tmp). If the whole walk really is needed, ask the person to run it in their own terminal.",
                self.hint_above(prog, &args, &found)?
            );
            ("walk-above", what, instead)
        } else {
            let what = format!(
                "`{prog}` would walk recursively inside the iCloud-synced folder {}, and has no depth limit that stops it going further in.",
                areas.join(", ")
            );
            let first = self.q(&unmark(&found[0].1))?;
            let instead = format!(
                "list one level instead (`ls {first}`, or a depth limit of 1: `find -maxdepth 1`, `rg --max-depth 1`, `fd -d 1`, `tree -L 1`). To find a file by name use Spotlight, which walks nothing: `mdfind -onlyin {first} -name <name>`. Or ask the person to run the full walk in their own terminal."
            );
            ("walk-inside", what, instead)
        };
        Ok(Some(Hit { cls, what: what + WHY, instead }))
    }
}

/// (find's own options, its start points, its expression)
fn parse_find(args: &[String]) -> R<(Vec<String>, Vec<String>, Vec<String>)> {
    let mut i = 0;
    let mut pre = Vec::new();
    while i < args.len() {
        let a = &args[i];
        if re::has(&FIND_PRE, a)? || re::has(&FIND_O, a)? {
            pre.push(a.clone());
            i += 1;
        } else if (a == "-f" || a == "-D") && i + 1 < args.len() {
            pre.extend([a.clone(), args[i + 1].clone()]);
            i += 2;
        } else {
            break;
        }
    }
    let mut starts = Vec::new();
    while i < args.len() && !(args[i].starts_with('-') || ["(", "!", ")", ","].contains(&args[i].as_str())) {
        starts.push(args[i].clone());
        i += 1;
    }
    Ok((pre, starts, args[i..].to_vec()))
}

/// safety-config.py's expand(item, "").
fn expand_item(item: &str, settings: &Settings) -> String {
    let item = item.replace("$CWD", "").replace("$TMPDIR", settings.tmpdir.trim_end_matches('/'));
    let item = crate::disk::expanduser(&item);
    if item.starts_with('/') {
        normpath(&item)
    } else {
        item
    }
}

/// The commands, each handed on in order, following sh -c and eval.
fn commands(
    g: &mut Walk,
    perl_env: bool,
    cmd: &str,
    depth: usize,
    sink: &mut dyn FnMut(&mut Walk, Vec<(String, String)>, Vec<String>) -> R<Option<Hit>>,
) -> R<Option<Hit>> {
    let segs = segments(&mut g.w, cmd)?.decide(OnUnread::JudgeTheRest)?;
    for seg in segs {
        let seg: Vec<String> = seg.iter().map(|x| unstand(x)).collect();
        let (env, words) = shell::unwrap(&mut g.w, &seg, shell::wrappers, perl_env)?;
        if words.is_empty() {
            if !env.is_empty() {
                if let Some(h) = sink(g, env, Vec::new())? {
                    return Ok(Some(h));
                }
            }
            continue;
        }
        let name = basename(&words[0]);
        if depth < 4 && SHELLS.contains(&name) {
            for j in 1..words.len().saturating_sub(1) {
                let flag = &words[j];
                if flag == "-c" || re::has(&SHELL_C, flag)? {
                    g.w.take(words[j + 1].len())?;
                    if let Some(h) = commands(g, perl_env, &words[j + 1], depth + 1, sink)? {
                        return Ok(Some(h));
                    }
                    break;
                }
            }
        } else if depth < 4 && name == "eval" {
            let text = words[1..].join(" ");
            g.w.take(text.len())?;
            if let Some(h) = commands(g, perl_env, &text, depth + 1, sink)? {
                return Ok(Some(h));
            }
            continue;
        }
        if let Some(h) = sink(g, env, words)? {
            return Ok(Some(h));
        }
    }
    Ok(None)
}

pub fn find(cmd: &str, cwd: &str, perl_env: bool, settings: &Settings, facts: &dyn Facts) -> R<Option<Hit>> {
    if !settings.darwin {
        return Ok(None); // iCloud eviction is a macOS behaviour: nothing to guard elsewhere
    }
    let home = normpath(&settings.home);
    if !home.starts_with('/') || home == "/" {
        return Ok(None);
    }
    let mut areas: Vec<String> = Vec::new();
    let defaults: Vec<String> = DEFAULT_AREAS.iter().map(|s| s.to_string()).collect();
    for item in settings.icloud_paths.as_ref().unwrap_or(&defaults) {
        let p = expand_item(item, settings);
        if p.starts_with('/') {
            let p = normpath(&p);
            if !areas.contains(&p) {
                areas.push(p);
            }
        }
    }
    if areas.is_empty() {
        return Ok(None);
    }
    if areas.len() > 1_000 {
        return Err(TOO_MUCH);
    }
    let value_cap = settings.max_command.unwrap_or(crate::MAX_COMMAND).min(crate::MAX_COMMAND);
    let mut g = Walk {
        w: Work::default(),
        matching: 50_000_000,
        expand_left: 64 * value_cap as i64,
        value_cap,
        home: home.clone(),
        areas,
        facts,
    };
    let mut cur: Option<String> = cwd.starts_with('/').then(|| normpath(cwd));
    let mut known = Known::new();
    commands(&mut g, perl_env, cmd, 0, &mut |g, env, words| {
        let pwd = cur.clone().unwrap_or_default();
        if words.is_empty() {
            for (k, v) in &env {
                g.remember(&mut known, k, v, &pwd)?;
            }
            return Ok(None);
        }
        let name = basename(&words[0]);
        if ["cd", "pushd", "popd"].contains(&name) {
            let args: Vec<&String> = words[1..].iter().filter(|a| !["-P", "-L", "-e", "-@", "--"].contains(&a.as_str())).collect();
            if name == "popd" || args.first().is_some_and(|a| *a == "-") {
                cur = None;
            } else if args.is_empty() {
                cur = Some(g.home.clone());
            } else {
                let e = g.expand_word(args[0], &known, &pwd)?;
                cur = resolve_abs(&e, cur.as_deref());
            }
            return Ok(None);
        }
        if ["export", "declare", "typeset", "local", "readonly"].contains(&name) {
            for x in &words[1..] {
                if let Some((k, v)) = assignment(x) {
                    g.remember(&mut known, k, v, &pwd)?;
                }
            }
            return Ok(None);
        }
        let at = cur.clone();
        g.judge(&words, at.as_deref(), &known, &pwd, 0)
    })
}
