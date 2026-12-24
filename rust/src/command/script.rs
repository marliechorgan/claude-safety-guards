// SPDX-License-Identifier: AGPL-3.0-or-later
// Derived from guards/command-guard.sh, itself derived from the command-safety rules of Tura
// (https://github.com/Tura-AI/tura, commit a0bdd10, crates/tools/src/commands/command_safety.rs), AGPL-3.0-or-later.
//! Programs in other languages: what a python -c, perl -e, ruby -e, node -e or php -r deletes, writes and runs.

use super::text::{base_name, extract_paren_arg, join_quoted, lower, tokenize};
use super::{hit, Guard, Hit, R, SOFT};
use crate::pyutil::{isspace, isword, split_ws, strip};
use crate::re::{self, pyre};
use crate::shell::Work;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Calls that run a shell command from inside another language.
const EXEC_MARKERS: &[&str] = &[
    "os.system(", "os.popen(", "subprocess.call(", "subprocess.run(", "subprocess.popen(", "subprocess.check_call(",
    "subprocess.check_output(", "commands.getoutput(", "commands.getstatusoutput(", "subprocess.getoutput(",
    "subprocess.getstatusoutput(", ".exec(", ".execsync(", ".spawn(", ".spawnsync(", ".execfile(", ".execfilesync(", "system(",
    "shell_exec(", "passthru(", "proc_open(", "popen(", "doshellscript(", "exec(", "execsync(", "execfile(", "execfilesync(",
    "spawn(", "spawnsync(", "capture2(", "capture2e(", "capture3(", "popen2(", "popen2e(", "popen3(", "os.execv(", "os.execvp(",
    "os.execl(", "os.execlp(", "os.execve(", "os.execvpe(", "os.execle(", "os.execlpe(", "os.spawnl(", "os.spawnle(",
    "os.spawnlp(", "os.spawnlpe(", "os.spawnv(", "os.spawnve(", "os.spawnvp(", "os.spawnvpe(", "os.posix_spawn(",
    "os.posix_spawnp(", "create_subprocess_shell(", "create_subprocess_exec(",
];
/// Calls that delete a path directly.
const DELETE_MARKERS: &[&str] = &[
    "shutil.rmtree(", "os.remove(", "os.unlink(", "os.removedirs(", "os.rmdir(", ".unlink(", "unlink(", "unlinkglob(", ".rmtree(",
    "fs.rmsync(", "fs.unlinksync(", "fs.rmdirsync(", "fs.rm(", ".rmsync(", ".unlinksync(", ".rmdirsync(", "fileutils.rm_rf(",
    "fileutils.rm_r(", "fileutils.rm_f(", "fileutils.rm(", "rmtree(", "remove_tree(", ".rm_rf(", ".rm_r(", "file.delete(",
    "dir.delete(", ".rm(", "rmdir(", "remove_entry(", "remove_entry_secure(", "remove_dir(", "rimraf(", "rimraf.sync(",
    ".removesync(", ".emptydirsync(", "del.sync(",
];
const MOVE_MARKERS: [&str; 4] = ["os.rename(", "os.renames(", "os.replace(", "shutil.move("];
const WRITE_MARKERS: [&str; 17] = [
    "open(", "writefilesync(", "writefile(", "appendfilesync(", "appendfile(", "opensync(", "write_text(", "write_bytes(",
    "truncate(", "truncatesync(", "file.write(", "io.write(", "file.binwrite(", "io.binwrite(", "file_put_contents(", "fopen(",
    "sysopen(",
];
/// ruby and perl call these without parentheses (NOPAREN_CALL)
const NOPAREN: [&str; 9] = ["rm_", "remove_", "rmtree", "unlink", "system", "exec", "spawn", "passthru", "popen"];

const LIT: &str = r#"(?:'[^'\\\n]*'|"[^"\\\n]*"|`[^`\\\n$]*`)"#;

macro_rules! lazy {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<fancy_regex::Regex> = LazyLock::new(|| re::build(&re::as_python(&$pat, true)));
    };
}

lazy!(HOME_EXPR, [
    r#"\$ENV\s*\{\s*['"]?HOME['"]?\s*\}"#,
    r#"\bENV\s*(?:\[\s*['"]HOME['"]\s*\]|\.fetch\(\s*['"]HOME['"][^)]*\))"#,
    r#"\bos\.environ\s*\[\s*['"]HOME['"]\s*\]"#,
    r#"\bos\.environ\.get\(\s*['"]HOME['"][^)]*\)"#,
    r#"\b(?:os\.)?getenv\(\s*['"]HOME['"][^)]*\)"#,
    r#"\bprocess\.env(?:\.HOME\b|\s*\[\s*['"]HOME['"]\s*\])"#,
    r#"(?:\brequire\(\s*['"](?:node:)?os['"]\s*\)\s*\.\s*|\bos\.)?\bhomedir\(\s*\)"#,
    r"\bDir\.home(?:\(\s*\))?(?!\w)",
    r"\b(?:pathlib\.)?Path\.home\(\s*\)",
    r#"\$_SERVER\s*\[\s*['"]HOME['"]\s*\]"#,
].join("|"));
lazy!(LIT_CONCAT, r#"(['"`])([^'"`\\\n]*)\1\s*([+./])\s*(['"`])([^'"`\\\n]*)\4"#);
lazy!(LIT_JOIN, format!(r"(?:\b\w+\.)*(?:join|joinpath|resolve|normalize)\(\s*({LIT}(?:\s*,\s*{LIT})*)\s*\)"));
lazy!(LIT_METHOD_JOIN, format!(
    r#"(['"`])((?:~|/|\.)[^'"`\\\n]*)\1\s*\.\s*(?:joinpath|join)\(\s*({LIT}(?:\s*,\s*{LIT})*)\s*\)"#
));
lazy!(LIT_WRAPPED, format!(
    r"\b(?:os\.path\.(?:expanduser|abspath|realpath)|expanduser|File\.(?:expand_path|realpath)|Pathname\.new|PurePath|Path|str|String|path\.(?:resolve|normalize)|realpath)\(\s*({LIT})\s*\)"
));
lazy!(ONE_LIT, LIT);
pyre!(NOPAREN_CALL, r#"\b(rm_rf|rm_r|rm_f|remove_entry_secure|remove_entry|remove_dir|rmtree|remove_tree|unlink|system|exec|spawn|shell_exec|passthru|popen)[ \t]+(?=['"`]|\$\w|glob\b|(?:qq?|qw)\s*[({\[<|!/]|%[qQwW][({\[<|!/]|[A-Za-z_]\w*[ \t]*(?:[;\n)}]|$))"#);
pyre!(IMPORT_CALL, r#"__import__\(\s*(['"])([\w.]+)\1\s*\)"#);
pyre!(REQUIRE_RIMRAF, r#"\brequire\(\s*['"](rimraf|del)['"]\s*\)"#);
pyre!(QUOTE_LIKE, r"(qq|qw|q|%[qQwW])\s*([({\[<|!/])");
pyre!(QUOTE_LIKE_AT, r"^(qq|qw|q|%[qQwW])\s*([({\[<|!/])");
pyre!(ONE_NAME, r"^[$@]?\w+\z");
pyre!(QX, r"(?:\bqx|%x)\s*([({\[<|!/])");
pyre!(PATH_ABS, r#"['"`]((?:~|/|\$\{?HOME\}?(?=/|['"`]))[A-Za-z0-9_./*?\-]*)\\?['"`]"#);
pyre!(PATH_REL, r#"['"`](\.\.?(?=/|['"`])[A-Za-z0-9_./*?\-]*)\\?['"`]"#);
pyre!(FIRST_LITERAL, r#"^\s*(?:'([^'\\\n]*)'|"([^"\\\n]*)"|`([^`\\\n$]*)`)\s*(?:,|$)"#);
pyre!(HOME_OR_ROOT, r"^(?:(?:~|\$\{?HOME\}?)(?:/|$)|/.)");
pyre!(WRITES_CONTENT, r"\.write\s*\(|\.writelines\s*\(|\bprint\b|\bprintf\b|\bsay\b|\bsyswrite\b|\bputs\b|\bfputs\b|\bfwrite\b|<<|dump\s*\(|\.pipe\s*\(|\bwriter\s*\(|\bDictWriter\s*\(|\b(?:stdout|stream|file)\s*=|\bshutil\.copy|\.end\s*\(\s*\S|\bcopyfileobj\b");
pyre!(EMPTY_LIT, r#"^\s*b?(?:''|""|``)\s*$"#);
pyre!(EMPTY_WRITE, r#"\.write\s*\(\s*b?(?:''|"")\s*\)"#);
pyre!(LIT_VALUE, r#"^(?i:[bru]{0,2}(?:'([^'\\\n]*)'|"([^"\\\n]*)"|`([^`\\\n$]*)`))\z"#);
lazy!(NAMED_PATH, format!(
    r"(?<![\w.$@])([$@]?[A-Za-z_]\w*)(?:\s*:\s*[\w.]+)?\s*=(?![=>])\s*(?:pathlib\s*\.\s*)?({LIT})(?:\s*\.\s*(?:expanduser|resolve|absolute)\(\s*\))*[ \t]*(?=[;\n]|$)"
));
pyre!(NAME_SET, r"(?<![\w.$@])([$@]?[A-Za-z_]\w*)(?:\s*:\s*[\w.]+)?\s*(?:[-+*/|.]?=(?![=>])|\bin\b)");
pyre!(NAME_USED, r"(?<![\w.$@])[$@]?[A-Za-z_]\w*(?!\w|\s*=[^=>])");
pyre!(NAME_BOUND, r"\b(?:def\s+\w+\s*\(([^)]*)\)|lambda([^:]*):|as\s+(\w+))");
pyre!(PERL_OPEN, r"\bopen\s+((?:my\s+)?[$\w]+\s*,[^;\n]*)");
pyre!(KEYWORD_ARG, r"^\w+\s*=[^=]");
pyre!(RECEIVER, r#"(['"`])([^'"`\\\n]*)\1(?:\s*\.\s*(?:expanduser|resolve|absolute)\(\s*\))*\s*\)?\s*\.$"#);
pyre!(PERL_MODE, r"^\s*\+?(?:<|>>?)\s*\z");
pyre!(PERL_MODE_PATH, r"^\s*(\+?(?:>>|>|<))\s*(.*)$");
pyre!(FROM_IMPORT, r"\bfrom\s+([\w.]+)\s+import\s+\(?([^\n);]*)");
pyre!(IMPORT_AS, r"\bimport\s+([\w.]+)\s+as\s+(\w+)");
pyre!(REQUIRE_PARTS, r#"\{([^{}]*)\}\s*=\s*require\(\s*['"]([\w:/.-]+)['"]\s*\)"#);
pyre!(IMPORT_PARTS, r#"\bimport\s*\{([^{}]*)\}\s*from\s*['"]([\w:/.-]+)['"]"#);
pyre!(REQUIRE_WHOLE, r#"\b(\w+)\s*=\s*require\(\s*['"]([\w:/.-]+)['"]\s*\)"#);
pyre!(IMPORT_WHOLE, r#"\bimport\s+(?:\*\s+as\s+)?(\w+)\s+from\s*['"]([\w:/.-]+)['"]"#);
pyre!(HEREDOC, r#"(?<!<)<<(?!<)-?\s*(\\?["']?)([A-Za-z_][A-Za-z0-9_]*)["']?"#);

fn g<'t>(c: &fancy_regex::Captures<'t, str>, n: usize) -> &'t str {
    c.get(n).map_or("", |m| m.as_str())
}

/// True for each byte that sits inside a quoted string.
fn string_mask(w: &mut Work, s: &str) -> R<Vec<bool>> {
    w.take(s.len())?;
    let t = s.as_bytes();
    let mut mask = vec![false; t.len()];
    let mut q = 0u8;
    let mut i = 0;
    while i < t.len() {
        let c = t[i];
        if q != 0 {
            mask[i] = true;
            if c == b'\\' {
                if i + 1 < t.len() {
                    mask[i + 1] = true;
                }
                i += 2;
                continue;
            }
            if c == q {
                q = 0;
            }
        } else if matches!(c, b'\'' | b'"' | b'`') {
            q = c;
        }
        i += 1;
    }
    Ok(mask)
}

fn closer(open: &str) -> &str {
    match open {
        "(" => ")",
        "{" => "}",
        "[" => "]",
        "<" => ">",
        x => x,
    }
}

/// Whether the character before position a is part of a name (or one of _$@.)
fn joined_before(s: &str, a: usize) -> bool {
    s[..a].chars().next_back().is_some_and(|c| crate::pyutil::isalnum(c) || "_$@.".contains(c))
}

fn collect_string_literals(w: &mut Work, arg: &str) -> R<Vec<String>> {
    w.take(arg.len())?;
    let mut literals = Vec::new();
    let t = arg.as_bytes();
    let mut i = 0;
    while i < t.len() {
        let ch = t[i];
        if matches!(ch, b'\'' | b'"' | b'`') {
            let (mut value, mut cur, mut esc) = (Vec::new(), i + 1, false);
            while cur < t.len() {
                let inner = t[cur];
                if esc {
                    value.push(inner);
                    esc = false;
                } else if inner == b'\\' {
                    esc = true;
                } else if inner == ch {
                    break;
                } else {
                    value.push(inner);
                }
                cur += 1;
            }
            literals.push(String::from_utf8_lossy(&value).into_owned());
            i = cur + 1;
            continue;
        }
        if matches!(ch, b'q' | b'Q' | b'%') && !joined_before(arg, i) {
            if let Some(c) = re::caps(&QUOTE_LIKE_AT, &arg[i..], 0)? {
                let from = i + c.get(0).map_or(0, |m| m.end());
                if let Some(len) = arg[from..].find(closer(g(&c, 2))) {
                    let body = &arg[from..from + len];
                    if lower(g(&c, 1)).ends_with('w') {
                        literals.extend(split_ws(body));
                    } else {
                        literals.push(body.to_string());
                    }
                    i = from + len + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    Ok(literals)
}

/// The bodies of q(...), qq(...), %q(...) and the words of qw(...), %w[...] outside ordinary quotes.
fn quote_like_bodies(w: &mut Work, text: &str, mask: &[bool]) -> R<Vec<String>> {
    let mut out = Vec::new();
    if !text.contains(['q', '%']) {
        return Ok(out);
    }
    for c in re::all_caps(&QUOTE_LIKE, text)? {
        let Some(m) = c.get(0) else { continue };
        if mask[m.start()] || joined_before(text, m.start()) {
            continue;
        }
        w.take(text.len() / 16)?;
        if let Some(len) = text[m.end()..].find(closer(g(&c, 2))) {
            let body = &text[m.end()..m.end() + len];
            if lower(g(&c, 1)).ends_with('w') {
                out.extend(split_ws(body));
            } else {
                out.push(strip(body).to_string());
            }
        }
    }
    Ok(out)
}

/// Put the parentheses back: name ARGS; becomes name(ARGS);
fn wrap_noparen(w: &mut Work, s: &str) -> R<String> {
    if !NOPAREN.iter().any(|n| s.contains(n)) {
        return Ok(s.to_string());
    }
    let mask = string_mask(w, s)?;
    let t = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 8);
    let (mut last, mut pos) = (0, 0);
    while let Some(c) = re::caps(&NOPAREN_CALL, s, pos)? {
        let Some(m) = c.get(0) else { break };
        w.take(m.end() - pos)?;
        if mask[m.start()] {
            pos = m.start() + 1;
            continue;
        }
        let (mut end, mut depth) = (m.end(), 0);
        while end < t.len() {
            if !mask[end] {
                match t[end] {
                    b';' | b'\n' => break,
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            end += 1;
        }
        out.push_str(&s[last..m.start()]);
        out.push_str(g(&c, 1));
        out.push('(');
        out.push_str(s[m.end()..end].trim_end_matches(isspace));
        out.push(')');
        last = end;
        pos = end;
    }
    out.push_str(&s[last..]);
    Ok(out)
}

/// rx.sub(f, s), except that a match must start outside a string literal.
fn sub_outside(
    w: &mut Work,
    rx: &(impl re::Pat + ?Sized),
    s: &str,
    mut f: impl FnMut(&mut Work, &fancy_regex::Captures<str>) -> R<String>,
) -> R<String> {
    let mask = string_mask(w, s)?;
    let mut out = String::with_capacity(s.len());
    let (mut last, mut pos) = (0, 0);
    while let Some(c) = re::caps(rx, s, pos)? {
        let Some(m) = c.get(0) else { break };
        w.take(m.end() - pos)?;
        if mask.get(m.start()) == Some(&true) {
            pos = m.start() + 1;
            while !s.is_char_boundary(pos) {
                pos += 1;
            }
            continue;
        }
        out.push_str(&s[last..m.start()]);
        out.push_str(&f(w, &c)?);
        last = m.end();
        pos = m.end().max(m.start() + 1);
    }
    out.push_str(&s[last..]);
    Ok(out)
}

fn join_literals(lit_run: &str) -> R<String> {
    let parts: Vec<&str> = re::all(&ONE_LIT, lit_run)?.iter().map(|m| &m.as_str()[1..m.as_str().len() - 1]).collect();
    Ok(match parts.len() {
        0 => String::new(),
        1 => parts[0].to_string(),
        _ => parts
            .iter()
            .enumerate()
            .map(|(i, p)| if i > 0 { p.trim_matches('/') } else { p.trim_end_matches('/') })
            .collect::<Vec<_>>()
            .join("/"),
    })
}

fn too_long_to_fold(s: &str) -> bool {
    s.len() > 20_000 && s.chars().count() > 20_000
}

/// The home folder as each language spells it becomes ~, and string pieces joined together become one literal.
fn fold_script(w: &mut Work, s: &str, home: bool) -> R<String> {
    if s.is_empty() || too_long_to_fold(s) {
        return Ok(s.to_string());
    }
    let mut s = s.to_string();
    if home && (s.contains("HOME") || s.contains("home")) {
        let mask = string_mask(w, &s)?;
        let t = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for m in re::all(&HOME_EXPR, &s)? {
            let (mut a, mut b) = (m.start(), m.end());
            let rep = if mask[a] {
                if a >= 1 && t[a - 1] == b'{' && t.get(b) == Some(&b'}') {
                    a -= 1;
                    b += 1;
                    if a >= 1 && matches!(t[a - 1], b'$' | b'#') {
                        a -= 1;
                    }
                }
                "~"
            } else {
                "'~'"
            };
            if a < last {
                continue;
            }
            out.push_str(&s[last..a]);
            out.push_str(rep);
            last = b;
        }
        out.push_str(&s[last..]);
        s = out;
    }
    if s.contains("__import__") {
        s = re::sub(&IMPORT_CALL, &s, |c| g(c, 2).to_string())?;
    }
    if s.contains("require") {
        s = re::sub(&REQUIRE_RIMRAF, &s, |c| g(c, 1).to_string())?;
    }
    s = wrap_noparen(w, &s)?;
    for _ in 0..8 {
        if !s.contains(['\'', '"', '`']) {
            break; // every fold below joins or unwraps literals
        }
        let prev = s.clone();
        if s.contains('(') {
            s = sub_outside(w, &LIT_WRAPPED, &s, |_, c| Ok(g(c, 1).to_string()))?;
            if s.contains("join") {
                s = sub_outside(w, &LIT_METHOD_JOIN, &s, |_, c| {
                    Ok(format!("'{}'", join_literals(&format!("'{}' , {}", g(c, 2), g(c, 3)))?))
                })?;
            }
            if s.contains("join") || s.contains("resolve") || s.contains("normalize") {
                s = sub_outside(w, &LIT_JOIN, &s, |_, c| {
                    let one = join_literals(g(c, 1))?;
                    Ok(if one.is_empty() { g(c, 0).to_string() } else { format!("'{one}'") })
                })?;
            }
        }
        if s.contains(['+', '.', '/']) {
            s = sub_outside(w, &LIT_CONCAT, &s, |_, c| {
                let (a, b) = (g(c, 2), g(c, 5));
                let slash = g(c, 3) == "/" && !(a.ends_with('/') || b.starts_with('/'));
                Ok(format!("{}{a}{}{b}{}", g(c, 1), if slash { "/" } else { "" }, g(c, 1)))
            })?;
        }
        if s == prev {
            break;
        }
    }
    Ok(s)
}

/// Whether folding could leave a call in this text at all: every marker holds a bracket that is there, or that one of the
/// calls written without them gets.
fn may_call(text: &str) -> bool {
    text.contains('(')
        || text.contains("open")
        || NOPAREN.iter().any(|n| text.contains(n))
}

/// text without its spaces, in lower case, and where each byte of that came from
struct Condensed {
    text: String,
    from: Vec<usize>,
}

fn condense(w: &mut Work, text: &str) -> R<Condensed> {
    w.take(text.len())?;
    let mut out = Condensed { text: String::with_capacity(text.len()), from: Vec::with_capacity(text.len()) };
    for (i, c) in text.char_indices() {
        if !isspace(c) {
            for l in c.to_lowercase() {
                out.text.push(l);
                out.from.resize(out.text.len(), i);
            }
        }
    }
    Ok(out)
}

fn flat(text: &str) -> String {
    lower(&text.chars().filter(|&c| !isspace(c)).collect::<String>())
}

struct Call {
    marker: String,
    arg: String,
    at: usize,
}

/// Each call of a marker: the text between its parentheses, and where it starts. Spaces in the marker are ignored.
fn marker_calls<'m>(w: &mut Work, text: &str, markers: impl IntoIterator<Item = &'m str>) -> R<Vec<Call>> {
    let mut out = Vec::new();
    if !text.contains('(') {
        return Ok(out);
    }
    let c = condense(w, text)?;
    for marker in markers {
        w.take(c.text.len() / 32)?;
        let mut from = 0;
        while let Some(k) = c.text[from..].find(marker) {
            let found = from + k;
            from = found + 1;
            while !c.text.is_char_boundary(from) {
                from += 1;
            }
            let start = c.from[found];
            let before = text[..start].chars().next_back().unwrap_or(' ');
            if marker.starts_with(|x: char| crate::pyutil::isalnum(x)) && isword(before) {
                continue; // system( inside my_system(
            }
            if let Some(arg) = extract_paren_arg(w, text, c.from[found + marker.len() - 1])? {
                out.push(Call { marker: marker.to_string(), arg, at: start });
            }
        }
    }
    Ok(out)
}

/// The text of a call's arguments up to the first comma that is not inside quotes or brackets.
fn first_argument<'a>(w: &mut Work, arg: &'a str) -> R<&'a str> {
    let mask = string_mask(w, arg)?;
    let mut depth = 0i64;
    for (i, c) in arg.bytes().enumerate() {
        if mask[i] {
            continue;
        }
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => return Ok(&arg[..i]),
            _ => {}
        }
    }
    Ok(arg)
}

/// A call whose first argument is one variable stands for the literal value the script gave it.
fn held_literals(w: &mut Work, text: &str, arg: &str) -> R<String> {
    let name = strip(first_argument(w, arg)?);
    if name.is_empty() || !re::has(&ONE_NAME, name)? {
        return Ok(arg.to_string());
    }
    w.take(text.len() + 4_000)?;
    let escaped = name.replace('$', r"\$").replace('@', r"\@");
    let rx = re::build(&re::as_python(&format!(
        r"(?<![\w$@]){escaped}\s*=\s*({LIT}(?:\s*[+.]\s*{LIT})*|\[[^\]]*\]|\([^)]*\))"
    ), true));
    let values: Vec<&str> = re::all_caps(&rx, text)?.iter().map(|c| g(c, 1)).collect();
    Ok(if values.is_empty() { arg.to_string() } else { values.join(" ") })
}

/// The whole first argument of a call when it is one string literal.
fn first_literal(w: &mut Work, arg: &str) -> R<Option<String>> {
    let first = format!("{},", first_argument(w, arg)?);
    Ok(re::caps(&FIRST_LITERAL, &first, 0)?.and_then(|c| (1..4).find_map(|n| c.get(n)).map(|m| m.as_str().to_string())))
}

fn split_call_args(w: &mut Work, arg: &str) -> R<Vec<String>> {
    let mask = string_mask(w, arg)?;
    let (mut depth, mut last, mut out) = (0i64, 0, Vec::new());
    for (i, c) in arg.bytes().enumerate() {
        if mask[i] {
            continue;
        }
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                out.push(strip(&arg[last..i]).to_string());
                last = i + 1;
            }
            _ => {}
        }
    }
    out.push(strip(&arg[last..]).to_string());
    Ok(out)
}

fn lit_value(a: &str) -> R<Option<String>> {
    Ok(re::caps(&LIT_VALUE, strip(a), 0)?.and_then(|c| (1..4).find_map(|n| c.get(n)).map(|m| m.as_str().to_string())))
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

fn alias_delete(module: &str) -> &'static [&'static str] {
    match module {
        "shutil" => &["rmtree"],
        "os" => &["remove", "unlink", "removedirs", "rmdir"],
        "fs" => &["rm", "rmsync", "rmdir", "rmdirsync", "unlink", "unlinksync"],
        "fs/promises" => &["rm", "rmdir", "unlink"],
        "fs-extra" => &["remove", "removesync", "emptydir", "emptydirsync"],
        "rimraf" => &["", "sync", "rimrafsync"],
        "del" => &["", "sync"],
        "fileutils" => &["rm_rf", "rm_r", "rm_f", "rm", "remove_entry", "remove_entry_secure", "remove_dir"],
        _ => &[],
    }
}

/// (exec markers, delete markers) for the names the script imported.
#[derive(Default)]
struct Aliases {
    ex: Vec<String>,
    de: Vec<String>,
}

impl Aliases {
    fn one(&mut self, module: &str, name: &str, alias: &str) {
        let (m, n) = (lower(module).replace("node:", ""), lower(name));
        if alias_exec(&m).contains(&n.as_str()) {
            self.ex.push(lower(alias) + "(");
        }
        if alias_delete(&m).contains(&n.as_str()) {
            self.de.push(lower(alias) + "(");
        }
    }

    fn whole(&mut self, module: &str, alias: &str) {
        let (m, a) = (lower(module).replace("node:", ""), lower(alias));
        self.ex.extend(alias_exec(&m).iter().map(|n| format!("{a}.{n}(")));
        self.de.extend(alias_delete(&m).iter().map(|n| if n.is_empty() { format!("{a}(") } else { format!("{a}.{n}(") }));
    }

    fn of(w: &mut Work, text: &str) -> R<Aliases> {
        let mut out = Aliases::default();
        w.take(text.len() / 2)?;
        let renamed = |p: &[String]| if p.len() >= 3 && p[1] == "as" { p[2].clone() } else { p[0].clone() };
        if text.contains("import") {
            for c in re::all_caps(&FROM_IMPORT, text)? {
                for part in g(&c, 2).split(',') {
                    let p = split_ws(part);
                    if p.len() == 1 && p[0] == "*" {
                        let m = lower(g(&c, 1));
                        out.ex.extend(alias_exec(&m).iter().map(|n| format!("{n}(")));
                        out.de.extend(alias_delete(&m).iter().map(|n| format!("{n}(")));
                    } else if !p.is_empty() {
                        out.one(g(&c, 1), &p[0], &renamed(&p));
                    }
                }
            }
            for c in re::all_caps(&IMPORT_AS, text)? {
                out.whole(g(&c, 1), g(&c, 2));
            }
        }
        if text.contains("require") {
            for c in re::all_caps(&REQUIRE_PARTS, text)? {
                for part in g(&c, 1).split(',') {
                    let p: Vec<&str> = part.split(':').map(strip).collect();
                    if !p[0].is_empty() {
                        out.one(g(&c, 2), p[0], p[p.len() - 1]);
                    }
                }
            }
        }
        if text.contains("import") {
            for c in re::all_caps(&IMPORT_PARTS, text)? {
                for part in g(&c, 1).split(',') {
                    let p = split_ws(part);
                    if !p.is_empty() {
                        out.one(g(&c, 2), &p[0], &renamed(&p));
                    }
                }
            }
        }
        if text.contains("require") {
            for c in re::all_caps(&REQUIRE_WHOLE, text)? {
                out.whole(g(&c, 2), g(&c, 1));
            }
        }
        if text.contains("import") {
            for c in re::all_caps(&IMPORT_WHOLE, text)? {
                out.whole(g(&c, 2), g(&c, 1));
            }
        }
        w.take((out.ex.len() + out.de.len()) * 16)?;
        Ok(out)
    }
}

/// The shell command each exec-style call in a script would run, read three ways.
pub fn library_shell_commands(w: &mut Work, text: &str) -> R<Vec<String>> {
    let joins_qx = ["q'", "q\"", "q`", "%'", "%\"", "%`"].iter().any(|x| text.contains(x));
    if !may_call(text) && !text.contains("qx") && !text.contains("%x") && !joins_qx {
        return Ok(Vec::new());
    }
    let text = fold_script(w, text, true)?;
    let mut out = Vec::new();
    let more = Aliases::of(w, &text)?;
    for call in marker_calls(w, &text, EXEC_MARKERS.iter().copied().chain(more.ex.iter().map(String::as_str)))? {
        let held = held_literals(w, &text, &call.arg)?;
        let lits = collect_string_literals(w, &held)?;
        if !lits.is_empty() {
            w.take(held.len() * 3)?;
            out.push(lits.join(" "));
            out.push(lits.concat());
            if lits.len() > 1 {
                out.push(join_quoted(&lits));
            }
        }
    }
    if text.contains("qx") || text.contains("%x") {
        for c in re::all_caps(&QX, &text)? {
            let from = c.get(0).map_or(0, |m| m.end());
            if let Some(len) = text[from..].find(closer(g(&c, 1))) {
                w.take(len)?;
                out.push(text[from..from + len].to_string());
            }
        }
    }
    Ok(out)
}

/// Put the literal in place of a name the program gives one literal path, once.
fn fill_named_paths(w: &mut Work, s: &str) -> R<String> {
    if too_long_to_fold(s) {
        return Ok(s.to_string());
    }
    w.take(s.len() * 4)?;
    let mut times: HashMap<String, usize> = HashMap::new();
    for c in re::all_caps(&NAME_SET, s)? {
        *times.entry(g(&c, 1).to_string()).or_default() += 1;
    }
    for c in re::all_caps(&NAME_BOUND, s)? {
        let all = format!("{}{}{}", g(&c, 1), g(&c, 2), g(&c, 3));
        for name in all.split(|c| !isword(c)).filter(|x| !x.is_empty()) {
            *times.entry(name.to_string()).or_default() += 2;
        }
    }
    let mut held: HashMap<String, String> = HashMap::new();
    for c in re::all_caps(&NAMED_PATH, s)? {
        if times.get(g(&c, 1)) == Some(&1) {
            held.insert(g(&c, 1).to_string(), g(&c, 2).to_string());
        }
    }
    if held.is_empty() {
        return Ok(s.to_string());
    }
    sub_outside(w, &NAME_USED, s, |w, c| {
        let put = held.get(g(c, 0)).cloned().unwrap_or_else(|| g(c, 0).to_string());
        w.take(put.len())?;
        Ok(put)
    })
}

/// (path literal, mode, content argument) for each write-style call with a literal path. The mode is w (truncate),
/// a (append or update in place), r (read) or ? (unknown).
fn library_write_calls(w: &mut Work, text: &str) -> R<Vec<(String, char, Option<String>)>> {
    let mut out = Vec::new();
    if !may_call(text) {
        return Ok(out);
    }
    let mut s = fold_script(w, text, true)?;
    for _ in 0..3 {
        let filled = fill_named_paths(w, &s)?;
        let next = fold_script(w, &filled, true)?;
        let same = next == s;
        s = next;
        if same {
            break;
        }
    }
    if s.contains("open") {
        s = re::sub(&PERL_OPEN, &s, |c| format!("open({})", g(c, 1)))?;
    }
    for c in marker_calls(w, &s, WRITE_MARKERS)? {
        let args = split_call_args(w, &c.arg)?;
        let call = c.marker.trim_end_matches('(');
        let (mut pos, mut mode_word) = (Vec::new(), None);
        for a in args {
            if re::has(&KEYWORD_ARG, &a)? {
                if let Some((k, v)) = a.split_once('=') {
                    if strip(k) == "mode" {
                        mode_word = Some(v.to_string());
                    }
                }
            } else {
                pos.push(a);
            }
        }
        let mut path = match pos.first() {
            Some(p) => lit_value(p)?,
            None => None,
        };
        // Path('~/x').write_text(''): the path is the literal the method is called on
        let mut receiver = None;
        if c.at > 0 && s.as_bytes()[c.at - 1] == b'.' {
            let from = s[..c.at].char_indices().rev().nth(299).map_or(0, |x| x.0);
            receiver = re::caps(&RECEIVER, &s[from..c.at], 0)?.map(|c| g(&c, 2).to_string());
        }
        if call == "write_text" || call == "write_bytes" {
            if let Some(r) = receiver {
                out.push((r, 'w', Some(pos.first().cloned().unwrap_or_else(|| "?".into()))));
            }
            continue;
        }
        if let Some(r) = receiver.filter(|_| call == "open" || call == "truncate") {
            pos.insert(0, format!("'{r}'"));
            path = Some(r);
        }
        let second = match pos.get(1) {
            Some(p) => lit_value(p)?,
            None => None,
        };
        if call == "open" {
            if let Some(sec) = &second {
                let one = if sec.is_empty() { "x" } else { sec };
                if pos.len() >= 3 && re::has(&PERL_MODE, one)? {
                    if let Some(p3) = lit_value(&pos[2])? {
                        let mode = strip(sec);
                        let m = match mode {
                            ">" | "+>" => 'w',
                            _ if mode.contains(">>") || mode.contains("+<") => 'a',
                            _ => 'r',
                        };
                        out.push((p3, m, None));
                    }
                    continue;
                }
                let lead = sec.trim_start_matches(isspace);
                let lead = lead.strip_prefix('+').unwrap_or(lead);
                if pos.len() == 2 && lead.starts_with(['<', '>']) && lit_value(&pos[0])?.is_none() {
                    if let Some(c) = re::caps(&PERL_MODE_PATH, sec, 0)?.filter(|c| !g(c, 2).is_empty()) {
                        let m = match g(&c, 1) {
                            ">" | "+>" => 'w',
                            "<" => 'r',
                            _ => 'a',
                        };
                        out.push((strip(g(&c, 2)).to_string(), m, None));
                    }
                    continue;
                }
            }
        }
        let Some(path) = path else { continue };
        match call {
            "open" | "opensync" | "fopen" => {
                let value = if pos.len() > 1 {
                    second
                } else if let Some(m) = &mode_word {
                    lit_value(m)?
                } else {
                    Some(String::new())
                };
                let mode = match value {
                    None => '?',
                    Some(v) if v.is_empty() || (v.starts_with('r') && !v.contains('+')) => 'r',
                    Some(v) if v.starts_with('w') => 'w',
                    Some(_) => 'a',
                };
                out.push((path, mode, None));
            }
            "sysopen" => out.push((path, '?', None)),
            "truncate" | "truncatesync" => {
                let rest = pos.get(1).map_or("0", |x| strip(x));
                out.push((path, if rest == "0" || rest.is_empty() { 'w' } else { 'a' }, Some("''".into())));
            }
            "appendfilesync" | "appendfile" => out.push((path, 'a', None)),
            _ => out.push((path, 'w', Some(pos.get(1).cloned().unwrap_or_else(|| "?".into())))),
        }
    }
    Ok(out)
}

/// The program text of python -c, perl -e/-E, ruby -e, node -e/-p/--eval, php -r.
fn interpreter_scripts(base: &str, args: &[String]) -> Vec<String> {
    let is = |p: &str| base.starts_with(p);
    let flags = if is("python") { "c" } else if is("perl") { "eE" } else if is("ruby") { "e" } else if is("node") { "ep" } else { "r" };
    let glued = if is("perl") { "MmIiFxdD" } else if is("ruby") { "rIC" } else if is("python") { "mWX" } else if is("node") { "r" } else { "" };
    let mut scripts = Vec::new();
    let mut i = 0;
    let next = |i: usize| args.get(i).cloned().unwrap_or_default();
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if let Some(long) = a.strip_prefix("--") {
            let (name, val) = long.split_once('=').map_or((long, None), |(n, v)| (n, Some(v)));
            if (["eval", "print", "command"].contains(&name) && (is("node") || is("python"))) || (name == "eval" && is("ruby")) {
                match val {
                    Some(v) => scripts.push(v.to_string()),
                    None => {
                        scripts.push(next(i));
                        i += 1;
                    }
                }
            }
            continue;
        }
        if !(a.starts_with('-') && a.len() > 1) {
            break; // the program is a file; later -c or -e belong to it
        }
        for (k, ch) in a.char_indices().skip(1) {
            let rest = &a[k + ch.len_utf8()..];
            if flags.contains(ch) {
                if rest.is_empty() {
                    scripts.push(next(i));
                    i += 1;
                } else {
                    scripts.push(rest.to_string());
                }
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

/// base matches one of the interpreters a here-document can be a program for
fn runs_body(base: &str) -> bool {
    let rest = |p: &str| base.strip_prefix(p).is_some_and(|r| r.chars().all(|c| c.is_ascii_digit() || c == '.'));
    ["python", "pypy", "perl", "ruby", "php", "tclsh"].iter().any(|p| rest(p))
        || ["node", "nodejs", "osascript", "awk", "gawk", "mawk"].contains(&base)
}

/// (the shell text without here-document bodies that are only data, the bodies that are programs, those of them whose
/// backticks and $(...) run a command)
pub fn strip_heredoc_bodies(w: &mut Work, text: &str) -> R<(String, String, String)> {
    if !text.contains("<<") {
        return Ok((text.to_string(), String::new(), String::new()));
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let (mut out, mut programs, mut substs): (Vec<&str>, Vec<String>, Vec<String>) = Default::default();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        out.push(line);
        i += 1;
        w.take(line.len())?;
        if !line.contains("<<") {
            continue;
        }
        let Some(c) = re::caps(&HEREDOC, line, 0)? else { continue };
        let (delim, quoted) = (g(&c, 2), !g(&c, 1).is_empty());
        let bases: Vec<String> = tokenize(w, line)?.unwrap_or_default().iter().map(|t| base_name(t)).collect();
        let shell_body = bases.iter().any(|b| super::nested_shell(b));
        let lang = bases.iter().find(|b| super::nested_shell(b) || runs_body(b));
        let from = i;
        while i < lines.len() && strip(lines[i]) != delim {
            w.take(lines[i].len())?;
            i += 1;
        }
        let body = &lines[from..i];
        let terminated = i < lines.len();
        if !terminated || shell_body {
            out.extend(body);
        } else if let Some(lang) = lang {
            let whole = body.join("\n");
            w.take(whole.len() * 4)?;
            let mut acts = false;
            for b in body {
                let f = flat(b);
                acts |= EXEC_MARKERS.iter().chain(DELETE_MARKERS).any(|m| f.contains(m))
                    || b.contains('`')
                    || f.contains("qx")
                    || f.contains("%x");
            }
            if !acts {
                let f = flat(&whole);
                let more = Aliases::of(w, &whole)?;
                acts = more.ex.iter().chain(&more.de).any(|m| f.contains(m.as_str()));
            }
            if acts {
                let ticks = ["perl", "ruby", "php"].iter().any(|p| lang.starts_with(p));
                if !quoted || ticks {
                    substs.push(whole.clone());
                }
                programs.push(whole); // a call can span lines: keep the whole program
            }
        }
        if terminated {
            out.push(lines[i]);
            i += 1;
        }
    }
    Ok((out.join("\n"), programs.join("\n"), substs.join("\n")))
}

const TREE: [&str; 9] =
    ["rmtree", "rm_rf", "rm_r(", "remove_tree", "remove_entry", "removedirs", "rmsync", "remove_dir", "rimraf"];
const TREE_CALLS: [&str; 9] =
    ["rmtree(", "rm_rf(", "rm_r(", "rmsync(", "removedirs(", "remove_tree(", "remove_entry", "remove_dir(", "rimraf"];

impl Guard {
    /// `executed`: the text is a program that is really being run, not text that merely mentions a call.
    pub(super) fn library_delete_reason(&mut self, text: &str, executed: bool) -> R<Option<Hit>> {
        if !may_call(text) {
            return Ok(None);
        }
        let with_home = fold_script(&mut self.w, text, true)?;
        let condensed = flat(&with_home);
        let more = Aliases::of(&mut self.w, &with_home)?;
        let markers = DELETE_MARKERS.iter().copied().chain(more.de.iter().map(String::as_str));
        let calls = marker_calls(&mut self.w, &with_home, markers)?;
        let deletes = !calls.is_empty() || DELETE_MARKERS.iter().any(|m| condensed.contains(m));
        let moves = MOVE_MARKERS.iter().any(|m| condensed.contains(m));
        if !(deletes || moves) {
            return Ok(None);
        }
        let plain = fold_script(&mut self.w, text, false)?;
        let outside = |w: &mut Work, rx: &re::Exact, s: &str, mask: &[bool], out: &mut Vec<String>| -> R<()> {
            w.take(s.len())?;
            for c in re::all_caps(rx, s)? {
                if c.get(0).is_some_and(|m| !mask[m.start()]) {
                    out.push(g(&c, 1).to_string());
                }
            }
            Ok(())
        };
        let mut cands = Vec::new();
        let mask = string_mask(&mut self.w, &plain)?;
        outside(&mut self.w, &PATH_ABS, &plain, &mask, &mut cands)?;
        let moved = marker_calls(&mut self.w, &with_home, MOVE_MARKERS)?;
        for c in calls.iter().chain(&moved) {
            let mut arg = c.arg.as_str();
            if executed && c.marker.starts_with('.') && strip(arg).is_empty() {
                // (Path.home() / '.ssh').unlink(): the path is what the method is called on
                let from = with_home[..c.at].rfind([';', '\n']).map_or(0, |k| k + 1);
                arg = &with_home[from..c.at];
            }
            let held = held_literals(&mut self.w, &with_home, arg)?;
            let held_mask = string_mask(&mut self.w, &held)?;
            outside(&mut self.w, &PATH_ABS, &held, &held_mask, &mut cands)?;
            for b in quote_like_bodies(&mut self.w, &held, &held_mask)? {
                if re::has(&HOME_OR_ROOT, &b)? {
                    cands.push(b);
                }
            }
            if executed {
                outside(&mut self.w, &PATH_REL, &held, &held_mask, &mut cands)?;
                cands.extend(first_literal(&mut self.w, &held)?.filter(|f| !f.is_empty()));
            }
        }
        let recursive = moves || condensed.contains("recursive") || TREE_CALLS.iter().any(|m| condensed.contains(m));
        let verb = if moves && !deletes { "move" } else { "delete" };
        let mut seen = HashSet::new();
        for c in cands {
            if !seen.insert(c.clone()) {
                continue;
            }
            let Some(r) = self.resolve(&c)? else { continue };
            if let Some(s) = self.system_hit(&r)? {
                return Ok(hit("SYSTEM_PATH", format!("a library {verb} call targeting a system path ({s})")));
            }
            let p = match self.self_or_ancestor(&r, recursive)? {
                Some(p) => Some(p),
                None if deletes => self.under_guarded(&r)?,
                None => self.control_hit(&r),
            };
            if let Some(p) = p {
                return Ok(hit("PROTECTED", format!("a library {verb} call on a protected path ({p})")));
            }
        }
        if !executed {
            return Ok(None);
        }
        // a recursive delete whose whole first argument is one literal path that leaves the allowed roots
        for call in &calls {
            if !TREE.iter().any(|k| call.marker.contains(k)) && !lower(&call.arg).contains("recursive") {
                continue;
            }
            let held = held_literals(&mut self.w, &with_home, &call.arg)?;
            let Some(c) = first_literal(&mut self.w, &held)?.filter(|c| !c.is_empty()) else { continue };
            let Some(r) = self.resolve(&c)? else { continue };
            if self.session_folder_itself(std::slice::from_ref(&c))?.is_some()
                || !(self.inside_allowed_real(&r, &c)? || super::reproducible(&r, None))
            {
                return Ok(hit(SOFT, format!("a library recursive delete outside the allowed roots ({c})")));
            }
        }
        Ok(None)
    }

    fn library_write_reason(&mut self, text: &str) -> R<Option<Hit>> {
        let calls = library_write_calls(&mut self.w, text)?;
        if calls.is_empty() {
            return Ok(None);
        }
        // .write('') puts nothing in the file, so it does not count as content
        let folded = fold_script(&mut self.w, text, true)?;
        let folded = re::sub(&EMPTY_WRITE, &folded, |_| String::new())?;
        let writes_content = re::has(&WRITES_CONTENT, &folded)?;
        for (path, mode, data) in calls {
            if mode == 'r' {
                continue;
            }
            if let Some(h) = self.control_hit_forms(&path)? {
                return Ok(hit("CONTROL_FILE", format!("a library write over a control file ({h})")));
            }
            if mode != 'w' {
                continue;
            }
            let empties = match &data {
                None => !writes_content,
                Some(d) => d != "?" && re::has(&EMPTY_LIT, d)?,
            };
            if empties {
                if let Some(f) = self.guarded_write_target(&path)? {
                    return Ok(hit("PROTECTED", format!("a library write emptying a file inside a protected path ({f})")));
                }
            }
        }
        Ok(None)
    }

    /// A program's text, from -c/-e or from stdin: its deletes, and the shell commands it runs.
    pub(super) fn interpreter_text_effects(&mut self, script: &str, depth: usize) -> R<Option<Hit>> {
        if let Some(h) = self.library_delete_reason(script, true)? {
            return Ok(Some(h));
        }
        if let Some(h) = self.library_write_reason(script)? {
            return Ok(Some(h));
        }
        for inner in library_shell_commands(&mut self.w, script)? {
            if let Some(mut h) = self.scan(&inner, depth + 1, "", "")? {
                h.reason.push_str(", run through a library exec call");
                return Ok(Some(h));
            }
        }
        Ok(None)
    }

    pub(super) fn interpreter_effects(&mut self, base: &str, args: &[String], depth: usize) -> R<Option<Hit>> {
        for script in interpreter_scripts(base, args) {
            if let Some(h) = self.interpreter_text_effects(&script, depth)? {
                return Ok(Some(h));
            }
        }
        Ok(None)
    }
}
