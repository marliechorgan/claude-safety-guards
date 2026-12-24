//! guards/credential-guard.sh: the Python inside it. A read that would bring a private key, a cloud credential or the values in a
//! secrets file into the conversation is refused.

use crate::disk;
use crate::pyutil::{self, basename, normpath, st, strip};
use crate::re::{self, exact};
use crate::reader::{
    assignment, assigns, dirname, flag_holding, flag_with, flat_text, fold, has_space, interpreter, join, joined, once, operands, override_of,
    texts, tokenize, Ctx, Front, Reader, Redir, Scan, Stop, Tok, PLAIN_WORDS, R, SHELLS, TOO_MUCH, W, WRAPPERS,
};
use crate::{block, truthy, Override, Settings, Turn, Verdict, ALLOW};
use serde_json::Value;
use std::collections::HashSet;
use std::rc::Rc;

const PRIV: &str = "PRIVATE-KEY";
const CLOUD: &str = "CLOUD-CREDENTIALS";
const OTHER: &str = "CREDENTIAL-FILE";
const SECRET: &str = "SECRET-FILE";
/// The reader failed on a text that names one of them.
const UNREAD: &str = "UNREADABLE-COMMAND";
/// Stands for a current folder that cannot be worked out.
const NOWHERE: &str = "/folder-not-known";

fn hint(cls: &str) -> &'static str {
    match cls {
        UNREAD => "split it into single commands, each with its quotes closed and without unusual characters, so that the one that names the file can be judged by itself",
        PRIV => "never print or copy a private key; to check or use a key, ssh/ssh-add/ssh-keygen -l -f <key> work without showing it, and the .pub file can be read freely",
        CLOUD => "do not read cloud credential files; use the provider CLI with the configured profile (aws s3 ls, aws sts get-caller-identity) so the secret is used without entering the conversation",
        SECRET => "the names alone can be listed (grep -oE '^[A-Za-z_0-9]+=' FILE), or every value hidden (sed 's/=.*/=x/' FILE), a template such as .env.example can be read, and the values can be used without showing them (set -a; . ./.env; set +a, or KEY=$(grep '^KEY=' FILE | cut -d= -f2-))",
        _ => "do not read or copy this file, which the credential_paths setting protects; run the tool that uses it, or ask the user for the one value you need",
    }
}

const CAT_LIKE: [&str; 55] = [
    "cat", "tac", "head", "tail", "less", "more", "most", "bat", "batcat", "nl", "strings", "xxd", "hexdump", "od", "base64", "b64encode",
    "uuencode", "cut", "sort", "uniq", "paste", "column", "fold", "fmt", "rev", "plutil", "diff", "cmp", "vimdiff", "pr", "expand",
    "unexpand", "tee_", "gzip", "bzip2", "xz", "zstd", "iconv", "shuf", "gshuf", "comm", "join", "look", "zcat", "gzcat", "zless", "zmore",
    "bzcat", "xzcat", "zstdcat", "colrm", "col", "tsort", "ptx", "hd",
];
const GREPS: [&str; 7] = ["grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"];
const GREP_VAL: [&str; 24] = [
    "-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--regexp", "--file", "--max-count", "--include", "--exclude", "--exclude-dir",
    "--context", "--after-context", "--before-context", "-g", "--glob", "-t", "--type", "-T", "--type-not", "--max-depth",
];
const SCRIPTERS: [&str; 7] = ["sed", "gsed", "awk", "gawk", "mawk", "jq", "yq"];
/// These print an argument they are given, or a part of it.
const ARG_PRINTERS: [&str; 13] = [
    "echo", "printf", "print", "basename", "dirname", "expr", "seq", "figlet", "banner", "cowsay", "yes", "realpath", "readlink",
];
const COPY_READERS: [&str; 7] = ["cp", "gcp", "install", "ginstall", "rsync", "ditto", "scp"];
const RIPGREPS: [&str; 3] = ["rg", "ag", "ack"];

/// FILTERS: they pass what they read on to stdout.
fn filter(verb: &str) -> bool {
    CAT_LIKE.contains(&verb) || GREPS.contains(&verb) || SCRIPTERS.contains(&verb) || ["tr", "tee", "dd", "iconv"].contains(&verb)
}

/// VALOPTS: options of a filter that take the next word.
fn value_options(verb: &str) -> &'static [&'static str] {
    match verb {
        "head" | "tail" => &["-n", "-c", "--lines", "--bytes"],
        "cut" => &["-d", "-f", "-c", "-b"],
        "sort" => &["-k", "-t", "-o", "-S", "-T"],
        "strings" => &["-n", "-t", "-e"],
        "xxd" => &["-l", "-s", "-c", "-g", "-o"],
        "hexdump" => &["-n", "-s", "-e", "-f"],
        "od" => &["-N", "-j", "-t", "-A", "-w"],
        "column" => &["-s", "-c", "-o"],
        "fold" => &["-w"],
        "iconv" => &["-f", "-t", "-o"],
        "shuf" => &["-n", "-o", "-i"],
        "join" => &["-1", "-2", "-t", "-o", "-a", "-v", "-e", "-j"],
        "less" => &["-p", "-P"],
        "nl" => &["-b", "-n", "-w", "-s", "-v", "-i", "-d", "-f", "-h", "-l"],
        "pr" => &["-l", "-w", "-h", "-o"],
        "base64" => &["-b", "-o", "-w"],
        _ => &[],
    }
}

fn copy_options(verb: &str) -> &'static [&'static str] {
    match verb {
        "cp" => &["-t", "--target-directory", "-S", "--suffix"],
        "scp" => &["-i", "-F", "-o", "-P", "-l", "-c", "-J", "-S", "-D"],
        "rsync" => &[
            "-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--backup-dir", "--exclude-from", "--include-from", "--log-file",
            "-M", "--rsync-path", "--port", "--partial-dir", "-T",
        ],
        "install" => &["-m", "-o", "-g", "-S", "-t", "--target-directory"],
        _ => &[],
    }
}

/// One piece of a pattern that matches names only, and a grep -o pattern made of them: ^[A-Z_]+=, ^(A|B)=, ^A_[A-Z]*\|^B_[A-Z]*
macro_rules! atom {
    () => {
        r"(?:\[[\w-]+\]|\[\^[^\]\[\\]*=[^\]\[\\]*\]|\\[ws+?]|[\w*+?# ])"
    };
}
macro_rules! name {
    () => {
        concat!(r"\^(?:", atom!(), r"|\\?\((?:", atom!(), r"|\\?\|)*\\?\))*(?:=|\(\?==\))?")
    };
}
/// A sed script whose first act on each line is to drop or replace everything after the first =.
macro_rules! mask {
    ($what:expr) => {
        concat!(r"^(?:/[^/]*/d\s*[;\n]\s*)*s([/|#,:])(?:", $what, r")(?:(?!\1)[^\\&\n])*\1[gp]*\s*(?:[;\n](?!\s*[rRwWe]\b)|\Z)")
    };
}

exact!(GLOBCH, r"[*?\[]");
exact!(UNKNOWN_PART, r"\$\{[^}]*\}|\$\w+|\$\([^()]*\)|`[^`]*`|\$\(|`");
exact!(BRACES, r"\{([^{}]*,[^{}]*)\}");
exact!(NAME_PATTERN, concat!("^", name!(), r"(?:\\?\|", name!(), r")*\Z"));
exact!(
    GREP_ONLY,
    concat!(
        r"(?s)^(?:-(?:[oEnhHiwxaPFGRsINe]|r)+|--(?:only-matching|(?:extended|basic|perl)-regexp|fixed-strings|ignore-case|no-filename|",
        r"with-filename|line-number|no-messages|recursive|text|word-regexp|colou?r|colou?r=\w+|regexp|",
        r"(?:regexp|include|exclude|exclude-dir|glob)=.*)|--?)\Z"
    )
);
exact!(RECURSES, r"^-\w*r");
exact!(SED_MASK_E, mask!(r"=\.[*+]\$?\1|\(=\)\.[*+]\$?\1\\1|\^?\(\[\^=\][*+](?:\)=|=\))\.\*\$?\1\\1"));
exact!(SED_MASK, mask!(r"=\.\*\$?\1|\\\(=\\\)\.\*\$?\1\\1|\^?\\\(\[\^=\]\*(?:\\\)=|=\\\))\.\*\$?\1\\1"));
exact!(SED_NAMES, concat!(r"^s([/|#,:])\^\\?\(", atom!(), r"+=?\\?\)=?\.\*\$?\1\\1(?:(?!\1)[^\\&\n])*\1p\s*\Z"));
exact!(WRITTEN_OUT, r"^(?:\\?[(|)]|[\w-]|\\b|=(?=\\?[|)]|\Z))+\Z");
exact!(LONG_WORD, r"[\w-]{3}");
exact!(B_OR_EQ, r"\\b|=");
exact!(GROUP, r"\([^()]*\)");
exact!(FIRST_CHAR, r"\b([A-Za-z_]\w*)\s*=\s*substr\(\$\d+, ?1, ?1\)\s*;");
exact!(
    NO_VALUE,
    r#"length\(\$\d+\)|(?:\$\d+|substr\(\$\d+, ?1, ?1\))\s*[!=]=\s*"(?:[^"\\]|\\.)*"|\$\d+\s*!?~\s*/(?:[^/\\]|\\.)*/"#
);
exact!(AWK_FLAGS, r" -F| --f| -v| --a| -f");
exact!(OTHER_SPLIT, r"\bFS\b|\bsplit\b|\bRS\b");
exact!(SPLIT_AT_EQ, r" -F ?= ");
exact!(ONE_BLOCK, r"^(?:[^{}]*\{[^{}]*\}\s*)\Z");
exact!(FIELDS, r"\$\w*");
exact!(PRINTS_ALL, r"\bprint\s*(?:[;}]|\Z)|\bgetline\b|\bsystem\b");
exact!(XARGS_KNOWN, r"^(?:-0|-r|-x|--null|--no-run-if-empty|-[InPLsdERS].+)\Z");
exact!(SHOWN_DEVICE, r"^/dev/(?!null)");
exact!(REMOTE, r"^[^/~$.][^/]*:");
// A call in another language that hands its text to a shell, still open at the end of the match, and a string literal
// (not find's -exec COMMAND, which a list of example commands may hold).
exact!(
    RUNS_SHELL,
    concat!(
        r"(?i)\b(?!(?<=\s-)exec(?:dir)?\s+[\w./])(?:system|popen\w*|exec\w*|spawn\w*|run|call|check_call|check_output|getoutput|",
        r"getstatusoutput|shell_exec|passthru)\b[^;)]{0,400}\Z"
    )
);
exact!(CODE_LIT, r#"'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`[^`\n]*`|(?:%x|\bqx|%q|\bqq?)\s*[({\[][^)}\]\n]*[)}\]]"#);
exact!(CODE_HOME, r#"\$ENV\{['"]?HOME['"]?\}|#\{(?:Dir\.home|ENV\[['"]HOME['"]\])\}"#);
exact!(GETLINE, r"^\s*\|\s*getline");
exact!(LIT_ENDS, r"(?s)^(?:%?\w+\s*)?.|.\Z");
exact!(ESCAPED_QUOTE, r#"\\(['"])"#);
exact!(FILE_URL, r"(?i)^file:(//(localhost)?)?");
exact!(LONG_VALUE, r"(?s)^(--[a-z-]+)=(.*)\Z");
exact!(FORM_FILE, r"=[@<]([^;]+)");
exact!(FORM_FILE_ONLY, r"^@([^;]+)");
exact!(URLENCODE_FILE, r"^[^=]*@(.+)\Z");
exact!(RUNS_CODE, r"^(?:-[A-Za-z0-9]*[ceEpr]\Z|--(?:eval|print)\Z)");
exact!(GLUED_CODE, r"(?s)^(?:--eval=|-[A-Za-z]{0,3}?[ceEr])(.+)");
exact!(GLOB_SPLIT, r"[\s,]+(?![^{]*\})");

struct Finding {
    cls: &'static str,
    why: String,
    verb: String,
}

struct Store {
    /// the folder's spellings, each as its folded parts
    spells: Vec<Vec<String>>,
    names: Vec<String>,
    exempt: Vec<String>,
    cls: &'static str,
    /// whether a read of the folder itself counts
    whole: bool,
}

struct Credential {
    r: Reader,
    stores: Vec<Store>,
    /// entries with no folder: file names protected in any folder, and exempt names
    named: Vec<String>,
    named_exempt: Vec<String>,
    /// a file's second name, given in this command, and its first names; in the order they were given
    links: Vec<(String, Vec<String>)>,
    findings: Vec<Finding>,
    /// the last command run_statement judged
    last: Option<(String, Vec<W>)>,
}

/// p relative to the home folder ("" for the home folder itself), or None when it is not below it
fn under_home(p: &str, homes: &[String]) -> Option<String> {
    let pf = fold(p);
    let pf = pf.trim_end_matches('/');
    for h in homes {
        let hf = fold(h);
        let hf = hf.trim_end_matches('/');
        if pf == hf {
            return Some(String::new());
        }
        if let Some(rest) = pf.strip_prefix(hf).and_then(|r| r.strip_prefix('/')) {
            return Some(rest.into());
        }
    }
    None
}

fn class_of(rel: &str) -> &'static str {
    match rel {
        ".ssh" | ".gnupg" => PRIV,
        ".aws" | ".azure" | ".config/gcloud" | ".oci" => CLOUD,
        _ => OTHER,
    }
}

/// [(letter, value or "")] of a command's options, read as getopt does. None when one is not known.
fn short_options(ts: &[String], takes: &str, flags: &str) -> Option<Vec<(char, String)>> {
    let long = |name: &str| match name {
        "--delimiter" => Some('d'),
        "--fields" => Some('f'),
        "--only-delimited" => Some('s'),
        "--expression" => Some('e'),
        "--quiet" | "--silent" => Some('n'),
        "--regexp-extended" => Some('E'),
        _ => None,
    };
    let mut out = Vec::new();
    let mut k = 0;
    while k < ts.len() {
        let x = &ts[k];
        k += 1;
        if x == "--" {
            break;
        }
        if x.starts_with("--") {
            let (name, given) = x.split_once('=').map_or((x.as_str(), None), |(n, v)| (n, Some(v.to_string())));
            let c = long(name).filter(|&c| takes.contains(c) || flags.contains(c))?;
            let val = match given {
                Some(v) => v,
                None if takes.contains(c) => {
                    k += 1;
                    ts.get(k - 1).cloned().unwrap_or_default()
                }
                None => String::new(),
            };
            out.push((c, val));
        } else if x.len() > 1 && x.starts_with('-') {
            for (n, c) in x.char_indices().skip(1) {
                if takes.contains(c) {
                    let mut val = x[n + c.len_utf8()..].to_string();
                    if val.is_empty() {
                        val = ts.get(k).cloned().unwrap_or_default();
                        k += 1;
                    }
                    out.push((c, val));
                    break;
                }
                if !flags.contains(c) {
                    return None;
                }
                out.push((c, String::new()));
            }
        }
    }
    Some(out)
}

/// A grep -o pattern of whole words written out (API_KEY, (API|DB)_KEY=): it can print only what the command says itself. Each
/// word needs three characters, for a list of single letters would spell a value.
fn plain_names(pattern: &str) -> R<bool> {
    if !WRITTEN_OUT.has(pattern)? {
        return Ok(false);
    }
    let p = B_OR_EQ.sub(pattern, |_| String::new())?.replace('\\', "");
    let long = |s: &str| LONG_WORD.has(s).unwrap_or(false);
    let outer = GROUP.sub(&p, |c| {
        let g = c.get(0).map_or("", |m| m.as_str());
        if g[1..g.len() - 1].split('|').all(long) { "+++".into() } else { "/".into() }
    })?;
    Ok(outer.split('|').all(|x| long(x) || x.contains("+++")))
}

struct Grep {
    quiet: bool,
    only: bool,
    pats: Vec<String>,
    ops: Vec<W>,
    globs: Vec<String>,
}

/// grep -q/-c/-l (and rg's -q/-c/-l) print no line of the file, so they are not reads.
fn grep_parts(verb: &str, args: &[W]) -> Grep {
    let rg = RIPGREPS.contains(&verb);
    let short_quiet = |c: char| (if rg { "qcl" } else { "qclL" }).contains(c);
    let mut g = Grep { quiet: false, only: false, pats: Vec::new(), ops: Vec::new(), globs: Vec::new() };
    let mut explicit = false;
    let mut k = 0;
    while k < args.len() {
        let t = args[k].text.as_str();
        let next = args.get(k + 1).map(|a| a.text.clone());
        if t == "--" {
            g.ops.extend_from_slice(&args[k + 1..]);
            break;
        }
        if let (true, Some(next)) = (["-e", "--regexp", "-f", "--file"].contains(&t), &next) {
            explicit = true;
            g.pats.push(next.clone());
            k += 2;
            continue;
        }
        if let Some(p) = t.strip_prefix("--regexp=").or_else(|| t.strip_prefix("--file=")) {
            explicit = true;
            g.pats.push(p.into());
            k += 1;
            continue;
        }
        if let (true, Some(next)) = (GREP_VAL.contains(&t), &next) {
            if ["--include", "-g", "--glob"].contains(&t) {
                g.globs.push(next.clone());
            }
            k += 2;
            continue;
        }
        if t.starts_with("--") {
            g.only |= t == "--only-matching";
            if let Some(x) = t.strip_prefix("--include=").or_else(|| t.strip_prefix("--glob=")) {
                g.globs.push(x.into());
            }
            g.quiet |= ["--quiet", "--silent", "--count", "--files-with-matches"].contains(&t) || (!rg && t == "--files-without-match");
            k += 1;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 && !args[k].quoted {
            let mut letters = &t[1..];
            // the rest of the word belongs to this letter
            if let Some(cut) = letters.find(|c| "efmABCdD".contains(c)) {
                let value = matches!(letters.as_bytes()[cut], b'e' | b'f');
                let rest = &letters[cut + 1..];
                if value || !rest.is_empty() {
                    letters = &letters[..if value { cut } else { cut + 1 }];
                    g.only |= letters.contains('o');
                    g.quiet |= letters.contains(short_quiet);
                    k += 1;
                    if value {
                        explicit = true;
                        if !rest.is_empty() {
                            g.pats.push(rest.into());
                        } else {
                            g.pats.extend(next);
                            k += 1;
                        }
                    }
                    continue;
                }
            }
            g.only |= letters.contains('o');
            g.quiet |= letters.contains(short_quiet);
            if letters.chars().count() > 1 && letters.ends_with(['m', 'A', 'B', 'C']) && next.is_some() {
                k += 1;
            }
            k += 1;
            continue;
        }
        g.ops.push(args[k].clone());
        k += 1;
    }
    if !explicit && !g.ops.is_empty() {
        g.pats = vec![g.ops.remove(0).text.clone()]; // the first operand is the pattern
    }
    g
}

/// The command a statement runs, by a quick look past assignments and wrappers ("" when there is none).
fn head_name(words: &[W]) -> &str {
    words
        .iter()
        .map(|w| basename(&w.text))
        .find(|b| *b != "env" && !WRAPPERS.contains(b) && !assigns(b, true))
        .unwrap_or("")
}

/// What a tar that creates or adds to an archive packs: (the -C folders in force, operand).
fn tar_members(args: &[W]) -> Vec<(Vec<String>, W)> {
    let (mut creating, mut dirs, mut take, mut out) = (false, Vec::<String>::new(), Vec::<char>::new(), Vec::new());
    for (k, a) in args.iter().enumerate() {
        let t = a.text.as_str();
        if !take.is_empty() {
            if take.remove(0) == 'C' {
                dirs.push(t.into());
            }
        } else if t.starts_with("--") {
            let (name, val) = t.split_once('=').map_or((t, None), |(n, v)| (n, Some(v)));
            if name == "--append" || name == "--update" || (name.len() > 4 && "--create".starts_with(name)) {
                creating = true;
            } else if name == "--cd" || (name.len() > 5 && "--directory".starts_with(name)) {
                match val {
                    Some(v) => dirs.push(v.into()),
                    None => take = vec!['C'],
                }
            } else if val.is_none()
                && [
                    "--file", "--files-from", "--exclude", "--exclude-from", "--transform", "--use-compress-program", "--format", "--include",
                ]
                .contains(&name)
            {
                take = vec!['-'];
            }
        } else if k == 0 || (t.starts_with('-') && t.len() > 1) {
            let letters = t.trim_start_matches('-');
            for (j, c) in letters.char_indices() {
                if "cru".contains(c) {
                    creating = true;
                } else if "fCTXb".contains(c) {
                    // the letters that take a value in every tar; another one's value is judged as a file
                    if !t.starts_with('-') {
                        take.push(c); // tar cfC FILE FOLDER: the values follow in order
                        continue;
                    }
                    let rest = &letters[j + 1..];
                    if rest.is_empty() {
                        take = vec![c];
                    } else if c == 'C' {
                        dirs.push(rest.into());
                    }
                    break;
                }
            }
        } else {
            out.push((dirs.clone(), a.clone()));
        }
    }
    if creating { out } else { Vec::new() }
}

/// What a tar that creates an archive packs, by the simpler reading of 0.7.0. It counts as well, so the reading above only adds.
fn tar_operands(args: &[W]) -> Vec<W> {
    let first = args.first().map_or("", |a| a.text.as_str());
    let creates = !first.starts_with("--") && (flag_with(first, "c", false) || flag_with(&format!("-{first}"), "c", false));
    if !creates && !args.iter().any(|a| a.text == "--create") {
        return Vec::new();
    }
    let (mut out, mut skip) = (Vec::new(), false);
    for (k, a) in args.iter().enumerate() {
        let t = a.text.as_str();
        if skip {
            skip = false;
        } else if k == 0 && !t.starts_with("--") {
            skip = t.contains('f');
        } else if ["-f", "--file", "-C", "--directory", "-T", "--files-from", "-X", "--exclude-from", "--exclude"].contains(&t) {
            skip = true;
        } else if !t.starts_with('-') || a.quoted {
            out.push(a.clone());
        }
    }
    out
}

/// p[at:] in characters, as Python slices: an index below 0 counts from the end.
fn slice_from(p: &str, at: i64) -> String {
    let c: Vec<char> = p.chars().collect();
    let n = c.len() as i64;
    let from = if at < 0 { (n + at).max(0) } else { at.min(n) };
    st(&c[from as usize..])
}

fn brace_expand(t: &str, limit: usize) -> R<Vec<String>> {
    if limit == 0 || !t.contains('{') {
        return Ok(vec![t.into()]);
    }
    let Some(c) = BRACES.caps(t)? else { return Ok(vec![t.into()]) };
    let (Some(all), Some(inner)) = (c.get(0), c.get(1)) else { return Ok(vec![t.into()]) };
    let mut out = Vec::new();
    for alt in inner.as_str().split(',') {
        if out.len() >= limit {
            break;
        }
        out.extend(brace_expand(&format!("{}{alt}{}", &t[..all.start()], &t[all.end()..]), limit / 2)?);
    }
    out.truncate(limit);
    Ok(out)
}

impl Credential {
    fn new(cmd: &str, cwd: Option<&str>, settings: &Settings, turn: Turn, entries: &[String]) -> R<Credential> {
        let mut r = Reader::new(cmd, cwd, settings, turn, "cred-guard-mktemp")?;
        let real = r.realpath(&r.home.clone())?;
        let homes = if real != r.home { vec![r.home.clone(), real] } else { vec![r.home.clone()] };
        let (mut named, mut named_exempt) = (Vec::new(), Vec::new());
        let mut stores: Vec<(String, Store)> = Vec::new();
        for e in entries {
            let (neg, body) = e.strip_prefix('!').map_or((false, e.as_str()), |b| (true, b));
            if !e.contains('/') && !e.trim_matches(['!', '~']).is_empty() {
                (if neg { &mut named_exempt } else { &mut named }).push(fold(body));
                continue;
            }
            let p = disk::expanduser(body);
            if !p.starts_with('/') {
                continue; // only names, absolute and ~/ entries are understood
            }
            let p = normpath(&p);
            let (folder, name) = (dirname(&p), basename(&p));
            if name.is_empty() || folder == p {
                continue;
            }
            let key = fold(folder);
            let at = match stores.iter().position(|(k, _)| *k == key) {
                Some(at) => at,
                None => {
                    let rel = under_home(folder, &homes);
                    let mut spell = vec![folder.to_string()];
                    if let Some(rel) = &rel {
                        spell.extend(homes[1..].iter().map(|h| join(h, rel)));
                    }
                    let above = format!("{}/", key.trim_end_matches('/'));
                    let whole = match &rel {
                        Some(rel) => !rel.is_empty(),
                        None => !homes.iter().any(|h| fold(h).starts_with(&above)),
                    };
                    let spells = spell.iter().map(|s| fold(s).trim_matches('/').split('/').map(String::from).collect()).collect();
                    let cls = class_of(rel.as_deref().unwrap_or(""));
                    stores.push((key, Store { spells, names: Vec::new(), exempt: Vec::new(), cls, whole }));
                    stores.len() - 1
                }
            };
            let s = &mut stores[at].1;
            (if neg { &mut s.exempt } else { &mut s.names }).push(fold(name));
        }
        let stores = stores.into_iter().map(|(_, s)| s).filter(|s| !s.names.is_empty()).collect();
        Ok(Credential { r, stores, named, named_exempt, links: Vec::new(), findings: Vec::new(), last: None })
    }

    /// A piece judged by itself does not say whether a .env value is shown or only used: that depends on what stood around it, so
    /// the whole command and its whole lines decide it. A key is refused in a piece as well.
    fn add(&mut self, hit: (&'static str, String), verb: &str) {
        if !(hit.0 == SECRET && self.r.turn.piece) {
            self.findings.push(Finding { cls: hit.0, why: hit.1, verb: verb.into() });
        }
    }

    // ---------------------------------------------------------------- what is a credential file

    /// part may itself hold glob characters: a wildcard part matches a protected name when the name fits the wildcard.
    fn name_match(&mut self, part: &str, pat: &str) -> R<bool> {
        Ok(self.r.glob(part, pat)? || (GLOBCH.has(part)? && self.r.glob(&pat.replace('*', "x"), part)?))
    }

    fn store_hit(&mut self, path: &str) -> R<Option<&'static str>> {
        let folded = fold(&normpath(path));
        self.r.work.take(folded.len() + 64)?;
        let parts: Vec<&str> = folded.split('/').filter(|x| !x.is_empty()).collect();
        let stores = std::mem::take(&mut self.stores);
        let hit = self.in_stores(&stores, &parts);
        self.stores = stores;
        hit
    }

    fn in_stores(&mut self, stores: &[Store], parts: &[&str]) -> R<Option<&'static str>> {
        for s in stores {
            'spell: for fp in &s.spells {
                if parts.len() < fp.len() {
                    continue;
                }
                for (part, f) in parts.iter().zip(fp) {
                    if !self.r.glob(part, f)? {
                        continue 'spell;
                    }
                }
                let rest = &parts[fp.len()..];
                let (Some(first), Some(last)) = (rest.first(), rest.last()) else {
                    if s.whole {
                        return Ok(Some(s.cls));
                    }
                    continue;
                };
                // an exempt name counts only when the word itself fits it; a wildcard such as * or id_* does not. It is matched
                // against the first name below the folder; an extension (*.pub) against the file's own name
                for g in &s.exempt {
                    if self.r.glob(first, g)? || (g.starts_with("*.") && self.r.glob(last, g)?) {
                        continue 'spell;
                    }
                }
                for name in &s.names {
                    if self.name_match(first, name)? {
                        return Ok(Some(s.cls));
                    }
                }
            }
        }
        Ok(None)
    }

    fn variants(&mut self, path: &str) -> R<Vec<String>> {
        let mut out = vec![normpath(path)];
        match self.r.realpath(path) {
            Ok(rp) if rp != out[0] => out.push(rp),
            Ok(_) => {}
            Err(Stop::TooComplex(why)) => return Err(Stop::TooComplex(why)),
            Err(_) => {}
        }
        Ok(out)
    }

    /// A file protected by its name alone. Never a folder of that name (a virtualenv called .env), and a wildcard matches a dot
    /// file only when it starts with a dot, as in the shell.
    fn named_hit(&mut self, path: &str) -> R<bool> {
        let names: Vec<String> = self.variants(path)?.iter().map(|v| fold(basename(v))).collect();
        let last = names.last().cloned().unwrap_or_default();
        for g in self.named_exempt.clone() {
            if self.r.glob(&last, &g)? {
                return Ok(false);
            }
        }
        let mut hit = false;
        for n in names.iter().filter(|n| !n.is_empty()) {
            for g in self.named.clone() {
                hit = hit || ((n.starts_with('.') || !g.starts_with('.')) && self.name_match(n, &g)?);
            }
        }
        Ok(hit && !self.r.isdir(path)?)
    }

    /// (class, what) for one absolute path that a command reads.
    fn classify_read(&mut self, path: &str) -> R<Option<(&'static str, String)>> {
        for v in self.variants(path)? {
            if let Some(cls) = self.store_hit(&v)? {
                return Ok(Some((cls, v)));
            }
        }
        Ok(self.named_hit(path)?.then(|| (SECRET, path.to_string())))
    }

    /// An operand with an unresolved expansion: judge the visible tail after the last one, as if under home.
    fn tail_hit(&mut self, text: &str) -> R<Option<(&'static str, String)>> {
        let pieces = UNKNOWN_PART.split(text)?;
        let tail = pieces.last().map_or("", |t| t.trim_start_matches(')'));
        if tail.is_empty() || tail == text {
            return Ok(None);
        }
        let t = tail.trim_matches(['"', '\'']).trim_start_matches('/');
        if t.is_empty() {
            return Ok(None);
        }
        let home = self.r.home.clone();
        let mut cls = self.store_hit(&join(&home, t))?;
        if cls.is_none() && tail.starts_with('/') && self.named_hit(&join(NOWHERE, t))? {
            cls = Some(SECRET);
        }
        Ok(cls.map(|c| (c, format!(".../{t}"))))
    }

    // ---------------------------------------------------------------- places and second names

    fn paths_of(&mut self, text: &str, ctx: &Ctx) -> R<Vec<String>> {
        if text.is_empty() || text.starts_with('\0') {
            return Ok(Vec::new());
        }
        let Some(v) = self.r.var_value(text, &ctx.env)? else { return Ok(Vec::new()) };
        if v.starts_with('/') {
            return Ok(vec![normpath(&v)]);
        }
        self.r.work.take(ctx.cwds.iter().map(|c| c.len() + v.len()).sum())?;
        Ok(ctx.cwds.iter().map(|c| normpath(&join(c, &v))).collect())
    }

    /// As paths_of, but a relative name in an unknown folder is placed in NOWHERE instead of nowhere at all.
    fn places(&mut self, text: &str, ctx: &Ctx) -> R<Vec<String>> {
        let ps = self.paths_of(text, ctx)?;
        if !ps.is_empty() || !ctx.cwds.is_empty() {
            return Ok(ps);
        }
        Ok(match self.r.var_value(text, &ctx.env)? {
            Some(v) if !v.is_empty() => vec![normpath(&join(NOWHERE, &v))],
            _ => Vec::new(),
        })
    }

    fn link_key(&mut self, p: &str) -> R<String> {
        match self.r.real_parent(p) {
            Ok(k) => Ok(fold(&k)),
            Err(Stop::TooComplex(why)) => Err(Stop::TooComplex(why)),
            Err(_) => Ok(fold(p)),
        }
    }

    /// The path, and what it names by way of the second names this command gave.
    fn other_names(&mut self, path: &str) -> R<Vec<String>> {
        let mut out = vec![path.to_string()];
        if self.links.is_empty() {
            return Ok(out);
        }
        let links = std::mem::take(&mut self.links);
        let done = self.follow_names(&links, &mut out);
        self.links = links;
        done.map(|()| out)
    }

    fn follow_names(&mut self, links: &[(String, Vec<String>)], out: &mut Vec<String>) -> R<()> {
        let mut step = out.clone();
        for _ in 0..8 {
            let mut found: Vec<String> = Vec::new();
            for p in &step {
                let k = self.link_key(p)?;
                let wild = GLOBCH.has(&k)?;
                self.r.work.take(links.len() * 16)?;
                for (link, firsts) in links {
                    let below = k.strip_prefix(link.as_str()).is_some_and(|r| r.starts_with('/'));
                    if !(k == *link || below || (wild && self.r.glob(link, &k)?)) {
                        continue;
                    }
                    let n = |s: &str| s.chars().count() as i64;
                    let rest = if below { slice_from(p, n(p) - n(&k) + n(link)) } else { String::new() };
                    for f in firsts {
                        let f = normpath(&format!("{f}{rest}"));
                        if !out.contains(&f) && !found.contains(&f) && out.len() + found.len() < 32 {
                            found.push(f);
                        }
                    }
                }
            }
            if found.is_empty() {
                break;
            }
            out.extend_from_slice(&found);
            step = found;
        }
        Ok(())
    }

    /// classify_read of a path, and of what it names once the second names are followed.
    fn classify_linked(&mut self, path: &str) -> R<Option<(&'static str, String)>> {
        for p in self.other_names(path)? {
            if let Some(hit) = self.classify_read(&p)? {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    }

    /// Whether a name for this path could lead to a protected file: the path is one, or is above a protected folder. A wildcard
    /// may stand for any name, so only the folders before it count.
    fn leads_somewhere(&mut self, path: &str) -> R<bool> {
        if self.classify_read(path)?.is_some() {
            return Ok(true);
        }
        for v in self.variants(path)? {
            let folded = fold(&v);
            let mut parts = Vec::new();
            for x in folded.split('/').filter(|x| !x.is_empty()) {
                if GLOBCH.has(x)? {
                    break;
                }
                parts.push(x);
            }
            for s in 0..self.stores.len() {
                for n in 0..self.stores[s].spells.len() {
                    let fp = self.stores[s].spells[n].clone();
                    let mut all = parts.len() <= fp.len();
                    for (part, f) in parts.iter().zip(&fp) {
                        all = all && self.r.glob(part, f)?;
                    }
                    if all {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Remember a second name, resolved now: a chain of moves cannot grow, and a name that cannot lead to a protected file is not
    /// kept. A symbolic link (or a copy of one) is kept in any case, for what it points to may be made later.
    fn give_name(&mut self, link: &str, firsts: &[String], sym: bool) -> R<()> {
        let mut known = Vec::new();
        for f in firsts {
            known.extend(self.other_names(f)?);
        }
        let known = once(known);
        let mut keep = Vec::new();
        for x in &known {
            if self.leads_somewhere(x)? {
                keep.push(x.clone());
            }
        }
        if keep.is_empty() && (sym || known.len() > firsts.iter().collect::<HashSet<_>>().len()) {
            keep = known;
        }
        if !keep.is_empty() && self.links.len() < 256 {
            let key = self.link_key(link)?;
            let at = self.links.iter().position(|(k, _)| *k == key).unwrap_or_else(|| {
                self.links.push((key, Vec::new()));
                self.links.len() - 1
            });
            let here = &mut self.links[at].1;
            keep.retain(|x| !here.contains(x));
            keep.truncate(16usize.saturating_sub(here.len()));
            here.append(&mut keep);
        }
        Ok(())
    }

    /// One operand word that the command reads (copying: into a file or an archive, not onto the screen).
    fn judge_word(&mut self, text: &str, ctx: &Ctx, verb: &str, copying: bool) -> R<()> {
        if text.is_empty() || text.starts_with('\0') || text == "-" {
            return Ok(());
        }
        self.r.work.take(text.len() * 2)?;
        for t in brace_expand(text, 32)? {
            let mut hit = None;
            for p in self.places(&t, ctx)? {
                // the Python looks at every place; the first one that counts is what it keeps
                hit = self.classify_linked(&p)?;
                if hit.is_some() {
                    break;
                }
            }
            let nowhere =
                if ctx.cwds.is_empty() { self.r.var_value(&t, &ctx.env)?.filter(|v| !v.is_empty()) } else { None };
            if let (None, Some(v)) = (&hit, &nowhere) {
                let home = self.r.home.clone();
                hit = self.classify_read(&normpath(&join(&home, v)))?; // .ssh/id_rsa after cd "$X"
            }
            if hit.is_none() && self.paths_of(&t, ctx)?.is_empty() {
                hit = self.tail_hit(&t)?;
            }
            if let (None, Some(v)) = (&hit, &nowhere) {
                // sub/.ssh/id_rsa, wherever that is
                let parts: Vec<&str> = v.split('/').filter(|p| !["", ".", ".."].contains(p)).collect();
                hit = self.tail_hit(&format!("$X/{}", parts[parts.len().saturating_sub(2)..].join("/")))?;
            }
            if let Some(h) = hit.filter(|h| !(h.0 == SECRET && (copying || ctx.used))) {
                self.add(h, verb);
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------- commands

    /// ln, cp and mv give a file a second name: remember it, so a later read of that name is judged as a read of the first. A
    /// hard link to a key is a copy no later command could recognise, so it is judged here.
    fn do_link(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        let ln = verb == "ln" || verb == "gln";
        let sym = ln && args.iter().any(|a| a.text == "--symbolic" || flag_with(&a.text, "s", false));
        let mut tdir: Option<String> = None;
        for (k, a) in args.iter().enumerate() {
            if (a.text == "-t" || a.text == "--target-directory") && k + 1 < args.len() {
                tdir = Some(args[k + 1].text.clone());
            } else if let Some(d) = a.text.strip_prefix("--target-directory=") {
                tdir = Some(d.into());
            }
        }
        let mut ops = operands(args, &["-t", "--target-directory", "-S", "--suffix"]);
        let (tdir, into) = match tdir {
            Some(d) => (d, true),
            None => {
                let d = if ops.len() > 1 { ops.pop().map_or(String::new(), |w| w.text.clone()) } else { ".".into() };
                let into = ops.len() != 1 || d.ends_with('/');
                (d, into)
            }
        };
        let dv = self.r.var_value(&tdir, &ctx.env)?.filter(|d| !d.is_empty());
        for src in &ops {
            if (ln || verb == "link") && !sym {
                self.judge_word(&src.text, ctx, verb, true)?;
            }
            let v = self.r.var_value(&src.text, &ctx.env)?.filter(|v| !v.is_empty());
            let (Some(v), Some(dv)) = (v, &dv) else { continue };
            // both names are taken in the same folder, whichever of the possible ones it is
            let folders = if ctx.cwds.is_empty() { vec![NOWHERE.to_string()] } else { ctx.cwds.clone() };
            self.r.work.take(folders.iter().map(|c| c.len() + v.len()).sum())?;
            for c in &folders {
                let d = normpath(&join(c, dv));
                let link = if into || self.r.isdir(&d)? { join(&d, basename(v.trim_end_matches('/'))) } else { d };
                // a symbolic link's relative target starts from the folder the link is in
                let first = normpath(&join(if sym { dirname(&link) } else { c }, &v));
                self.give_name(&link, &[first], sym)?;
            }
        }
        Ok(())
    }

    /// True when the output cannot hold a value from NAME=value lines: a count, a yes or no, or the names alone.
    fn hides_values(&mut self, verb: &str, args: &[W]) -> R<bool> {
        let ts = texts(args);
        self.r.work.take(ts.iter().map(String::len).sum::<usize>() * 2)?;
        if GREPS.contains(&verb) {
            let g = grep_parts(verb, args);
            if g.quiet {
                return Ok(true);
            }
            if !g.only || g.pats.is_empty() {
                return Ok(false);
            }
            // -A, -v, --passthru and the like print whole lines all the same, so every option has to be a known one
            for t in ts.iter().filter(|t| t.starts_with('-') && !g.pats.contains(t)) {
                if !GREP_ONLY.has(t)? || (RIPGREPS.contains(&verb) && RECURSES.has(t)?) {
                    return Ok(false);
                }
            }
            for p in &g.pats {
                if !NAME_PATTERN.has(p)? && !plain_names(p)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if ["head", "ghead", "tail", "gtail"].contains(&verb) {
            let o = short_options(&ts, "nc", "qv");
            return Ok(o.is_some_and(|o| {
                let counts: Vec<&String> = o.iter().filter(|(k, _)| "nc".contains(*k)).map(|(_, v)| v).collect();
                counts == ["0"]
            }));
        }
        if verb == "cut" {
            // one -d and one -f: with two, the last would count
            let o = short_options(&ts, "dfcb", "sn");
            return Ok(o.is_some_and(|o| {
                let mut given: Vec<(char, &str)> = o.iter().filter(|(k, _)| "dfcb".contains(*k)).map(|(k, v)| (*k, v.as_str())).collect();
                given.sort_unstable();
                given == [('d', "="), ('f', "1")]
            }));
        }
        if verb == "sed" || verb == "gsed" {
            let Some(o) = short_options(&ts, "ef", "nErus") else { return Ok(false) };
            let has = |set: &str| o.iter().filter(|(k, _)| set.contains(*k)).count();
            if has("e") > 1 || has("f") > 0 {
                return Ok(false); // a second script would count as well
            }
            let script = (0..ts.len().saturating_sub(1))
                .find(|&k| ts[k] == "-e" || ts[k] == "--expression")
                .map(|k| ts[k + 1].as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| ts.iter().find(|t| !t.starts_with('-')).map(String::as_str))
                .unwrap_or("");
            let mask = if has("Er") > 0 { &SED_MASK_E } else { &SED_MASK };
            return Ok(mask.has(script)? || (has("n") > 0 && SED_NAMES.has(script)?));
        }
        if verb.ends_with("awk") {
            return self.awk_hides(&ts);
        }
        Ok(false)
    }

    fn awk_hides(&mut self, ts: &[String]) -> R<bool> {
        let line = format!(" {} ", ts.join(" "));
        let mut prog = ts.iter().find(|t| t.contains('{')).cloned().unwrap_or_default();
        // its length, and a yes or no about it, are not the value
        let names: Vec<String> =
            FIRST_CHAR.all_caps(&prog)?.iter().filter_map(|c| c.get(1)).map(|m| m.as_str().to_string()).collect();
        for v in names {
            // q=substr($2,1,1), used in comparisons alone. v is letters, digits and _: nothing in it is special in a pattern
            self.r.work.take(20_000 + prog.len())?;
            let words = !prog.is_ascii();
            let uses = re::build(&re::as_python(
                &format!(r#"\b{v}\s*=\s*substr\(\$\d+, ?1, ?1\)\s*;|\b{v}\s*[!=]=\s*"(?:[^"\\]|\\.)*""#),
                words,
            ));
            let left = re::sub(&uses, &prog, |_| String::new())?;
            if !re::has(&re::build(&re::as_python(&format!(r"\b{v}\b"), words)), &left)? {
                prog = left;
            }
        }
        let rest = NO_VALUE.sub(&prog, |_| String::new())?;
        if AWK_FLAGS.all(&line)?.len() != 1 || OTHER_SPLIT.has(&line)? {
            return Ok(false); // another separator would count instead
        }
        let fields = FIELDS.all(&rest)?;
        Ok(SPLIT_AT_EQ.has(&line)?
            && ONE_BLOCK.has(&rest)?
            && !fields.is_empty()
            && fields.iter().all(|m| m.as_str() == "$1")
            && !PRINTS_ALL.has(&rest)?)
    }

    /// True when the command writes what it reads to stdout.
    fn passes_on(&self, verb: &str, args: &[W]) -> R<bool> {
        if verb != "xargs" {
            return Ok(filter(verb));
        }
        let mut k = 0;
        while k < args.len() && args[k].text.starts_with('-') {
            let t = args[k].text.as_str();
            if ["-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-R", "-S"].contains(&t) {
                k += 1;
            } else if !XARGS_KNOWN.has(t)? {
                return Ok(true); // -t and -p print the command, and one that is not known may
            }
            k += 1;
        }
        let name = args.get(k).map_or("echo", |a| basename(&a.text));
        Ok(ARG_PRINTERS.contains(&name)
            || filter(name)
            || SHELLS.contains(&name)
            || WRAPPERS.contains(&name)
            || ["env", "sudo", "time", "nohup", "test", "xargs"].contains(&name)
            || interpreter(name)?
            || name.contains('$'))
    }

    /// Findings about a file whose values turned out not to be shown are dropped; returns their paths.
    fn drop_secret(&mut self, start: usize, end: usize) -> Vec<String> {
        let end = end.min(self.findings.len());
        let start = start.min(end);
        let mut gone = Vec::new();
        let mut at = 0;
        self.findings.retain(|f| {
            let drop = (start..end).contains(&at) && f.cls == SECRET;
            at += 1;
            if drop {
                gone.push(f.why.clone());
            }
            !drop
        });
        gone
    }

    fn do_grep(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        let g = grep_parts(verb, args);
        if g.quiet {
            return Ok(());
        }
        let globs = g.globs.iter().filter(|x| !x.starts_with('!')).map(String::as_str);
        for t in g.ops.iter().map(|w| w.text.as_str()).chain(globs) {
            self.judge_word(t, ctx, verb, false)?;
        }
        Ok(())
    }

    fn do_script_reader(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        let sed = verb == "sed" || verb == "gsed";
        if sed && args.iter().any(|a| flag_with(&a.text, "i", false) || a.text.starts_with("--in-place")) {
            return Ok(());
        }
        let (mut script_given, mut ops) = (false, Vec::new());
        let mut k = 0;
        while k < args.len() {
            let t = args[k].text.as_str();
            if t == "--arg" || t == "--argjson" {
                k += 3;
                continue;
            }
            let script = ["-e", "-f", "--expression", "--file"].contains(&t);
            if (script || ["-F", "-v", "-l", "--line-length", "-i"].contains(&t)) && k + 1 < args.len() {
                script_given |= script;
                k += 2;
                continue;
            }
            if t == "--" {
                ops.extend_from_slice(&args[k + 1..]);
                break;
            }
            if !(t.starts_with('-') && t.len() > 1 && !args[k].quoted) {
                ops.push(args[k].clone());
            }
            k += 1;
        }
        for w in ops.iter().skip(if script_given { 0 } else { 1 }) {
            self.judge_word(&w.text, ctx, verb, false)?;
        }
        Ok(())
    }

    fn do_copy(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        let target_dir = args.iter().any(|a| {
            a.text == "-t" || a.text == "--target-directory" || a.text.starts_with("--target-directory=")
        });
        let ops = operands(args, copy_options(verb));
        let Some(last) = ops.last() else { return Ok(()) };
        let srcs = if target_dir { &ops[..] } else { &ops[..ops.len() - 1] };
        for s in srcs {
            if ["scp", "rsync"].contains(&verb) && REMOTE.has(&s.text)? {
                continue;
            }
            self.judge_word(&s.text, ctx, verb, target_dir || !last.text.starts_with("/dev/"))?;
        }
        Ok(())
    }

    fn do_archive(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        if ["tar", "gtar", "bsdtar"].contains(&verb) {
            for w in tar_operands(args) {
                self.judge_word(&w.text, ctx, verb, true)?;
            }
            for (dirs, w) in tar_members(args) {
                let mut at = self.r.child(ctx, false)?;
                for d in dirs {
                    at.cwds = self.paths_of(&d, &at)?;
                }
                self.judge_word(&w.text, &at, verb, true)?;
            }
            return Ok(());
        }
        let ops = if verb == "pax" {
            // -[a-z]*w
            let writes = |t: &str| {
                t.strip_prefix('-').is_some_and(|r| r.chars().take_while(char::is_ascii_lowercase).any(|c| c == 'w'))
            };
            if args.iter().any(|a| writes(&a.text)) { operands(args, &["-f", "-x", "-s", "-b", "-o"]) } else { Vec::new() }
        } else {
            let raw = operands(args, &["-x", "-i", "-P", "-p", "-t", "-b", "-n"]);
            raw.into_iter().skip(if verb == "zip" { 1 } else { 2 }).collect()
        };
        for w in ops {
            self.judge_word(&w.text, ctx, verb, true)?;
        }
        Ok(())
    }

    /// python -c, ruby -e, awk ...: a shell command spelled out in a literal, or an argument list of literals.
    fn do_code(&mut self, verb: &str, code: &str, ctx: &Ctx, depth: usize) -> R<()> {
        self.r.work.take(code.len() * 8)?;
        let code = CODE_HOME.sub(code, |_| "$HOME".into())?;
        let mut lits: Vec<String> = Vec::new();
        for m in CODE_LIT.all(&code)? {
            let t = m.as_str();
            self.r.work.take(420)?;
            let from = code[..m.start()].char_indices().rev().nth(419).map_or(0, |(k, _)| k);
            if t.starts_with("%x")
                || t.starts_with("qx")
                || (t.starts_with('`') && ["ruby", "perl", "php"].iter().any(|v| verb.starts_with(v)))
                || (verb.ends_with("awk") && GETLINE.has(&code[m.end()..])?)
                || RUNS_SHELL.has(&code[from..m.start()])?
            {
                let bare = LIT_ENDS.sub(t, |_| String::new())?;
                lits.push(ESCAPED_QUOTE.sub(&bare, |c| c.get(1).map_or("", |m| m.as_str()).into())?);
            }
        }
        for (k, t) in lits.iter().enumerate() {
            let name = basename(t);
            let done = if has_space(t) {
                self.sub(t, ctx, false, depth + 1)
            } else if filter(name) || COPY_READERS.contains(&name) {
                let words: Vec<String> = lits[k..].iter().take(16).map(|x| pyutil::quote(x)).collect();
                self.sub(&words.join(" "), ctx, false, depth + 1)
            } else {
                Ok(())
            };
            match done {
                Ok(()) | Err(Stop::Unsplit) => {} // a literal that is not shell text
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn do_curl(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        const DATA: [&str; 6] = ["-d", "--data", "--data-binary", "--data-ascii", "--json", "--data-urlencode"];
        const FILEOPT: [&str; 4] = ["-T", "--upload-file", "--post-file", "--body-file"];
        const FORM: [&str; 3] = ["-F", "--form", "--form-string"];
        let known = |t: &str| DATA.contains(&t) || FILEOPT.contains(&t) || FORM.contains(&t);
        for a in args {
            if a.text.to_lowercase().starts_with("file:") {
                self.judge_word(&FILE_URL.sub(&a.text, |_| String::new())?, ctx, verb, false)?;
            }
        }
        for (k, a) in args.iter().enumerate() {
            let mut t = a.text.as_str();
            let mut val = None;
            if k + 1 < args.len() && known(t) {
                val = Some(args[k + 1].text.as_str());
            } else {
                let c = LONG_VALUE.caps(t)?;
                let long = c.as_ref().and_then(|c| Some((c.get(1)?.as_str(), c.get(2)?.as_str())));
                if let Some((name, v)) = long.filter(|(name, _)| known(name)) {
                    (t, val) = (name, Some(v));
                } else if t.starts_with("-d@") {
                    (t, val) = ("-d", Some(&t[2..]));
                }
            }
            let Some(val) = val else { continue };
            let first = |c: Option<fancy_regex::Captures<str>>| c.and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
            let path = if FILEOPT.contains(&t) {
                Some(val.to_string())
            } else if FORM.contains(&t) && t != "--form-string" {
                match first(FORM_FILE.caps(val)?) {
                    Some(p) => Some(p),
                    None => first(FORM_FILE_ONLY.caps(val)?),
                }
            } else if t == "--data-urlencode" {
                first(URLENCODE_FILE.caps(val)?)
            } else if DATA.contains(&t) {
                val.strip_prefix('@').map(String::from)
            } else {
                None
            };
            if let Some(p) = path.filter(|p| !p.is_empty() && p != "-") {
                self.judge_word(&p, ctx, verb, false)?;
            }
        }
        Ok(())
    }

    fn do_find(&mut self, args: &[W], ctx: &mut Ctx, depth: usize) -> R<()> {
        let text = |k: usize| args[k].text.as_str();
        let mut k = 0;
        while k < args.len() && ["-H", "-L", "-P", "-X", "-x", "-d", "-s", "-E", "-O1", "-O2"].contains(&text(k)) {
            k += 1;
        }
        let mut starts = Vec::new();
        while k < args.len() && !(text(k).starts_with('-') || ["(", "!", ")"].contains(&text(k))) {
            starts.extend(self.paths_of(text(k), ctx)?);
            k += 1;
        }
        if starts.is_empty() {
            starts = ctx.cwds.clone();
        }
        let (mut execs, mut names): (Vec<&[W]>, Vec<&str>) = (Vec::new(), Vec::new());
        let mut j = k;
        while j < args.len() {
            let t = text(j);
            if ["-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"].contains(&t) && j + 1 < args.len() {
                // args[j - 1] is the last word when j is 0, as Python counts
                let before = if j == 0 { text(args.len() - 1) } else { text(j - 1) };
                if (t == "-name" || t == "-iname") && before != "!" && before != "-not" {
                    names.push(text(j + 1));
                }
                j += 2;
            } else if ["-exec", "-execdir", "-ok", "-okdir"].contains(&t) {
                let end = args[j + 1..].iter().position(|a| a.text == ";" || a.text == "+").map_or(args.len(), |n| j + 1 + n);
                execs.push(&args[j + 1..end]);
                j = end + 1;
            } else {
                j += 1;
            }
        }
        for ex in execs {
            let Some(first) = ex.first() else { continue };
            let ev = basename(&first.text);
            let copies = COPY_READERS.contains(&ev);
            if CAT_LIKE.contains(&ev) || GREPS.contains(&ev) || SCRIPTERS.contains(&ev) || copies || ["tar", "zip", "curl", "wget"].contains(&ev) {
                // the reader runs on every file below the start, so a start inside (or equal to) a protected folder is a read
                self.r.work.take(starts.len() * (names.len() + 1) * 64)?;
                let mut all = starts.clone();
                all.extend(starts.iter().flat_map(|p| names.iter().map(move |n| join(p, n))));
                for p in all {
                    if let Some(h) = self.classify_linked(&p)? {
                        if !(h.0 == SECRET && (ctx.used || copies || self.hides_values(ev, &ex[1..])?)) {
                            self.add(h, &format!("find -exec {ev}"));
                        }
                    }
                }
            }
            self.run_statement(ex, &[], ctx, None, depth + 1)?;
        }
        Ok(())
    }

    fn judge_command(&mut self, verb: &str, args: &[W], ctx: &mut Ctx, stdin: Option<Rc<str>>, depth: usize) -> R<()> {
        let is = |names: &[&str]| names.contains(&verb);
        if is(&["export", "declare", "typeset", "local", "readonly"]) {
            for a in args {
                if a.text.contains('=') && !a.text.starts_with('-') {
                    let (n, v) = assignment(&a.text);
                    self.remember(n, v, &a.subs, ctx)?;
                }
            }
            return Ok(());
        }
        if is(&["cd", "pushd"]) {
            let Some(d) = args.iter().find(|a| !a.text.starts_with('-') || a.text == "-") else {
                if verb == "cd" {
                    ctx.cwds = vec![self.r.home.clone()];
                }
                return Ok(());
            };
            match self.r.var_value(&d.text, &ctx.env)? {
                Some(v) if v != "-" => {
                    ctx.pending_cd = Some(if v.starts_with('/') {
                        vec![normpath(&v)]
                    } else {
                        self.r.folders(ctx)?.iter().map(|c| normpath(&join(c, &v))).collect()
                    });
                }
                _ => ctx.cwds.clear(),
            }
            return Ok(());
        }
        if verb == "set" {
            for (k, a) in args.iter().enumerate() {
                let Some(letters) = a.text.strip_prefix(['-', '+']).filter(|l| l.bytes().all(|c| c.is_ascii_alphabetic())) else {
                    continue;
                };
                let long = args.get(k + 1).is_some_and(|x| x.text == "xtrace" || x.text == "verbose");
                if letters.contains(['x', 'v']) || (letters.ends_with('o') && long) {
                    ctx.trace = a.text.starts_with('-');
                }
            }
            return Ok(());
        }
        if is(&["source", "."]) {
            if let Some(a) = args.first().filter(|_| ctx.trace) {
                self.judge_word(&a.text, ctx, verb, false)?;
            }
            return Ok(());
        }
        if verb == "popd" {
            ctx.cwds.clear();
            return Ok(());
        }
        if verb == "eval" {
            return self.scan(&joined(args), ctx, depth + 1);
        }
        if SHELLS.contains(&verb) {
            if let Some(k) = (0..args.len().saturating_sub(1)).find(|&k| flag_holding(&args[k].text, "c")) {
                return self.sub(&args[k + 1].text, ctx, false, depth + 1);
            }
            if args.iter().any(|a| flag_holding(&a.text, "xv")) {
                if let Some(w) = operands(args, &["-o", "-O"]).first() {
                    self.judge_word(&w.text, ctx, verb, false)?; // sh -x .env
                }
            }
            if let Some(body) = stdin {
                self.sub(&body, ctx, false, depth + 1)?;
            }
            return Ok(());
        }
        if interpreter(verb)? || verb == "php" {
            for (k, a) in args.iter().enumerate() {
                if RUNS_CODE.has(&a.text)? {
                    if let Some(code) = args.get(k + 1) {
                        self.do_code(verb, &code.text, ctx, depth)?;
                    }
                } else if let Some(code) = GLUED_CODE.caps(&a.text)?.and_then(|c| c.get(1)) {
                    self.do_code(verb, code.as_str(), ctx, depth)?;
                }
            }
            if let Some(body) = stdin {
                self.do_code(verb, &body, ctx, depth)?;
            }
            return Ok(());
        }
        if is(&["ln", "gln", "link", "cp", "gcp", "mv", "gmv"]) {
            self.do_link(verb, args, ctx)?;
        }
        if verb == "dd" {
            let copying = args.iter().any(|x| x.text.starts_with("of=") && !x.text.starts_with("of=/dev/"));
            for a in args {
                if let Some(f) = a.text.strip_prefix("if=") {
                    self.judge_word(f, ctx, verb, copying)?;
                }
            }
            return Ok(());
        }
        if verb == "xargs" {
            let mut k = 0;
            while k < args.len() && args[k].text.starts_with('-') {
                if ["-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"].contains(&args[k].text.as_str()) && k + 1 < args.len() {
                    k += 1;
                }
                k += 1;
            }
            if k < args.len() {
                self.run_statement(&args[k..], &[], ctx, None, depth + 1)?;
            }
            return Ok(());
        }
        if CAT_LIKE.contains(&verb) {
            let mut with_value = value_options(verb).to_vec();
            if verb == "base64" {
                for k in 1..args.len() {
                    if ["-i", "--input"].contains(&args[k - 1].text.as_str()) {
                        self.judge_word(&args[k].text, ctx, verb, false)?;
                    }
                }
                with_value.extend(["-i", "--input"]);
            }
            for w in operands(args, &with_value) {
                self.judge_word(&w.text, ctx, verb, false)?;
            }
            return Ok(());
        }
        if GREPS.contains(&verb) {
            return self.do_grep(verb, args, ctx);
        }
        if SCRIPTERS.contains(&verb) {
            if verb.ends_with("awk") {
                for a in args {
                    self.do_code(verb, &a.text, ctx, depth)?;
                }
            }
            return self.do_script_reader(verb, args, ctx);
        }
        if COPY_READERS.contains(&verb) {
            return self.do_copy(verb, args, ctx);
        }
        if is(&["tar", "gtar", "bsdtar", "zip", "7z", "7za", "7zr", "pax"]) {
            return self.do_archive(verb, args, ctx);
        }
        if is(&["curl", "wget"]) {
            return self.do_curl(verb, args, ctx);
        }
        if verb == "find" {
            return self.do_find(args, ctx, depth);
        }
        Ok(())
    }

    fn remember(&mut self, name: &str, value: &str, subs: &[String], ctx: &mut Ctx) -> R<()> {
        let val = if subs.is_empty() { self.r.var_value(value, &ctx.env)? } else { None };
        match val {
            Some(v) => ctx.env.insert(name.into(), v.into()),
            None => ctx.env.remove(name),
        };
        Ok(())
    }

    /// Whether the text of $(sub) in the word w is itself printed: an argument of echo or the like, also in the code that sh -c is
    /// given. What code in another language does with it is not read.
    fn prints_value(&mut self, head: &str, words: &[W], w: &W, sub: &str) -> R<bool> {
        if ARG_PRINTERS.contains(&head) {
            return Ok(true);
        }
        let given_code = |t: &str| flag_holding(t, "c") && t.ends_with('c');
        if !SHELLS.contains(&head) || !words.iter().any(|x| given_code(&x.text)) {
            return Ok(false);
        }
        self.r.work.take(w.text.len() * 4)?;
        let text = w.text.replace(&format!("$({sub})"), "THEVALUE").replace(&format!("`{sub}`"), "THEVALUE");
        let mut toks = match tokenize(&text) {
            Ok(t) => t,
            Err(Stop::Unsplit) => return Ok(false),
            Err(e) => return Err(e),
        };
        toks.push(Tok::Op(";"));
        let mut here: Vec<W> = Vec::new();
        for tok in toks {
            match tok {
                Tok::Word(w) => here.push(w),
                Tok::Op(_) => {
                    if ARG_PRINTERS.contains(&head_name(&here)) && here[1..].iter().any(|x| x.text.contains("THEVALUE")) {
                        return Ok(true);
                    }
                    here.clear();
                }
                Tok::Redir(..) => {}
            }
        }
        Ok(false)
    }

    fn run_statement(&mut self, words: &[W], redirs: &[Redir], ctx: &mut Ctx, stdin: Option<Rc<str>>, depth: usize) -> R<()> {
        let before = self.r.enter(2)?;
        self.r.work.take(words.len() * 4 + 16)?;
        self.judge_statement(words, redirs, ctx, stdin, depth)?;
        self.r.leave(before);
        Ok(())
    }

    fn judge_statement(&mut self, words: &[W], redirs: &[Redir], ctx: &mut Ctx, stdin: Option<Rc<str>>, depth: usize) -> R<()> {
        let head0 = head_name(words);
        let takes_in = !head0.is_empty() && !filter(head0);
        for w in words {
            for sub in &w.subs {
                let used = !self.prints_value(head0, words, w, sub)?;
                self.sub(sub, ctx, used, depth + 1)?;
            }
        }
        for x in redirs {
            for sub in &x.to.subs {
                self.sub(sub, ctx, takes_in, depth + 1)?;
            }
        }
        for x in redirs {
            if x.op == "<" && (x.fd.is_empty() || x.fd == "0") {
                // a loop or a program that takes a .env on stdin loads it; cat < .env shows it
                self.judge_word(&x.to.text, ctx, "a < redirect", takes_in && head0 != "xargs")?;
            }
        }
        let (k, given) = match self.r.front(words)? {
            Front::Shell(text) => return self.scan(&text, ctx, depth + 1),
            Front::At(k, given, _) => (k, given),
        };
        let rest = &words[k..];
        if rest.is_empty() {
            for a in &given {
                let (n, v) = assignment(&a.text);
                self.remember(n.trim_end_matches('+'), v, &a.subs, ctx)?;
            }
            return Ok(());
        }
        let head = self.r.head(rest, ctx)?;
        let verb = basename(&head.text);
        self.judge_command(verb, &rest[1..], ctx, stdin, depth)?;
        self.last = Some((verb.to_string(), rest[1..].to_vec()));
        Ok(())
    }

    // ---------------------------------------------------------------- Read and Grep

    fn judge_path(&mut self, path: &str, tool: &str) -> R<()> {
        let full = join(&self.r.session, &disk::expanduser(strip(path)));
        if let Some(h) = self.classify_read(&normpath(&full))? {
            self.add(h, tool);
        }
        Ok(())
    }

    /// Read shows its file. Grep shows matching lines only in "content" mode; its glob narrows the path. A field of the wrong
    /// kind makes the Python raise.
    fn judge_file_tool(&mut self, tool: &str, input: &serde_json::Map<String, Value>) -> R<()> {
        let text = |k: &str, or: &str| match input.get(k).filter(|v| truthy(v)) {
            None => Ok(or.to_string()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(Stop::Raised),
        };
        if tool == "Read" {
            let path = input.get("file_path").and_then(Value::as_str).ok_or(Stop::Raised)?;
            return self.judge_path(path, tool);
        }
        if input.get("output_mode").and_then(Value::as_str) != Some("content") {
            return Ok(());
        }
        let glob = text("glob", "")?;
        self.r.work.take(glob.len() * 4)?;
        let globs: Vec<&str> = GLOB_SPLIT.split(&glob)?.into_iter().filter(|g| !g.is_empty() && !g.starts_with('!')).collect();
        let session = self.r.session.clone();
        let path = text("path", &session)?;
        if globs.is_empty() {
            self.judge_path(&path, tool)?;
        }
        for g in globs {
            for x in brace_expand(g, 32)? {
                self.judge_path(&if x.is_empty() { path.clone() } else { join(&path, &x) }, tool)?;
            }
        }
        if input.get("-o").is_some_and(truthy) && NAME_PATTERN.has(&text("pattern", "")?)? {
            self.drop_secret(0, usize::MAX);
        }
        Ok(())
    }
}

impl Scan for Credential {
    fn r(&mut self) -> &mut Reader {
        &mut self.r
    }

    fn found(&self) -> usize {
        self.findings.len()
    }

    fn feeds(&self, words: &[W], procsub: bool) -> bool {
        let head = head_name(words);
        if procsub { head == "source" || head == "." } else { !filter(head) }
    }

    fn statement(
        &mut self,
        words: &[W],
        redirs: &[Redir],
        ctx: &mut Ctx,
        stdin: Option<Rc<str>>,
        piped: Option<Vec<String>>,
        depth: usize,
        pipe_start: &mut usize,
    ) -> R<()> {
        let before = self.findings.len();
        self.last = None;
        self.run_statement(words, redirs, ctx, stdin, depth)?;
        // A SECRET-FILE counts only when its values reach the screen: not when this stage prints no value, nor when it takes the
        // stage before it as input for something that is not a text filter.
        let last = self.last.clone();
        let mut shown_by_tee = false;
        if let Some((_, args)) = last.as_ref().filter(|(verb, _)| verb == "tee") {
            for a in args {
                shown_by_tee = shown_by_tee || SHOWN_DEVICE.has(&a.text)?;
            }
        }
        let into = redirs.iter().rev().find(|x| {
            [">", ">>", ">|"].contains(&x.op)
                && ["", "1", "&"].contains(&x.fd.as_str())
                && (x.to.text == "/dev/null" || !x.to.text.starts_with("/dev/"))
        });
        if let Some(x) = into {
            let gone = self.drop_secret(*pipe_start, usize::MAX);
            let paths: Vec<String> = gone.iter().filter(|g| g.starts_with('/')).cloned().collect();
            for p in self.places(&x.to.text, ctx)? {
                self.give_name(&p, &paths, false)?;
            }
            if shown_by_tee {
                let at = (*pipe_start).min(self.findings.len());
                let back = gone.into_iter().map(|why| Finding { cls: SECRET, why, verb: "tee".into() });
                self.findings.splice(at..at, back);
                *pipe_start = self.findings.len();
            }
            return Ok(());
        }
        let Some((verb, args)) = &last else { return Ok(()) };
        let hides = self.hides_values(verb, args)?;
        let to_stderr = redirs.iter().any(|x| x.op == ">&" && (x.fd.is_empty() || x.fd == "1") && x.to.text == "2");
        if (!hides && to_stderr) || shown_by_tee {
            *pipe_start = self.findings.len();
        } else if hides {
            self.drop_secret(*pipe_start, usize::MAX);
        } else if piped.is_some() && !self.passes_on(verb, args)? {
            self.drop_secret(*pipe_start, before);
        }
        Ok(())
    }
}

/// str(v) of a JSON value as Python has it, close enough to look for names in: they lose their quotes and backslashes there.
fn python_str(v: &Value) -> String {
    fn repr(v: &Value) -> String {
        match v {
            Value::String(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t")),
            other => python_str(other),
        }
    }
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) => format!("[{}]", a.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => {
            format!("{{{}}}", o.iter().map(|(k, v)| format!("{}: {}", repr(&k.as_str().into()), repr(v))).collect::<Vec<_>>().join(", "))
        }
    }
}

/// The net under the reader, for when it fails: whether the text names a protected file, or the folder of one, in any plain
/// spelling. It uses nothing of the reader, and a word too many costs little here: such a command could not be read at all.
fn names_protected(text: &str, entries: &[String]) -> R<bool> {
    let raw: Vec<String> = entries.iter().map(|x| x.to_lowercase()).collect();
    let spare: Vec<&str> = raw.iter().filter_map(|x| x.strip_prefix('!')).map(basename).collect();
    let text = flat_text(text)?;
    let words: HashSet<&str> = PLAIN_WORDS.split(&text)?.into_iter().map(|w| w.trim_end_matches('/')).collect();
    let home = disk::expanduser("~").to_lowercase();
    let mut steps: i64 = 50_000_000;
    let fits = |name: &str, pat: &str, steps: &mut i64| crate::fnmatch::matches(pat, name, steps).ok_or(TOO_MUCH);
    for e in raw.iter().filter(|x| !x.starts_with('!')) {
        let (folder, name) = e.rsplit_once('/').unwrap_or(("", e));
        // ^(~|home)/? taken off
        let folder = folder.strip_prefix('~').or_else(|| folder.strip_prefix(&home)).map_or(folder, |f| f.strip_prefix('/').unwrap_or(f));
        for w in &words {
            steps -= w.len() as i64 + 8;
            let mut last = basename(w);
            let hit = if folder.is_empty() {
                last.chars().next() == name.chars().next() && fits(last, name, &mut steps)?
            } else if *w == folder || w.ends_with(&format!("/{folder}")) {
                return Ok(true); // the folder itself
            } else {
                let slashed = format!("/{w}");
                let inner = format!("/{folder}/");
                let rest = slashed.rfind(&inner).map_or("", |at| &slashed[at + inner.len()..]).to_string();
                last = w.get(w.len() - rest.len()..).unwrap_or("").split('/').next().unwrap_or("");
                !last.is_empty() && fits(last, name, &mut steps)?
            };
            if hit {
                let mut spared = false;
                for s in &spare {
                    spared = spared || fits(last, s, &mut steps)?;
                }
                if !spared {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn refusal(found: &[Finding], tool: &str, shell: bool, unattended: bool, over: bool) -> Verdict {
    let mut classes: Vec<&str> = found.iter().map(|f| f.cls).collect();
    classes.sort_unstable();
    classes.dedup();
    let codes = classes.join("/");
    let who = if shell { "command".to_string() } else { format!("{tool} call") };
    let mut msg = if classes == [UNREAD] {
        format!("BLOCKED by credential-guard [{codes}]: this {who} names a protected file, and the guard could not read it to its end.\n")
    } else {
        let does = if classes == [SECRET] { "show the values in a secrets file" } else { "read or copy a credential file" };
        let detail: Vec<String> = found.iter().take(4).map(|f| format!("{} ({})", f.why, f.verb)).collect();
        format!("BLOCKED by credential-guard [{codes}]: this {who} would {does}: {}.\n", detail.join("; "))
    };
    if over && unattended {
        msg.push_str("The CLAUDE_GUARD_OVERRIDE prefix was refused: this is an unattended run, so nobody is present to mean it.\n");
    }
    let mut tail = classes.iter().map(|c| hint(c)).collect::<Vec<_>>().join("; ");
    if !shell {
        tail.push_str(". If the user wants this one read anyway, ask them to paste the part you need");
    } else if !unattended {
        tail.push_str(". If the user explicitly agrees this one command is fine, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>");
    }
    msg.push_str(&format!("DO THIS INSTEAD: {tail}.\n"));
    block(&codes, msg)
}

pub(crate) fn judge(data: &Value, command: Option<&str>, settings: &Settings, turn: Turn) -> Verdict {
    match judged(data, command, settings, turn) {
        Ok(v) => v,
        Err(Stop::TooComplex(why)) => crate::too_complex(settings.guard, why),
        // nothing of the call has been judged: the settings or the folder could not be read
        Err(Stop::Raised | Stop::Unsplit) => crate::too_complex(settings.guard, "the guard could not start on this call"),
    }
}

fn judged(data: &Value, command: Option<&str>, settings: &Settings, turn: Turn) -> R<Verdict> {
    let tool = data.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let shell = tool == "Bash" || tool == "Monitor";
    if !shell && tool != "Read" && tool != "Grep" {
        return Ok(ALLOW);
    }
    let whole = if shell { command.unwrap_or("") } else { "" };
    if shell && strip(whole).is_empty() {
        return Ok(ALLOW);
    }
    let entries = settings.config.list("credential_paths", &crate::call_folder(data));
    let mut g = Credential::new(whole, data.get("cwd").and_then(Value::as_str), settings, turn, &entries)?;
    if g.stores.is_empty() && g.named.is_empty() {
        return Ok(ALLOW);
    }
    let nothing = serde_json::Map::new();
    let input = data.get("tool_input").and_then(Value::as_object).unwrap_or(&nothing);
    let (mut over, mut cmd) = (String::new(), whole);
    if let Some((reason, rest)) = override_of(whole)? {
        (over, cmd) = (reason, rest);
    }
    let done = if shell {
        let mut ctx = g.r.start();
        g.scan(cmd, &mut ctx, 0)
    } else {
        g.judge_file_tool(tool, input)
    };
    match done {
        Ok(()) => {}
        Err(Stop::TooComplex(why)) => return Err(Stop::TooComplex(why)),
        Err(Stop::Unsplit) => {
            if turn.further {
                g.findings.retain(|f| f.cls != SECRET); // half a command says nothing about whether a value is shown
            }
        }
        // The reader itself failed. What it had found stands. If that is nothing, a command that names a protected file is
        // refused, and any other goes on. A further text can be half a command by nature.
        Err(Stop::Raised) => {
            let text = if shell { cmd.to_string() } else { input.values().map(python_str).collect::<Vec<_>>().join(" ") };
            if g.findings.is_empty() && !turn.further && names_protected(&text, &entries)? {
                g.findings.push(Finding { cls: UNREAD, why: "it names a protected file".into(), verb: "not read to its end".into() });
            }
        }
    }
    let mut seen = HashSet::new();
    let found: Vec<Finding> = g.findings.into_iter().filter(|f| seen.insert((f.cls, f.why.clone()))).collect();
    if found.is_empty() {
        return Ok(ALLOW);
    }
    if !over.is_empty() && !settings.unattended {
        let mut classes: Vec<&str> = found.iter().map(|f| f.cls).collect();
        classes.sort_unstable();
        classes.dedup();
        let o = Override { class: classes.join("/"), reason: over.chars().take(300).collect(), cwd: String::new(), subject: None, declared: None };
        return Ok(Verdict::Allow { overridden: Some(o) });
    }
    Ok(refusal(&found, tool, shell, settings.unattended, !over.is_empty()))
}
