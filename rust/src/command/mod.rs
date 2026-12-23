// SPDX-License-Identifier: AGPL-3.0-or-later
// Derived from guards/command-guard.sh, itself derived from the command-safety rules of Tura
// (https://github.com/Tura-AI/tura, commit a0bdd10, crates/tools/src/commands/command_safety.rs), AGPL-3.0-or-later.
//! guards/command-guard.sh: the Python inside it. Every command is judged by its effect: what it deletes, moves away,
//! empties, locks or wipes, and where that lies.

mod script;
mod text;

use crate::disk::{self, Disk};
use crate::fnmatch;
use crate::gitguard::{Facts, Fail, TOO_MUCH};
use crate::pyutil::{self, isspace, isword, split_ws, strip};
use crate::re::{self, pyre};
use crate::shell::Work;
use crate::{block, too_complex, truthy, Override, Settings, Turn, Verdict, Which};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use text::*;

pub(crate) type R<T> = Result<T, Fail>;

/// The only class a person may override.
pub(crate) const SOFT: &str = "OUTSIDE_ROOTS";

/// Why a command is refused.
#[derive(Debug, Clone)]
pub(crate) struct Hit {
    cls: &'static str,
    reason: String,
}

fn hit(cls: &'static str, reason: String) -> Option<Hit> {
    Some(Hit { cls, reason })
}

const NESTED_SHELLS: [&str; 11] =
    ["bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "$shell", "${shell}"];
fn nested_shell(base: &str) -> bool {
    NESTED_SHELLS.contains(&base)
}

/// Paths that must never be the target of a delete, move or recursive mode change.
const SYSTEM_PATHS: [&str; 25] = [
    "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/sys", "/proc", "/dev", "/root", "/home", "/opt",
    "/tmp", "/private", "/private/tmp", "/private/etc", "/private/var", "/System", "/Library", "/Applications", "/Users",
    "/Volumes",
];
const MORE_SYSTEM_PATHS: [&str; 2] = ["/cores", "/usr/local"];
/// Roots that can never serve as an allowed root, even when they are the session's folder.
const NEVER_ROOTS: [&str; 23] = [
    "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/sys", "/proc", "/dev", "/root", "/home", "/opt",
    "/private", "/private/etc", "/private/var", "/System", "/Library", "/Applications", "/Users", "/Volumes",
];
/// Trees that a package manager or tool rebuilds: deletable wherever they live.
const REPRODUCIBLE: [&str; 13] = [
    "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".gradle", ".tox",
    ".turbo", ".parcel-cache", "DerivedData",
];
const REMOVE_VERBS: [&str; 5] = ["rm", "unlink", "srm", "shred", "trash"];
const PACKERS: [&str; 6] = ["gzip", "pigz", "bzip2", "xz", "lzma", "compress"];
const ZERO_SOURCES: [&str; 2] = ["/dev/null", "/dev/zero"];
const STDIN_INTERPRETERS: [&str; 8] = ["python", "perl", "ruby", "node", "php", "pwsh", "powershell", "osascript"];
const FETCHERS: [&str; 9] = ["curl", "wget", "fetch", "aria2c", "http", "https", "xh", "invoke-webrequest", "iwr"];
/// A path mktemp created inside this command is disposable wherever its template put it.
const MKTEMP_ROOT: &str = "/.command-guard-mktemp";
const IN_FILES: [&str; 4] = ["-e", "-f", "--expression", "--file"];

pyre!(TMPDIR_ALIAS, r#"\$\{TMPDIR(?::?-[^}$`"'\\]*\}|%%?/\}(?="?/))"#);
pyre!(TMPDIR_VALUE, r#"^(")?\$(?:TMPDIR(?!\w)|\{TMPDIR(:?-[^}$`"'\\]*|%%?/)?\})(")?([\w.,+@%=/-]*)(")?\z"#);
pyre!(ONE_ASSIGNMENT, r"^(?:(?:export|local|readonly|typeset|declare)\s+)?([A-Za-z_]\w*)=(\S+)\z");
pyre!(PATTERN_VAR, r"\$(\{[^}]*\}|[a-z_][a-z0-9_]*)");
pyre!(BLOCK_DEVICE, r"^/dev/(r?disk|sd|nvme|hd|vd|xvd|mmcblk)");
pyre!(FROM_NULL, r"(?<![<\d])<\s*/dev/null\b");
pyre!(SCRIPT_NAME, r"\.(sh|bash|zsh|py|pl|rb|js)$|/hooks(/|$)");
pyre!(API_DELETE, r"(-x|--method)[ =]?delete\b");
pyre!(API_REPO, r"(^|[\s/])repos/[^/\s]+/[^/\s]+/?(\s|$)");
pyre!(RUNS_TEXT, r"\b(exec|eval|compile|system)\b");
pyre!(READS_STDIN, r"stdin|STDIN|<>|readFileSync\(0");
pyre!(DECLARED, r#"(?:^|[\s;&|(])([A-Za-z_]\w*)=(['"]?)(export|readonly|typeset|local|declare)\2(?=[\s;&|)]|$)"#);
pyre!(MKTEMP, r#"(?:^|[\s;&|(])([A-Za-z_]\w*)=(?:"?\$\(\s*mktemp\b[^)]*\)"?|"?\$\(\s*cd\s+"?\$\(\s*mktemp\b[^)]*\)"?\s*&&\s*pwd(?:\s+-[PL])?\s*\)"?)((?:/[\w.\-]+)*)"#);
pyre!(OVERRIDE, r"^\s*CLAUDE_GUARD_OVERRIDE='([^']{8,})'\s");

fn low_end(p: &str) -> String {
    lower(p.trim_end_matches('/'))
}

fn under_eq(p: &str, root: &str) -> bool {
    let root = low_end(root);
    if root.is_empty() {
        return true;
    }
    let p = low_end(p);
    p == root || (p.starts_with(&root) && p[root.len()..].starts_with('/'))
}

fn under(p: &str, root: &str) -> bool {
    under_eq(p, root) && low_end(p) != low_end(root)
}

fn reproducible(r: &str, below: Option<&str>) -> bool {
    match below.filter(|b| under(r, b)) {
        Some(b) => r.chars().skip(b.chars().count()).collect::<String>().split('/').any(|part| REPRODUCIBLE.contains(&part)),
        None => r.split('/').any(|part| REPRODUCIBLE.contains(&part)),
    }
}

fn is_pattern(p: &str) -> bool {
    p.contains(['*', '?', '[', '$'])
}

fn globs(p: &str) -> bool {
    p.contains(['*', '?', '['])
}

/// The folders before the first part with a wildcard.
fn literal_prefix(p: &str) -> &str {
    let mut end = 0;
    for seg in p.split_inclusive('/') {
        if is_pattern(seg) {
            // without the slash that stands before this part
            let lp = &p[..end.max(1) - 1];
            return if lp.is_empty() { "/" } else { lp };
        }
        end += seg.len();
    }
    if p.is_empty() { "/" } else { p }
}

fn segs(p: &str) -> Vec<String> {
    let s = lower(p.trim_matches('/'));
    if s.is_empty() { Vec::new() } else { s.split('/').map(String::from).collect() }
}

fn dirname(p: &str) -> &str {
    let head = &p[..p.rfind('/').map_or(0, |k| k + 1)];
    let cut = head.trim_end_matches('/');
    if cut.is_empty() { head } else { cut }
}

fn realpath(p: &str) -> String {
    Disk.realpath(p)
}

fn exists(p: &str) -> bool {
    Path::new(p).exists()
}
fn lexists(p: &str) -> bool {
    Path::new(p).symlink_metadata().is_ok()
}
fn is_dir(p: &str) -> bool {
    Path::new(p).is_dir()
}
fn is_file(p: &str) -> bool {
    Path::new(p).is_file()
}
fn is_link(p: &str) -> bool {
    Path::new(p).is_symlink()
}

fn ends_in_folder(raw: &str) -> bool {
    let r = raw.trim_end_matches(isspace);
    r.ends_with('/') || r.ends_with("/.")
}

fn quote_strip(t: &str) -> &str {
    strip(t).trim_matches(['"', '\''])
}

/// The path the kernel will act on: the parent with links followed, and the last part too when the target ends in /.
fn real_form(r: &str, raw: &str) -> Option<String> {
    let base = pyutil::basename(r);
    let parent = match dirname(r) {
        "" => "/",
        d => d,
    };
    if !lexists(r) {
        return exists(parent).then(|| normalize(&format!("{}/{base}", realpath(parent))));
    }
    if ends_in_folder(raw) {
        return Some(normalize(&realpath(r)));
    }
    Some(normalize(&format!("{}/{base}", realpath(parent))))
}

/// The end of a leading $NAME or ${NAME}, with a quote after it taken in, when a / or the end follows.
fn led_by(t: &str, name: &str) -> Option<usize> {
    let rest = t.strip_prefix('$')?;
    let rest = match rest.strip_prefix('{') {
        Some(r) => r.strip_prefix(name)?.strip_prefix('}')?,
        None => rest.strip_prefix(name)?,
    };
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    at_path_end(rest).then(|| t.len() - rest.len())
}

fn at_path_end(rest: &str) -> bool {
    rest.is_empty() || rest == "\n" || rest.starts_with('/')
}

fn home_of(user: &str) -> Option<String> {
    let name = std::ffi::CString::new(user).ok()?;
    // SAFETY: one thread judges, and the answer is copied before another call could change it
    unsafe {
        let p = libc::getpwnam(name.as_ptr());
        if p.is_null() || (*p).pw_dir.is_null() {
            return None;
        }
        Some(std::ffi::CStr::from_ptr((*p).pw_dir).to_string_lossy().into_owned())
    }
}

/// (read lost, execute lost) for the owner under a chmod mode. An unreadable spelling counts as losing both.
fn owner_loses(mode: &str) -> (bool, bool) {
    if !mode.is_empty() && mode.len() <= 4 && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let b = format!("{mode:0>3}").into_bytes();
        let d = b[b.len() - 3] - b'0';
        return (d & 4 == 0, d & 1 == 0);
    }
    let (mut r, mut x) = (true, true);
    for clause in mode.split(',') {
        let ops = clause.trim_start_matches(['u', 'g', 'o', 'a']);
        let who = &clause[..clause.len() - ops.len()];
        if !ops.starts_with(['-', '+', '=']) || !ops.chars().all(|c| "-+=rwxXst".contains(c)) {
            return (true, true);
        }
        if !who.is_empty() && !who.contains(['u', 'a']) {
            continue;
        }
        let mut rest = ops;
        while let Some(op) = rest.chars().next() {
            let perms = &rest[1..];
            let perms = &perms[..perms.find(['-', '+', '=']).unwrap_or(perms.len())];
            let (has_r, has_x) = (perms.contains('r'), perms.contains(['x', 'X']));
            match op {
                '=' => (r, x) = (has_r, has_x),
                '-' => (r, x) = (r && !has_r, x && !has_x),
                _ => (r, x) = (r || has_r, x || has_x),
            }
            rest = &rest[1 + perms.len()..];
        }
    }
    (!r, !x)
}

fn opt_value(args: &[String], prefix: &str) -> Vec<String> {
    args.iter().filter_map(|a| a.strip_prefix(prefix)).map(String::from).collect()
}

fn last_operand(args: &[String]) -> Vec<String> {
    args.iter().rev().find(|a| !a.starts_with('-')).cloned().into_iter().collect()
}

fn has(args: &[String], one_of: &[&str]) -> bool {
    args.iter().any(|a| one_of.contains(&a.as_str()))
}

/// sed -i, sed -Ei, sed -I (BSD), --in-place[=SUFFIX] and its abbreviations, perl -pi.
fn is_inplace_edit(base: &str, args: &[String]) -> bool {
    let sed = base == "sed";
    if !sed && base != "perl" {
        return false;
    }
    for a in args {
        if let Some(long) = a.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or("");
            if sed && !name.is_empty() && "in-place".starts_with(name) {
                return true;
            }
            continue;
        }
        for ch in a.strip_prefix('-').unwrap_or("").chars() {
            if ch == 'i' || (ch == 'I' && sed) {
                return true;
            }
            if sed && (ch == 'e' || ch == 'f') {
                break;
            }
            if !sed && !(ch.is_ascii_digit() || "acfghlnpsStTuUvwWX".contains(ch)) {
                break;
            }
        }
    }
    false
}

/// The files sed -i / perl -pi would rewrite.
fn inplace_operands(base: &str, args: &[String]) -> Vec<String> {
    let mut vals: Vec<String> = value_stripped(args, &IN_FILES, false).into_iter().filter(|v| !v.is_empty()).collect();
    let letters = if base == "sed" { ['e', 'f'] } else { ['e', 'E'] };
    let has_script = args.iter().any(|a| {
        a.starts_with("--expression")
            || a.starts_with("--file")
            || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains(letters))
    });
    if !has_script && !vals.is_empty() {
        vals.remove(0);
    }
    vals
}

fn find_start_paths(args: &[String]) -> Vec<String> {
    args.iter()
        .skip_while(|a| ["-L", "-H", "-P", "-E", "-d", "-s", "-x", "-X"].contains(&a.as_str()))
        .take_while(|a| !a.starts_with('-') && !["(", ")", "!"].contains(&a.as_str()))
        .cloned()
        .collect()
}

fn find_exec_commands(args: &[String]) -> Vec<&[String]> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < args.len() {
        if ["-exec", "-execdir", "-ok", "-okdir"].contains(&args[i].as_str()) {
            let len = args[i + 1..].iter().position(|a| [";", "\\;", "+"].contains(&a.as_str())).unwrap_or(args.len() - i - 1);
            out.push(&args[i + 1..i + 1 + len]);
            i += 1 + len;
        }
        i += 1;
    }
    out
}

fn all_ascii_letters(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphabetic())
}

fn check_disk_power(base: &str, args: &[String]) -> Option<Hit> {
    let first = args.first().map_or("", |a| a.as_str());
    let out = |s: String| hit("DISK_POWER", s);
    if ["shutdown", "reboot", "halt", "poweroff"].contains(&base) {
        return out(format!("system power control (`{base}`)"));
    }
    if ["init", "telinit"].contains(&base) && has(args, &["0", "6"]) {
        return out("runlevel change to halt or reboot".into());
    }
    if base == "systemctl" && ["poweroff", "reboot", "halt", "kexec"].contains(&first) {
        return out(format!("system power control (`systemctl {first}`)"));
    }
    if base == "dd"
        && args.iter().map(|a| lower(a)).any(|a| {
            a.starts_with("of=/dev/") && !["of=/dev/null", "of=/dev/stdout", "of=/dev/stderr"].contains(&a.as_str())
        })
    {
        return out("`dd` writing directly to a device".into());
    }
    if ["mkfs", "wipefs", "fdisk", "sfdisk", "parted", "sgdisk", "gdisk"].contains(&base) && args.iter().any(|a| a.starts_with("/dev/")) {
        return out(format!("destructive disk operation (`{base}`)"));
    }
    if base.starts_with("mkfs.") || base.starts_with("newfs") {
        return out(format!("filesystem creation (`{base}`)"));
    }
    if base == "diskutil" {
        let f = lower(first);
        let apfs = ["deletecontainer", "deletevolume", "erasevolume", "deletesnapshot"];
        if ["erasedisk", "erasevolume", "partitiondisk", "zerodisk", "randomdisk", "secureerase", "reformat"].contains(&f.as_str())
            || (f == "apfs" && args.get(1).is_some_and(|a| apfs.contains(&lower(a).as_str())))
        {
            return out(format!("destructive disk operation (`diskutil {}`)", args[..args.len().min(2)].join(" ")));
        }
    }
    None
}

/// The recovery copies: backups, snapshots, remote history, credential vaults. And the protections of the system.
fn check_recovery(base: &str, args: &[String]) -> R<Option<Hit>> {
    let first = args.first().map_or("", |a| a.as_str());
    let second = args.get(1).map_or("", |a| a.as_str());
    let out = |s: String| Ok(hit("RECOVERY", s));
    match base {
        "tmutil" => {
            const VERBS: [&str; 7] = [
                "deletelocalsnapshots", "deletebackup", "delete", "disable", "disablelocal", "removedestination",
                "thinlocalsnapshots",
            ];
            if VERBS.contains(&lower(first).as_str()) {
                return out(format!("deleting or disabling Time Machine backups (`tmutil {first}`)"));
            }
        }
        "gh" => {
            if first == "repo" && second == "delete" {
                return out("deleting a GitHub repository (`gh repo delete`)".into());
            }
            if first == "api" {
                let joined = lower(&args.join(" "));
                if re::has(&API_DELETE, &joined)? && re::has(&API_REPO, &joined)? {
                    return out("deleting a GitHub repository via `gh api`".into());
                }
            }
        }
        "git" => {
            if let Some(i) = args.iter().position(|a| a == "push") {
                let force = |a: &String| {
                    a == "-f"
                        || a == "--force"
                        || a.starts_with('+')
                        || a.strip_prefix('-').is_some_and(|b| !b.is_empty() && b.bytes().all(|c| c.is_ascii_lowercase()) && b.contains('f'))
                };
                if args[i + 1..].iter().any(force) {
                    return out("force-push overwriting remote history".into());
                }
            }
            if has(args, &["reflog"]) && has(args, &["expire"]) {
                return out("expiring the git reflog (destroys local recovery of history)".into());
            }
            if has(args, &["gc"]) && args.iter().any(|a| a.starts_with("--prune") && a != "--prune=never") {
                return out("`git gc --prune` (drops unreferenced recovery objects)".into());
            }
        }
        "op" => {
            if second == "delete" && ["item", "document", "vault", "user", "group"].contains(&first) {
                if ["item", "document"].contains(&first) && has(args, &["--archive"]) {
                    return Ok(None); // archived items can be restored
                }
                return out(format!("deleting a 1Password {first}"));
            }
        }
        "csrutil" | "spctl" => {
            let joined = lower(&args.join(" "));
            if base == "csrutil" && joined.contains("disable") {
                return Ok(hit("SECURITY", "disabling System Integrity Protection".into()));
            }
            if base == "spctl" && (joined.contains("master-disable") || joined.contains("global-disable")) {
                return Ok(hit("SECURITY", "disabling Gatekeeper".into()));
            }
        }
        "fdesetup" if lower(first) == "disable" => return Ok(hit("SECURITY", "disabling FileVault".into())),
        _ => {}
    }
    Ok(None)
}

/// A stage that turns unreadable text into a command.
fn decoder_stage(tokens: &[Tok]) -> bool {
    let ub = base_name(&tokens[0]);
    let any = |o: &[&str]| tokens[1..].iter().any(|a| o.contains(&&**a));
    match ub.as_str() {
        "base64" | "base32" => any(&["-d", "-D", "--decode"]),
        "openssl" => any(&["-d"]),
        "xxd" => any(&["-r"]),
        "uudecode" | "gunzip" | "zcat" | "bzcat" | "xzcat" | "tr" | "rev" | "iconv" => true,
        "gzip" | "bzip2" | "xz" => any(&["-d", "--decompress"]),
        _ => false,
    }
}

fn interpreter(base: &str) -> bool {
    STDIN_INTERPRETERS.iter().any(|p| base.starts_with(p))
}

/// Does this pipeline stage execute what arrives on stdin?
fn stdin_is_program(tokens: &[Tok]) -> R<bool> {
    let Some(first) = tokens.first() else { return Ok(false) };
    let base = base_name(first);
    if nested_shell(&base) {
        let args = strip_redirections(&tokens[1..]);
        if nested_shell_script(&args).is_some() {
            return Ok(false);
        }
        // sh -n only checks the syntax
        if args.iter().any(|a| a.strip_prefix('-').is_some_and(|b| all_ascii_letters(b) && b.contains('n'))) {
            return Ok(false);
        }
        if has(&args, &["-s"]) {
            return Ok(true);
        }
        let mut skip = false;
        for a in &args {
            if skip {
                skip = false; // -o pipefail, +o errexit: the option's value
            } else if a.strip_prefix(['-', '+']).is_some_and(|b| b.ends_with(['o', 'O']) && all_ascii_letters(b))
                || a == "--rcfile"
                || a == "--init-file"
            {
                skip = true;
            } else if (a == "-" || !a.starts_with(['-', '+'])) && !["-", "/dev/stdin", "/dev/fd/0"].contains(&a.as_str()) {
                return Ok(false); // a file to run
            }
        }
        return Ok(true);
    }
    if interpreter(&base) {
        let args = &tokens[1..];
        for (i, a) in args.iter().enumerate() {
            if ["-c", "-e", "-E", "-m", "-r"].contains(&&**a) {
                let script = args.get(i + 1).map_or("", |s| s);
                return Ok(re::has(&RUNS_TEXT, script)? && re::has(&READS_STDIN, script)?);
            }
            if &**a == "-" {
                return Ok(true);
            }
            if !a.starts_with('-') {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    Ok(false)
}

/// The text a stage writes when that is known from its words alone: echo, printf, and cat <<< 'text'.
fn stage_text(w: &mut Work, tokens: &[Tok]) -> R<Option<String>> {
    let Some(first) = tokens.first() else { return Ok(None) };
    match base_name(first).as_str() {
        name @ ("echo" | "printf") => echo_output(w, name, &strip_redirections(&tokens[1..])),
        "cat" => Ok(here_string(&tokens[1..]).map(|h| h + "\n")),
        _ => Ok(None),
    }
}

/// A command whose output is empty or a lone newline, so `CMD > f` leaves f wiped.
fn writes_nothing(segment: &str, base: &str, args: &[String]) -> R<bool> {
    let empty_format = |a: &str| a.replace("%s", "").replace("%b", "").is_empty() && a.len().is_multiple_of(2);
    Ok(match base {
        "" | ":" | "true" | "false" => true,
        "echo" => args.iter().all(|a| echo_flag_or_empty(a)),
        "printf" => args.iter().filter(|a| *a != "--").all(|a| empty_format(a)),
        "cat" => {
            let mut ops = args.iter().filter(|a| *a != "-u").peekable();
            if ops.peek().is_some() { ops.all(|a| a == "/dev/null") } else { re::has(&FROM_NULL, segment)? }
        }
        _ => false,
    })
}

/// A scratch path re-spelled through TMPDIR, read from the raw segment.
fn tmpdir_value(raw: &str) -> R<Option<String>> {
    let Some(c) = re::caps(&TMPDIR_VALUE, raw, 0)? else { return Ok(None) };
    let quotes = (c.get(1).is_some(), c.get(3).is_some(), c.get(5).is_some());
    if ![(false, false, false), (true, true, false), (true, false, true)].contains(&quotes) {
        return Ok(None);
    }
    let rest = c.get(4).map_or("", |m| m.as_str());
    if rest.is_empty() || rest.split('/').any(|p| p == "..") {
        return Ok(None);
    }
    let env = std::env::var("TMPDIR").unwrap_or_default();
    let cut = c.get(2).is_some_and(|m| m.as_str().starts_with('%'));
    let env = if cut { env.strip_suffix('/').unwrap_or(&env) } else { &env };
    Ok(Some(normalize(&format!("{env}{rest}")) + if rest.ends_with('/') { "/" } else { "" }))
}

type Variables = Names<String>;

fn expand_var_args(w: &mut Work, tokens: &[Tok], variables: &Variables) -> R<Option<Vec<Tok>>> {
    if !tokens.iter().any(|t| var_ref(t).is_some_and(|v| variables.get(v).is_some())) {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(tokens.len());
    for t in tokens {
        match var_ref(t).and_then(|v| variables.get(v)) {
            Some(v) => {
                w.take(v.len())?;
                out.push(Tok::from(v.clone()));
            }
            None => out.push(t.clone()),
        }
    }
    Ok(Some(out))
}

/// A value that still holds a substitution, a quote or a leading variable is not a known literal.
fn known_value(v: &str) -> bool {
    !(v.starts_with(['$', '`']) || v.contains("$(") || v.contains(['"', '\'']))
}

/// The number of a $1 to $9, ${1} to ${9}
fn positional_number(t: &str) -> Option<usize> {
    let r = t.strip_prefix('$')?;
    let r = r.strip_prefix('{').unwrap_or(r);
    let r = r.strip_suffix('}').unwrap_or(r);
    (r.len() == 1).then(|| r.as_bytes()[0]).filter(|b| (b'1'..=b'9').contains(b)).map(|b| (b - b'1') as usize)
}

/// (?:(?:!|\{|then|do|else|if|while|until|time)\s+)+ taken off the front.
fn without_grammar(mut s: &str) -> &str {
    loop {
        let word = ["!", "{", "then", "do", "else", "if", "while", "until", "time"]
            .iter()
            .find_map(|k| s.strip_prefix(k).filter(|r| r.starts_with(isspace)));
        match word {
            Some(r) => s = r.trim_start_matches(isspace),
            None => return s,
        }
    }
}

type Pipelines = BTreeMap<usize, Vec<Vec<usize>>>;

struct Guard {
    w: Work,
    session_cwd: String,
    /// Where relative targets point; it follows cd and pushd inside the command. None: unknown.
    cwd: Option<String>,
    home: String,
    home_n: String,
    homes: BTreeSet<String>,
    protected: Vec<String>,
    control_abs: Vec<String>,
    control_rel: Vec<String>,
    allowed: Vec<String>,
    allowed_real: Vec<String>,
    home_assigned: bool,
    tmp_env: String,
    perl_env: bool,
    /// Links this command made: link, target.
    links: Vec<(String, String)>,
    soft: Vec<Hit>,
    steps: i64,
}

/// NAME= where NAME does not follow a word character or a $
fn assigns(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(i, _)| text[..i].chars().next_back().is_none_or(|c| !isword(c) && c != '$'))
}

impl Guard {
    fn new(settings: &Settings, cwd: &str, command: &str, perl_env: bool, w: Work) -> R<Guard> {
        let session_cwd = normalize(cwd);
        let home = disk::expanduser("~");
        let home_n = normalize(&home);
        let tmp = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
        let entries = |key: &str| -> R<Vec<String>> {
            Ok(match settings.config.written(key) {
                Some(Value::Array(_)) | None => settings.config.raw(key),
                // Python walks through whatever is there
                Some(Value::String(s)) => s.chars().map(|c| c.to_string().into()).collect(),
                Some(Value::Object(o)) => o.keys().map(|k| k.as_str().into()).collect(),
                Some(v) if !truthy(v) => Vec::new(),
                Some(_) => return Err(Fail::Unsure),
            }
            .into_iter()
            .map(|v| match v {
                Value::String(s) => disk::expand(&s, &session_cwd, &tmp),
                other => other.to_string(),
            })
            .filter(|e| !e.is_empty())
            .collect())
        };
        let absolute = |e: String| {
            if e.starts_with('/') {
                Some(normalize(&e))
            } else {
                (!session_cwd.is_empty()).then(|| normalize(&format!("{session_cwd}/{e}")))
            }
        };
        let with_real = |paths: Vec<String>| {
            let mut out: Vec<String> = Vec::new();
            for p in paths.into_iter().filter(|p| !p.is_empty()) {
                let rp = normalize(&realpath(&p));
                for x in [p, rp] {
                    if !x.is_empty() && !out.contains(&x) {
                        out.push(x);
                    }
                }
            }
            out
        };
        let never = |p: &str| NEVER_ROOTS.contains(&p) || p == home_n;
        let protected = with_real(entries("protected_paths")?.into_iter().filter_map(absolute).collect());
        let (control_abs, control_rel): (Vec<String>, Vec<String>) =
            entries("control_files")?.into_iter().partition(|e| e.starts_with('/'));
        let control_abs = with_real(control_abs.iter().map(|e| normalize(e)).collect());
        let mut allowed: Vec<String> = Vec::new();
        for a in entries("delete_allowed_roots")?.into_iter().filter_map(absolute) {
            if !never(&a) && a.chars().count() > 1 {
                let rp = normalize(&realpath(&a));
                let spelled = rp == format!("/private{a}") && !never(&rp);
                allowed.push(a);
                if spelled && !allowed.contains(&rp) {
                    allowed.push(rp);
                }
            }
        }
        allowed.push(MKTEMP_ROOT.into());
        let allowed_real = allowed.iter().map(|a| lower(&normalize(&realpath(a)))).collect();
        let mut tmp_env = String::new();
        if !assigns(command, "TMPDIR=") {
            tmp_env = normalize(&std::env::var("TMPDIR").unwrap_or_default());
            if never(&tmp_env) || tmp_env.chars().count() <= 1 {
                tmp_env.clear();
            }
        }
        Ok(Guard {
            w,
            cwd: Some(session_cwd.clone()),
            session_cwd,
            homes: [lower(&home_n), lower(&normalize(&realpath(&home_n)))].into(),
            home,
            home_n,
            protected,
            control_abs,
            control_rel,
            allowed,
            allowed_real,
            home_assigned: assigns(command, "HOME="),
            tmp_env,
            perl_env,
            links: Vec::new(),
            soft: Vec::new(),
            steps: 20_000_000,
        })
    }

    fn matches(&mut self, name: &str, pattern: &str) -> R<bool> {
        fnmatch::matches(pattern, name, &mut self.steps).ok_or(TOO_MUCH)
    }

    fn toks(&mut self, text: &str) -> R<Vec<Tok>> {
        Ok(tokenize(&mut self.w, text)?.unwrap_or_default())
    }

    /// strip_wrappers(tokenize(text) or [])
    fn command_words(&mut self, text: &str) -> R<Vec<Tok>> {
        let t = self.toks(text)?;
        strip_wrappers(&mut self.w, t, self.perl_env)
    }

    fn control_paths(&self) -> Vec<String> {
        let mut out = self.control_abs.clone();
        let mut bases = vec![self.session_cwd.as_str()];
        if let Some(c) = self.cwd.as_deref().filter(|c| *c != self.session_cwd) {
            bases.push(c);
        }
        for base in bases.into_iter().filter(|b| !b.is_empty()) {
            out.extend(self.control_rel.iter().map(|rel| normalize(&format!("{base}/{rel}"))));
        }
        out
    }

    // ---- resolving a target ----
    fn expand_known(&self, t: &str) -> R<Option<String>> {
        let mut t = t.to_string();
        if !self.tmp_env.is_empty() && t.starts_with("${TMPDIR") {
            if let Some(m) = re::search(&TMPDIR_ALIAS, &t, 0)? {
                t = format!("{}${{TMPDIR}}{}", &t[..m.start()], &t[m.end()..]);
            }
        }
        if !self.home_assigned {
            if let Some(end) = led_by(&t, "HOME") {
                return Ok(Some(format!("{}{}", self.home_n, &t[end..])));
            }
        }
        if !self.tmp_env.is_empty() {
            if let Some(end) = led_by(&t, "TMPDIR") {
                return Ok(Some(format!("{}{}", self.tmp_env, &t[end..])));
            }
            if let Some(rest) = t.strip_prefix("${TMPDIR}") {
                let rest = rest.strip_prefix('"').unwrap_or(rest);
                if rest.chars().next().is_some_and(|c| c != '/' && c != '"') {
                    return Ok(Some(format!("{}/{rest}", self.tmp_env)));
                }
            }
        }
        let Some(rest) = t.strip_prefix('~') else { return Ok(Some(t)) };
        if rest.is_empty() || rest.starts_with('/') {
            return Ok(Some(format!("{}{rest}", self.home_n)));
        }
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c))).unwrap_or(rest.len());
        if end > 0 && at_path_end(&rest[end..]) {
            return Ok(home_of(&rest[..end]).map(|h| h + &rest[end..]));
        }
        Ok(Some(t))
    }

    /// Absolute normalized path, or None when the shell decides it at run time.
    fn resolve(&self, raw: &str) -> R<Option<String>> {
        let t = quote_strip(raw);
        if t.is_empty() {
            return Ok(None);
        }
        let Some(t) = self.expand_known(t)?.filter(|t| !t.is_empty()) else { return Ok(None) };
        if t.starts_with(['$', '%', '~', '`']) || t.contains("$(") || t.contains('`') || t.contains("<(") {
            return Ok(None);
        }
        if t.starts_with('/') {
            return Ok(Some(normalize(&t)));
        }
        Ok(self.cwd.as_ref().map(|c| normalize(&format!("{c}/{t}"))))
    }

    /// Parts to match by name; true: a variable may stand for a name with a leading dot.
    fn pattern_segs(&mut self, p: &str) -> R<Vec<(String, bool)>> {
        let mut out = Vec::new();
        for seg in lower(p.trim_matches('/')).split('/') {
            if seg.contains('$') {
                let mut s = re::sub(&PATTERN_VAR, seg, |_| "*".into())?;
                if let Some(k) = s.find(['$', '`']) {
                    s.truncate(k);
                    s.push('*');
                }
                out.push((s, true));
            } else {
                out.push((seg.to_string(), false));
            }
        }
        Ok(out)
    }

    fn match_prefix(&mut self, pat: &[(String, bool)], path: &[String]) -> R<bool> {
        for (name, (glob, dot_ok)) in path.iter().zip(pat) {
            let ok = if !globs(glob) {
                name == glob
            } else if name.starts_with('.') && !glob.starts_with('.') && !dot_ok {
                false
            } else {
                self.matches(name, glob)?
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn inside_allowed(&self, r: &str) -> bool {
        let pat = is_pattern(r);
        let lp = if pat { literal_prefix(r) } else { r };
        // deleting an allowed root itself is not working inside it
        self.allowed.iter().any(|a| under_eq(lp, a) && !(low_end(lp) == lower(a) && !pat && *a != self.session_cwd))
    }

    fn inside_allowed_real(&mut self, r: &str, raw: &str) -> R<bool> {
        if !self.inside_allowed(r) {
            return Ok(false);
        }
        if is_pattern(r) {
            let slash = if ends_in_folder(raw) { "/" } else { "" };
            let real = self.pattern_forms(&format!("{r}{slash}"))?;
            return Ok(real.is_some_and(|v| {
                v.iter().all(|f| self.allowed_real.iter().any(|a| under_eq(literal_prefix(f), a)) || self.inside_allowed(f))
            }));
        }
        Ok(match real_form(r, raw) {
            Some(rf) if lower(&rf) != lower(r) => self.allowed_real.iter().any(|a| under_eq(&rf, a)) || self.inside_allowed(&rf),
            _ => true,
        })
    }

    fn system_hit(&mut self, r: &str) -> R<Option<&'static str>> {
        if r.trim_end_matches('/').is_empty() {
            return Ok(Some("/"));
        }
        let all = SYSTEM_PATHS.iter().chain(&MORE_SYSTEM_PATHS);
        if is_pattern(r) {
            let pat = self.pattern_segs(r)?;
            for s in all {
                let ss = segs(s);
                if ss.len() == pat.len() && self.match_prefix(&pat, &ss)? {
                    return Ok(Some(s));
                }
            }
            return Ok(None);
        }
        let low = low_end(r);
        Ok(all.copied().find(|s| lower(s) == low))
    }

    fn all_guarded(&self, ancestors: bool) -> Vec<(String, bool)> {
        let ctl = if ancestors { self.control_abs.clone() } else { self.control_paths() };
        let plain = |v: &String| (v.clone(), false);
        self.protected.iter().map(plain).chain(ctl.into_iter().map(|c| (c, true))).chain(self.homes.iter().map(plain)).collect()
    }

    /// The target IS a protected path, or (for a verb that takes a directory with it) holds one that exists.
    fn self_or_ancestor(&mut self, r: &str, recursive: bool) -> R<Option<String>> {
        let pat = if is_pattern(r) { Some(self.pattern_segs(r)?) } else { None };
        let whole: HashSet<String> = self.all_guarded(true).iter().map(|(p, _)| lower(p)).collect();
        for (p, _) in self.all_guarded(false) {
            self.w.take(p.len())?;
            let deep = recursive && whole.contains(&lower(&p));
            if let Some(pat) = &pat {
                let ps = segs(&p);
                if (pat.len() == ps.len() && self.match_prefix(pat, &ps)?)
                    || (deep && pat.len() < ps.len() && self.match_prefix(pat, &ps)? && lexists(&p))
                {
                    return Ok(Some(p));
                }
            } else if low_end(r) == low_end(&p) || (deep && under(&p, r) && lexists(&p)) {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }

    /// The target sits below a protected path or control file.
    fn under_guarded(&mut self, r: &str) -> R<Option<String>> {
        let pat = is_pattern(r);
        let lp = if pat { literal_prefix(r) } else { r };
        for (p, is_control) in self.all_guarded(false) {
            self.w.take(p.len())?;
            if self.homes.contains(&low_end(&p)) {
                continue; // the home directory is protected itself, not its whole tree
            }
            if !(under(lp, &p) || (pat && low_end(lp) == low_end(&p))) || reproducible(r, Some(&p)) {
                continue;
            }
            if !is_control && self.allowed.iter().any(|a| under_eq(lp, a) && under_eq(a, &p)) {
                continue;
            }
            return Ok(Some(p));
        }
        Ok(None)
    }

    fn link(&self, p: &str) -> Option<&String> {
        self.links.iter().find(|(l, _)| l == p).map(|(_, t)| t)
    }

    /// The kernel steps up from a link's target, not from the link.
    fn kernel_walk(&self, raw: &str) -> R<Option<String>> {
        let Some(t) = self.expand_known(quote_strip(raw))? else { return Ok(None) };
        if t.is_empty()
            || !t.split('/').any(|p| p == "..")
            || t.starts_with(['$', '%', '~', '`'])
            || t.contains("$(")
            || t.contains('`')
        {
            return Ok(None);
        }
        let mut cur = if t.starts_with('/') { "/".to_string() } else { self.cwd.clone().unwrap_or_default() };
        if cur.is_empty() {
            return Ok(None);
        }
        for part in t.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    let up = dirname(cur.trim_end_matches('/')).to_string();
                    cur = if up.is_empty() { "/".into() } else { up };
                }
                _ => {
                    cur = normalize(&format!("{}/{part}", cur.trim_end_matches('/')));
                    if let Some(to) = self.link(&cur) {
                        cur = to.clone();
                    } else if is_link(&cur) {
                        cur = normalize(&realpath(&cur));
                    }
                }
            }
        }
        Ok(Some(cur))
    }

    /// What a path with a wildcard may really be, through links already on disk. None: too many names to look through.
    fn pattern_forms(&mut self, r: &str) -> R<Option<Vec<String>>> {
        let mut out = Vec::new();
        let lp = literal_prefix(r);
        let rest = &r[lp.trim_end_matches('/').len()..];
        let base = if exists(lp) { normalize(&realpath(lp)) } else { lp.to_string() };
        if lower(&base) != low_end(lp) && lower(&base) != lower(lp) {
            out.push(normalize(&format!("{}{rest}", base.trim_end_matches('/'))));
        }
        if let Some((seg, tail)) = rest.trim_start_matches('/').split_once('/') {
            if !seg.contains('$') {
                if base.contains('\0') {
                    return Err(Fail::Unsure);
                }
                let Ok(names) = std::fs::read_dir(&base) else { return Ok(Some(out)) };
                for (n, e) in names.enumerate() {
                    if n >= 10_000 {
                        return Ok(None);
                    }
                    let Ok(e) = e else { break };
                    if e.file_type().is_ok_and(|t| t.is_symlink()) && self.matches(&e.file_name().to_string_lossy(), seg)? {
                        let to = realpath(&e.path().to_string_lossy());
                        out.push(normalize(&if tail.is_empty() { to } else { format!("{to}/{tail}") }));
                    }
                }
            }
        }
        Ok(Some(out))
    }

    /// Every path this target may really be.
    fn link_forms(&mut self, r: &str, raw: &str) -> R<Vec<String>> {
        let mut forms = vec![r.to_string()];
        let folder = ends_in_folder(raw);
        if is_pattern(r) {
            let slash = if folder { "/" } else { "" };
            forms.extend(self.pattern_forms(&format!("{r}{slash}"))?.unwrap_or_default());
        } else if let Some(rf) = real_form(r, raw).filter(|f| lower(f) != lower(r)) {
            forms.push(rf);
        }
        for (lk, tg) in &self.links {
            if under(r, lk) || (folder && lower(r) == lower(lk)) {
                forms.push(normalize(&format!("{tg}{}", r.chars().skip(lk.chars().count()).collect::<String>())));
            }
        }
        if let Some(kw) = self.kernel_walk(raw)?.filter(|k| lower(k) != lower(r)) {
            forms.push(kw);
        }
        Ok(forms)
    }

    /// A hard reason for any target that is a system path or guarded, and the targets outside the roots.
    fn judge_delete(&mut self, targets: &[String], verb: &str, recursive: bool, contained: bool) -> R<(Option<Hit>, Vec<String>)> {
        let mut outside = Vec::new();
        for raw in targets {
            for sp in spellings(&mut self.w, raw)? {
                let Some(r) = self.resolve(&sp)? else {
                    outside.push(raw.clone());
                    continue;
                };
                let forms = self.link_forms(&r, &sp)?;
                for f in &forms {
                    if let Some(s) = self.system_hit(f)? {
                        return Ok((hit("SYSTEM_PATH", format!("`{verb}` targeting a system path ({s})")), Vec::new()));
                    }
                    if let Some(p) = self.self_or_ancestor(f, recursive)? {
                        return Ok((hit("PROTECTED", format!("`{verb}` would destroy a protected path ({p})")), Vec::new()));
                    }
                }
                for f in &forms {
                    if let Some(p) = self.under_guarded(f)? {
                        return Ok((hit("PROTECTED", format!("`{verb}` deleting inside a protected path ({p})")), Vec::new()));
                    }
                }
                if contained && !(self.inside_allowed_real(&r, &sp)? || reproducible(&r, None)) {
                    outside.push(raw.clone());
                }
            }
        }
        Ok((None, outside))
    }

    // ---- per-command rules ----
    fn existing_files(&self, targets: &[String]) -> R<Vec<String>> {
        let mut out = Vec::new();
        for t in targets.iter().filter(|t| !t.starts_with('-')) {
            out.extend(self.resolve(t)?.filter(|r| is_file(r)));
        }
        Ok(out)
    }

    /// glob.glob: names with a leading dot only where the pattern spells one. The folders are read on a thread of their own: one that
    /// iCloud has moved off this machine can keep a reader waiting for minutes, and then the command is refused.
    fn glob(&mut self, pattern: &str) -> R<Vec<String>> {
        const SECONDS: u64 = 30;
        if pattern.contains('\0') {
            return Err(Fail::Unsure);
        }
        self.w.take(pattern.len() * 8 + 20_000)?;
        let (send, answer) = std::sync::mpsc::channel();
        let pattern = pattern.to_string();
        std::thread::spawn(move || send.send(names_like(&pattern)));
        match answer.recv_timeout(std::time::Duration::from_secs(SECONDS)) {
            Ok(Some(found)) => Ok(found),
            _ => Err(Fail::TooComplex("the files its wildcard names take too long to look up")),
        }
    }

    /// Only an operand that already exists can be edited in place.
    fn inplace_files(&mut self, args: &[String]) -> R<Vec<String>> {
        let mut out = Vec::new();
        for t in value_stripped(args, &IN_FILES, false) {
            let Some(r) = self.resolve(&t)? else { continue };
            if globs(&t) {
                out.extend(self.glob(&r)?.into_iter().filter(|p| is_file(p)));
            } else if is_file(&r) {
                out.push(r);
            }
        }
        Ok(out)
    }

    fn control_hit(&self, r: &str) -> Option<String> {
        self.control_paths().into_iter().find(|c| under_eq(r, c))
    }

    fn control_hit_forms(&mut self, raw: &str) -> R<Option<String>> {
        let Some(r) = self.resolve(raw)? else { return Ok(None) };
        self.w.take(200)?;
        if let Some(h) = self.control_hit(&r) {
            return Ok(Some(h));
        }
        if is_pattern(&r) {
            return Ok(None);
        }
        Ok(real_form(&r, raw).and_then(|f| self.control_hit(&f)))
    }

    /// Where a write to `raw` lands inside a protected path.
    fn guarded_write_target(&mut self, raw: &str) -> R<Option<String>> {
        for sp in spellings(&mut self.w, raw)? {
            let Some(r) = self.resolve(&sp)? else { continue };
            for f in self.link_forms(&r, &sp)? {
                if !self.inside_allowed(&f) && self.under_guarded(&f)?.is_some() {
                    return Ok(Some(f));
                }
            }
        }
        Ok(None)
    }

    fn check_writes(&mut self, segment: &str, base: &str, args: &[String]) -> R<Option<Hit>> {
        let mut cands = redirect_targets(&mut self.w, segment, true)?;
        if base == "tee" || base == "truncate" {
            cands.extend(value_stripped(args, &["-s", "--size", "-r", "--reference"], false));
        }
        let inplace = is_inplace_edit(base, args);
        if inplace {
            cands.extend(self.inplace_files(args)?);
        }
        if base == "cp" || base == "install" {
            cands.extend(mv_sources_dest(&value_stripped(args, &["-m", "-o", "-g"], true)).1.filter(|d| !d.is_empty()));
        }
        if base == "dd" {
            cands.extend(opt_value(args, "of="));
        }
        for c in &cands {
            if let Some(h) = self.control_hit_forms(c)? {
                return Ok(hit("CONTROL_FILE", format!("writing over or emptying a control file ({h})")));
            }
        }
        if segment.contains('>') && writes_nothing(segment, base, args)? {
            for t in redirect_targets(&mut self.w, segment, false)? {
                if let Some(f) = self.guarded_write_target(&t)? {
                    return Ok(hit("PROTECTED", format!("emptying a file inside a protected path ({f})")));
                }
            }
        }
        if inplace {
            let verb = if base == "sed" { "sed -i" } else { "perl -pi" };
            for t in inplace_operands(base, args) {
                if let Some(f) = self.guarded_write_target(&t)? {
                    if let Some(c) = self.control_hit_forms(&t)? {
                        return Ok(hit("CONTROL_FILE", format!("`{verb}` rewriting a control file in place ({c})")));
                    }
                    return Ok(hit("PROTECTED", format!("`{verb}` rewriting a file inside a protected path in place ({f})")));
                }
            }
        }
        // shapes that leave a file empty
        let zero = match base {
            "" | ":" | "true" => redirect_targets(&mut self.w, segment, true)?,
            "cp" | "install" if has(args, &ZERO_SOURCES) => last_operand(args),
            "dd" => {
                let src = opt_value(args, "if=");
                if src.first().is_none_or(|s| ZERO_SOURCES.contains(&s.as_str())) { opt_value(args, "of=") } else { Vec::new() }
            }
            _ => Vec::new(),
        };
        for r in self.existing_files(&zero)? {
            if !self.inside_allowed(&r) && self.under_guarded(&r)?.is_some() {
                return Ok(hit("PROTECTED", format!("emptying a file inside a protected path ({r})")));
            }
        }
        Ok(None)
    }

    /// Execute matters for a directory and for a script.
    fn needs_exec(&self, r: &str) -> R<bool> {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(r) {
            return Ok(m.is_dir() || m.permissions().mode() & 0o100 != 0);
        }
        Ok(re::has(&SCRIPT_NAME, r)? || self.control_paths().iter().any(|c| under(c, r)))
    }

    /// A guard that cannot run, a settings file that cannot be read and a tree nobody can enter are as lost as deleted ones.
    fn check_mode_change(&mut self, base: &str, args: &[String]) -> R<Option<Hit>> {
        if !["chmod", "chflags", "chown", "chgrp"].contains(&base) {
            return Ok(None);
        }
        let recursive = short_flag(args, 'R') || has(args, &["--recursive"]);
        let is_mode = |a: &str| a.len() > 1 && a[1..].bytes().all(|b| b"rwxXst".contains(&b));
        let rest: Vec<&String> = args.iter().filter(|a| !(a.starts_with('-') && a.len() > 1 && !is_mode(a))).collect();
        let Some((mode, files)) = rest.split_first() else { return Ok(None) };
        let chmod = base == "chmod";
        for f in files {
            for sp in spellings(&mut self.w, f)? {
                let Some(r) = self.resolve(&sp)? else { continue };
                if recursive {
                    if let Some(s) = self.system_hit(&r)? {
                        return Ok(hit("SYSTEM_PATH", format!("recursive `{base}` on a system path ({s})")));
                    }
                    let mut p = self.self_or_ancestor(&r, false)?;
                    if p.is_none() {
                        p = self.under_guarded(&r)?;
                    }
                    let loses = owner_loses(mode);
                    if p.is_none() && chmod && (loses.0 || loses.1) {
                        p = self.self_or_ancestor(&r, true)?;
                    }
                    if let Some(p) = p {
                        return Ok(hit("PROTECTED", format!("recursive `{base}` over a protected path ({p})")));
                    }
                }
                if !chmod {
                    continue;
                }
                let (r_lost, x_lost) = if mode.starts_with("+a") || mode.starts_with("=a") {
                    if !files.iter().map(|f| lower(f)).collect::<Vec<_>>().join(" ").contains("deny") {
                        continue;
                    }
                    (true, true)
                } else if mode.starts_with("-a") {
                    continue; // removing an ACL entry gives access back
                } else {
                    owner_loses(mode)
                };
                if !(r_lost || x_lost) {
                    continue;
                }
                let held = self.control_hit(&r).or_else(|| self.control_paths().into_iter().find(|c| under(c, &r)));
                if let Some(h) = held {
                    // dropping execute from a plain data file locks nobody out
                    if r_lost || self.needs_exec(&r)? {
                        return Ok(hit("CONTROL_FILE", format!("`chmod {mode}` locking the owner out of a control file ({h})")));
                    }
                }
                let dir = is_dir(&r);
                if (r_lost || (x_lost && dir)) && !self.inside_allowed(&r) && self.under_guarded(&r)?.is_some() {
                    return Ok(hit(
                        "PROTECTED",
                        format!("`chmod {mode}` locking the owner out of a path inside a protected path ({r})"),
                    ));
                }
                if let Some(p) = self.self_or_ancestor(&r, false)? {
                    if self.homes.contains(&low_end(&p)) {
                        return Ok(hit("PROTECTED", format!("`chmod {mode}` removing access to the home directory")));
                    }
                    if x_lost && dir {
                        return Ok(hit("PROTECTED", format!("`chmod {mode}` removing access to a protected directory ({p})")));
                    }
                }
            }
        }
        Ok(None)
    }

    /// The protected folder that holds this path, whatever the session is allowed to delete.
    fn below_guarded(&self, r: &str, itself: bool) -> Option<String> {
        let lib = lower(&in_folder(&self.home, "Library"));
        self.all_guarded(false).into_iter().find_map(|(p, is_control)| {
            let q = low_end(&p);
            (!is_control && !self.homes.contains(&q) && q != lib && (under(r, &p) || (itself && low_end(r) == q))).then_some(p)
        })
    }

    /// A folder the system empties by itself.
    fn temporary(&self, d: &str) -> R<bool> {
        let tmp = std::env::var("TMPDIR").ok().filter(|t| !t.is_empty()).unwrap_or_else(|| "/tmp".into());
        let tmp = self.resolve(&tmp)?.unwrap_or_else(|| "/tmp".into());
        if under_eq(d, &tmp) {
            return Ok(true);
        }
        if under_eq(d, &self.home) || (!self.session_cwd.is_empty() && under_eq(d, &self.session_cwd)) {
            return Ok(false);
        }
        Ok(["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders"]
            .iter()
            .any(|x| under_eq(d, x)))
    }

    /// A file or folder that leaves a protected folder is gone from it, as after a delete.
    fn taken_out(&mut self, srcs: &[String], dest: Option<&str>) -> R<Option<Hit>> {
        let Some(dest) = dest.filter(|d| !d.is_empty()) else { return Ok(None) };
        let Some(d) = self.resolve(dest)? else { return Ok(None) };
        let home = self.home.clone();
        if under_eq(&d, &in_folder(&home, ".Trash")) {
            return Ok(None); // the safer delete
        }
        let downloads = under_eq(&d, &in_folder(&home, "Downloads"));
        for f in self.link_forms(&d, dest)? {
            if self.below_guarded(&f, false).is_some() {
                return Ok(None);
            }
            if let Some(p) = self.self_or_ancestor(&f, false)? {
                let q = low_end(&p);
                if !q.is_empty() && !self.homes.contains(&q) {
                    return Ok(None);
                }
            }
        }
        let desktop = lower(&in_folder(&home, "Desktop"));
        let documents = lower(&in_folder(&home, "Documents"));
        for s in srcs {
            for sp in spellings(&mut self.w, s)? {
                let Some(r) = self.resolve(&sp)? else { continue };
                if self.under_guarded(&r)?.is_none() {
                    continue;
                }
                let pat = is_pattern(&r);
                let Some(p) = self.below_guarded(if pat { literal_prefix(&r) } else { &r }, pat) else { continue };
                let q = low_end(&p);
                if q == desktop && !self.temporary(&d)? {
                    continue; // a screenshot from the desktop into a project is ordinary work
                }
                if downloads && (q == desktop || q == documents) {
                    continue; // where people sort things from
                }
                return Ok(hit("MOVED_OUT", format!("`mv` taking {r} out of a protected folder ({p})")));
            }
        }
        Ok(None)
    }

    /// mv carries a tree away as surely as rm; mv and ln can put something else in a control file's place.
    fn check_relocate(&mut self, base: &str, args: &[String]) -> R<Option<Hit>> {
        if base != "mv" && base != "ln" {
            return Ok(None);
        }
        let mv = base == "mv";
        let (srcs, dest) = mv_sources_dest(args);
        if mv {
            for s in &srcs {
                for sp in spellings(&mut self.w, s)? {
                    let Some(r) = self.resolve(&sp)? else { continue };
                    for f in self.link_forms(&r, &sp)? {
                        if let Some(sh) = self.system_hit(&f)? {
                            return Ok(hit("SYSTEM_PATH", format!("`mv` relocating a system path ({sh})")));
                        }
                        if let Some(p) = self.self_or_ancestor(&f, true)? {
                            return Ok(hit("PROTECTED", format!("`mv` relocating a protected path ({p})")));
                        }
                    }
                    if let Some(h) = self.control_hit_forms(&sp)? {
                        return Ok(hit("CONTROL_FILE", format!("`mv` moving a control file away ({h})")));
                    }
                }
            }
        }
        if let Some(dest) = dest.as_deref().filter(|d| !d.is_empty()) {
            if let Some(h) = self.control_hit_forms(dest)? {
                return Ok(hit("CONTROL_FILE", format!("`{base}` replacing a control file ({h})")));
            }
            if let Some(r) = self.resolve(dest)? {
                if mv || short_flag(args, 'f') || has(args, &["--force"]) {
                    if self.system_hit(&r)?.is_some() && !is_dir(&r) {
                        return Ok(hit("SYSTEM_PATH", format!("`{base}` replacing a system path ({r})")));
                    }
                    if is_file(&r) && !self.inside_allowed(&r) && self.under_guarded(&r)?.is_some() {
                        return Ok(hit("PROTECTED", format!("`{base}` replacing a file inside a protected path ({r})")));
                    }
                }
            }
        }
        if mv { self.taken_out(&srcs, dest.as_deref()) } else { Ok(None) }
    }

    /// `rm -rf .` from the session folder would delete the checkout being worked in.
    fn session_folder_itself(&mut self, vals: &[String]) -> R<Option<String>> {
        if self.session_cwd.is_empty() {
            return Ok(None);
        }
        let c = low_end(&self.session_cwd);
        if self.allowed.iter().map(|o| low_end(o)).any(|o| o != c && c.starts_with(&(o + "/"))) {
            return Ok(None);
        }
        for v in vals {
            for sp in spellings(&mut self.w, v)? {
                if let Some(r) = self.resolve(&sp)? {
                    if !is_pattern(&r) && low_end(&r) == c && !reproducible(&r, None) {
                        return Ok(Some(r));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Every verb whose effect is to delete, judged by the same containment model.
    fn check_removal(&mut self, base: &str, args: &[String]) -> R<Option<Hit>> {
        let shorts: String = args.iter().filter_map(|a| a.strip_prefix('-').filter(|b| !b.starts_with('-'))).collect();
        let rec = shorts.contains(['r', 'R']) || has(args, &["--recursive"]);
        let force = shorts.contains('f') || has(args, &["--force"]);
        let vals = operands(args);
        match base {
            "rm" | "srm" | "rmdir" => {
                if vals.is_empty() {
                    return Ok(if rec || force {
                        hit(SOFT, format!("recursive or forced `{base}` with targets fed in at run time"))
                    } else {
                        None
                    });
                }
                let (hard, outside) = self.judge_delete(&vals, base, rec, true)?;
                if hard.is_some() {
                    return Ok(hard);
                }
                if rec || force {
                    if let Some(itself) = self.session_folder_itself(&vals)? {
                        return Ok(hit(
                            SOFT,
                            format!("`{base}` recursive or forced delete of the session folder itself ({itself})"),
                        ));
                    }
                }
                if let Some(o) = outside.first() {
                    if rec || force || vals.len() > 1 || vals.iter().any(|v| globs(v)) {
                        let kind = if rec || force { "recursive or forced delete" } else { "batch delete" };
                        return Ok(hit(SOFT, format!("`{base}` {kind} outside the allowed roots ({o})")));
                    }
                }
                Ok(None)
            }
            "unlink" | "trash" | "shred" => {
                if base == "shred" && vals.iter().any(|v| v.starts_with("/dev/")) {
                    return Ok(hit("DISK_POWER", "`shred` on a device".into()));
                }
                let vals = value_stripped(args, &["-n", "--iterations", "-s", "--size"], false);
                Ok(self.judge_delete(&vals, base, base == "trash", false)?.0)
            }
            "truncate" => {
                let vals = value_stripped(args, &["-s", "--size", "-r", "--reference"], false);
                Ok(self.judge_delete(&vals, base, false, false)?.0)
            }
            _ if PACKERS.contains(&base) => {
                if has(args, &["--keep", "--stdout", "--to-stdout", "--test", "--list"])
                    || shorts.contains(['k', 'c', 't', 'l', 'd'])
                {
                    return Ok(None);
                }
                Ok(self.judge_delete(&vals, base, rec, false)?.0)
            }
            "zstd" | "lz4" if has(args, &["--rm"]) => Ok(self.judge_delete(&vals, base, rec, false)?.0),
            "zip" if has(args, &["--move"]) || shorts.contains('m') => {
                let below = rec || has(args, &["--recurse-paths"]);
                Ok(self.judge_delete(vals.get(1..).unwrap_or(&[]), "zip -m", below, false)?.0)
            }
            "tar" | "bsdtar" if has(args, &["--remove-files"]) => {
                Ok(self.judge_delete(&vals, "tar --remove-files", true, false)?.0)
            }
            "rsync" => {
                let local = |v: &String| !v.split('/').next().unwrap_or("").contains(':');
                let Some((last, before)) = vals.split_last() else { return Ok(None) };
                if has(args, &["--remove-source-files"]) {
                    let srcs: Vec<String> = before.iter().filter(|v| local(v)).cloned().collect();
                    let hard = self.judge_delete(&srcs, "rsync --remove-source-files", true, false)?.0;
                    if hard.is_some() {
                        return Ok(hard);
                    }
                }
                if args.iter().any(|a| a.starts_with("--delete")) && local(last) {
                    let (hard, outside) = self.judge_delete(std::slice::from_ref(last), "rsync --delete", true, true)?;
                    if hard.is_some() {
                        return Ok(hard);
                    }
                    if let Some(o) = outside.first() {
                        return Ok(hit(SOFT, format!("`rsync --delete` into {o}, outside the allowed roots")));
                    }
                }
                Ok(None)
            }
            "find" => self.check_find(args),
            _ => Ok(None),
        }
    }

    fn check_find(&mut self, args: &[String]) -> R<Option<Hit>> {
        let execs = find_exec_commands(args);
        let deletes = |c: &&[String]| {
            c.first().is_some_and(|f| {
                let b = base_name(f);
                let b = b.as_str();
                REMOVE_VERBS.contains(&b) || PACKERS.contains(&b) || ["rmdir", "truncate", "mv"].contains(&b)
            })
        };
        let mut starts = find_start_paths(args);
        if starts.is_empty() {
            starts.push(".".into());
        }
        if has(args, &["-delete", "-fdelete"]) || execs.iter().any(deletes) {
            // a name or path test narrows what goes; without one, everything below the start path is deleted
            let filtered =
                has(args, &["-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename", "-iwholename"]);
            let (hard, outside) = self.judge_delete(&starts, "find -delete", !filtered, true)?;
            if hard.is_some() {
                return Ok(hard);
            }
            if let Some(o) = outside.first() {
                return Ok(hit(SOFT, format!("`find` deleting under {o}, outside the allowed roots")));
            }
        }
        for c in execs {
            // the command find runs, with {} standing for something under each start path
            for s in &starts {
                let below = format!("{}/_", s.trim_end_matches('/'));
                let sub: Vec<String> = c.iter().map(|t| if t == "{}" { below.clone() } else { t.clone() }).collect();
                if let Some(h) = self.scan(&join_quoted(&sub), 1, "", "")? {
                    return Ok(Some(h));
                }
            }
        }
        Ok(None)
    }

    // ---- download-and-run ----
    fn pipe_into_program(&mut self, text: &str) -> R<Option<Hit>> {
        if !text.contains('|') {
            return Ok(None);
        }
        let mut stages: Vec<String> = Vec::new();
        for (seg, conn) in split_with_connectors(&mut self.w, text)? {
            stages.push(seg);
            if conn == "|" {
                continue;
            }
            for k in 1..stages.len() {
                let words = self.command_words(strip(&stages[k]))?;
                if !stdin_is_program(&words)? {
                    continue;
                }
                for up in &stages[..k] {
                    let u = self.command_words(strip(up))?;
                    let Some(first) = u.first() else { continue };
                    if FETCHERS.contains(&base_name(first).as_str()) {
                        return Ok(hit("CRADLE", "a download piped into an interpreter".into()));
                    }
                    if decoder_stage(&u) {
                        return Ok(hit("CRADLE", "decoded or obfuscated text piped into an interpreter".into()));
                    }
                }
            }
            stages.clear();
        }
        Ok(None)
    }

    /// What reaches stage k on stdin, when the nearest stage that writes it is an echo, a printf or cat <<<.
    fn produced_texts(&mut self, stages: &[String], k: usize) -> R<Vec<String>> {
        for j in (0..k).rev() {
            let inner = unwrap_group(&stages[j]);
            let mut found = Vec::new();
            for (seg, _) in split_with_connectors(&mut self.w, inner)? {
                let words = self.command_words(strip(&seg))?;
                found.extend(stage_text(&mut self.w, &words)?);
            }
            if !found.is_empty() {
                return Ok(found);
            }
            let words = self.command_words(strip(inner))?;
            let base = words.first().map_or(String::new(), |t| base_name(t));
            let passes = base == "tee" || {
                base == "cat" && {
                    let ops = operands(&strip_redirections(&words[1..]));
                    ops.is_empty() || ops == ["-"]
                }
            };
            if !passes {
                return Ok(Vec::new());
            }
        }
        Ok(Vec::new())
    }

    /// A pipeline whose producer's text is known from its words. (verdict, stages the ordinary pass should skip)
    fn pipeline_checks(&mut self, stages: &[String], depth: usize) -> R<(Option<Hit>, Vec<usize>)> {
        let mut dropped = Vec::new();
        for k in 1..stages.len() {
            let toks = self.toks(strip(&stages[k]))?;
            if toks.is_empty() {
                continue;
            }
            let stripped = strip_wrappers(&mut self.w, toks.clone(), self.perl_env)?;
            if stdin_is_program(&stripped)? {
                for produced in self.produced_texts(stages, k)? {
                    let produced = produced.replace('\0', "\n");
                    let h = if nested_shell(&base_name(&stripped[0])) {
                        self.scan(&produced, depth + 1, "", "")?
                    } else {
                        self.interpreter_text_effects(&produced, depth)?
                    };
                    if h.is_some() {
                        return Ok((h, dropped));
                    }
                }
            }
            let Some(at) = toks.iter().take(12).position(|t| base_name(t) == "xargs") else { continue };
            if !strip_wrappers(&mut self.w, toks[..at].to_vec(), self.perl_env)?.is_empty() {
                continue;
            }
            let texts = self.produced_texts(stages, k)?;
            let (repl, cmd, null) = xargs_parse(toks[at + 1..].iter().cloned());
            if texts.is_empty() || cmd.is_empty() {
                continue;
            }
            let cmd: Vec<String> = cmd.into_iter().map(|t| t.s).collect();
            let mut runs: Vec<Vec<String>> = Vec::new();
            for produced in &texts {
                let nul_items = || produced.split('\0').map(|x| x.trim_matches('\n').to_string());
                self.w.take(produced.len())?;
                if let Some(repl) = &repl {
                    let items: Vec<String> =
                        if null { nul_items().collect() } else { produced.split('\n').map(|x| strip(x).to_string()).collect() };
                    for item in items.iter().filter(|i| !i.is_empty()) {
                        if runs.len() < 16 {
                            runs.push(cmd.iter().map(|t| t.replace(repl.as_str(), item)).collect());
                        }
                    }
                    continue;
                }
                let items: Vec<String> = if null {
                    nul_items().filter(|x| !x.is_empty()).collect()
                } else {
                    pyutil::split(&produced.replace('\0', "\n")).unwrap_or_else(|_| split_ws(produced))
                };
                if !items.is_empty() {
                    runs.push(cmd.iter().cloned().chain(items).collect());
                }
            }
            if runs.is_empty() {
                continue;
            }
            dropped.push(k);
            for words in runs.iter().take(16) {
                let h = self.scan(&join_quoted(words), depth + 1, "", "")?;
                if h.is_some() {
                    return Ok((h, dropped));
                }
            }
        }
        Ok((None, dropped))
    }

    /// bash <(curl ...), source <(curl ...), sh -c "$(curl ...)", eval "$(wget ...)".
    fn substituted_fetch_executed(&mut self, tokens: &[Tok]) -> R<bool> {
        let base = base_name(&tokens[0]);
        if !nested_shell(&base) && !["source", ".", "eval"].contains(&base.as_str()) && !interpreter(&base) {
            return Ok(false);
        }
        for body in extract_substitutions(&mut self.w, &join(&tokens[1..]))? {
            for (seg, _) in split_with_connectors(&mut self.w, &body)? {
                let st = self.command_words(strip(&seg))?;
                if st.first().is_some_and(|f| FETCHERS.contains(&base_name(f).as_str()) || decoder_stage(&st)) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    // ---- variables ----
    fn assignment_values(&mut self, segment: &str) -> R<Names<String>> {
        let mut values = Names::default();
        if !segment.contains('=') {
            return Ok(values);
        }
        collect_assignments(tokenize(&mut self.w, segment)?, &mut values);
        if !values.is_empty() && !self.tmp_env.is_empty() && segment.contains("TMPDIR") {
            if let Some(c) = re::caps(&ONE_ASSIGNMENT, segment, 0)? {
                let (name, raw) = (c.get(1).map_or("", |m| m.as_str()), c.get(2).map_or("", |m| m.as_str()));
                if let (Some(v), Some(put)) = (values.get_mut(name), tmpdir_value(raw)?) {
                    *v = put;
                }
            }
        }
        Ok(values)
    }

    /// X=rm; $X -rf ~   and   eval "$X -rf ~"   and   bash -c "$X ..."
    fn check_indirection(&mut self, segment: &str, variables: &Variables, depth: usize, calls: usize) -> R<Option<Hit>> {
        if variables.is_empty() || !(segment.contains('$') || segment.to_lowercase().contains("xargs")) {
            return Ok(None);
        }
        if calls > 900 {
            return Err(Fail::TooComplex("it is nested too deeply to judge"));
        }
        let tokens = self.command_words(segment)?;
        let Some(first) = tokens.first() else { return Ok(None) };
        let base = base_name(first);
        if base == "eval" {
            return self.check_indirection(&join(&tokens[1..]), variables, depth + 1, calls + 1);
        }
        if nested_shell(&base) {
            let args: Vec<String> = tokens[1..].iter().map(|t| t.s.clone()).collect();
            return match nested_shell_script(&args).filter(|s| !s.is_empty()) {
                Some(s) => self.check_indirection(&s, variables, depth + 1, calls + 1),
                None => Ok(None),
            };
        }
        match expand_var_args(&mut self.w, &tokens, variables)? {
            // the command word's own value may name further variables
            Some(once) if var_ref(first).is_some_and(|v| variables.get(v).is_some()) => {
                let mut half = tokens;
                half[0] = once[0].clone();
                let words = expand_var_args(&mut self.w, &half, variables)?.unwrap_or(half);
                self.scan(&join(&words), depth + 1, "", "")
            }
            Some(words) => self.scan(&join(&words), depth + 1, "", ""),
            None => Ok(None),
        }
    }

    fn cd_destination(&self, args: &[Tok], variables: &Variables) -> R<Option<String>> {
        let Some(a) = args.iter().find(|a| !["-L", "-P", "-e", "-@", "--"].contains(&&***a)) else {
            return Ok(Some(self.home_n.clone()));
        };
        let (head, tail) = a.split_once('/').map_or((&**a, None), |(h, t)| (h, Some(t)));
        let mut a = a.s.clone();
        if let Some(v) = var_ref(head) {
            let val = match variables.get(v) {
                Some(x) => x.clone(),
                None if v == "HOME" || v == "TMPDIR" => std::env::var(v).unwrap_or_default(),
                None => return Ok(None),
            };
            a = val.trim_end_matches('/').to_string();
            if let Some(t) = tail {
                a = format!("{a}/{t}");
            }
        }
        let a = self.expand_known(a.trim_matches(['"', '\'']))?.unwrap_or_default();
        if a.is_empty() || a == "-" || a.starts_with(['$', '%', '~', '`']) || a.contains("$(") {
            return Ok(None);
        }
        let p = if a.starts_with('/') {
            normalize(&a)
        } else {
            match &self.cwd {
                Some(c) => normalize(&format!("{c}/{a}")),
                None => return Ok(None),
            }
        };
        // a cd into a missing directory fails and the next command runs where the shell was
        Ok(is_dir(&p).then_some(p))
    }

    // ---- the scan ----
    fn note_symlink(&mut self, toks: &[Tok]) -> R<()> {
        if base_name(&toks[0]) != "ln" {
            return Ok(());
        }
        let args = strip_redirections(&toks[1..]);
        if !(short_flag(&args, 's') || has(&args, &["--symbolic"])) {
            return Ok(());
        }
        let (srcs, dest) = mv_sources_dest(&args);
        let dest = dest.filter(|d| !d.is_empty());
        let rd = match &dest {
            Some(d) => self.resolve(d)?,
            None if srcs.len() == 1 => self.cwd.clone(),
            None => None,
        };
        let Some(rd) = rd.filter(|r| !r.is_empty()) else { return Ok(()) };
        for src in &srcs {
            let link = if is_dir(&rd) || dest.is_none() {
                format!("{rd}/{}", pyutil::basename(src.trim_end_matches('/')))
            } else {
                rd.clone()
            };
            let t = self.expand_known(src.trim_matches(['"', '\'']))?.unwrap_or_default();
            if t.is_empty() || t.starts_with(['$', '%', '`']) {
                continue;
            }
            let to = normalize(&if t.starts_with('/') { t } else { format!("{}/{t}", dirname(&link)) });
            let link = normalize(&link);
            match self.links.iter_mut().find(|(l, _)| *l == link) {
                Some(x) => x.1 = to,
                None => self.links.push((link, to)),
            }
            self.w.take(self.links.len() * 8)?;
        }
        Ok(())
    }

    /// The programs a git command is told to run on its own command line, each judged as a command of its own.
    fn git_named_programs(&mut self, segment: &str, args: &[String], depth: usize) -> R<Option<Hit>> {
        const ENV: [&str; 11] = [
            "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "GIT_EXTERNAL_DIFF",
            "GIT_PROXY_COMMAND", "EDITOR", "VISUAL", "PAGER",
        ];
        const VARS: [&str; 18] = [
            "pager", "editor", "sshcommand", "fsmonitor", "askpass", "external", "textconv", "command", "clean", "smudge",
            "process", "driver", "cmd", "helper", "program", "gitproxy", "difffilter", "alternaterefscommand",
        ];
        let (mut env, mut progs): (HashMap<String, String>, Vec<String>) = Default::default();
        for t in self.toks(segment)? {
            if base_name(&t) == "git" {
                break;
            }
            if is_assignment(&t) {
                if let Some((n, v)) = t.split_once('=') {
                    env.insert(n.into(), v.into());
                    if ENV.contains(&n) {
                        progs.push(v.into());
                    }
                }
            }
        }
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            let (mut val, mut from_env) = (None, false);
            if (a == "-c" || a == "--config-env") && i + 1 < args.len() {
                i += 1;
                val = Some(args[i].as_str());
                from_env = a == "--config-env";
            } else if let Some(v) = a.strip_prefix("--config-env=") {
                val = Some(v);
                from_env = true;
            } else if ["-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"].contains(&a) && i + 1 < args.len() {
                i += 2;
                continue;
            } else if !a.starts_with('-') {
                break;
            }
            if let Some((key, v)) = val.and_then(|v| v.split_once('=')) {
                let v = if from_env { env.get(v).map_or("", |x| x) } else { v };
                let v = v.trim_start_matches(isspace);
                let key = lower(key);
                let last = key.rsplit('.').next().unwrap_or("");
                if key.starts_with("alias.") || key.ends_with(".update") {
                    progs.extend(v.strip_prefix('!').map(String::from));
                } else if key.starts_with("pager.") || VARS.contains(&last) || last == "packobjectshook" {
                    progs.push(v.trim_start_matches('!').to_string());
                }
            }
            i += 1;
        }
        for p in progs.iter().filter(|p| !strip(p).is_empty()) {
            if let Some(h) = self.scan(p, depth + 1, "", "")? {
                return Ok(Some(h));
            }
        }
        Ok(None)
    }

    fn check_segment(&mut self, segment: &str, depth: usize) -> R<Option<Hit>> {
        self.w.take(segment.len() + 100)?;
        for t in redirect_targets(&mut self.w, segment, true)? {
            if t.starts_with("/dev/") && re::has(&BLOCK_DEVICE, &t)? {
                return Ok(hit("DISK_POWER", format!("redirect overwriting block device `{t}`")));
            }
        }
        // a subshell ( ... ) is a command list; its cd does not leak out
        let s = without_grammar(strip(segment));
        if s.starts_with('(') && !s.starts_with("((") {
            if let Some(inner) = extract_paren_arg(&mut self.w, s, 0)? {
                let saved = self.cwd.clone();
                let h = self.scan(&inner, depth + 1, "", "")?;
                self.cwd = saved;
                let rest = &s[inner.len() + 2..];
                if h.is_some() || strip(rest).is_empty() {
                    return Ok(h);
                }
                return self.scan(rest, depth + 1, "", "");
            }
        }
        // a redirect with no command at all empties its target just as `: >` does
        let lead = segment.trim_start_matches(isspace);
        if lead.starts_with('>') && lead[1..].chars().next().is_some_and(|c| c != '&') {
            let h = self.check_writes(segment, "", &[])?;
            if h.is_some() {
                return Ok(h);
            }
        }
        let tokens = self.command_words(segment)?;
        if tokens.is_empty() {
            return Ok(None);
        }
        if self.substituted_fetch_executed(&tokens)? {
            return Ok(hit("CRADLE", "a download or decoded text executed through a substitution".into()));
        }
        if tokens[0].contains('/') && globs(&tokens[0]) {
            // /bin/r? -rf X: the shell expands a glob in the command name before running it
            let named = self.expand_known(&tokens[0])?.filter(|t| !t.is_empty()).unwrap_or_else(|| tokens[0].s.clone());
            let mut found = self.glob(&named)?;
            found.sort();
            for f in found.into_iter().take(16) {
                if depth > 900 {
                    return Err(Fail::TooComplex("it is nested too deeply to judge"));
                }
                let words: Vec<String> = std::iter::once(f).chain(tokens[1..].iter().map(|t| t.s.clone())).collect();
                let h = self.check_segment(&join_quoted(&words), depth + 1)?;
                if h.is_some() {
                    return Ok(h);
                }
            }
        }
        let base = base_name(&tokens[0]);
        let base = base.as_str();
        if base == "eval" {
            return self.scan(&join(&tokens[1..]), depth + 1, "", "");
        }
        if base == "trap" && tokens.len() > 1 {
            return self.scan(&tokens[1], depth + 1, "", "");
        }
        if base == "watch" && tokens.len() > 1 {
            let words: Vec<Tok> = tokens[1..].iter().filter(|t| !t.starts_with('-')).cloned().collect();
            return self.scan(&join(&words), depth + 1, "", "");
        }
        let args = strip_redirections(&tokens[1..]);
        if nested_shell(base) {
            if let Some(s) = nested_shell_script(&args).or_else(|| here_string(&tokens[1..])) {
                return self.scan(&s, depth + 1, "", "");
            }
        }
        if (nested_shell(base) || base == "source" || base == ".") && segment.contains("<(") {
            // bash <(echo 'cmd'): the shell runs what the substitution writes
            for (at, _) in segment.match_indices("<(") {
                let Some(body) = extract_paren_arg(&mut self.w, segment, at + 1)?.filter(|b| !b.is_empty()) else { continue };
                let words = self.command_words(strip(&body))?;
                if let Some(p) = stage_text(&mut self.w, &words)? {
                    let h = self.scan(&p.replace('\0', "\n"), depth + 1, "", "")?;
                    if h.is_some() {
                        return Ok(h);
                    }
                }
            }
        }
        if base == "git" {
            let h = self.git_named_programs(segment, &args, depth)?;
            if h.is_some() {
                return Ok(h);
            }
        }
        if ["python", "perl", "ruby", "node", "php"].iter().any(|p| base.starts_with(p)) {
            let h = self.interpreter_effects(base, &args, depth)?;
            if h.is_some() {
                return Ok(h);
            }
        }
        if let Some(h) = self.check_writes(segment, base, &args)? {
            return Ok(Some(h));
        }
        if let Some(h) = self.check_mode_change(base, &args)? {
            return Ok(Some(h));
        }
        if let Some(h) = self.check_relocate(base, &args)? {
            return Ok(Some(h));
        }
        if let Some(h) = check_disk_power(base, &args) {
            return Ok(Some(h));
        }
        if let Some(h) = check_recovery(base, &args)? {
            return Ok(Some(h));
        }
        self.check_removal(base, &args)
    }

    fn scan(&mut self, text: &str, depth: usize, programs: &str, substs: &str) -> R<Option<Hit>> {
        let saved = self.cwd.clone();
        let spelled;
        let mut text = text;
        if depth > 0 {
            spelled = spell_out_literals(&mut self.w, text)?; // the inner shell decodes $'..' again
            text = &spelled;
        }
        let out = self.scan_text(text, depth, programs, substs)?;
        if depth > 0 {
            self.cwd = saved; // a nested script's cd does not move the outer shell
        }
        Ok(out)
    }

    /// Overridable reasons are recorded and the scan goes on, so an override can never carry a hard-floor command
    /// that comes later in the same line.
    fn note(&mut self, h: Option<Hit>) -> Option<Hit> {
        match h {
            Some(h) if h.cls == SOFT => {
                self.soft.push(h);
                None
            }
            h => h,
        }
    }

    fn scan_text(&mut self, text: &str, depth: usize, programs: &str, substs: &str) -> R<Option<Hit>> {
        if depth > 8 {
            return Ok(None);
        }
        self.w.take(text.len() * 4 + 200)?;
        if text.contains(':') && text.contains('|') {
            let condensed: String = text.chars().filter(|&c| !isspace(c)).collect();
            if condensed.contains(":(){:|:&};:") || condensed.contains(":(){:|:&}") {
                return Ok(hit("DISK_POWER", "fork bomb".into()));
            }
        }
        macro_rules! refuse_if {
            ($h:expr) => {
                let h = $h;
                let h = self.note(h);
                if h.is_some() {
                    return Ok(h);
                }
            };
        }
        refuse_if!(self.pipe_into_program(text)?);
        let with_programs = |t: &str| if programs.is_empty() { t.to_string() } else { format!("{t}\n{programs}") };
        refuse_if!(self.library_delete_reason(&with_programs(text), false)?);
        let mut text = text.to_string();
        // X=export; ${X} T=~/.aws: put a declaration word run through a variable back before assignments are read
        if text.contains('=') && text.contains('$') && DECLARES.iter().any(|d| text.contains(d)) {
            let mut words = Vec::new();
            for c in re::all_caps(&DECLARED, &text)? {
                words.push((c.get(1).map_or("", |m| m.as_str()).to_string(), c.get(3).map_or("", |m| m.as_str()).to_string()));
            }
            for (name, word) in words {
                if count_assigned(&mut self.w, &text, &name, "")? == 1 {
                    self.w.take(text.len() + 4_000)?;
                    let rx = re::build(&re::as_python(&format!(r"(^|[;&|(\n]\s*)\$(?:\{{{name}\}}|{name})(?=[ \t])"), true));
                    text = re::sub(&rx, &text, |c| format!("{}{word}", c.get(1).map_or("", |m| m.as_str())))?;
                }
            }
        }
        let text = text.as_str();
        let pieces = split_with_connectors(&mut self.w, text)?;
        // pipelines of two or more stages, by the index of their first piece; each stage is the list of pieces it spans
        let mut pipelines: Pipelines = BTreeMap::new();
        let (mut stages, mut cur, mut bal): (Vec<Vec<usize>>, Vec<usize>, i64) = (Vec::new(), Vec::new(), 0);
        for (idx, (seg, conn)) in pieces.iter().enumerate() {
            cur.push(idx);
            if seg.contains(['{', '}']) {
                bal += count_words(seg, "{") - count_words(seg, "}");
            }
            if bal > 0 {
                continue;
            }
            stages.push(std::mem::take(&mut cur));
            bal = 0;
            if *conn != "|" {
                let all = std::mem::take(&mut stages);
                if all.len() > 1 {
                    pipelines.insert(all[0][0], all);
                }
            }
        }
        let segments: Vec<String> = pieces.into_iter().map(|(s, _)| strip(&s).to_string()).collect();
        let mut variables: Variables = Names::default();
        let mut values: Names<Vec<String>> = Names::default(); // every value a name is given, in order
        for seg in &segments {
            if seg.contains('=') {
                collect_assignments(tokenize(&mut self.w, seg)?, &mut variables);
                for (name, value) in self.assignment_values(seg)?.all {
                    match values.get_mut(&name) {
                        Some(v) => v.push(value),
                        None => values.set(&name, vec![value]),
                    }
                }
            }
        }
        let (rebound, rebind_all) = if values.is_empty() && !text.contains("mktemp") { Default::default() } else { self.rebound(text, &segments, &values)? };
        let resolvable = |name: &str| !rebind_all && !rebound.contains(name);
        // a name assigned more than once is judged with EVERY literal value it is given
        let mut multi: Vec<(String, Vec<String>)> = Vec::new();
        for (k, v) in &values.all {
            if v.len() > 1 && resolvable(k) && !v.iter().any(|x| x.contains(['$', '`', '"', '\''])) {
                let mut seen = HashSet::new();
                multi.push((k.clone(), v.iter().filter(|x| seen.insert(x.as_str())).cloned().collect()));
            }
        }
        // T=$(mktemp) names a fresh path: resolve it under a synthetic allowed root
        let mut mktemp: Names<String> = Names::default();
        if text.contains("mktemp") {
            for c in re::all_caps(&MKTEMP, text)? {
                let (name, suffix) = (c.get(1).map_or("", |m| m.as_str()), c.get(2).map_or("", |m| m.as_str()));
                if !suffix.contains("..")
                    && count_assigned(&mut self.w, text, name, "\"'")? == 1
                    && self.token_assignments(&segments, name)? <= 1
                    && resolvable(name)
                {
                    mktemp.set(name, format!("{MKTEMP_ROOT}/{}{suffix}", lower(name)));
                }
            }
        }
        let mut seen: Variables = Names::default();
        let mut assigned_before: HashSet<String> = HashSet::new();
        let mut positional: Vec<Tok> = Vec::new();
        let mut skip: HashSet<usize> = HashSet::new();
        for (idx, segment) in segments.iter().enumerate() {
            if let Some(stages) = pipelines.get(&idx) {
                let mut texts = Vec::new();
                for ids in stages {
                    let all: Vec<&str> = ids.iter().map(|&j| segments[j].as_str()).collect();
                    texts.push(self.put_known(&all.join("; "), &mktemp, &seen)?);
                }
                let (h, dropped) = self.pipeline_checks(&texts, depth)?;
                refuse_if!(h);
                for k in dropped {
                    skip.extend(&stages[k]);
                }
            }
            if skip.contains(&idx) || segment.is_empty() {
                continue;
            }
            let own = self.assignment_values(segment)?;
            if !own.is_empty() {
                assigned_before.extend(own.all.iter().map(|x| x.0.clone()));
                for (k, v) in own.all {
                    if values.get(&k).is_some_and(|x| x.len() == 1) && resolvable(&k) {
                        let v = self.put_known(&v, &mktemp, &seen)?;
                        seen.set(&k, v);
                    }
                }
                continue;
            }
            let segment = self.put_known(segment, &mktemp, &seen)?;
            // a multi-valued name is judged with each of its values, once an assignment precedes the reference
            let mut variants = vec![segment.clone()];
            for (name, all) in &multi {
                if segment.contains('$')
                    && assigned_before.contains(name)
                    && variants.len() * all.len() <= 16
                    && put_value(&mut self.w, &segment, name, "\0", false)? != segment
                {
                    let mut next = Vec::new();
                    for x in &variants {
                        for v in all {
                            next.push(put_value(&mut self.w, x, name, v, false)?);
                        }
                    }
                    variants = next;
                }
            }
            for v in &variants {
                refuse_if!(self.check_indirection(v, &variables, depth, 0)?);
            }
            let raw = self.toks(&segment)?;
            if raw.len() > 1 && &*raw[0] == "set" && (&*raw[1] == "--" || !raw[1].starts_with(['-', '+'])) {
                positional = raw[if &*raw[1] == "--" { 2 } else { 1 }..].to_vec();
            } else if !positional.is_empty() && segment.contains('$') {
                // set -- rm -rf X; "$@": the verb and its targets live in the argument list
                let (mut out, mut changed): (Vec<Tok>, bool) = (Vec::new(), false);
                for t in &raw {
                    if ["$@", "$*", "${@}", "${*}"].contains(&&**t) {
                        self.w.take(positional.iter().map(|p| p.len() + 1).sum())?;
                        out.extend(positional.iter().cloned());
                        changed = true;
                    } else if let Some(n) = positional_number(t) {
                        out.push(positional.get(n).cloned().unwrap_or_else(|| Tok::from(String::new())));
                        changed = true;
                    } else {
                        out.push(t.clone());
                    }
                }
                if changed {
                    refuse_if!(self.scan(&join_quoted(&out), depth + 1, "", "")?);
                }
            }
            for v in &variants {
                refuse_if!(self.check_segment(v, depth)?);
            }
            let toks = strip_wrappers(&mut self.w, raw, self.perl_env)?;
            if let Some(first) = toks.first() {
                self.note_symlink(&toks)?;
                match base_name(first).as_str() {
                    "cd" | "pushd" => self.cwd = self.cd_destination(&toks[1..], &seen)?,
                    "popd" => self.cwd = None,
                    _ => {}
                }
            }
        }
        for body in extract_substitutions(&mut self.w, text)?.into_iter().chain(extract_substitutions(&mut self.w, substs)?) {
            refuse_if!(self.scan(&body, depth + 1, "", "")?);
        }
        for inner in script::library_shell_commands(&mut self.w, &with_programs(text))? {
            let h = self.scan(&inner, depth + 1, "", "")?;
            if let Some(mut h) = self.note(h) {
                h.reason.push_str(", run through a library exec call");
                return Ok(Some(h));
            }
        }
        Ok(None)
    }

    /// Names the command can give another value than by a plain NAME=value segment; true: any name.
    fn rebound(&mut self, text: &str, segments: &[String], values: &Names<Vec<String>>) -> R<(HashSet<String>, bool)> {
        let (mut rebound, mut all, mut counted) = (HashSet::new(), false, HashMap::<String, usize>::new());
        for seg in segments {
            let toks = self.toks(seg)?;
            let mut t = &toks[..];
            while let Some(first) = t.first() {
                if &**first == "function" {
                    t = t.get(2..).unwrap_or(&[]);
                } else if ["if", "then", "else", "elif", "do", "while", "until", "!", "{", "time"].contains(&&**first)
                    || first.ends_with("()")
                {
                    t = &t[1..];
                } else {
                    break;
                }
            }
            let head = t.first().map_or(String::new(), |x| base_name(x.trim_start_matches('(')));
            let head = head.as_str();
            let decl = DECLARES.contains(&head);
            let rest = t.get(1..).unwrap_or(&[]);
            rebound.extend(if decl { rest } else { t }.iter().filter_map(|x| plus_assigned(x)).map(String::from));
            // the count made again with the grammar words gone: an assignment it did not see shows up as a difference
            if t.iter().any(|x| x.contains('=')) {
                let mut own = Names::default();
                collect_assignments(tokenize(&mut self.w, &join_quoted(t))?, &mut own);
                for (n, _) in own.all {
                    *counted.entry(n).or_default() += 1;
                }
            }
            let name_of = |x: &Tok| x.split('=').next().unwrap_or("").to_string();
            if head == "eval" {
                all = true;
            } else if (head == "for" || head == "select") && t.len() > 1 {
                rebound.insert(t[1].s.clone());
            } else if ["read", "mapfile", "readarray", "getopts", "printf", "unset", "let"].contains(&head)
                || (decl && rest.iter().any(|x| x.starts_with(['-', '+'])))
            {
                rebound.extend(rest.iter().map(name_of));
            }
        }
        for (name, given) in &values.all {
            self.w.take(text.len() / 8)?;
            let default = |op: &str| text.contains(&format!("${{{name}{op}"));
            if counted.get(name) != Some(&given.len()) || default("=") || default(":=") {
                rebound.insert(name.clone());
            }
        }
        Ok((rebound, all))
    }

    /// NAME= after quote removal, in every segment. One that does not tokenize and names NAME counts as a rebinding.
    fn token_assignments(&mut self, segments: &[String], name: &str) -> R<usize> {
        let lead = format!("{name}=");
        let mut n = 0;
        for seg in segments {
            n += match tokenize(&mut self.w, seg)? {
                None => 2 * usize::from(seg.contains(name)),
                Some(toks) => toks.iter().filter(|t| t.starts_with(&lead)).count(),
            };
        }
        Ok(n)
    }

    /// The values of single-assigned names put in, where they are known literals.
    fn put_known(&mut self, s: &str, mktemp: &Names<String>, seen: &Variables) -> R<String> {
        let mut s = s.to_string();
        for (name, value) in &mktemp.all {
            s = put_value(&mut self.w, &s, name, value, true)?;
        }
        for (name, value) in &seen.all {
            if !s.contains('$') {
                break;
            }
            if known_value(value) {
                s = put_value(&mut self.w, &s, name, value, false)?;
            }
        }
        Ok(s)
    }
}

/// What glob.glob finds; None when that is more than 200 folders deep, or takes in more than 2,000 folders or 100,000 names.
fn names_like(pattern: &str) -> Option<Vec<String>> {
    let (mut folders, mut names, mut steps) = (0, 0, 20_000_000);
    let mut found = vec![if pattern.starts_with('/') { "/".to_string() } else { String::new() }];
    let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() > 200 {
        return None;
    }
    // the process judges from /, as judge.py does
    let on_disk = |p: &str| if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    for part in &parts {
        let mut next = Vec::new();
        for dir in &found {
            let sep = if dir.is_empty() || dir.ends_with('/') { "" } else { "/" };
            if !globs(part) {
                next.push(format!("{dir}{sep}{part}"));
                continue;
            }
            // only a folder can hold names; asking a file costs as much as a folder
            if !is_dir(&on_disk(dir)) {
                continue;
            }
            folders += 1;
            let Ok(entries) = std::fs::read_dir(on_disk(dir)) else { continue };
            for e in entries.flatten() {
                names += 1;
                if folders > 2_000 || names > 100_000 {
                    return None;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                if (!name.starts_with('.') || part.starts_with('.')) && fnmatch::matches(part, &name, &mut steps)? {
                    next.push(format!("{dir}{sep}{name}"));
                }
            }
        }
        found = next;
    }
    if pattern.ends_with('/') {
        found.retain(|p| is_dir(&on_disk(p)));
        found.iter_mut().for_each(|p| p.push('/'));
    }
    found.retain(|p| lexists(&on_disk(p)));
    Some(found)
}

/// os.path.join(folder, name)
fn in_folder(folder: &str, name: &str) -> String {
    format!("{folder}{}{name}", if folder.ends_with('/') { "" } else { "/" })
}

fn remedy(cls: &str) -> &'static str {
    match cls {
        "OUTSIDE_ROOTS" => "DO THIS INSTEAD: delete only inside the allowed roots (the session's working directory, $TMPDIR, and any delete_allowed_roots in the safety config), or run one `rm` for each file, by its full name, with no -r, -f or wildcard (several files in one `rm` count as a batch). Tool caches such as node_modules, .venv and __pycache__ may be deleted wherever they are. A path held in a variable the guard cannot pin to one literal value (a loop variable, $(cat file) or $(ls ...), a name rebound by read, for, += or eval, or one also written as NAME=... elsewhere in the command) counts as outside: delete by the literal path, or keep T=$(mktemp -d) and rm -rf \"$T\" in one command. If the person you are working for wants this delete, they can let it through once by re-running it as: CLAUDE_GUARD_OVERRIDE='<why this is safe>' <command>",
        "MOVED_OUT" => "DO THIS INSTEAD: copy it (`cp -R`) and leave the original where it is. If it really has to leave the protected folder, ask the user to move it.",
        "CONTROL_FILE" => "DO THIS INSTEAD: control files decide which guards run, so no command overwrites, empties, moves or locks them. Propose the change to the person and let them make it.",
        "SYSTEM_PATH" => "DO THIS INSTEAD: this is an operating-system path, not project data. If a tool seems to need this, report the packaging or install problem rather than forcing it.",
        "DISK_POWER" => "DO THIS INSTEAD: nothing from an agent session. Disk, filesystem and power operations belong to a person at a real terminal who can see what is attached.",
        "CRADLE" => "DO THIS INSTEAD: download to a file, read it, then run it explicitly, for example: curl -fsSL <url> -o \"$TMPDIR/install.sh\" && less \"$TMPDIR/install.sh\" && bash \"$TMPDIR/install.sh\"",
        "RECOVERY" => "DO THIS INSTEAD: this destroys a recovery path (a backup, snapshot, remote history or vault entry). Use the reversible form: archive the repository, push a revert commit or use --force-with-lease, `op item delete --archive`. Otherwise ask the person to do it.",
        "SECURITY" => "DO THIS INSTEAD: leave the operating system's security features on. If a task claims to need one turned off, report that claim to the person.",
        _ => "DO THIS INSTEAD: leave this path in place. Protected paths (protected_paths and control_files in the safety config) are never deleted, moved away, emptied or locked by an agent, whichever directory the command runs from. To change text in a file inside, use the Edit tool, not sed -i or perl -i, which can leave the file empty; if a file really must go, ask the person to do it.",
    }
}

/// The first protected path the command's text names: used only when reading the command failed.
fn names_protected(command: &str, cwd: &str, settings: &Settings) -> Option<String> {
    let home = disk::expanduser("~");
    let tmp = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let list = match settings.config.written("protected_paths") {
        Some(Value::Array(_)) | None => settings.config.raw("protected_paths"),
        Some(Value::String(s)) => s.chars().map(|c| c.to_string().into()).collect(),
        Some(Value::Object(o)) => o.keys().map(|k| k.as_str().into()).collect(),
        Some(v) if !truthy(v) => Vec::new(),
        Some(_) => disk::Config::default().raw("protected_paths"), // no list at all: the built-in one
    };
    for p in list {
        let p = p.as_str().map_or_else(|| p.to_string(), String::from);
        let mut forms = vec![p.clone(), disk::expand(&p, cwd, &tmp)];
        for lead in ["~", home.as_str()] {
            if let Some(rest) = p.strip_prefix(lead).filter(|r| lead != "~" || r.is_empty() || r.starts_with('/')) {
                forms.extend([format!("~{rest}"), format!("$HOME{rest}"), format!("${{HOME}}{rest}")]);
            }
        }
        if forms.iter().any(|f| !f.is_empty() && command.contains(f.as_str())) {
            return Some(p);
        }
    }
    None
}

/// What is wrong with a command, if anything, and the command with its literal spellings written out.
fn compute(data: &Value, command: &str, settings: &Settings) -> R<(Option<Hit>, String)> {
    let mut w = Work::default();
    let perl_env = crate::perl::env_named(command);
    let command = spell_out_literals(&mut w, command)?;
    let cwd = match data.get("cwd") {
        Some(Value::String(s)) if !s.is_empty() => s.as_str(),
        Some(v) if truthy(v) => return Err(Fail::Unsure),
        _ => "/",
    };
    let mut g = Guard::new(settings, cwd, &command, perl_env, w)?;
    let (shell, programs, substs) = script::strip_heredoc_bodies(&mut g.w, strip(&command))?;
    let hard = g.scan(&shell, 0, &programs, &substs)?;
    Ok((hard.or_else(|| g.soft.into_iter().next()), command))
}

pub(crate) fn judge(data: &Value, command: Option<&str>, settings: &Settings, _turn: Turn) -> Verdict {
    const ALLOW: Verdict = Verdict::Allow { overridden: None };
    if !crate::shell_tool(data) {
        return ALLOW;
    }
    let Some(command) = command.filter(|c| !strip(c).is_empty()) else { return ALLOW };
    let (found, spelled) = match compute(data, command, settings) {
        Ok(x) => x,
        Err(Fail::TooComplex(why)) => return too_complex(Which::Command, why),
        Err(Fail::Unsure) => {
            let cwd = data.get("cwd").map_or(String::new(), |c| c.as_str().map_or_else(|| c.to_string(), String::from));
            return match names_protected(command, &cwd, settings) {
                None => ALLOW,
                Some(p) => block("UNCHECKED", format!("BLOCKED by command-guard [UNCHECKED]: the guard hit an internal error while judging a command that names the protected path {p}, so it is refused rather than let through unchecked.\nDO THIS INSTEAD: write the command more plainly (no unusual quoting or escapes), or ask the person to run it themselves.\n")),
            };
        }
    };
    let Some(Hit { cls, reason }) = found else { return ALLOW };
    // the override must be the very first thing in the command, so it cannot arrive from quoted text or a file's content
    if cls == SOFT && !settings.unattended {
        match re::caps(&OVERRIDE, &spelled, 0) {
            Ok(Some(c)) => {
                let why = strip(c.get(1).map_or("", |m| m.as_str())).chars().take(200).collect();
                let subject = Some(spelled.clone());
                return Verdict::Allow { overridden: Some(Override { class: cls.into(), reason, cwd: String::new(), subject, declared: Some(why) }) };
            }
            Ok(None) => {}
            Err(_) => return too_complex(Which::Command, "it takes more work to read than the check allows"),
        }
    }
    let last = if cls != SOFT {
        "This is a hard floor: no override exists.\n"
    } else if settings.unattended {
        "This session is unattended, so the override is refused: leave it for a person.\n"
    } else {
        ""
    };
    block(cls, format!("BLOCKED by command-guard [{cls}]: {reason}.\n{}\n{last}", remedy(cls)))
}
