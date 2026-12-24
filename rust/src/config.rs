//! guards/config-guard.sh: the Python inside it. A write that lands on a control file or a secret file is refused.

use crate::disk;
use crate::pyast::{self, Reading};
use crate::pyutil::{self, basename, chars, isspace, normpath, st, strip};
use crate::re::exact;
use crate::reader::{
    assignment, descriptor, flag_ending, flag_holding, flag_with, flat_text, fold, has_space, join, joined, once, operands,
    override_of, python, string_literals, texts, word, word_char, Ctx, Env, Front, Reader, Redir, Scan, Stop, Word, PLAIN_WORDS, R, SHELLS, W,
};
use crate::{block, truthy, Override, Settings, Turn, Verdict, ALLOW};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

const CONTROL: &str = "CONTROL";
const SECRET: &str = "SECRET";

exact!(UNKNOWN_PART, r"\$\{[^}]*\}|\$\w+|\$\(|`");
exact!(MKTEMP, r"^\s*(command\s+)?(/usr/bin/)?mktemp\b");
exact!(NUMBERED_KEY, r"^GIT_CONFIG_KEY_(\d+)\Z");
// Write-capable calls in inline code. A protected path named in code with none of these is a read.
exact!(
    PY_WRITE,
    concat!(
        r#"open\s*\([^)]*,\s*(?:mode\s*=\s*)?(?:['"][^'"]*[waxWAX+]|[A-Za-z_])|\bmode\s*=|write_text|write_bytes|"#,
        r"\.write\s*\(|writelines|\bdump\s*\(|\bshutil\.|\bos\.(?:rename|replace|symlink|link|truncate|open|system|",
        r"popen|exec\w*|spawn\w*|remove|unlink)\b|\.(?:rename|replace|symlink_to|hardlink_to|touch|unlink)\s*\(|",
        r"\bsubprocess\b|\bexec\s*\(|\beval\s*\(|\bfileinput\b|\bcodecs\.open|\bio\.open|__import__|\bimportlib\b|",
        r"\bprint\s*\([^)]*\bfile\s*="
    )
);
exact!(
    OTHER_WRITE,
    concat!(
        r"(?i)writeFile|appendFile|copyFile|createWriteStream|\brename|symlink|\bcp\b|\bmv\b|File\.(?:write|open|rename)|",
        r#"FileUtils|IO\.write|open\s*\(\s*\w*\s*,?\s*['"]?[>+]|\bsystem\s*\(|\bexec|`|\bspawn|child_process|"#,
        r"\bunlink|writeSync|\bprint\s*\{|\bopen\s*\(|",
        r"\bopen\s+(?:(?:my|our|local)\s*\(?\s*)?[$*]?\w+\s*\)?\s*(?:,|=>)\s*",
        r#"(?:(?:['"]|q[qw]?\s*[^\w\s])\s*(?:\+?>|\+<)|\$\w+\s*(?:,|=>))|"#,
        r"\b(?:sysopen|truncate)\s*(?:\(|[$*A-Za-z_])"
    )
);
exact!(RUNS_CODE, r"\bexec\s*\(|\beval\s*\(|\brunpy\b|\bimportlib\b|__import__|\bcompile\s*\(");
exact!(LOADS, r"\brequire\s*\(|\bimport\b");

const COPIERS: [&str; 10] = ["cp", "gcp", "install", "ginstall", "ln", "gln", "mv", "gmv", "rsync", "ditto"];
const GIT_PROGRAM_KEYS: [&str; 14] = [
    "core.pager", "core.editor", "core.sshcommand", "core.fsmonitor", "core.askpass", "diff.external", "sequence.editor",
    "credential.helper", "gpg.program", "pager.diff", "pager.log", "pager.show", "pager.status", "web.browser",
];
/// The last part of a key that names a program, or a folder git runs hooks from, whatever its section.
const GIT_PROGRAM_VARS: [&str; 19] = [
    "textconv", "command", "clean", "smudge", "process", "driver", "cmd", "helper", "program", "gitproxy", "hookspath",
    "alternaterefscommand", "packobjectshook", "uploadpack", "receivepack", "tocmd", "cccmd", "sendmailcmd", "difffilter",
];
const GIT_PATH_SECTIONS: [&str; 6] = ["include", "includeif", "difftool", "mergetool", "man", "browser"];
/// Variables that name a program for the git command they are set on.
const GIT_PROGRAM_ENV: [&str; 11] = [
    "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND", "EDITOR", "VISUAL", "PAGER",
];
const GIT_BOOL: [&str; 9] = ["", "true", "false", "yes", "no", "on", "off", "1", "0"];
/// Options of `git clone` and `git init` that take the next word.
const CLONE_TAKES: [&str; 23] = [
    "-o", "--origin", "-b", "--branch", "-u", "--upload-pack", "--reference", "--reference-if-able", "--separate-git-dir", "--depth",
    "--shallow-since", "--shallow-exclude", "-j", "--jobs", "--filter", "--server-option", "--bundle-uri", "--ref-format",
    "--object-format", "-c", "--config", "--template", "--revision",
];
const NOT_SECRET: [&str; 5] = [".pub", ".example", ".sample", ".template", ".dist"];

fn hint(cls: &str) -> &'static str {
    if cls == CONTROL {
        "leave the agent's own settings, hooks, skills, instructions, shell start-up files, SSH config and git hooks to the user: show them the exact change you want made and let them apply it themselves"
    } else {
        "do not author secret files; write a template instead (for example .env.example with placeholder values) and tell the user which values to fill in themselves"
    }
}

/// (the key's first part, its last part): key.split(".", 1)[0], key.rpartition(".")[2]
fn key_ends(key: &str) -> (&str, &str) {
    (key.split('.').next().unwrap_or(""), key.rsplit('.').next().unwrap_or(""))
}

/// Whether setting git config key to val names a program for git to run later, or the folder its hooks come from, or another
/// config file to read; a boolean pager or fsmonitor is not one.
fn git_program_key(key: &str, val: &str) -> bool {
    let key = key.to_lowercase();
    let v = strip(val);
    let (first, var) = key_ends(&key);
    if first == "alias" || (first == "submodule" && var == "update") {
        return v.starts_with('!');
    }
    if first == "pager" || key == "core.fsmonitor" {
        return !GIT_BOOL.contains(&v.to_lowercase().as_str());
    }
    if first == "sendemail" && var == "smtpserver" {
        return v.starts_with('/');
    }
    if var == "path" {
        return GIT_PATH_SECTIONS.contains(&first);
    }
    !v.is_empty() && (GIT_PROGRAM_KEYS.contains(&key.as_str()) || GIT_PROGRAM_VARS.contains(&var))
}

#[derive(Clone, Copy, PartialEq)]
enum Plain {
    Editor,
    Pager,
    Helper,
    Program,
}

impl Plain {
    fn programs(self) -> &'static [&'static str] {
        match self {
            Plain::Editor => &[
                "vi", "vim", "nvim", "gvim", "mvim", "nano", "pico", "emacs", "emacsclient", "code", "code-insiders", "cursor", "windsurf",
                "zed", "subl", "mate", "bbedit", "micro", "hx", "kak", "ed", "joe", "atom", "idea", "notepad", "notepad++",
            ],
            Plain::Pager => &["less", "more", "most", "cat", "delta", "diff-so-fancy", "bat", "moar", "lv", "diffr", "riff"],
            Plain::Helper => {
                &["osxkeychain", "store", "cache", "manager", "manager-core", "libsecret", "gnome-keyring", "wincred"]
            }
            Plain::Program => &["gpg", "gpg2", "ssh-keygen", "op-ssh-sign", "gpgsm"],
        }
    }
}

/// `core.editor "code --wait"`, `core.pager "less -R"`, `credential.helper osxkeychain`, `gpg.program gpg2`: a known program by
/// name or path, with options and file names only.
fn git_plain_program(key: &str, val: &str) -> bool {
    let key = key.to_lowercase();
    let v = strip(val);
    let (first, var) = key_ends(&key);
    let kind = if first == "pager" || key == "core.pager" {
        Plain::Pager
    } else if key == "core.editor" || key == "sequence.editor" {
        Plain::Editor
    } else if first == "credential" && var == "helper" {
        Plain::Helper
    } else if first == "gpg" && var == "program" {
        Plain::Program
    } else {
        return false;
    };
    if v.is_empty() || v.contains(|c| ";&$`<>(){}\n\\!*?".contains(c)) {
        return false;
    }
    let stages: Vec<&str> = if kind == Plain::Pager { v.split('|').collect() } else { vec![v] };
    for stage in stages {
        let Ok(words) = pyutil::split(stage) else { return false };
        let Some(program) = words.first() else { return false };
        let mut name = basename(program);
        if kind == Plain::Helper && program.starts_with('/') {
            name = name.strip_prefix("git-credential-").unwrap_or("");
            if !name.is_empty() {
                continue;
            }
        }
        if !kind.programs().contains(&name) {
            return false;
        }
        // an editor's arguments must be plain options: -S, -u, --cmd and -c load or run commands
        const LOADS: [&str; 9] = ["-S", "-u", "-U", "-c", "--cmd", "--eval", "-l", "--load", "-x"];
        if kind == Plain::Editor
            && words[1..].iter().any(|w| !w.starts_with('-') || LOADS.contains(&w.as_str()) || w == "--remote-send")
        {
            return false;
        }
        if kind == Plain::Program && words.len() > 1 {
            return false;
        }
    }
    true
}

struct ConfigWrite {
    key: String,
    value: String,
    scope: Option<&'static str>,
    file: Option<W>,
}

/// What `git config ...` sets, or None when it sets nothing.
fn git_config_write(args: &[W]) -> Option<ConfigWrite> {
    const READS: [&str; 14] = [
        "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "-l", "--list", "--unset", "--unset-all",
        "--rename-section", "--remove-section", "-e", "--edit",
    ];
    let (mut scope, mut file, mut pos) = (None, None, Vec::new());
    let mut k = 0;
    while k < args.len() {
        let t = args[k].text.as_str();
        if t == "--" {
            pos.extend(args[k + 1..].iter().map(|a| a.text.clone()));
            break;
        }
        if t.starts_with('-') && t.len() > 1 && !args[k].quoted {
            if READS.contains(&t) {
                return None;
            }
            if let Some(s) = ["global", "system", "local", "worktree"].into_iter().find(|s| t.strip_prefix("--") == Some(*s)) {
                scope = Some(s);
            } else if (t == "-f" || t == "--file") && k + 1 < args.len() {
                k += 1;
                file = Some(args[k].clone());
            } else if let Some(f) = t.strip_prefix("--file=") {
                file = Some(word(f));
            } else if t.starts_with("-f") {
                file = Some(word(&t[2..]));
            } else if ["--blob", "--type", "--default", "--comment", "--value"].contains(&t) && k + 1 < args.len() {
                k += 1;
            }
            k += 1;
            continue;
        }
        pos.push(t.to_string());
        k += 1;
    }
    let first = pos.first().map_or("", String::as_str);
    if ["get", "list", "unset", "rename-section", "remove-section", "edit"].contains(&first) {
        return None;
    }
    if first == "set" {
        pos.remove(0);
    }
    if pos.len() < 2 {
        return None;
    }
    let value = pos.swap_remove(1);
    Some(ConfigWrite { key: pos.swap_remove(0), value, scope, file })
}

/// (\.[\w.-]*)?\Z: the suffix sed -i may be given as a word of its own
fn sed_suffix(s: &str) -> bool {
    s.is_empty() || (s.starts_with('.') && s.chars().all(|c| word_char(c) || c == '.' || c == '-'))
}

/// Whether the word after args[k] is the suffix of a sed -i.
fn suffix_follows(args: &[W], k: usize) -> bool {
    flag_ending(&args[k].text, "i", false) && args.get(k + 1).is_some_and(|a| sed_suffix(&a.text))
}

fn sed_files(args: &[W]) -> Vec<W> {
    const SCRIPT: [&str; 4] = ["-e", "-f", "--expression", "--file"];
    let mut script =
        args.iter().any(|a| SCRIPT.contains(&a.text.as_str()) || a.text.starts_with("--expression=") || a.text.starts_with("--file="));
    let (mut files, mut skip) = (Vec::new(), false);
    for (k, a) in args.iter().enumerate() {
        let t = a.text.as_str();
        if skip {
            skip = false;
        } else if SCRIPT.contains(&t) || suffix_follows(args, k) {
            skip = true;
        } else if t.starts_with('-') && t.len() > 1 {
            continue;
        } else if !script {
            script = true;
        } else {
            files.push(a.clone());
        }
    }
    files
}

/// The script texts of a sed call: every -e / --expression, else the first operand.
fn sed_scripts(args: &[W]) -> Vec<&str> {
    let (mut out, mut explicit) = (Vec::new(), false);
    for (k, a) in args.iter().enumerate() {
        let t = a.text.as_str();
        if (t == "-e" || t == "--expression") && k + 1 < args.len() {
            out.push(args[k + 1].text.as_str());
            explicit = true;
        } else if let Some(s) = t.strip_prefix("--expression=") {
            out.push(s);
            explicit = true;
        } else if t == "-f" || t == "--file" {
            explicit = true;
        }
    }
    if explicit {
        return out;
    }
    let mut skip = false;
    for (k, a) in args.iter().enumerate() {
        let t = a.text.as_str();
        if skip {
            skip = false;
        } else if suffix_follows(args, k) || t == "-l" || t == "--line-length" {
            skip = true;
        } else if t.starts_with('-') && t.len() > 1 {
            continue;
        } else {
            return vec![t];
        }
    }
    Vec::new()
}

/// (files a sed script writes with w/W or the s///w flag, shell lines it runs with e). A file name runs to the end of its line.
fn sed_wfiles(script: &str) -> (Vec<String>, Vec<String>) {
    let s = chars(script);
    let n = s.len();
    let (mut files, mut cmds) = (Vec::new(), Vec::new());
    let line_rest = |j: usize| {
        let e = pyutil::find(&s, '\n', j).unwrap_or(n);
        (strip(&st(pyutil::sl(&s, j, e))).to_string(), e)
    };
    // the index just past the closing delimiter d, starting at j; None when unclosed
    let delimited = |mut j: usize, d: char| {
        while j < n {
            if s[j] == '\\' {
                j += 2;
                continue;
            }
            if s[j] == d {
                return Some(j + 1);
            }
            if s[j] == '\n' {
                return None;
            }
            j += 1;
        }
        None
    };
    let mut i = 0;
    while i < n {
        let ch = s[i];
        if ch == '/' || (ch == '\\' && i + 1 < n) {
            let (d, from) = if ch == '/' { ('/', i + 1) } else { (s[i + 1], i + 2) };
            let Some(j) = delimited(from, d) else { break };
            i = j;
            while i < n && (s[i] == 'I' || s[i] == 'M') {
                i += 1;
            }
        } else if ch == 'w' || ch == 'W' {
            let (f, e) = line_rest(i + 1);
            if !f.is_empty() {
                files.push(f);
            }
            i = e;
        } else if ch == 'e' {
            let (c, e) = line_rest(i + 1);
            if !c.is_empty() {
                cmds.push(c);
            }
            i = e;
        } else if (ch == 's' || ch == 'y') && i + 1 < n && s[i + 1] != '\n' && s[i + 1] != '\\' {
            let d = s[i + 1];
            let Some(j) = delimited(i + 2, d).and_then(|j| delimited(j, d)) else { break };
            i = j;
            if ch == 's' {
                while i < n && ("gpiIeEmM".contains(s[i]) || crate::pyutil::isdigit(s[i])) {
                    i += 1;
                }
                if i < n && s[i] == 'w' {
                    let (f, e) = line_rest(i + 1);
                    if !f.is_empty() {
                        files.push(f);
                    }
                    i = e;
                }
            }
        } else if "aicrR:#".contains(ch) {
            // text, a file read, a label or a comment: the rest of the line is not a command
            i = line_rest(i + 1).1;
        } else if "btTvQqlL".contains(ch) {
            // a branch label or a number runs to the next ; or line
            while i < n && !";\n}".contains(s[i]) {
                i += 1;
            }
        } else {
            i += 1; // a blank, a separator, an address or something not known
        }
    }
    (files, cmds)
}

enum Script {
    None,
    Stdin,
    File(W),
}

/// For python/node/perl/ruby: (inline code, script, argv after it, is -m).
fn interp_args(words: &[W]) -> (Option<String>, Script, Vec<W>, bool) {
    let (mut code, mut script, mut argv) = (None, Script::None, Vec::new());
    let mut k = 0;
    while k < words.len() {
        let t = words[k].text.as_str();
        let more = k + 1 < words.len();
        if code.is_some() || !matches!(script, Script::None) {
            argv.push(words[k].clone());
        } else if more && (["-c", "-e", "-E", "--eval", "-p", "--print"].contains(&t) || flag_ending(t, "ceE", false)) {
            code = Some(words[k + 1].text.clone());
            k += 1;
        } else if t == "-m" {
            return (None, Script::None, words[k + 1..].to_vec(), true);
        } else if t == "-" {
            script = Script::Stdin;
        } else if t.starts_with('-') {
            if more && ["-W", "-X", "-r", "--require", "-I"].contains(&t) {
                k += 1;
            }
        } else {
            script = Script::File(words[k].clone());
        }
        k += 1;
    }
    (code, script, argv, false)
}

/// The net under the reader, for when it fails: whether the text names a control file, a file in a control folder or a secret
/// file. It uses nothing of the reader.
fn names_protected(text: &str, control: &[String], secrets: &[String]) -> R<bool> {
    let text = flat_text(text)?;
    let home = format!("{}/", disk::expanduser("~").to_lowercase());
    let names: Vec<String> = control
        .iter()
        .map(|x| {
            let x = x.to_lowercase();
            let rest = x.strip_prefix("~/").or_else(|| x.strip_prefix(&home)).unwrap_or(&x);
            rest.trim_matches('/').to_string()
        })
        .filter(|n| !n.is_empty())
        .collect();
    let pats: Vec<String> = secrets.iter().map(|x| x.to_lowercase()).collect();
    let mut steps = 50_000_000;
    let mut seen = HashSet::new();
    for w in PLAIN_WORDS.split(&text)? {
        let w = w.trim_matches('/');
        if !seen.insert(w) {
            continue;
        }
        let slashed = format!("/{w}/");
        steps -= (names.len() * slashed.len()) as i64;
        if steps < 0 {
            return Err(crate::reader::TOO_MUCH);
        }
        if names.iter().any(|n| w == n || slashed.contains(&format!("/{n}/"))) {
            return Ok(true);
        }
        let last = basename(w);
        if !last.is_empty() && !NOT_SECRET.iter().any(|e| last.ends_with(e)) {
            for p in &pats {
                if crate::fnmatch::matches(p, last, &mut steps).ok_or(crate::reader::TOO_MUCH)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[derive(Debug, Clone)]
struct Hit {
    cls: &'static str,
    why: String,
    path: String,
}

struct Finding {
    cls: &'static str,
    why: String,
    path: String,
    verb: String,
}

struct Config {
    r: Reader,
    real_session: Option<String>,
    temp_roots: Vec<String>,
    /// absolute entries: (the folder as it is shown, folded)
    absolute: Vec<(String, String)>,
    relative: Vec<String>,
    secrets: Vec<String>,
    /// links made earlier in the same command
    links: HashMap<String, String>,
    /// files written earlier in the same command, and what is in them
    written: HashMap<String, Rc<str>>,
    /// written files already judged as code, so a module that loads itself ends
    ran: HashSet<String>,
    findings: Vec<Finding>,
    shells: HashSet<String>,
}

/// under() on names that are folded already
fn below(p: &str, root: &str) -> bool {
    p == root || p.strip_prefix(root.trim_end_matches('/')).is_some_and(|r| r.starts_with('/'))
}

impl Config {
    fn new(cmd: &str, cwd: Option<&str>, settings: &Settings, turn: Turn, control: &[String], secrets: &[String]) -> R<Config> {
        let mut r = Reader::new(cmd, cwd, settings, turn, "config-guard-mktemp")?;
        let mut temp_roots: Vec<String> = Vec::new();
        let given = std::env::var("TMPDIR").unwrap_or_default();
        for t in [disk::gettempdir().as_str(), &given, "/tmp", "/private/tmp", "/var/folders", "/private/var/folders"] {
            if !t.is_empty() {
                for v in [normpath(t), r.realpath(t)?] {
                    let v = fold(&v);
                    if v != "/" && !temp_roots.contains(&v) {
                        temp_roots.push(v);
                    }
                }
            }
        }
        let (mut absolute, mut relative) = (Vec::new(), Vec::new());
        for e in control {
            let bare = e.trim_end_matches('/');
            let e = if bare.is_empty() { e.as_str() } else { bare };
            if e.starts_with('/') {
                for v in [normpath(e), r.realpath(e)?] {
                    let f = fold(&v);
                    if !absolute.iter().any(|(_, x)| *x == f) {
                        absolute.push((v, f));
                    }
                }
            } else {
                let e = e.strip_prefix("./").unwrap_or(e);
                if !e.is_empty() {
                    relative.push(e.to_string());
                }
            }
        }
        r.work.take(absolute.len() + relative.len() + secrets.len())?;
        let real_session = disk::realpath(&r.session);
        Ok(Config {
            r,
            real_session,
            temp_roots,
            absolute,
            relative,
            secrets: secrets.to_vec(),
            links: HashMap::new(),
            written: HashMap::new(),
            ran: HashSet::new(),
            findings: Vec::new(),
            shells: SHELLS.iter().map(|s| s.to_string()).collect(),
        })
    }

    // ---------------------------------------------------------------- what is protected

    fn rel_hit(&self, p: &str) -> R<Option<String>> {
        let folded = fold(p);
        let s = format!("/{}", folded.trim_matches('/'));
        for e in &self.relative {
            let f = format!("/{}", fold(e).trim_matches('/'));
            if s.ends_with(&f) || s.contains(&format!("{f}/")) {
                // a throwaway repo or copy in temp, outside the session folder, protects nothing
                if self.temp_roots.iter().any(|t| below(&folded, t)) && !below(&folded, &fold(&self.r.session)) {
                    let real = self.real_session.as_ref().ok_or(Stop::Raised)?;
                    if !below(&folded, &fold(real)) {
                        return Ok(None);
                    }
                }
                return Ok(Some(e.clone()));
            }
        }
        Ok(None)
    }

    fn secret_hit(&mut self, p: &str) -> R<Option<String>> {
        let base = fold(basename(p.trim_end_matches('/')));
        if base.is_empty() || NOT_SECRET.iter().any(|e| base.ends_with(e)) {
            return Ok(None);
        }
        for k in 0..self.secrets.len() {
            let pat = self.secrets[k].clone();
            let hit = if pat.contains('/') {
                self.r.glob(&fold(p), &fold(&format!("*/{}", pat.trim_start_matches('/'))))?
            } else {
                self.r.glob(&base, &fold(&pat))?
            };
            if hit {
                return Ok(Some(pat));
            }
        }
        Ok(None)
    }

    /// What one absolute, normalised path is protected as.
    fn classify(&mut self, path: &str) -> R<Option<(&'static str, String)>> {
        self.r.work.take(path.len() + self.absolute.len() * 8)?;
        let f = fold(path);
        for (root, folded) in &self.absolute {
            if below(&f, folded) {
                let why = if f != *folded { format!("inside the control folder {root}") } else { "a control file".into() };
                return Ok(Some((CONTROL, why)));
            }
        }
        if let Some(e) = self.rel_hit(path)? {
            return Ok(Some((CONTROL, format!("a project's {e}"))));
        }
        Ok(self.secret_hit(path)?.map(|pat| (SECRET, format!("the name matches the secret pattern {pat}"))))
    }

    fn variants(&mut self, path: &str, follow: bool) -> R<Vec<String>> {
        let path = normpath(path);
        let mut out = vec![path.clone()];
        for _ in 0..8 {
            match out.last().and_then(|cur| self.links.get(cur)) {
                Some(to) => out.push(to.clone()),
                None => break,
            }
        }
        for whole in [follow, false] {
            match if whole { self.r.realpath(&path) } else { self.r.real_parent(&path) } {
                Ok(p) => out.push(p),
                Err(Stop::TooComplex(why)) => return Err(Stop::TooComplex(why)),
                Err(_) => break,
            }
        }
        Ok(out)
    }

    fn judge_abs(&mut self, path: &str, follow: bool) -> R<Option<Hit>> {
        let mut last = String::new();
        for v in self.variants(path, follow)? {
            if v == last {
                continue;
            }
            if let Some((cls, why)) = self.classify(&v)? {
                return Ok(Some(Hit { cls, why, path: v }));
            }
            last = v;
        }
        Ok(None)
    }

    /// A target with an unresolved expansion: judge the visible tail after the last one.
    fn tail_hit(&mut self, text: &str) -> R<Option<Hit>> {
        let Some(tail) = UNKNOWN_PART.split(text)?.pop().filter(|t| !t.is_empty() && *t != text) else { return Ok(None) };
        let t = normpath(&format!("/{}", tail.trim_matches(['"', '\'']).trim_start_matches('/')));
        let s = fold(&t);
        let within = |f: &str| s.ends_with(f) || s.contains(&format!("{f}/"));
        let named = |why: String| Ok(Some(Hit { cls: CONTROL, why, path: t.clone() }));
        for e in &self.relative {
            if within(&format!("/{}", fold(e).trim_matches('/'))) {
                return named(format!("its visible part names a project's {e}"));
            }
        }
        let home = fold(basename(&self.r.home));
        for (root, folded) in &self.absolute {
            let parts: Vec<&str> = folded.split('/').filter(|x| !x.is_empty()).collect();
            let Some(last) = parts.last() else { continue };
            let hit = (last.starts_with('.') && within(&format!("/{last}")))
                || (parts.len() >= 2 && parts[parts.len() - 2] != home && within(&format!("/{}", parts[parts.len() - 2..].join("/"))));
            if hit {
                return named(format!("its visible part names {root}"));
            }
        }
        Ok(self.secret_hit(&t)?.map(|pat| Hit { cls: SECRET, why: format!("its name matches the secret pattern {pat}"), path: t }))
    }

    /// A folder that holds a control entry: ~/.claude holds ~/.claude/settings.json, and (rel) a folder named .git holds that
    /// project's .git/hooks and .git/config.
    fn holds_control(&mut self, p: &str, follow: bool, rel: bool) -> R<Option<Hit>> {
        for v in self.variants(p, follow)? {
            if v == "/" {
                continue;
            }
            let f = fold(&v);
            if let Some((root, _)) = self.absolute.iter().find(|(_, r)| *r != f && below(r, &f)) {
                return Ok(Some(Hit { cls: CONTROL, why: format!("a folder holding the control path {root}"), path: v }));
            }
        }
        if rel {
            let s = fold(&format!("/{}", p.trim_matches('/')));
            for e in self.relative.clone() {
                let parts: Vec<&str> = e.split('/').filter(|x| !x.is_empty()).collect();
                for i in 1..parts.len() {
                    if s.ends_with(&fold(&format!("/{}", parts[..i].join("/")))) {
                        if let Some(h) = self.judge_abs(&join(p, &parts[i..].join("/")), follow)? {
                            return Ok(Some(h));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    // ---------------------------------------------------------------- words

    fn note(&mut self, hit: Option<Hit>, verb: &str) {
        if let Some(h) = hit {
            self.findings.push(Finding { cls: h.cls, why: h.why, path: h.path, verb: verb.into() });
        }
    }

    /// A script's argument that is an option word or a number (`report.py summary`, `size.py 0.2`), not a file. Only inside a
    /// .claude folder, and only when no file has that name there.
    fn plain_script_word(&mut self, text: &str, ctx: &Ctx) -> R<bool> {
        let name = text.starts_with(|c: char| c.is_ascii_alphanumeric())
            && text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
        if !name && !text.split_once('.').is_some_and(|(a, b)| digits(a) && digits(b)) {
            return Ok(false);
        }
        for c in self.r.folders(ctx)? {
            let path = join(&c, text);
            if self.judge_abs(&path, true)?.is_some()
                && (!format!("{}/", self.r.realpath(&c)?).contains("/.claude/") || disk::lexists(&path))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn judge_word(&mut self, text: &str, ctx: &Ctx, verb: &str, follow: bool) -> R<()> {
        if text.is_empty()
            || text.starts_with('\0')
            || ["-", "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"].contains(&text)
        {
            return Ok(());
        }
        let Some(v) = self.r.var_value(text, &ctx.env)? else {
            let mut hit = self.tail_hit(text)?;
            if hit.is_none() {
                // the part before the first unknown expansion may already sit inside a control folder
                hit = self.head_hit(text, ctx)?;
            }
            self.note(hit, verb);
            return Ok(());
        };
        if v.starts_with('/') {
            let hit = self.judge_abs(&v, follow)?;
            self.note(hit, verb);
            return Ok(());
        }
        for c in self.r.folders(ctx)? {
            let hit = self.judge_abs(&join(&c, &v), follow)?;
            if hit.is_some() {
                self.note(hit, verb);
                return Ok(());
            }
        }
        Ok(())
    }

    fn head_hit(&mut self, text: &str, ctx: &Ctx) -> R<Option<Hit>> {
        let head = text.split(['$', '`']).next().unwrap_or("");
        let Some(k) = head.rfind('/') else { return Ok(None) };
        let Some(hv) = self.r.var_value(if k == 0 { "/" } else { &head[..k] }, &ctx.env)?.filter(|h| !h.is_empty()) else {
            return Ok(None);
        };
        let folders =
            if hv.starts_with('/') { vec![hv] } else { self.r.folders(ctx)?.iter().map(|c| join(c, &hv)).collect() };
        for d in folders {
            for dv in self.variants(&d, true)? {
                if let Some((CONTROL, why)) = self.classify(&dv)? {
                    let f = fold(&dv);
                    if self.absolute.iter().any(|(_, root)| below(&f, root)) {
                        return Ok(Some(Hit { cls: CONTROL, why, path: join(&dv, "...") }));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Judge a word that counts only when it is a control file.
    fn judge_control_word(&mut self, text: &str, ctx: &Ctx, verb: &str) -> R<()> {
        let before = self.findings.len();
        self.judge_word(text, ctx, verb, true)?;
        if self.findings.len() > before && self.findings.last().is_some_and(|f| f.cls != CONTROL) {
            self.findings.pop();
        }
        Ok(())
    }

    fn resolve(&mut self, text: &str, ctx: &Ctx) -> R<Vec<String>> {
        let Some(v) = self.r.var_value(text, &ctx.env)? else { return Ok(Vec::new()) };
        if v.starts_with('/') {
            return Ok(vec![normpath(&v)]);
        }
        let folders = self.r.folders(ctx)?;
        Ok(folders.iter().map(|c| normpath(&join(c, &v))).collect())
    }

    fn wrote(&mut self, file: &str, body: &Rc<str>, ctx: &Ctx) -> R<()> {
        for p in self.resolve(file, ctx)? {
            self.written.insert(p, body.clone());
        }
        Ok(())
    }

    // ---------------------------------------------------------------- commands

    fn judge_copy(&mut self, verb: &str, args: &[W], ctx: &Ctx) -> R<()> {
        let base = match verb.strip_prefix('g') {
            Some(b) if ["cp", "mv", "ln", "install"].iter().any(|x| b.starts_with(x)) => b,
            _ => verb,
        };
        let mut target_dir: Option<W> = None;
        for (k, a) in args.iter().enumerate() {
            if (a.text == "-t" || a.text == "--target-directory") && k + 1 < args.len() {
                target_dir = Some(args[k + 1].clone());
            } else if let Some(d) = a.text.strip_prefix("--target-directory=") {
                target_dir = Some(word(d));
            }
        }
        let with_value: &[&str] = if ["ln", "cp", "mv"].contains(&base) {
            &["-t", "--target-directory", "-S", "--suffix"]
        } else {
            &[
                "-t", "--target-directory", "-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix", "-e", "--rsh", "--exclude",
                "--include", "--filter", "-f", "--backup-dir",
            ]
        };
        let ops = operands(args, with_value);
        let but_last = &ops[..ops.len().saturating_sub(1)];
        if base == "mv" {
            // moving a control file away switches it off as surely as rewriting it
            for s in if target_dir.is_some() { &ops[..] } else { but_last } {
                for p in self.resolve(&s.text, ctx)? {
                    let hit = self.judge_abs(&p, false)?;
                    if hit.as_ref().is_some_and(|h| h.cls == CONTROL) {
                        self.note(hit, "mv (moving it away)");
                    } else {
                        // so does moving away the folder that holds one (~/.claude); a project's own .claude may be renamed
                        let hit = self.holds_control(&p, false, false)?;
                        self.note(hit, "mv (moving away the folder holding it)");
                    }
                }
            }
        }
        let (dest, srcs) = match &target_dir {
            Some(d) => (d.clone(), &ops[..]),
            None if ops.len() >= 2 => (ops[ops.len() - 1].clone(), but_last),
            None => return Ok(()),
        };
        if base == "rsync" && dest.text.split('/').next().is_some_and(|h| h.contains(':')) {
            return Ok(());
        }
        let follow = !["ln", "mv", "install"].contains(&base);
        self.judge_word(&dest.text, ctx, verb, follow)?;
        for d in self.resolve(&dest.text, ctx)? {
            let isdir = self.r.isdir(&d)?;
            if base == "ln" && srcs.len() == 1 && !isdir {
                for sp in self.resolve(&srcs[0].text, ctx)? {
                    self.links.insert(d.clone(), sp);
                }
            }
            // a folder (or link, or gitfile) planted as .git or .claude brings its hooks and settings with it
            if (target_dir.is_none() && srcs.len() == 1 && !isdir)
                || srcs.iter().any(|s| s.text.ends_with('/') || s.text.ends_with("/."))
            {
                let hit = self.holds_control(&d, follow, true)?;
                self.note(hit, &format!("{verb} (planting the folder that holds it)"));
            }
            if target_dir.is_some() || dest.text.ends_with('/') || isdir || srcs.len() > 1 {
                for s in srcs {
                    let name = basename(s.text.trim_end_matches('/'));
                    if base == "rsync" && s.text.ends_with('/') {
                        continue;
                    }
                    if !name.is_empty() && !name.contains('$') {
                        let hit = self.judge_abs(&join(&d, name), follow)?;
                        self.note(hit, verb);
                    }
                }
            }
        }
        Ok(())
    }

    fn judge_code(&mut self, lang: &str, code: &str, argv: &[W], ctx: &Ctx, verb: &str) -> R<()> {
        let before = self.r.enter(1)?;
        self.r.work.take(code.len() * 8)?;
        self.code(lang, code, argv, ctx, verb)?;
        self.r.leave(before);
        Ok(())
    }

    fn code(&mut self, lang: &str, code: &str, argv: &[W], ctx: &Ctx, verb: &str) -> R<()> {
        let (strs, writes, uses_argv);
        if lang == "python" {
            let env = pyast::Env { home: &self.r.home, shells: &self.shells };
            let reading = pyast::py_targets(code, &texts(argv), &env);
            if matches!(reading, Reading::TooMuch) {
                return Err(crate::reader::TOO_MUCH);
            }
            if let Reading::Tree { targets: t, also_text } = reading {
                // a target that cannot be worked out is allowed, by contract
                for (path, body) in &t.contents {
                    self.wrote(path, &body.as_str().into(), ctx)?;
                }
                for target in &t.targets {
                    self.judge_word(target, ctx, verb, true)?;
                }
                for s in &t.shells {
                    self.sub(s, ctx, false, 1)?;
                }
                // code that runs other code, handed a control file: judged like an unseen script
                if RUNS_CODE.has(code)? {
                    for a in argv {
                        self.judge_control_word(&a.text, ctx, verb)?;
                    }
                }
                if !also_text {
                    return Ok(());
                }
            }
            strs = once(string_literals(code).into_iter().map(String::from));
            writes = PY_WRITE.has(code)?;
            uses_argv = code.contains("argv");
        } else {
            strs = once(string_literals(code).into_iter().map(String::from));
            writes = OTHER_WRITE.has(code)?;
            uses_argv = code.contains("argv") || code.contains("ARGV");
            if lang == "node" && LOADS.has(code)? {
                // a module this command wrote, loaded by a name it does not spell out in full
                for s in &strs {
                    if s.is_empty() || s.chars().count() > 4096 || s.contains('\n') || self.written.is_empty() {
                        continue;
                    }
                    for end in ["", ".js", ".mjs", ".cjs"] {
                        for p in self.resolve(&format!("{s}{end}"), ctx)? {
                            self.run_written(lang, &p, argv, ctx, verb)?;
                        }
                    }
                }
            }
        }
        if !writes {
            return Ok(());
        }
        // perl's two-argument open glues the mode on
        let strs = once(strs.iter().map(|x| x.trim_start_matches(|c| "+<>|".contains(c) || isspace(c)).to_string()));
        let mut cands: Vec<&str> =
            strs.iter().map(String::as_str).filter(|s| s.contains('/') || s.starts_with('.') || s.starts_with('~')).collect();
        if uses_argv {
            cands.extend(argv.iter().map(|a| a.text.as_str()));
        }
        for s in cands {
            if s.chars().count() > 4096 || s.contains('\n') {
                continue;
            }
            let before = self.findings.len();
            self.judge_word(s, ctx, verb, true)?;
            if self.findings.len() > before {
                return Ok(());
            }
        }
        // a shell command carried inside the code (os.system, subprocess with a string)
        if ["system", "subprocess", "popen", "exec", "spawn", "`"].iter().any(|x| code.contains(x)) {
            for s in strs.iter().filter(|s| has_space(s)) {
                self.sub(s, ctx, false, 1)?;
            }
        }
        Ok(())
    }

    /// Judge a file this command wrote as code, once.
    fn run_written(&mut self, lang: &str, path: &str, argv: &[W], ctx: &Ctx, verb: &str) -> R<()> {
        if let Some(body) = self.written.get(path).cloned() {
            if self.ran.insert(path.to_string()) {
                self.judge_code(lang, &body, argv, ctx, verb)?;
            }
        }
        Ok(())
    }

    /// Scan what this command wrote to a file, where it is run.
    fn scan_written(&mut self, file: &str, ctx: &Ctx, depth: usize) -> R<()> {
        for p in self.resolve(file, ctx)? {
            if let Some(body) = self.written.get(&p).cloned() {
                self.sub(&body, ctx, false, depth)?;
            }
        }
        Ok(())
    }

    /// NAME=value kept for later: a folder of mktemp's, a value, or nothing that is known.
    fn remember(&mut self, a: &Word, ctx: &mut Ctx) -> R<()> {
        let (n, v) = assignment(&a.text);
        let made = match a.subs.first() {
            Some(s) => MKTEMP.has(s)?,
            None => false,
        };
        let val = if made {
            Some(join(&self.r.mktemp, n))
        } else if a.subs.is_empty() {
            self.r.var_value(v, &ctx.env)?
        } else {
            None
        };
        match val {
            Some(v) => ctx.env.insert(n.into(), v.into()),
            None => ctx.env.remove(n),
        };
        Ok(())
    }

    fn run_statement(
        &mut self,
        words: &[W],
        redirs: &[Redir],
        ctx: &mut Ctx,
        stdin: Option<Rc<str>>,
        piped: Option<Vec<String>>,
        depth: usize,
    ) -> R<()> {
        let before = self.r.enter(1)?;
        self.r.work.take(words.len() * 4 + 16)?;
        self.judge_statement(words, redirs, ctx, stdin, piped, depth)?;
        self.r.leave(before);
        Ok(())
    }

    fn judge_statement(
        &mut self,
        words: &[W],
        redirs: &[Redir],
        ctx: &mut Ctx,
        stdin: Option<Rc<str>>,
        piped: Option<Vec<String>>,
        depth: usize,
    ) -> R<()> {
        for x in redirs {
            if [">", ">>", ">|", "<>"].contains(&x.op) || (x.op == ">&" && x.fd == "&") {
                if x.op == ">&" && descriptor(&x.to.text)? {
                    continue;
                }
                self.judge_word(&x.to.text, ctx, "a redirection", true)?;
            }
        }
        for sub in words.iter().chain(redirs.iter().map(|x| &x.to)).flat_map(|w| &w.subs) {
            self.sub(sub, ctx, false, depth + 1)?;
        }
        let (k, given, env_given) = match self.r.front(words)? {
            Front::Shell(text) => return self.scan(&text, ctx, depth + 1),
            Front::At(k, given, env_given) => (k, given, env_given),
        };
        let rest = &words[k..];
        if rest.is_empty() {
            for a in &given {
                self.remember(a, ctx)?;
            }
            return Ok(());
        }
        let head = self.r.head(rest, ctx)?;
        let verb = basename(&head.text);
        let args = &rest[1..];
        let is = |names: &[&str]| names.contains(&verb);

        if is(&["export", "declare", "typeset", "local", "readonly"]) {
            for a in args {
                if a.text.contains('=') && !a.text.starts_with('-') {
                    self.remember(a, ctx)?;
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
            if let Some(s) = d.subs.first() {
                if MKTEMP.has(s)? {
                    ctx.cwds = vec![self.r.mktemp.clone()];
                    return Ok(());
                }
            }
            match self.r.var_value(&d.text, &ctx.env)? {
                Some(v) if v != "-" => {
                    ctx.pending_cd = Some(if v.starts_with('/') {
                        vec![normpath(&v)]
                    } else {
                        self.r.folders(ctx)?.iter().map(|c| normpath(&join(c, &v))).collect()
                    });
                }
                _ => ctx.cwds.clear(), // unknown: relative targets fall back to their visible text
            }
            return Ok(());
        }
        if verb == "popd" {
            ctx.cwds.clear();
            return Ok(());
        }
        if verb == "tee" {
            let files: Vec<&W> = args.iter().filter(|a| !a.text.starts_with('-')).collect();
            for a in &files {
                self.judge_word(&a.text, ctx, "tee", true)?;
            }
            if let Some(body) = &stdin {
                for a in &files {
                    self.wrote(&a.text, body, ctx)?;
                }
            }
            return Ok(());
        }
        if verb == "cat" && stdin.is_some() {
            if let Some(body) = &stdin {
                for x in redirs {
                    if [">", ">>", ">|"].contains(&x.op) {
                        self.wrote(&x.to.text, body, ctx)?;
                    }
                }
            }
            return Ok(());
        }
        if is(&["sed", "gsed"]) {
            // a protected name in the script is prose unless a w/W command or s///w flag writes it, or an e command runs
            // it; with -i the file operands are written too
            for script in sed_scripts(args) {
                let (files, cmds) = sed_wfiles(script);
                for f in files {
                    self.judge_word(&f, ctx, "sed w", true)?;
                }
                for c in cmds {
                    self.sub(&c, ctx, false, depth + 1)?;
                }
            }
            if args.iter().any(|a| flag_with(&a.text, "i", false) || a.text.starts_with("--in-place")) {
                for f in sed_files(args) {
                    self.judge_word(&f.text, ctx, "sed -i", true)?;
                }
            }
            return Ok(());
        }
        if is(&["perl", "ruby"]) && args.iter().any(|a| flag_with(&a.text, "i", true)) {
            let (mut files, mut code_seen, mut skip) = (Vec::new(), false, false);
            for a in args {
                if skip {
                    skip = false;
                } else if a.text.starts_with('-') {
                    if flag_ending(&a.text, "eE", true) {
                        skip = true;
                        code_seen = true;
                    }
                } else if !code_seen {
                    code_seen = true;
                } else {
                    files.push(a);
                }
            }
            for f in files {
                self.judge_word(&f.text, ctx, &format!("{verb} -i"), true)?;
            }
            return Ok(());
        }
        if COPIERS.contains(&verb) {
            return self.judge_copy(verb, args, ctx);
        }
        if verb == "dd" {
            for a in args {
                if let Some(f) = a.text.strip_prefix("of=") {
                    self.judge_word(f, ctx, "dd of=", true)?;
                }
            }
            return Ok(());
        }
        if verb == "truncate" {
            for a in operands(args, &["-s", "--size", "-r", "--reference"]) {
                self.judge_word(&a.text, ctx, "truncate", true)?;
            }
            return Ok(());
        }
        if is(&["curl", "wget"]) {
            let (short, long) = if verb == "curl" { ("-o", "--output") } else { ("-O", "--output-document") };
            for (k, a) in args.iter().enumerate() {
                if (a.text == short || a.text == long) && k + 1 < args.len() {
                    self.judge_word(&args[k + 1].text, ctx, verb, true)?;
                } else if let Some(f) = a.text.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
                    self.judge_word(f, ctx, verb, true)?;
                }
            }
            return Ok(());
        }
        if is(&["tar", "gtar", "bsdtar", "unzip"]) {
            let mut dest: Option<&str> = None;
            for (k, a) in args.iter().enumerate() {
                if ["-C", "--directory", "-d"].contains(&a.text.as_str()) && k + 1 < args.len() {
                    dest = Some(&args[k + 1].text);
                } else if let Some(d) = a.text.strip_prefix("--directory=") {
                    dest = Some(d);
                }
            }
            let takes_out = |t: &str| t == "--extract" || flag_with(t, "x", false) || flag_with(&format!("-{t}"), "x", false);
            if let Some(d) = dest.filter(|_| verb == "unzip" || args.iter().take(2).any(|a| takes_out(&a.text))) {
                for p in self.resolve(d, ctx)? {
                    let hit = self.judge_abs(&p, true)?.filter(|h| h.cls == CONTROL);
                    self.note(hit, &format!("{verb} (extracting into it)"));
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
            return self.run_statement(&args[k..], &[], ctx, None, None, depth + 1);
        }
        if verb == "find" {
            let mut k = 0;
            while k < args.len() {
                if ["-exec", "-execdir", "-ok", "-okdir"].contains(&args[k].text.as_str()) {
                    let end = args[k + 1..].iter().position(|a| a.text == ";" || a.text == "+").map_or(args.len(), |n| k + 1 + n);
                    self.run_statement(&args[k + 1..end], &[], ctx, None, None, depth + 1)?;
                    k = end;
                }
                k += 1;
            }
            return Ok(());
        }
        if verb == "git" {
            let mut env = ctx.env.clone();
            self.r.work.take(env.len() * 8)?;
            for a in given.iter().chain(&env_given) {
                let (n, v) = assignment(&a.text);
                env.insert(n.trim_end_matches('+').into(), v.into());
            }
            return self.judge_git(args, &env, ctx, depth);
        }
        if verb == "eval" {
            return self.scan(&joined(args), ctx, depth + 1);
        }
        if SHELLS.contains(&verb) || is(&["source", "."]) {
            if let Some(k) = (0..args.len().saturating_sub(1)).find(|&k| flag_holding(&args[k].text, "c")) {
                return self.sub(&args[k + 1].text, ctx, false, depth + 1);
            }
            let file = args.iter().find(|a| !a.text.starts_with('-'));
            if let Some(f) = file.filter(|_| verb != "fish") {
                return self.scan_written(&f.text, ctx, depth + 1);
            }
            for t in stdin.iter().map(|s| s.to_string()).chain(piped.into_iter().flatten()) {
                self.sub(&t, ctx, false, depth + 1)?;
            }
            return Ok(());
        }
        if head.text.starts_with("./") || head.text.starts_with('/') {
            self.scan_written(&head.text, ctx, depth + 1)?;
        }
        let lang = if python(verb)? {
            "python"
        } else if is(&["node", "nodejs", "deno", "bun"]) {
            "node"
        } else if is(&["perl", "ruby"]) {
            verb
        } else {
            return Ok(());
        };
        let (code, script, argv, is_module) = interp_args(args);
        if is_module {
            // python -m <module>: a module this command wrote is run by name
            if let Some(m) = argv.first().filter(|_| lang == "python") {
                for p in self.resolve(&format!("{}.py", m.text.replace('.', "/")), ctx)? {
                    self.run_written(lang, &p, &argv[1..], ctx, &format!("{verb} -m {}", m.text))?;
                }
            }
            return Ok(());
        }
        if let Some(code) = code {
            return self.judge_code(lang, &code, &argv, ctx, &format!("{verb} inline code"));
        }
        let script = match script {
            Script::File(w) => w,
            Script::None | Script::Stdin => {
                return match stdin {
                    Some(body) => self.judge_code(lang, &body, &argv, ctx, &format!("{verb} code on stdin")),
                    None => Ok(()),
                };
            }
        };
        let mut body = None;
        for p in self.resolve(&script.text, ctx)? {
            body = self.written.get(&p).cloned().or(body);
        }
        if let Some(body) = body {
            return self.judge_code(lang, &body, &argv, ctx, &format!("{verb} {}", script.text));
        }
        // a script we cannot see, handed a control file as an argument
        let what = format!("{verb} {}", basename(&script.text));
        for a in &argv {
            let t = if a.text.starts_with('-') {
                match a.text.split_once('=') {
                    Some((_, v)) => v,
                    None => continue,
                }
            } else {
                a.text.as_str()
            };
            if !self.plain_script_word(t, ctx)? {
                self.judge_control_word(t, ctx, &what)?;
            }
        }
        Ok(())
    }

    /// git -c, --config-env, GIT_CONFIG_* and GIT_EDITOR-style variables name a program for this git command to run: judge what
    /// that program does. git config, which stores one for every later git command in a control file (.git/config, ~/.gitconfig),
    /// is a write to that file.
    fn judge_git(&mut self, args: &[W], env: &Env, ctx: &Ctx, depth: usize) -> R<()> {
        let get = |n: &str| env.get(n).map_or(String::new(), |v| v.to_string());
        let mut progs: Vec<(String, String)> =
            GIT_PROGRAM_ENV.iter().filter(|n| !get(n).is_empty()).map(|n| (get(n), n.to_string())).collect();
        let mut names: Vec<&String> = env.keys().collect();
        names.sort_unstable();
        for n in names {
            if let Some(c) = NUMBERED_KEY.caps(n)? {
                progs.push((get(&format!("GIT_CONFIG_VALUE_{}", c.get(1).map_or("", |m| m.as_str()))), get(n)));
            }
        }
        let mut dirs: Vec<&str> = Vec::new();
        let mut gitdir = get("GIT_DIR");
        let mut k = 0;
        while k < args.len() {
            let t = args[k].text.as_str();
            let next = args.get(k + 1).map(|a| a.text.as_str());
            if let (true, Some(next)) = (t == "-c" || t == "--config-env", next) {
                let (key, val) = assignment(next);
                progs.push((if t == "-c" { val.into() } else { get(val) }, key.into()));
                k += 2;
                continue;
            }
            if let Some(given) = t.strip_prefix("--config-env=") {
                let (key, val) = assignment(given);
                progs.push((get(val), key.into()));
            } else if let (true, Some(next)) =
                (["-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"].contains(&t), next)
            {
                if t == "-C" {
                    dirs.push(next);
                } else if t == "--git-dir" {
                    gitdir = next.into();
                }
                k += 2;
                continue;
            } else if let Some(d) = t.strip_prefix("--git-dir=") {
                gitdir = d.into();
            } else if !t.starts_with('-') {
                break;
            }
            k += 1;
        }
        for (val, key) in &progs {
            if GIT_PROGRAM_ENV.contains(&key.as_str()) {
                self.sub(val, ctx, false, depth + 1)?;
            } else if !val.is_empty() && git_program_key(key, val) {
                self.sub(strip(val).trim_start_matches('!'), ctx, false, depth + 1)?;
            }
        }
        let Some(sub) = args.get(k).map(|a| a.text.as_str()) else { return Ok(()) };
        if sub == "clone" || sub == "init" {
            self.judge_clone(sub, &args[k + 1..], &dirs, ctx, depth)?;
        }
        if sub == "config" {
            self.judge_config(&args[k + 1..], &dirs, &gitdir, &get("GIT_CONFIG_GLOBAL"), ctx)?;
        }
        Ok(())
    }

    /// clone -c stores its settings in the new repo's .git/config; --template copies in its hooks.
    fn judge_clone(&mut self, sub: &str, args: &[W], dirs: &[&str], ctx: &Ctx, depth: usize) -> R<()> {
        let (mut pos, mut bad) = (Vec::new(), Vec::new());
        let mut j = 0;
        while j < args.len() {
            let mut t = args[j].text.as_str();
            let mut val = None;
            if CLONE_TAKES.contains(&t) && j + 1 < args.len() {
                j += 1;
                val = Some(args[j].text.as_str());
            } else if let (true, Some((name, v))) = (t.starts_with("--"), t.split_once('=')) {
                (t, val) = (name, Some(v));
            } else if t.starts_with("-c") && t.len() > 2 {
                (t, val) = ("-c", Some(&t[2..]));
            } else if !t.starts_with('-') {
                pos.push(t);
            }
            if let Some(val) = val {
                if t == "-c" || t == "--config" {
                    let (key, v) = assignment(val);
                    if git_program_key(key, v) && !git_plain_program(key, v) {
                        bad.push(format!("git {sub} -c (stores {key} in the new repo)"));
                    }
                } else if t == "--template" {
                    bad.push(format!("git {sub} --template (copies its hooks into .git/hooks)"));
                } else if t == "-u" || t == "--upload-pack" {
                    self.sub(val, ctx, false, depth + 1)?;
                }
            }
            j += 1;
        }
        if bad.is_empty() {
            return Ok(());
        }
        let mut dest = pos.first().map_or(String::new(), |p| p.to_string());
        if sub == "clone" {
            dest = match pos.get(1) {
                Some(p) => p.to_string(),
                None => {
                    let last = basename(dest.trim_end_matches('/'));
                    let last = last.rsplit(':').next().unwrap_or("");
                    last.strip_suffix(".git").unwrap_or(last).to_string()
                }
            };
        }
        for d in dirs.iter().rev() {
            if dest.starts_with(['/', '~', '$']) {
                break;
            }
            self.r.work.take(dest.len() + d.len())?;
            dest = if dest.is_empty() { d.to_string() } else { format!("{}/{dest}", d.trim_end_matches('/')) };
        }
        let folder = if dest.is_empty() { dest } else { format!("{}/", dest.trim_end_matches('/')) };
        for what in &bad {
            let file = if what.contains("--template") { ".git/hooks" } else { ".git/config" };
            self.judge_word(&format!("{folder}{file}"), ctx, what, true)?;
        }
        Ok(())
    }

    fn judge_config(&mut self, args: &[W], dirs: &[&str], gitdir: &str, global: &str, ctx: &Ctx) -> R<()> {
        let Some(set) = git_config_write(args) else { return Ok(()) };
        if !git_program_key(&set.key, &set.value) || git_plain_program(&set.key, &set.value) {
            return Ok(());
        }
        let what = format!("git config (sets {}, which names a program or hooks folder git runs)", set.key);
        let before = self.findings.len();
        if let Some(file) = &set.file {
            self.judge_word(&file.text, ctx, &what, true)?;
            for p in self.resolve(&file.text, ctx)? {
                if self.findings.len() == before && basename(&p).starts_with("config") {
                    if let Some(k) = p.rfind("/.git/") {
                        self.judge_word(&format!("{}/.git/config", &p[..k]), ctx, &what, true)?;
                    }
                }
            }
        } else if set.scope == Some("system") {
            let hit = Hit { cls: CONTROL, why: "the system-wide git config".into(), path: "/etc/gitconfig".into() };
            self.note(Some(hit), &what);
        } else if set.scope == Some("global") {
            self.judge_word(if global.is_empty() { "~/.gitconfig" } else { global }, ctx, &what, true)?;
            if self.findings.len() == before && global.is_empty() {
                self.judge_word("~/.config/git/config", ctx, &what, true)?;
            }
        } else if !gitdir.is_empty() {
            self.judge_word(&format!("{}/config", gitdir.trim_end_matches('/')), ctx, &what, true)?;
        } else {
            let mut path = String::new();
            for d in dirs {
                self.r.work.take(path.len() + d.len())?;
                path = if path.is_empty() || d.starts_with(['/', '~', '$']) {
                    d.to_string()
                } else {
                    format!("{}/{d}", path.trim_end_matches('/'))
                };
            }
            let folder = if path.is_empty() { path } else { format!("{}/", path.trim_end_matches('/')) };
            self.judge_word(&format!("{folder}.git/config"), ctx, &what, true)?;
        }
        Ok(())
    }
}

impl Scan for Config {
    fn r(&mut self) -> &mut Reader {
        &mut self.r
    }

    fn found(&self) -> usize {
        self.findings.len()
    }

    fn statement(
        &mut self,
        words: &[W],
        redirs: &[Redir],
        ctx: &mut Ctx,
        stdin: Option<Rc<str>>,
        piped: Option<Vec<String>>,
        depth: usize,
        _pipe_start: &mut usize,
    ) -> R<()> {
        self.run_statement(words, redirs, ctx, stdin, piped, depth)
    }
}

exact!(REDACT, r"(?i)((?:token|key|secret|pass(?:word)?|auth[a-z]*)[=: ]+)\S+");

/// block(): one line for each thing the refusal says.
fn refusal(found: &[Finding], what: &str, shell: bool, unattended: bool, over: bool) -> Verdict {
    let mut codes: Vec<&str> = found.iter().map(|f| f.cls).collect();
    codes.sort_unstable();
    codes.dedup();
    let detail: Vec<String> = found.iter().take(4).map(|f| format!("{} ({})", f.path, f.why)).collect();
    let mut msg = format!("BLOCKED by config-guard [{}]: {what} would write {}.\n", codes.join("/"), detail.join("; "));
    let control = codes.contains(&CONTROL);
    if over && control {
        msg.push_str("CLAUDE_GUARD_OVERRIDE is never accepted for the agent's own settings, hooks or instructions: the person makes those changes by hand.\n");
    }
    if over && unattended {
        msg.push_str("The CLAUDE_GUARD_OVERRIDE prefix was refused: this is an unattended run, so nobody is present to mean it.\n");
    }
    let mut tail = codes.iter().map(|c| hint(c)).collect::<Vec<_>>().join("; ");
    if shell && !unattended && !control {
        tail.push_str(". If the user explicitly agrees this one command is fine, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>");
    }
    msg.push_str(&format!("DO THIS INSTEAD: {tail}.\n"));
    block(&codes.join("/"), msg)
}

fn unread() -> Verdict {
    block(
        "UNREADABLE-COMMAND",
        "BLOCKED by config-guard [UNREADABLE-COMMAND]: this call names a control or secret file, and the guard could not read it to its end.\nDO THIS INSTEAD: split it into single commands, each with its quotes closed and without unusual characters, so that the one that names the file can be judged by itself.\n".into(),
    )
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
    let writes = ["Write", "Edit", "MultiEdit", "NotebookEdit"].contains(&tool);
    let cmd = command.filter(|c| shell && !strip(c).is_empty());
    if !writes && cmd.is_none() {
        return Ok(ALLOW);
    }
    let cwd = data.get("cwd").and_then(Value::as_str);
    let folder = crate::call_folder(data);
    let control = settings.config.list("control_files", &folder);
    let secrets = settings.config.list("secret_patterns", &folder);
    let mut g = Config::new(cmd.unwrap_or(""), cwd, settings, turn, &control, &secrets)?;

    let Some(mut cmd) = cmd else {
        let input = data.get("tool_input");
        let given = |k: &str| input.and_then(|t| t.get(k)).filter(|v| truthy(v));
        let Some(Value::String(p)) = given("file_path").or_else(|| given("notebook_path")) else { return Ok(ALLOW) };
        let path = join(&g.r.session, &disk::expanduser(p));
        return Ok(match g.judge_abs(&path, true) {
            Ok(None) => ALLOW,
            Ok(Some(h)) => {
                let f = Finding { cls: h.cls, why: h.why, path: h.path, verb: String::new() };
                refusal(&[f], &format!("this {tool} call"), false, settings.unattended, false)
            }
            Err(Stop::TooComplex(why)) => return Err(Stop::TooComplex(why)),
            Err(_) if names_protected(p, &control, &secrets)? => unread(),
            Err(_) => ALLOW,
        });
    };

    let mut over = String::new();
    if let Some((reason, rest)) = override_of(cmd)? {
        (over, cmd) = (reason, rest);
    }
    let mut ctx = g.r.start();
    match g.scan(cmd, &mut ctx, 0) {
        // Unsplit: one line that no shell can split either, or a here-document inside $( ), which the pieces read
        Ok(()) | Err(Stop::Unsplit) => {}
        Err(Stop::TooComplex(why)) => return Err(Stop::TooComplex(why)),
        // The reader itself failed. What it had found stands; if that is nothing, a command that names a protected file is
        // refused, and any other goes on. A further text can be half a command by nature.
        Err(Stop::Raised) => {
            if g.findings.is_empty() && !turn.further && names_protected(cmd, &control, &secrets)? {
                return Ok(unread());
            }
        }
    }
    let mut seen = HashSet::new();
    let found: Vec<Finding> = g.findings.into_iter().filter(|f| seen.insert((f.cls, f.path.clone()))).collect();
    if found.is_empty() {
        return Ok(ALLOW);
    }
    let over_given = !over.is_empty();
    if over_given && !settings.unattended && !found.iter().any(|f| f.cls == CONTROL) {
        let mut hidden = REDACT.sub(cmd, |c| format!("{}<redacted>", c.get(1).map_or("", |m| m.as_str())))?;
        hidden = hidden.chars().take(200).collect();
        let reason = over.chars().take(300).collect();
        let o = Override { class: SECRET.into(), reason, cwd: String::new(), subject: Some(hidden), declared: None };
        return Ok(Verdict::Allow { overridden: Some(o) });
    }
    let mut verbs: Vec<&str> = found.iter().map(|f| f.verb.as_str()).collect();
    verbs.sort_unstable();
    verbs.dedup();
    verbs.truncate(3);
    Ok(refusal(&found, &format!("this command ({})", verbs.join(", ")), true, settings.unattended, over_given))
}
