//! What the programs read from disk and the environment: the settings file and a repository's branches.

use crate::{Facts, Settings};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};

const MOST: u64 = 10 << 20;

fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    std::fs::File::open(path)?.take(MOST + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MOST {
        crate::ordinary::limit(); // Python reads it to its end
        out.truncate(MOST as usize);
    }
    Ok(out)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// A limit the environment may lower and never raise; None when it is not lowered.
pub fn lowered(name: &str, default: f64) -> Option<f64> {
    env(name)?.trim().parse::<f64>().ok().filter(|&v| v > 0.0 && v < default)
}

/// The settings file in use: config_file() in lib/safety-config.py.
pub fn settings_file() -> Option<PathBuf> {
    let cands = [
        env("CLAUDE_SAFETY_CONFIG").map(PathBuf::from),
        env("CLAUDE_PLUGIN_DATA").map(|d| Path::new(&d).join("config.json")),
        env("HOME").map(|h| Path::new(&h).join(".config/claude-safety/config.json")),
    ];
    cands.into_iter().flatten().find(|c| c.is_file())
}

/// lib/safety-config.py, for the settings git-guard reads. A broken config falls back to the defaults.
pub fn settings() -> Settings {
    let mut s = Settings {
        guard: Default::default(),
        home: std::env::var("HOME").unwrap_or_default(),
        tmpdir: std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into()),
        darwin: env("CLAUDE_SAFETY_FORCE_PLATFORM").map_or(cfg!(target_os = "macos"), |p| p == "darwin"),
        icloud_paths: None,
        egress_allowed: Vec::new(),
        config: Config::default(),
        allow_force_with_lease: true,
        unattended: env("CLAUDE_SAFETY_UNATTENDED").as_deref() == Some("1"),
        max_command: lowered("CLAUDE_SAFETY_MAX_INPUT_BYTES", 262_144.0).map(|v| v as usize),
    };
    let Some(file) = settings_file() else { return s };
    let Ok(bytes) = read(&file) else { return s };
    let Some(Value::Object(user)) = std::str::from_utf8(&bytes).ok().and_then(crate::json::parse) else { return s };
    s.config = Config { user: user.clone() };
    if let Some(Value::Array(a)) = user.get("icloud_paths") {
        s.icloud_paths = Some(a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), String::from)).collect());
    }
    s.egress_allowed = match user.get("egress_allowed_hosts") {
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), String::from)).collect(),
        Some(Value::String(t)) => vec![t.clone()],
        _ => Vec::new(),
    };
    s.egress_allowed = s.egress_allowed.iter().flat_map(|x| crate::pyutil::splitlines(x).into_iter().map(String::from)).collect();
    s.allow_force_with_lease = match user.get("allow_force_with_lease") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(t)) => !["false", "0", "no", "off"].contains(&crate::pyutil::strip(t).to_lowercase().as_str()),
        Some(Value::Number(n)) => !["0", "-0.0"].contains(&n.to_string().as_str()),
        _ => true,
    };
    s
}

/// The home folder the user list gives: by name, or this process's own user.
fn listed_home(name: Option<&str>) -> Option<String> {
    let name = match name {
        Some(n) => Some(std::ffi::CString::new(n).ok()?),
        None => None,
    };
    unsafe {
        let row = match &name {
            Some(n) => libc::getpwnam(n.as_ptr()),
            None => libc::getpwuid(libc::getuid()),
        };
        if row.is_null() || (*row).pw_dir.is_null() {
            return None;
        }
        Some(std::ffi::CStr::from_ptr((*row).pw_dir).to_string_lossy().into_owned())
    }
}

/// os.path.expanduser: ~, ~/x and ~name.
pub fn expanduser(p: &str) -> String {
    let Some(rest) = p.strip_prefix('~') else { return p.into() };
    let (name, rest) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let home = if name.is_empty() { std::env::var("HOME").ok().or_else(|| listed_home(None)) } else { listed_home(Some(name)) };
    let Some(home) = home else { return p.into() };
    let out = format!("{}{rest}", home.trim_end_matches('/'));
    if out.is_empty() { "/".into() } else { out }
}

/// A path as a guard's Python meets it: judge.py moves to / before it runs one.
fn from_root(p: &str) -> String {
    if p.starts_with('/') { p.into() } else { format!("/{p}") }
}

/// os.path.isdir
pub fn isdir(p: &str) -> bool {
    !p.is_empty() && !p.contains('\0') && std::fs::metadata(from_root(p)).is_ok_and(|m| m.is_dir())
}

/// os.path.lexists
pub fn lexists(p: &str) -> bool {
    !p.is_empty() && !p.contains('\0') && std::fs::symlink_metadata(from_root(p)).is_ok()
}

fn access(p: &str, how: libc::c_int) -> bool {
    std::ffi::CString::new(from_root(p)).is_ok_and(|c| unsafe { libc::access(c.as_ptr(), how) } == 0)
}

/// os.path.isdir(p) and os.access(p, os.X_OK)
pub fn enterable(p: &str) -> bool {
    isdir(p) && access(p, libc::X_OK)
}

/// os.path.realpath, or None for a name no file can have (Python raises).
pub fn realpath(p: &str) -> Option<String> {
    (!p.contains('\0')).then(|| Disk.realpath(&from_root(p)))
}

/// tempfile.gettempdir(): the first of these that can be written in.
pub fn gettempdir() -> String {
    let named = ["TMPDIR", "TEMP", "TMP"].iter().filter_map(|n| env(n));
    let usual = ["/tmp", "/var/tmp", "/usr/tmp"].iter().map(|s| s.to_string());
    named
        .chain(usual)
        .map(|d| crate::pyutil::normpath(&from_root(&d)))
        .find(|d| enterable(d) && access(d, libc::W_OK))
        .unwrap_or_else(|| "/tmp".into())
}

/// lib/safety-config.py: the settings file over the defaults.
#[derive(Debug, Clone, Default)]
pub struct Config {
    user: serde_json::Map<String, Value>,
}

const ENV_NAMES: [&str; 7] = [".env", ".env.*", "!.env*.example", "!.env*.sample", "!.env*.template", "!.env*.dist", "!.env.test"];

fn defaults(key: &str) -> &'static [&'static str] {
    match key {
        "protected_paths" => &["~", "~/.ssh", "~/.gnupg", "~/.aws", "~/.config", "~/Documents", "~/Desktop", "~/Library", "~/.claude"],
        "delete_allowed_roots" => &["$CWD", "$TMPDIR", "/tmp", "/private/tmp"],
        "control_files" => &[
            "~/.claude/settings.json", "~/.claude/settings.local.json", "~/.claude/CLAUDE.md", "~/.claude/hooks", "~/.claude/agents",
            "~/.claude/skills", "~/.claude/plugins", "~/.config/claude-safety", "~/.zshrc", "~/.bashrc", "~/.bash_profile",
            "~/.profile", "~/.zshenv", "~/.zprofile", "~/.ssh", "~/.gnupg", "~/.gitconfig", "~/.config/git", "~/.config/fish",
            "~/.config/gh/hosts.yml", ".claude/settings.json", ".claude/settings.local.json", ".git/hooks", ".git/config",
        ],
        "secret_patterns" => &[
            ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", ".netrc", ".npmrc", ".pypirc", "credentials*", "*.p12",
            "*.pfx", "*.jks", "*.kdbx", "*.keychain-db", "*.ovpn", "secring*",
        ],
        "credential_paths" => &[
            "~/.ssh/*", "!~/.ssh/config", "!~/.ssh/config.d", "!~/.ssh/*known_hosts*", "!~/.ssh/authorized_keys",
            "!~/.ssh/allowed_signers", "!~/.ssh/environment", "!~/.ssh/rc", "!~/.ssh/*.pub", "~/.gnupg/private-keys-v1.d",
            "~/.gnupg/private-keys*", "~/.gnupg/secring*", "~/.gnupg/*.key", "~/.aws/credentials", "~/.aws/sso", "~/.aws/cli",
            "~/.azure/accessTokens.json", "~/.azure/msal_token_cache*", "~/.azure/service_principal_entries.json",
            "~/.config/gcloud/credentials.db", "~/.config/gcloud/access_tokens.db",
            "~/.config/gcloud/application_default_credentials.json", "~/.config/gcloud/legacy_credentials", "~/.oci/*",
            "!~/.oci/config.d", "!~/.oci/*.pub",
        ],
        _ => panic!("a setting that has no default"),
    }
}

impl Config {
    /// A setting as the user's file has it.
    pub fn written(&self, key: &str) -> Option<&Value> {
        self.user.get(key)
    }

    /// The entries of a list setting as written, before anything in them is expanded.
    pub fn raw(&self, key: &str) -> Vec<Value> {
        let mut out = match self.user.get(key) {
            Some(Value::Array(a)) => a.clone(),
            Some(other) => return vec![other.clone()],
            None => defaults(key).iter().map(|&x| x.into()).collect(),
        };
        if key == "credential_paths" && !out.is_empty() {
            out.retain(|p| !p.as_str().is_some_and(|p| ENV_NAMES.contains(&p)));
            if self.user.get("protect_env_values") != Some(&Value::Bool(false)) {
                out.extend(ENV_NAMES.iter().map(|&x| Value::from(x)));
            }
        }
        out
    }

    /// What `safety-config.py get KEY CWD` prints, line by line, as the guards read it (stripped, no empty ones).
    pub fn list(&self, key: &str, cwd: &str) -> Vec<String> {
        let tmp = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
        let is_list = !matches!(self.user.get(key), Some(v) if !v.is_array());
        let mut out = Vec::new();
        for item in self.raw(key) {
            let text = match item {
                Value::String(s) if is_list => expand(&s, cwd, &tmp),
                Value::String(s) => s,
                other => other.to_string(),
            };
            out.extend(crate::pyutil::splitlines(&text).into_iter().map(crate::pyutil::strip).filter(|x| !x.is_empty()).map(String::from));
        }
        out
    }
}

/// expand() in safety-config.py.
pub fn expand(item: &str, cwd: &str, tmp: &str) -> String {
    let item = expanduser(&item.replace("$CWD", cwd).replace("$TMPDIR", tmp.trim_end_matches('/')));
    if item.starts_with('/') { crate::pyutil::normpath(&item) } else { item }
}

pub struct Disk;

impl Facts for Disk {
    fn realpath(&self, path: &str) -> String {
        let mut out = String::from("/");
        let full = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("{}/{path}", std::env::current_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default())
        };
        // the parts still to read, the next one last
        let mut left: Vec<String> = full.split('/').rev().map(String::from).collect();
        let mut links = 0;
        while let Some(part) = left.pop() {
            match part.as_str() {
                "" | "." => continue,
                ".." => {
                    let k = out.rfind('/').unwrap_or(0).max(1);
                    out.truncate(k);
                    continue;
                }
                _ => {}
            }
            let next = if out == "/" { format!("/{part}") } else { format!("{out}/{part}") };
            match std::fs::read_link(&next) {
                // a link that leads back to itself is left as it is
                Ok(to) if links < 40 => {
                    links += 1;
                    let to = to.to_string_lossy().into_owned();
                    if to.starts_with('/') {
                        out = "/".into();
                    }
                    left.extend(to.split('/').rev().map(String::from));
                }
                Ok(_) => {
                    crate::ordinary::limit(); // Python follows on
                    out = next;
                }
                Err(_) => out = next,
            }
        }
        out
    }

    fn branch_exists(&self, cwd: &str, name: &str) -> Result<Option<bool>, ()> {
        // judge.py moves to / before it runs a guard, so a relative folder is read from there
        let full = if cwd.starts_with('/') { cwd.to_string() } else { format!("/{cwd}") };
        let mut d = PathBuf::from(crate::pyutil::normpath(&full));
        let mut dot = loop {
            let dot = d.join(".git");
            if dot.exists() {
                break dot;
            }
            if !d.pop() {
                return Ok(None);
            }
        };
        // a file that is not UTF-8 raises in the Python (Err); one that cannot be opened is None
        let text = |p: &Path| -> Result<Option<String>, ()> {
            match read(p) {
                Ok(b) => String::from_utf8(b).map(Some).map_err(|_| ()),
                Err(_) => Ok(None),
            }
        };
        let join = |base: &Path, rest: &str| PathBuf::from(crate::pyutil::normpath(&base.join(rest).to_string_lossy()));
        if dot.is_file() {
            let Some(t) = text(&dot)? else { return Ok(None) };
            let t = crate::pyutil::strip(&t);
            let Some(rest) = t.strip_prefix("gitdir:") else { return Ok(None) };
            let rest = rest.trim_start_matches(crate::pyutil::isspace).split('\n').next().unwrap_or("");
            if rest.is_empty() {
                return Ok(None);
            }
            dot = join(&d, rest);
            let common = dot.join("commondir");
            if common.is_file() {
                let Some(t) = text(&common)? else { return Ok(None) };
                dot = join(&dot, crate::pyutil::strip(&t));
            }
        }
        if dot.join("refs/heads").join(name).exists() {
            return Ok(Some(true));
        }
        let packed = dot.join("packed-refs");
        if packed.is_file() {
            let Ok(b) = read(&packed) else { return Ok(None) };
            let want = format!(" refs/heads/{name}");
            let t = String::from_utf8_lossy(&b);
            if t.split(['\n', '\r']).any(|l| l.ends_with(&want)) {
                return Ok(Some(true));
            }
        }
        Ok(if dot.join("refs/heads").is_dir() { Some(false) } else { None })
    }
}
