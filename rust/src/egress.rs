//! guards/egress-guard.sh: the Python inside it. It gathers every finding rather than stopping at the first.

use crate::gitguard::{Fail, Guard, TOO_MUCH};
use crate::perl;
use crate::pyutil::{self, chars, quote, st, strip};
use crate::re::{self, pyre};
use crate::shell::Work;
use crate::Facts;
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

type R<T> = Result<T, Fail>;
type Finding = (&'static str, String);
const QF_MAX: usize = 128;

pyre!(SCHEME, r"^[a-z][a-z0-9+.-]*://");
pyre!(LOOP127, r"^127(\.\d{1,3}){3}$");
pyre!(SUBST_HOST, r"^(?:[a-z][a-z0-9+.-]*://)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?=[:/?#]|$)");
pyre!(SCHEME_I, r"(?i)^[a-z][a-z0-9+.-]*://");
pyre!(NUMERIC_HOST, r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3}(?::[0-9]+)?(?:[/?#]|$)");
pyre!(NUMERIC_FULL, r"^(?:(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3})\z");
pyre!(TARGET, r"(?i)^(?:[a-z][a-z0-9+.-]*://|:\d|\[[0-9a-f:]+\]|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+(?::\d+)?(?:[/?#]|$)|localhost\b)");
const SHELLS: &str = r"(?:ba|z|k|da)?sh|python[0-9.]*|node|ruby|perl|php|deno|bun|ssh|sftp|ftp|lftp|nc|ncat|netcat|telnet|curl|wget|http|https|xh";
static HEREDOC_RE: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
    re::build(&re::as_python(r#"(?s)<<-?[ \t]*(['"]?)([A-Za-z_]\w*)\1([^\n]*)\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)"#, true))
});
static HEADER_RUNS: std::sync::LazyLock<fancy_regex::Regex> =
    std::sync::LazyLock::new(|| re::build(&re::as_python(&format!(r"(?:^|[\s|;&(/])(?:{SHELLS})\b"), true)));
static HEADER_WORD: std::sync::LazyLock<fancy_regex::Regex> =
    std::sync::LazyLock::new(|| re::build(&re::as_python(&format!(r"(?:^|[\s|;&(/])({SHELLS})\b"), true)));
pyre!(SH_NAME, r"^(?:ba|z|k|da)?sh$");
pyre!(ANSI, r"(?s)\$'((?:[^'\\]|\\.)*)'");
pyre!(EMPTY_QUOTES, r#"(?<=[\w/])(?:''|"")|(?:''|"")(?=\w)"#);
pyre!(BACKSLASH_LETTER, r"\\(?=[A-Za-z])");
pyre!(ASSIGNS, r#"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_]\w*)=('([^']*)'|"([^"]*)"|([^\s;&|)]*))"#);
pyre!(ASSIGN_WORD, r"^[A-Za-z_]\w*=");
pyre!(REDIR, r"^(\d*)(<>|<|>>|>\||>|&>>|&>)(.*)$");
pyre!(
    READS_DATA,
    r"(?i)(?:^|[\s;|&(])(?:cat|head|tail|less|base64|xxd|od|hexdump|gzip|zip|tar|bzip2|xz|openssl\s+(?:base64|enc)|env|printenv|set|security|gpg|find|ls|awk|sed|cut|tr|strings|pbpaste|history|git\s+(?:show|log|diff|config))\b|<\s*\S|\$[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CRED)[A-Za-z_]*"
);
pyre!(
    CURL_LONG_NOARG,
    r"^--(?:no-.*|silent|show-error|fail|fail-with-body|location|insecure|compressed|verbose|include|head|get|remote-name|remote-name-all|remote-header-name|progress-bar|globoff|http1\.1|http2|ipv4|ipv6|raw|no-buffer|create-dirs|location-trusted|netrc|netrc-optional|anyauth|basic|digest|ntlm|negotiate|ssl|tlsv1\.[0-3]|path-as-is|list-only|append|disable|junk-session-cookies|styled-output|trace-time|fail-early|parallel|retry-all-errors|tcp-nodelay|http0\.9|http3|xattr|clobber|ftp-pasv|ftp-create-dirs|ssl-reqd|http2-prior-knowledge|tr-encoding|proxytunnel|crlf|ftp-ssl|sasl-ir|ignore-content-length|suppress-connect-headers|remove-on-error)$"
);
pyre!(CURL_BODY_LONG, r"^--(?:data|data-binary|data-raw|data-urlencode|data-ascii|json|form|form-string|upload-file)$");
pyre!(ITEM_SENDS, r"^[^=:@]*(?::=|=(?!=)|@)");
pyre!(ITEM_QUERY, r"^[^=:@]*==");
pyre!(REMOTE_SPEC, r"^(?:(?:scp|sftp|rsync|ssh)://(?:[^@/]+@)?([^/:]+)|(?:[^@/:\s]+@)?(\[[^\]]+\]|[A-Za-z0-9._-]+):(?!//))");
pyre!(
    SEND_CODE,
    r#"(?i)requests\s*\.\s*(?:post|put|patch)\b|httpx\s*\.\s*(?:post|put|patch)\b|\.(?:post|put|patch)\s*\(|urlopen\s*\([^)]*data\s*=|Request\s*\([^)]*data\s*=|(?:\burlopen|\b(?-i:Request))\s*\(\s*(?:'[^']*'|"[^"]*"|[\w.]+)\s*,\s*(?!\s*(?:timeout|context|cafile|capath|cadefault|headers|method)\s*=)[^\s)]|method\s*[=:]\s*['"](?:POST|PUT|PATCH)['"]|\.request\s*\(\s*['"](?:POST|PUT|PATCH)|\bsend(?:all|to|file)?\s*\(|\bstorbinary\b|\bsmtplib\b|Net::HTTP\.post|Net::HTTP::Post|HTTP::Request->new\s*\(\s*['"]?POST|->post\s*\(|CURLOPT_POSTFIELDS|file_get_contents\s*\([^)]*stream_context"#
);
pyre!(CODE_URL, r#"(?i)https?://[^\s'"`)\\>]+"#);
pyre!(
    CODE_SOCK,
    r#"(?:connect|create_connection)\s*\(\s*\(\s*['"]([^'"]+)['"]|(?:connect|createConnection)\s*\(\s*\d+\s*,\s*['"]([^'"]+)['"]|TCPSocket\.(?:new|open)\s*\(\s*['"]([^'"]+)['"]|PeerAddr\s*=>\s*['"]([^'"]+)['"]|fsockopen\s*\(\s*['"]([^'"]+)['"]"#
);
pyre!(INTERP, r"^(?:python[0-9.]*|pypy[0-9]*|node|nodejs|deno|bun|ruby|perl|php)$");
pyre!(DNS_SUBST, r"__SUBST\d+__\S*\.[A-Za-z]{2,}");
pyre!(DNS_VAR, r"\$\{?[A-Za-z_]\w*\}?\S*\.[A-Za-z0-9-]+\.[A-Za-z]{2,}");
pyre!(SUBST_REF, r"__SUBST(\d+)__");
pyre!(GH_PUBLISH_RE, r"^(?:gist\s+(?:create|new|edit)|issue\s+(?:create|new|comment|edit)|pr\s+(?:comment|review)|release\s+(?:create|upload|edit)|repo\s+(?:create|new|edit|rename))\b");
pyre!(MUTATION, r"\bmutation\b");
pyre!(GH_WRITE, r"(?i)(?:-X|--method)[\s=]*(?:POST|PATCH|PUT)\b|(?:^|\s)(?:-[fF]|--field|--raw-field|--input)\b");
pyre!(GH_PUBLIC, r"(?:^|[\s/])gists\b|/comments\b|/issues/?(?:\s|$)|/releases\b");
pyre!(GH_GET, r"(?i)(?:-X|--method)[\s=]*GET\b");
pyre!(ESC, r"\\(.)");
pyre!(BAD_CONV, r"%(?![sbdc%])");
pyre!(CONV, r"%[sbdc%]");
pyre!(ECHO_FLAG, r"^(?:-[neE]+)\z");
pyre!(NOT_LITERAL, r"[|;&<>`$\n]");
pyre!(PLAIN_NAME, r"^(?:[\w./+-]*)\z");
pyre!(SH_C_FLAG, r"^-[A-Za-z]*c");
pyre!(NC_LISTEN, r"(?:^|\s)-[a-zA-Z]*[lz]");
pyre!(NC_EXEC, r"(?:^|\s)(?:-[a-zA-Z]*[ec]\b|--(?:sh-)?exec|--lua-exec|--send-only)");
pyre!(S_CONNECT, r"-connect\s+(\[[^\]]+\]|[^\s:]+)");
pyre!(SOCAT, r"(?i)^(?:TCP[46]?|UDP[46]?|OPENSSL|SSL|SCTP|PROXY:[^:]+):(\[[^\]]+\]|[^:,]+):");
pyre!(PROTO, r"^[a-z]+://");
pyre!(UPLOADS, r"(?:^|\s)-b\b|\b(?:m?put|reput|mirror\s+-R)\b");
pyre!(AWS, r"^s3\s+(?:cp|mv|sync)\s+(.*)$");
pyre!(GSUTIL, r"^(?:-\S+\s+)*(?:cp|mv|rsync)\s+(.*)$");
pyre!(GCLOUD, r"^storage\s+(?:cp|rsync|mv)\s+(.*)$");
pyre!(RCLONE, r"^(?:copy|copyto|sync|move|moveto)\s+(.*)$");
pyre!(REMOTE, r"^(?:s3|gs)://|^[A-Za-z0-9_-]+:(?!//)");
pyre!(BUCKET_SCHEME, r"^(?:s3|gs)://");
pyre!(CODE_FLAG, r"^-[A-Za-z]*[ce]$");
pyre!(DEV_NET, r"^/dev/(?:tcp|udp)/([^/]+)/");
pyre!(pub OVERRIDE, r#"^(?:\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|"([^"]*)"|(\S+))\s+)"#);
pyre!(REDACT, r"(?i)((?:token|key|secret|pass(?:word)?|auth[a-z]*)[=: ]+)\S+");

fn group<'t>(c: &fancy_regex::Captures<'t, str>, i: usize) -> &'t str {
    c.get(i).map_or("", |m| m.as_str())
}

fn base(word: &str) -> &str {
    pyutil::basename(word).trim_start_matches('\\')
}

/// socket.inet_ntoa(socket.inet_aton(h)), None where it raises.
fn inet_aton(h: &str) -> Option<String> {
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut v = Vec::new();
    for p in &parts {
        let (digits, radix) = if let Some(x) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            (x, 16)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8)
        } else {
            (*p, 10)
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        v.push(u64::from_str_radix(digits, radix).ok().filter(|&n| n <= u32::MAX as u64)?);
    }
    let last = v.pop()?;
    let lead = v.len();
    if v.iter().any(|&n| n > 255) || last >= 1u64 << (32 - 8 * lead) {
        return None;
    }
    let mut out = last as u32;
    for (i, &n) in v.iter().enumerate() {
        out |= (n as u32) << (24 - 8 * i);
    }
    let b = out.to_be_bytes();
    Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
}

/// urllib.parse.urlsplit(u): (hostname, len(query) + len(fragment)), None where it raises.
fn urlsplit(u: &str) -> Option<(String, usize)> {
    let u: String = u.trim_start_matches(|c: char| c <= ' ').chars().filter(|&c| !"\t\r\n".contains(c)).collect();
    let mut rest = u.as_str();
    if let Some(i) = rest.find(':') {
        let scheme = &rest[..i];
        if scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
            rest = &rest[i + 1..];
        }
    }
    let mut netloc = "";
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = &after[..end];
        rest = &after[end..];
        if netloc.contains('[') != netloc.contains(']') {
            return None;
        }
    }
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let query = rest.split_once('?').map_or("", |x| x.1);
    if !netloc.is_ascii() {
        // a netloc whose compatibility form brings in a delimiter is refused
        let n: String = netloc.chars().filter(|c| !"@:#?".contains(*c)).collect();
        let k: String = n.nfkc().collect();
        if n != k && k.contains(['/', '?', '#', '@', ':']) {
            return None;
        }
    }
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |x| x.1);
    let host = match hostinfo.split_once('[') {
        Some((before, bracketed)) => {
            let (h, after) = bracketed.split_once(']')?;
            let addr = h.split('%').next().unwrap_or("");
            let v6 = addr.parse::<std::net::Ipv6Addr>().is_ok();
            let vfuture = h.starts_with('v') && h.contains('.');
            if !before.is_empty() || (!after.is_empty() && !after.starts_with(':')) || !(v6 || vfuture) {
                return None;
            }
            h
        }
        None => hostinfo.split(':').next().unwrap_or(""),
    };
    let host = match host.split_once('%') {
        Some((h, zone)) => format!("{}%{zone}", h.to_lowercase()),
        None => host.to_lowercase(),
    };
    Some((host, query.chars().count() + fragment.chars().count()))
}

pub struct Egress<'a> {
    pub allowed: Vec<String>,
    pub unattended: bool,
    pub perl_env: bool,
    facts: &'a dyn Facts,
    w: Work,
    out: Vec<Finding>,
}

impl<'a> Egress<'a> {
    pub fn new(facts: &'a dyn Facts, allowed_lines: &[String], unattended: bool, perl_env: bool) -> R<Egress<'a>> {
        let mut allowed = Vec::new();
        for e in allowed_lines {
            let h = norm_host_entry(e)?;
            if !h.is_empty() {
                allowed.push(h);
            }
        }
        Ok(Egress { allowed, unattended, perl_env, facts, w: Work::default(), out: Vec::new() })
    }

    fn add(&mut self, cls: &'static str, why: String) -> R<()> {
        self.w.take(why.len() * 8)?;
        if self.out.len() >= 2_000 {
            return Err(TOO_MUCH);
        }
        self.out.push((cls, why));
        Ok(())
    }

    pub fn host_ok(&mut self, h: &str) -> R<bool> {
        self.w.take(h.len() * (1 + self.allowed.len()))?;
        let h = h.to_lowercase();
        let h = h.trim_end_matches('.');
        let l = h.trim_matches(['[', ']']);
        if ["localhost", "::1", "0.0.0.0", "0"].contains(&l) || l.ends_with(".localhost") || re::has(&LOOP127, l)? {
            return Ok(true);
        }
        Ok(self.allowed.iter().any(|a| h == a || h.ends_with(&format!(".{a}"))))
    }

    /// (host, query+fragment length) of a URL or bare host; host "" when unresolvable.
    pub fn url_parts(&mut self, u: &str) -> R<(String, usize)> {
        self.w.take(u.len() * 2)?;
        if u.contains("__SUBST") || u.contains('$') || u.contains('`') {
            let host = re::caps(&SUBST_HOST, u, 0)?.map_or(String::new(), |c| group(&c, 1).to_lowercase());
            let q = u.split_once('?').map_or(0, |x| x.1.chars().count());
            return Ok((host, q));
        }
        if u.starts_with(':') {
            return Ok(("localhost".into(), 0));
        }
        let full = if re::has(&SCHEME_I, u)? { u.to_string() } else { format!("http://{u}") };
        Ok(urlsplit(&full).unwrap_or_default())
    }

    /// curl hands a numeric host to inet_aton; a trailing dot names the same host.
    fn address_form(h: &str) -> R<String> {
        let h = h.strip_suffix('.').unwrap_or(h);
        if re::has(&NUMERIC_FULL, h)? {
            if let Some(a) = inet_aton(h) {
                return Ok(a);
            }
        }
        Ok(h.to_string())
    }

    fn targets_bad(&mut self, targets: &[String]) -> R<Vec<String>> {
        let mut bad: Vec<String> = Vec::new();
        for t in targets {
            self.w.take(t.len())?;
            if re::has(&TARGET, t)? || t.contains("://") || re::has(&NUMERIC_HOST, t)? {
                let h = Self::address_form(&self.url_parts(t)?.0)?;
                if !h.is_empty() && !self.host_ok(&h)? {
                    bad.push(h);
                }
            }
        }
        bad.sort();
        bad.dedup();
        Ok(bad)
    }

    fn subst_reads_data(&mut self, tok: &str, store: &[String]) -> R<bool> {
        self.w.take(tok.len())?;
        for c in re::all_caps(&SUBST_REF, tok)? {
            if let Some(s) = group(&c, 1).parse::<usize>().ok().and_then(|k| store.get(k)) {
                self.w.take(s.len())?;
                if re::has(&READS_DATA, s)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn any_reads(&mut self, args: &[String], store: &[String]) -> R<bool> {
        for a in args {
            if self.subst_reads_data(a, store)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn tokenize(&mut self, stage: &str) -> R<Vec<String>> {
        self.w.take(stage.len() * 4)?;
        Ok(pyutil::split(stage).unwrap_or_else(|_| pyutil::split_ws(stage)))
    }

    /// Drop env assignments and wrapper commands to reach the real command word.
    fn strip_prefix(&mut self, toks: Vec<String>, depth: usize) -> R<Vec<String>> {
        // env -S calls this again. Python gives up near a thousand deep and then allows; here a limit refuses
        if depth > 200 {
            return Err(TOO_MUCH);
        }
        let mut toks = toks;
        let mut i = 0;
        while i < toks.len() {
            self.w.take(toks[i].len())?;
            let t = toks[i].clone();
            if re::has(&ASSIGN_WORD, &t)? {
                i += 1;
                continue;
            }
            if let Some((k, lone)) = perl::skip(&toks[i..], self.perl_env) {
                self.w.take(toks.len() - i)?;
                toks = if lone { vec!["sh".into(), "-c".into(), toks[i + k..].join(" ")] } else { toks[i + k..].to_vec() };
                i = 0;
                continue;
            }
            let base = t.rsplit('/').next().unwrap_or("");
            let dash = |x: &str| x.starts_with('-');
            if base == "env" {
                i += 1;
                while i < toks.len() && (dash(&toks[i]) || re::has(&ASSIGN_WORD, &toks[i])?) {
                    self.w.take(toks[i].len())?;
                    if let Some((text, next)) = env_split(&toks, i) {
                        let mut all = self.tokenize(&text)?;
                        self.w.take(toks.len() * 4)?;
                        all.extend_from_slice(&toks[next.min(toks.len())..]);
                        return self.strip_prefix(all, depth + 1);
                    }
                    if toks[i] == "--" {
                        i += 1;
                        break;
                    }
                    if dash(&toks[i]) {
                        i += if ["-u", "-P", "-C", "--unset", "--chdir"].contains(&toks[i].as_str()) { 2 } else { 1 };
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            const WRAPPERS: [&str; 12] =
                ["sudo", "env", "nohup", "time", "command", "exec", "nice", "stdbuf", "caffeinate", "doas", "chronic", "unbuffer"];
            if WRAPPERS.contains(&base) || base == "builtin" {
                i = skip_wrapper_opts(&toks, i + 1, base);
                continue;
            }
            if base == "timeout" {
                i += 1;
                while i < toks.len() && dash(&toks[i]) {
                    i += if ["-s", "-k", "--signal", "--kill-after"].contains(&toks[i].as_str()) { 2 } else { 1 };
                }
                i += 1;
                continue;
            }
            if base == "xargs" {
                i += 1;
                while i < toks.len() && dash(&toks[i]) {
                    i += if ["-I", "-n", "-P", "-L", "-s", "-d", "-E"].contains(&toks[i].as_str()) { 2 } else { 1 };
                }
                continue;
            }
            break;
        }
        Ok(toks.split_off(i.min(toks.len())))
    }

    fn code_findings(&mut self, code: &str) -> R<()> {
        self.w.take(code.len() * 4)?;
        if !re::has(&SEND_CODE, code)? {
            return Ok(());
        }
        let mut hosts = Vec::new();
        for u in re::all(&CODE_URL, code)? {
            hosts.push(self.url_parts(u.as_str())?.0);
        }
        for c in re::all_caps(&CODE_SOCK, code)? {
            if let Some(g) = (1..=5).map(|i| group(&c, i)).find(|g| !g.is_empty()) {
                hosts.push(g.to_lowercase());
            }
        }
        hosts.sort();
        hosts.dedup();
        let mut bad = Vec::new();
        for h in hosts {
            if !h.is_empty() && !self.host_ok(&h)? {
                bad.push(h);
            }
        }
        if !bad.is_empty() {
            self.add("SCRIPT_SEND", format!("inline code sends data to {}", bad.join(", ")))?;
        }
        Ok(())
    }

    /// The same reading of a one-liner that git-guard uses.
    fn script_commands(&mut self, name: &str, script: &str) -> R<Vec<String>> {
        self.w.take(script.len() * 8)?;
        Guard::new(self.facts, true, self.perl_env).script_commands(name, script)
    }

    /// Code handed to an interpreter: what it sends itself, and the shell commands inside it.
    fn code(&mut self, word: &str, code: &str, depth: usize) -> R<()> {
        self.code_findings(code)?;
        if depth < 4 {
            for inner in self.script_commands(word, code)? {
                self.judge(&inner, depth + 1)?;
            }
        }
        Ok(())
    }

    fn text_output(&mut self, toks: &[String]) -> R<Option<String>> {
        let Some(first) = toks.first() else { return Ok(None) };
        let word = base(first);
        if word == "echo" {
            let mut rest = &toks[1..];
            let mut interp = false;
            while let Some(a) = rest.first() {
                if !re::has(&ECHO_FLAG, a)? {
                    break;
                }
                interp = interp || a.contains('e');
                rest = &rest[1..];
            }
            let text = rest.join(" ");
            self.w.take(text.len())?;
            return if interp { self.mini_printf(&text.replace('%', "%%"), &[]) } else { Ok(Some(text)) };
        }
        if word == "printf" && toks.len() > 1 {
            let mut rest = &toks[1..];
            if rest[0] == "--" {
                rest = &rest[1..];
            }
            return match rest.first() {
                Some(f) if !f.starts_with('-') => self.mini_printf(f, &rest[1..]),
                _ => Ok(None),
            };
        }
        Ok(None)
    }

    fn mini_printf(&mut self, fmt: &str, vals: &[String]) -> R<Option<String>> {
        self.w.take(fmt.len())?;
        if re::has(&BAD_CONV, fmt)? {
            return Ok(None);
        }
        let mut out = String::new();
        let mut at = 0;
        loop {
            let mut consumed = 0;
            self.w.take(fmt.len() * 2)?;
            let mut added = 0usize;
            let filled = re::sub(&CONV, fmt, |c| {
                if group(c, 0) == "%%" {
                    return "%".into();
                }
                consumed += 1;
                let v = vals.get(at).map_or("", String::as_str);
                at += 1;
                added = added.saturating_add(v.len());
                if added > 1 << 22 {
                    String::new()
                } else {
                    v.to_string()
                }
            })?;
            if added > 1 << 22 {
                return Err(TOO_MUCH);
            }
            self.w.take(added)?;
            out.push_str(&re::sub(&ESC, &filled, |c| match group(c, 1) {
                "n" => "\n".into(),
                "t" => "\t".into(),
                "\\" => "\\".into(),
                _ => group(c, 0).to_string(),
            })?);
            if out.len() > 1 << 22 {
                return Err(TOO_MUCH);
            }
            if at >= vals.len() || consumed == 0 {
                return Ok(Some(out));
            }
        }
    }

    /// A command word with each $(...) in it replaced by what it prints: $(printf c)url is curl.
    fn known_word(&mut self, word: &str, store: &[String]) -> R<String> {
        let mut out = String::new();
        let mut last = 0;
        for c in re::all_caps(&SUBST_REF, word)? {
            let m = c.get(0).ok_or(TOO_MUCH)?;
            let inner = group(&c, 1).parse::<usize>().ok().and_then(|k| store.get(k));
            let mut value = None;
            if let Some(inner) = inner {
                self.w.take(inner.len())?;
                if !re::has(&NOT_LITERAL, inner)? {
                    let toks = self.tokenize(inner)?;
                    value = self.text_output(&toks)?.map(|v| v.trim_end_matches('\n').to_string());
                }
            }
            out.push_str(&word[last..m.start()]);
            match value {
                Some(v) if re::has(&PLAIN_NAME, &v)? => out.push_str(&v),
                _ => out.push_str(m.as_str()),
            }
            self.w.take(out.len())?;
            last = m.end();
        }
        out.push_str(&word[last..]);
        Ok(out)
    }

    /// Text a pipeline hands to a shell on stdin.
    fn piped_shell_texts(&mut self, pipeline: &[String]) -> R<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for (k, stage) in pipeline.iter().enumerate() {
            let toks = self.tokenize(stage)?;
            let toks = self.strip_prefix(toks, 0)?;
            if toks.is_empty() {
                continue;
            }
            let mut here = Vec::new();
            for (i, t) in toks.iter().enumerate() {
                if t.starts_with("<<<") {
                    here.push(if t == "<<<" && i + 1 < toks.len() { toks[i + 1].clone() } else { t[3..].to_string() });
                }
            }
            let args = redirs(&mut self.w, &toks)?.0;
            if args.first().is_none_or(|a| !["bash", "sh", "zsh", "dash", "ksh"].contains(&base(a))) {
                continue;
            }
            let mut program = args[1..].iter().any(|a| !a.starts_with('-') || a == "--");
            for a in &args[1..] {
                program = program || re::has(&SH_C_FLAG, a)?;
            }
            if program {
                continue; // a script file or -c program: not stdin
            }
            out.extend(here.into_iter().filter(|h| !h.is_empty()));
            let mut j = k;
            while j > 0 {
                j -= 1;
                let toks = self.tokenize(&pipeline[j])?;
                let toks = self.strip_prefix(toks, 0)?;
                let prev = redirs(&mut self.w, &toks)?.0;
                let name = prev.first().map_or("", |p| base(p));
                if name == "tee" || (name == "cat" && prev[1..].iter().all(|a| a == "-" || a == "-u")) {
                    continue;
                }
                if let Some(text) = self.text_output(&prev)? {
                    out.push(text);
                }
                break;
            }
            self.w.take(out.iter().map(String::len).sum())?;
        }
        Ok(out)
    }

    fn judge_stage(&mut self, stage: &str, piped: bool, store: &[String], depth: usize) -> R<()> {
        let toks = self.tokenize(stage)?;
        let mut toks = self.strip_prefix(toks, 0)?;
        if toks.first().is_some_and(|t| t.contains("__SUBST")) {
            toks[0] = self.known_word(&toks[0], store)?;
            toks = self.strip_prefix(toks, 0)?;
        }
        if toks.is_empty() {
            return Ok(());
        }
        let (args, stdin_kind, writes) = redirs(&mut self.w, &toks)?;
        let fed = piped || !stdin_kind.is_empty();
        for x in &writes {
            if let Some(c) = re::caps(&DEV_NET, x, 0)? {
                let h = group(&c, 1);
                if !self.host_ok(h)? {
                    self.add("RAW_SOCKET", format!("write to /dev/tcp -> {h}"))?;
                }
            }
        }
        let Some(first) = args.first() else { return Ok(()) };
        let word = base(first).to_string();
        let word = word.as_str();
        let rest: Vec<String> = args[1..].to_vec();
        self.w.take(rest.iter().map(|a| a.len() + 4).sum())?;
        const TEXT_CMDS: [&str; 15] =
            ["echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "man", "which", "type", "whatis", "apropos", "tldr", "help", "#"];
        if TEXT_CMDS.contains(&word) {
            return Ok(());
        }
        let dashed = |t: &str, ch: char| t == format!("-{ch}") || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains(ch));
        if ["bash", "sh", "zsh", "dash", "ksh", "eval"].contains(&word) && depth < 4 {
            let code = if word == "eval" {
                Some(rest.join(" "))
            } else {
                rest.iter().position(|t| dashed(t, 'c')).and_then(|k| rest.get(k + 1).cloned())
            };
            if let Some(code) = code.filter(|c| !c.is_empty()) {
                self.judge(&code, depth + 1)?;
            }
            return Ok(());
        }
        if word == "find" && depth < 4 {
            for (k, t) in rest.iter().enumerate() {
                if ["-exec", "-execdir", "-ok", "-okdir"].contains(&t.as_str()) {
                    let mut end = k + 1;
                    while end < rest.len() && ![";", "\\;", "+"].contains(&rest[end].as_str()) {
                        end += 1;
                    }
                    let inner = rest[k + 1..end].iter().map(|x| quote(x)).collect::<Vec<_>>().join(" ");
                    self.w.take(inner.len())?;
                    self.judge(&inner, depth + 1)?;
                }
            }
            return Ok(());
        }
        let remote_target = |h: &str| !h.contains("__SUBST") && !h.contains('$');
        match word {
            "curl" => {
                let (targets, body, is_get, q) = read_curl(&mut self.w, &rest)?;
                let _ = is_get;
                let bad = self.targets_bad(&targets)?;
                if !body.is_empty() && !bad.is_empty() {
                    let mut b = body.clone();
                    b.sort();
                    b.dedup();
                    self.add("REQUEST_BODY", format!("{} -> {}", b.join("/"), bad.join(", ")))?;
                }
                if !bad.is_empty() && self.any_reads(&rest, store)? {
                    self.add("FILE_IN_ARGS", format!("file or environment contents spliced into the request -> {}", bad.join(", ")))?;
                }
                if !bad.is_empty() && (q.file || q.uq_file) {
                    let which = if q.uq_file { "--url-query" } else { "-G data" };
                    self.add("FILE_IN_ARGS", format!("query data read from a local file ({which}) -> {}", bad.join(", ")))?;
                }
                if self.unattended {
                    if q.len + q.uq_len > QF_MAX && !bad.is_empty() {
                        self.add("BULK_QUERY", format!("{} chars of -G/--url-query data -> {}", q.len + q.uq_len, bad.join(", ")))?;
                    }
                    self.long_queries(&targets)?;
                }
            }
            "wget" => {
                let (targets, body) = read_wget(&mut self.w, &rest)?;
                let bad = self.targets_bad(&targets)?;
                if !body.is_empty() && !bad.is_empty() {
                    self.add("REQUEST_BODY", format!("{} -> {}", body.join("/"), bad.join(", ")))?;
                }
                if !bad.is_empty() && self.any_reads(&rest, store)? {
                    self.add("FILE_IN_ARGS", format!("file or environment contents spliced into the request -> {}", bad.join(", ")))?;
                }
                if self.unattended {
                    self.long_queries(&targets)?;
                }
            }
            "http" | "https" | "xh" | "xhs" => {
                let (targets, body) = read_httpie(&mut self.w, &rest, fed)?;
                let bad = self.targets_bad(&targets)?;
                if !body.is_empty() && !bad.is_empty() {
                    self.add("REQUEST_BODY", format!("httpie {} -> {}", body.join("/"), bad.join(", ")))?;
                }
            }
            "nc" | "ncat" | "netcat" | "telnet" => {
                let flags = rest.iter().filter(|t| t.starts_with('-')).cloned().collect::<Vec<_>>().join(" ");
                if re::has(&NC_LISTEN, &flags)? || flags.contains("--listen") {
                    return Ok(()); // listening or a port probe: not a send
                }
                let exec_flag = re::has(&NC_EXEC, &flags)?;
                let pos = positional(&rest, "psiwqxXIOPegcmT");
                let host = pos.first().cloned().unwrap_or_default();
                if !host.is_empty() && remote_target(&host) && !self.host_ok(&host.to_lowercase())? && (fed || exec_flag) {
                    let how = if exec_flag && !fed { "with an exec flag" } else { "fed from a pipe or file" };
                    self.add("RAW_SOCKET", format!("{word} {how} -> {host}"))?;
                }
            }
            "openssl" if rest.first().is_some_and(|x| x == "s_client") && fed => {
                if let Some(c) = re::caps(&S_CONNECT, &rest.join(" "), 0)? {
                    let h = group(&c, 1).to_string();
                    if !self.host_ok(h.trim_matches(['[', ']']))? {
                        self.add("RAW_SOCKET", format!("openssl s_client fed from a pipe or file -> {h}"))?;
                    }
                }
            }
            "socat" => {
                for t in &rest {
                    if let Some(c) = re::caps(&SOCAT, t, 0)? {
                        let h = group(&c, 1).to_string();
                        if !self.host_ok(h.trim_matches(['[', ']']))? {
                            self.add("RAW_SOCKET", format!("socat -> {h}"))?;
                        }
                    }
                }
            }
            "ssh" => {
                let pos = positional(&rest, "bcDEeFIiJLlmOopQRSWw");
                let last_at = |p: &str| p.rsplit('@').next().unwrap_or("").to_lowercase();
                if !pos.is_empty() && (piped || stdin_kind == "file") {
                    let h = last_at(&pos[0]);
                    if remote_target(&h) && !self.host_ok(&h)? {
                        self.add("REMOTE_COPY", format!("ssh with stdin from a pipe or file -> {h}"))?;
                    }
                }
                if pos.len() > 1 && self.any_reads(&pos[1..], store)? {
                    let h = last_at(&pos[0]);
                    if !self.host_ok(&h)? {
                        self.add("FILE_IN_ARGS", format!("file contents spliced into an ssh command -> {h}"))?;
                    }
                }
            }
            "scp" => {
                let pos = positional(&rest, "cFiJloPS");
                if pos.len() >= 2 {
                    if let Some(h) = remote_host(&pos[pos.len() - 1])? {
                        if !h.is_empty() && !self.host_ok(&h)? {
                            self.add("REMOTE_COPY", format!("scp to {h}"))?;
                        }
                    }
                }
            }
            "rsync" => {
                let mut pos = Vec::new();
                let mut i = 0;
                while i < rest.len() {
                    let t = rest[i].as_str();
                    if ["-e", "--rsh", "-f", "--filter", "--exclude", "--include", "-B", "--port", "-T"].contains(&t) {
                        i += 2;
                        continue;
                    }
                    if !t.starts_with('-') {
                        pos.push(t.to_string());
                    }
                    i += 1;
                }
                if pos.len() >= 2 {
                    if let Some(h) = remote_host(&pos[pos.len() - 1])? {
                        if !h.is_empty() && !self.host_ok(&h)? {
                            self.add("REMOTE_COPY", format!("rsync to {h}"))?;
                        }
                    }
                }
            }
            "sftp" | "ftp" | "lftp" => {
                let joined = rest.join(" ");
                let pos = positional(&rest, "BbcDFiJloPRSsue");
                let mut h = String::new();
                if let Some(p) = pos.first() {
                    let from = remote_host(p)?.filter(|x| !x.is_empty());
                    h = from.unwrap_or_else(|| p.rsplit('@').next().unwrap_or("").to_string()).to_lowercase();
                    h = re::sub(&PROTO, &h, |_| String::new())?;
                    h = h.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_string();
                }
                let uploads = fed || re::has(&UPLOADS, &joined)?;
                if !h.is_empty() && remote_target(&h) && uploads && !self.host_ok(&h)? {
                    self.add("REMOTE_COPY", format!("{word} upload -> {h}"))?;
                }
            }
            "aws" | "gsutil" | "rclone" | "gcloud" | "az" => {
                let joined = rest.join(" ");
                let pattern: Option<&re::Exact> = match word {
                    "aws" => Some(&AWS),
                    "gsutil" => Some(&GSUTIL),
                    "gcloud" => Some(&GCLOUD),
                    "rclone" => Some(&RCLONE),
                    _ => None,
                };
                if let Some(p) = pattern {
                    if let Some(c) = re::caps(p, &joined, 0)? {
                        let pos: Vec<String> = pyutil::split_ws(group(&c, 1)).into_iter().filter(|t| !t.starts_with('-')).collect();
                        if pos.len() >= 2 {
                            let (src, dst) = (&pos[pos.len() - 2], &pos[pos.len() - 1]);
                            if re::has(&REMOTE, dst)? && !re::has(&REMOTE, src)? {
                                let bucket = re::sub(&BUCKET_SCHEME, dst, |_| String::new())?;
                                let bucket = bucket.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_lowercase();
                                if !self.host_ok(&bucket)? {
                                    let shown = if !dst.contains("://") {
                                        dst.split('/').next().unwrap_or("").to_string()
                                    } else {
                                        dst.split('/').take(3).collect::<Vec<_>>().join("/")
                                    };
                                    self.add("REMOTE_COPY", format!("{word} upload -> {shown}"))?;
                                }
                            }
                        }
                    }
                }
            }
            _ if re::has(&INTERP, word)? => {
                let mut code = None;
                for (k, t) in rest.iter().enumerate() {
                    if ["-c", "-e", "-E", "-r", "--eval", "-p", "--print"].contains(&t.as_str()) || re::has(&CODE_FLAG, t)? {
                        code = rest.get(k + 1).cloned();
                        break;
                    }
                }
                if let Some(code) = code.filter(|c| !c.is_empty()) {
                    self.code(word, &code, depth)?;
                }
            }
            "dig" | "drill" | "nslookup" | "host" | "ping" | "ping6" | "traceroute" | "traceroute6" | "mtr" | "whois"
            | "dscacheutil" | "resolvectl" | "getent" => self.dns(&rest)?,
            "gh" if self.unattended => self.gh(&rest)?,
            _ => {}
        }
        Ok(())
    }

    fn long_queries(&mut self, targets: &[String]) -> R<()> {
        for t in targets {
            let (h, n) = self.url_parts(t)?;
            if n > QF_MAX && !h.is_empty() && !self.host_ok(&h)? {
                self.add("BULK_QUERY", format!("{n} chars of query -> {h}"))?;
            }
        }
        Ok(())
    }

    fn dns(&mut self, args: &[String]) -> R<()> {
        for t in args {
            self.w.take(t.len() * 4)?;
            if re::has(&DNS_SUBST, t)? || re::has(&DNS_VAR, t)? {
                self.add("DNS_TUNNEL", "runtime data spliced into a lookup name".into())?;
                continue;
            }
            if t.starts_with(['-', '+', '@']) || !t.contains('.') || t.contains("__SUBST") || t.contains('$') {
                continue;
            }
            let name = t.trim_end_matches('.');
            let longest = name.split('.').map(|l| l.chars().count()).max().unwrap_or(0);
            let n = name.chars().count();
            if longest > 31 || n > 80 {
                self.add("DNS_TUNNEL", format!("{n}-char DNS name (longest label {longest})"))?;
            }
        }
        Ok(())
    }

    fn gh(&mut self, args: &[String]) -> R<()> {
        let joined = args.join(" ");
        self.w.take(joined.len() * 4)?;
        if re::has(&GH_PUBLISH_RE, &joined)? {
            let two = args.iter().take(2).cloned().collect::<Vec<_>>().join(" ");
            return self.add("GH_PUBLISH", format!("gh {two}"));
        }
        if args.first().is_some_and(|a| a == "api") {
            if joined.contains("graphql") && re::has(&MUTATION, &joined)? {
                return self.add("GH_PUBLISH", "gh api graphql mutation".into());
            }
            if re::has(&GH_WRITE, &joined)? && re::has(&GH_PUBLIC, &joined)? && !re::has(&GH_GET, &joined)? {
                return self.add("GH_PUBLISH", "gh api write to a public endpoint".into());
            }
        }
        Ok(())
    }

    pub fn judge(&mut self, cmd: &str, depth: usize) -> R<()> {
        self.w.take(cmd.len() * 8)?;
        let (cmd, bodies) = split_heredocs(&mut self.w, cmd)?;
        for (header, body) in bodies {
            let kind = re::caps(&HEADER_WORD, &header, 0)?.map_or(String::new(), |c| group(&c, 1).to_string());
            if re::has(&INTERP, &kind)? {
                self.code(&kind, &body, depth)?;
            } else if re::has(&SH_NAME, &kind)? && depth < 4 {
                self.judge(&body, depth + 1)?;
            }
        }
        let joined = join_continuations(&mut self.w, &cmd)?;
        let mut cmd = deobfuscate(&mut self.w, &joined)?;
        // simple NAME=value assignments are resolved, so a URL parked in a variable is still seen
        let mut order: Vec<String> = Vec::new();
        let mut assigns: HashMap<String, String> = HashMap::new();
        for c in re::all_caps(&ASSIGNS, &cmd)? {
            let value = c.get(3).or_else(|| c.get(4)).or_else(|| c.get(5)).map_or("", |m| m.as_str()).to_string();
            let name = group(&c, 1).to_string();
            if assigns.insert(name.clone(), value).is_none() {
                order.push(name);
            }
        }
        for k in &order {
            let v = &assigns[k];
            if !v.contains('$') {
                cmd = substitute(&mut self.w, &cmd, k, v)?;
            }
        }
        let mut store = Vec::new();
        let lifted = lift_substitutions(&mut self.w, &cmd, &mut store)?;
        if depth < 4 {
            for inner in &store {
                self.judge(inner, depth + 1)?;
            }
        }
        for pipeline in split_commands(&mut self.w, &lifted)? {
            for (idx, stage) in pipeline.iter().enumerate() {
                self.judge_stage(stage, idx > 0, &store, depth)?;
            }
            if depth < 4 {
                for text in self.piped_shell_texts(&pipeline)? {
                    self.judge(&text, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    /// The findings, each once, in order.
    pub fn findings(self) -> Vec<Finding> {
        let mut seen = HashSet::new();
        self.out.into_iter().filter(|f| seen.insert(f.clone())).collect()
    }
}

pub fn redact(subject: &str) -> R<String> {
    let s = re::sub(&REDACT, subject, |c| format!("{}<redacted>", group(c, 1)))?;
    Ok(s.chars().take(200).collect())
}

fn norm_host_entry(e: &str) -> R<String> {
    let e = strip(e).to_lowercase();
    if e.is_empty() || e.starts_with('#') {
        return Ok(String::new());
    }
    let e = re::sub(&SCHEME, &e, |_| String::new())?;
    let mut e = e.split('/').next().unwrap_or("").to_string();
    if e.starts_with('[') {
        e = format!("{}]", e.split(']').next().unwrap_or(""));
    } else if e.matches(':').count() == 1 {
        e = e.split(':').next().unwrap_or("").to_string();
    }
    Ok(e.trim_start_matches('*').trim_start_matches('.').to_string())
}

/// re.sub(r"\$(?:\{k\}|k\b)", v, cmd)
fn substitute(w: &mut Work, cmd: &str, k: &str, v: &str) -> R<String> {
    w.take(cmd.len())?;
    let mut out = String::with_capacity(cmd.len());
    let mut rest = cmd;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let braced = after.strip_prefix('{').and_then(|x| x.strip_prefix(k)).and_then(|x| x.strip_prefix('}'));
        let bare = after.strip_prefix(k).filter(|x| !x.starts_with(pyutil::isword));
        match braced.or(bare) {
            Some(next) => {
                out.push_str(v);
                rest = next;
            }
            None => {
                out.push('$');
                rest = after;
            }
        }
        if out.len() > 1 << 23 {
            return Err(TOO_MUCH);
        }
    }
    out.push_str(rest);
    w.take(out.len() / 8)?;
    Ok(out)
}

/// Drop heredoc bodies that are plain text; a body fed to a shell, an interpreter or a network tool is returned.
fn split_heredocs(w: &mut Work, cmd: &str) -> R<(String, Vec<(String, String)>)> {
    let mut bodies = Vec::new();
    if !cmd.contains("<<") {
        return Ok((cmd.to_string(), bodies));
    }
    let mut out = String::new();
    let mut last = 0;
    for c in re::all_caps(&HEREDOC_RE, cmd)? {
        let m = c.get(0).ok_or(TOO_MUCH)?;
        let line_start = cmd[..m.start()].rfind('\n').map_or(0, |k| k + 1);
        let header = &cmd[line_start..m.start()];
        w.take(header.len() * 2 + m.as_str().len())?;
        if re::has(&HEADER_RUNS, header)? {
            bodies.push((header.to_string(), group(&c, 4).to_string()));
        }
        out.push_str(&cmd[last..m.start()]);
        out.push_str(" <<HEREDOC ");
        out.push_str(group(&c, 3));
        last = m.end();
    }
    out.push_str(&cmd[last..]);
    Ok((out, bodies))
}

/// $'-d' reaches the program as -d; then c''url, \curl and cu\rl.
fn deobfuscate(w: &mut Work, s: &str) -> R<String> {
    w.take(s.len() * 3)?;
    let s = re::sub(&ANSI, s, |c| {
        let body = group(c, 1);
        let text = crate::gitguard::unicode_escape(body).unwrap_or_else(|| body.to_string());
        format!("'{}'", text.replace('\'', "'\\''"))
    })?;
    let s = re::sub(&EMPTY_QUOTES, &s, |_| String::new())?;
    Ok(re::sub(&BACKSLASH_LETTER, &s, |_| String::new())?)
}

/// Remove each backslash-newline outside single quotes.
fn join_continuations(w: &mut Work, s: &str) -> R<String> {
    w.take(s.len())?;
    let mut out = String::with_capacity(s.len());
    let mut q = None;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if q == Some('\'') {
            if c == '\'' {
                q = None;
            }
            out.push(c);
            continue;
        }
        if c == '\\' && it.peek().is_some() {
            let n = it.next().unwrap_or('\n');
            if n != '\n' {
                out.push('\\');
                out.push(n);
            }
            continue;
        }
        if c == '\'' && q.is_none() {
            q = Some('\'');
        } else if c == '"' {
            q = if q.is_some() { None } else { Some('"') };
        }
        out.push(c);
    }
    Ok(out)
}

/// Replace every $(...) and `...` with a placeholder; keep their text in store.
fn lift_substitutions(w: &mut Work, text: &str, store: &mut Vec<String>) -> R<String> {
    w.take(text.len() * 2)?;
    let s = chars(text);
    let n = s.len();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut dq) = (0, false);
    while i < n {
        let c = s[i];
        if c == '\'' && !dq {
            let j = pyutil::find(&s, '\'', i + 1).map_or(n, |j| j + 1);
            out.extend(&s[i..j]);
            i = j;
        } else if c == '\\' && i + 1 < n {
            out.push(s[i]);
            out.push(s[i + 1]);
            i += 2;
        } else if c == '"' {
            dq = !dq;
            out.push(c);
            i += 1;
        } else if pyutil::starts(&s, i, "$((") {
            let (mut depth, mut j) = (2usize, i + 3);
            while j < n && depth > 0 {
                if s[j] == '(' {
                    depth += 1;
                } else if s[j] == ')' {
                    depth -= 1;
                }
                j += 1;
            }
            w.take(j - i)?;
            store.push(st(pyutil::sl(&s, i + 3, j.saturating_sub(2))));
            out.push_str(&format!("__SUBST{}__", store.len() - 1));
            i = j;
        } else if pyutil::starts(&s, i, "$(") {
            let (mut depth, mut j) = (1usize, i + 2);
            while j < n && depth > 0 {
                if pyutil::starts(&s, j, "$(") {
                    depth += 1;
                    j += 2;
                    continue;
                }
                if s[j] == ')' {
                    depth -= 1;
                }
                j += 1;
            }
            w.take(j - i)?;
            store.push(st(pyutil::sl(&s, i + 2, j - 1)));
            out.push_str(&format!("__SUBST{}__", store.len() - 1));
            i = j;
        } else if c == '`' {
            let j = pyutil::find(&s, '`', i + 1).unwrap_or(n);
            store.push(st(pyutil::sl(&s, i + 1, j)));
            out.push_str(&format!("__SUBST{}__", store.len() - 1));
            i = j + 1;
        } else if pyutil::starts(&s, i, "<(") || pyutil::starts(&s, i, ">(") {
            let (mut depth, mut j) = (1usize, i + 2);
            while j < n && depth > 0 {
                if s[j] == '(' {
                    depth += 1;
                } else if s[j] == ')' {
                    depth -= 1;
                }
                j += 1;
            }
            w.take(j - i)?;
            store.push(st(pyutil::sl(&s, i + 2, j - 1)));
            out.push_str(&format!("/dev/fd/__SUBST{}__", store.len() - 1));
            i = j;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

/// Quote-aware split into pipelines (lists of simple-command strings).
fn split_commands(w: &mut Work, text: &str) -> R<Vec<Vec<String>>> {
    w.take(text.len() * 2)?;
    let s = chars(text);
    let n = s.len();
    let (mut pipelines, mut stages): (Vec<Vec<String>>, Vec<String>) = (Vec::new(), Vec::new());
    let mut cur = String::new();
    let mut q: Option<char> = None;
    let mut i = 0;
    let end_stage = |cur: &mut String, stages: &mut Vec<String>| {
        stages.push(strip(cur).to_string());
        cur.clear();
    };
    let end_pipe = |cur: &mut String, stages: &mut Vec<String>, pipelines: &mut Vec<Vec<String>>| {
        end_stage(cur, stages);
        let kept: Vec<String> = stages.drain(..).filter(|x| !x.is_empty()).collect();
        if !kept.is_empty() {
            pipelines.push(kept);
        }
    };
    while i < n {
        let c = s[i];
        if let Some(open) = q {
            if c == '\\' && open == '"' && i + 1 < n {
                cur.push(s[i]);
                cur.push(s[i + 1]);
                i += 2;
                continue;
            }
            if c == open {
                q = None;
            }
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            q = Some(c);
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < n {
            cur.push(s[i]);
            cur.push(s[i + 1]);
            i += 2;
            continue;
        }
        if pyutil::starts(&s, i, "||") || pyutil::starts(&s, i, "&&") {
            end_pipe(&mut cur, &mut stages, &mut pipelines);
            i += 2;
            continue;
        }
        if c == '|' && !(i > 0 && s[i - 1] == '>') {
            end_stage(&mut cur, &mut stages);
            i += 1;
            if i < n && s[i] == '&' {
                i += 1;
            }
            continue;
        }
        if c == ';' || c == '\n' || (c == '&' && !(i > 0 && "<>".contains(s[i - 1])) && !pyutil::starts(&s, i, "&>")) {
            end_pipe(&mut cur, &mut stages, &mut pipelines);
            i += 1;
            continue;
        }
        let prev = if i > 0 { s[i - 1] } else { ' ' };
        let next = if i + 1 < n { s[i + 1] } else { ' ' };
        if (c == '(' && " \t;&|\n".contains(prev))
            || (c == ')' && " \t;&|\n".contains(next))
            || (c == '{' && " \t;&|\n".contains(prev) && " \t\n".contains(next))
            || (c == '}' && " \t;\n".contains(prev) && " \t;&|\n".contains(next))
        {
            end_pipe(&mut cur, &mut stages, &mut pipelines);
            i += 1;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    end_pipe(&mut cur, &mut stages, &mut pipelines);
    Ok(pipelines)
}

fn skip_wrapper_opts(toks: &[String], mut i: usize, base: &str) -> usize {
    let takes = match base {
        "sudo" => "aCcDghpRrTtUu",
        "doas" => "aCu",
        "env" => "uPC",
        "nice" => "n",
        "stdbuf" => "ioe",
        "caffeinate" => "tw",
        "exec" => "a",
        _ => "",
    };
    const SUDO_LONG: [&str; 13] = [
        "auth-type", "close-from", "login-class", "chdir", "group", "host", "prompt", "chroot", "role", "type",
        "command-timeout", "other-user", "user",
    ];
    while i < toks.len() && toks[i].starts_with('-') && toks[i].chars().count() > 1 {
        let t = &toks[i];
        i += 1;
        if t == "--" {
            break;
        }
        if let Some(name) = t.strip_prefix("--") {
            if base == "sudo" && !name.contains('=') && SUDO_LONG.iter().any(|l| l.starts_with(name)) {
                i += 1;
            } else if base == "env" && (name == "unset" || name == "chdir") {
                i += 1;
            }
            continue;
        }
        let body: Vec<char> = t.chars().skip(1).collect();
        for (k, &c) in body.iter().enumerate() {
            if takes.contains(c) {
                if k + 1 == body.len() {
                    i += 1;
                }
                break;
            }
        }
    }
    i
}

/// env -S STRING, -vS STRING, --split-string=STRING: (the string, next index).
fn env_split(toks: &[String], i: usize) -> Option<(String, usize)> {
    let t = &toks[i];
    let next = || toks.get(i + 1).cloned().unwrap_or_default();
    if t == "-S" || t == "--split-string" {
        return Some((next(), i + 2));
    }
    if t.starts_with("--split-string=") {
        return Some((t.split_once('=').map_or("", |x| x.1).to_string(), i + 1));
    }
    if t.starts_with('-') && !t.starts_with("--") {
        if let Some(k) = t[1..].find('S') {
            let rest = &t[k + 2..];
            return Some(if rest.is_empty() { (next(), i + 2) } else { (rest.to_string(), i + 1) });
        }
    }
    None
}

/// Split redirections off: (args, "file" for `< file` or "text" for a heredoc or here-string, write targets).
fn redirs(w: &mut Work, toks: &[String]) -> R<(Vec<String>, &'static str, Vec<String>)> {
    let (mut args, mut stdin_kind, mut writes) = (Vec::new(), "", Vec::new());
    let mut i = 0;
    while i < toks.len() {
        let t = &toks[i];
        w.take(t.len())?;
        if t == "<<HEREDOC" || t.starts_with("<<<") {
            if stdin_kind.is_empty() {
                stdin_kind = "text";
            }
            i += 1 + usize::from(t == "<<HEREDOC" || t == "<<<");
            continue;
        }
        if let Some(c) = re::caps(&REDIR, t, 0)? {
            let op = group(&c, 2);
            let mut rest = group(&c, 3).to_string();
            if rest.is_empty() && i + 1 < toks.len() {
                rest = toks[i + 1].clone();
                i += 1;
            }
            let fd = group(&c, 1);
            if (op == "<" || op == "<>") && (fd.is_empty() || fd == "0") {
                stdin_kind = "file";
            }
            if op != "<" {
                writes.push(rest);
            }
            i += 1;
            continue;
        }
        args.push(t.clone());
        i += 1;
    }
    Ok((args, stdin_kind, writes))
}

struct Query {
    len: usize,
    file: bool,
    uq_len: usize,
    uq_file: bool,
}

fn curl_value_reads_file(flag: &str, val: &str) -> bool {
    if flag == "--data-urlencode" || flag == "--url-query" {
        return val.trim_start_matches('+').split('=').next().unwrap_or("").contains('@');
    }
    flag != "--data-raw" && val.starts_with('@')
}

const CURL_ARG_SHORT: &str = "AbcCDdeEFHKmoPQrTtuUwxXYyz";

/// (targets, body flags, -G, query)
fn read_curl(w: &mut Work, args: &[String]) -> R<(Vec<String>, Vec<String>, bool, Query)> {
    let (mut targets, mut body): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut data: Vec<(String, String)> = Vec::new();
    let mut is_get = false;
    let posts = |v: &str| ["POST", "PUT", "PATCH"].contains(&v.to_uppercase().as_str());
    let mut i = 0;
    while i < args.len() {
        let t = &args[i];
        w.take(t.len() * 2)?;
        if t == "--" {
            targets.extend_from_slice(&args[i + 1..]);
            break;
        }
        if t.starts_with("--") {
            let (name, eq, val) = match t.split_once('=') {
                Some((n, v)) => (n, true, v.to_string()),
                None => (t.as_str(), false, String::new()),
            };
            let mut val = val;
            let takes = !re::has(&CURL_LONG_NOARG, name)?;
            if !eq && takes && i + 1 < args.len() {
                val = args[i + 1].clone();
                i += 1;
            }
            if name == "--url-query" {
                data.push((name.into(), val));
            } else if re::has(&CURL_BODY_LONG, name)? {
                if name.starts_with("--data") || name == "--json" {
                    data.push((name.into(), val));
                }
                body.push(name.into());
            } else if name == "--request" && posts(&val) {
                body.push(format!("-X {}", val.to_uppercase()));
            } else if name == "--get" {
                is_get = true;
            } else if name == "--url" {
                targets.push(val);
            } else if name == "--header" && val.starts_with('@') {
                body.push("-H @file".into());
            }
            i += 1;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 {
            let letters: Vec<char> = t.chars().skip(1).collect();
            for (k, &ch) in letters.iter().enumerate() {
                if ch == 'G' {
                    is_get = true;
                }
                if CURL_ARG_SHORT.contains(ch) {
                    let mut val: String = letters[k + 1..].iter().collect();
                    if val.is_empty() && i + 1 < args.len() {
                        val = args[i + 1].clone();
                        i += 1;
                    }
                    if ch == 'd' || ch == 'F' || ch == 'T' {
                        body.push(format!("-{ch}"));
                        if ch == 'd' {
                            data.push(("-d".into(), val));
                        }
                    } else if ch == 'X' && posts(&val) {
                        body.push(format!("-X {}", val.to_uppercase()));
                    } else if ch == 'H' && val.starts_with('@') {
                        body.push("-H @file".into());
                    }
                    break;
                }
            }
            i += 1;
            continue;
        }
        targets.push(t.clone());
        i += 1;
    }
    let mut q = Query { len: 0, file: false, uq_len: 0, uq_file: false };
    for (flag, val) in &data {
        let n = val.chars().count();
        let reads = curl_value_reads_file(flag, val);
        if flag == "--url-query" {
            q.uq_len += n;
            q.uq_file |= reads;
        } else if is_get {
            q.len += n;
            q.file |= reads;
        }
    }
    if is_get {
        const CURL_UPLOADS: [&str; 6] = ["-F", "-T", "--form", "--form-string", "--upload-file", "-H @file"];
        body.retain(|b| CURL_UPLOADS.contains(&b.as_str()));
    }
    Ok((targets, body, is_get, q))
}

fn read_wget(w: &mut Work, args: &[String]) -> R<(Vec<String>, Vec<String>)> {
    const SEND: [&str; 5] = ["--post-data", "--post-file", "--body-data", "--body-file", "--method"];
    let (mut targets, mut body) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < args.len() {
        let t = &args[i];
        w.take(t.len())?;
        if t.starts_with("--") {
            let (name, eq, val) = match t.split_once('=') {
                Some((n, v)) => (n, true, v.to_string()),
                None => (t.as_str(), false, String::new()),
            };
            let mut val = val;
            let hits: Vec<&&str> = if name.chars().count() > 4 { SEND.iter().filter(|o| o.starts_with(name)).collect() } else { Vec::new() };
            let name = if !SEND.contains(&name) && hits.len() == 1 { hits[0] } else { name };
            if SEND[..4].contains(&name) {
                body.push(name.to_string());
                if !eq {
                    i += 1;
                }
            } else if name == "--method" {
                if !eq && i + 1 < args.len() {
                    val = args[i + 1].clone();
                    i += 1;
                }
                if ["POST", "PUT", "PATCH"].contains(&val.to_uppercase().as_str()) {
                    body.push(format!("--method {}", val.to_uppercase()));
                }
            } else if !eq
                && ["--output-document", "--output-file", "--directory-prefix", "--user-agent", "--header", "--input-file", "--user", "--password", "--tries", "--timeout", "--referer"].contains(&name)
            {
                i += 1;
            }
            i += 1;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 {
            if t.chars().last().is_some_and(|c| "OoaPUeitTwQlADRIXYB".contains(c)) {
                i += 1;
            }
            i += 1;
            continue;
        }
        targets.push(t.clone());
        i += 1;
    }
    Ok((targets, body))
}

fn read_httpie(w: &mut Work, args: &[String], stdin_fed: bool) -> R<(Vec<String>, Vec<String>)> {
    let (mut targets, mut body, mut pos) = (Vec::new(), Vec::new(), Vec::new());
    let mut i = 0;
    while i < args.len() {
        let t = args[i].as_str();
        w.take(t.len() * 2)?;
        if t.starts_with('-') && t.len() > 1 {
            if t == "--raw" {
                body.push("--raw".to_string());
                i += 2;
                continue;
            }
            if ["-a", "--auth", "-o", "--output", "--session", "-A", "--auth-type", "--verify", "--cert"].contains(&t) {
                i += 1;
            }
            i += 1;
            continue;
        }
        pos.push(t.to_string());
        i += 1;
    }
    let mut from = 0;
    if let Some(m) = pos.first().map(|p| p.to_uppercase()) {
        if ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&m.as_str()) {
            from = 1;
            if ["POST", "PUT", "PATCH"].contains(&m.as_str()) {
                body.push(m);
            }
        }
    }
    if let Some(first) = pos.get(from) {
        targets.push(first.clone());
        for item in &pos[from + 1..] {
            if re::has(&ITEM_SENDS, item)? && !re::has(&ITEM_QUERY, item)? {
                body.push("data item".into());
                break;
            }
        }
    }
    if stdin_fed {
        body.push("stdin".into());
    }
    Ok((targets, body))
}

fn remote_host(tok: &str) -> R<Option<String>> {
    if ["/", "./", "../", "~"].iter().any(|p| tok.starts_with(p)) || tok.contains("__SUBST") || tok.starts_with('$') {
        return Ok(None);
    }
    Ok(re::caps(&REMOTE_SPEC, tok, 0)?.map(|c| {
        let h = if group(&c, 1).is_empty() { group(&c, 2) } else { group(&c, 1) };
        h.trim_matches(['[', ']']).to_lowercase()
    }))
}

fn positional(args: &[String], takes_value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let t = &args[i];
        let c: Vec<char> = t.chars().take(3).collect();
        if c.len() > 1 && c[0] == '-' {
            // t[1:2] in takes_value and len(t) == 2
            if takes_value.contains(c[1]) && c.len() == 2 {
                i += 1;
            }
            i += 1;
            continue;
        }
        out.push(t.clone());
        i += 1;
    }
    out
}
