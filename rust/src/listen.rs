//! guards/listen-bind-guard.sh: the Python inside it.

use crate::gitguard::{unicode_escape, Fail, Hit, HEREDOC, LINE_WORDS, SHELL_C};
use crate::pyutil::{self, basename, chars, st, strip};
use crate::re::{self, re};
use crate::shell::{self, OnUnread, Read, Work, SHELLS};

type R<T> = Result<T, Fail>;

re!(LOOPBACK, r"(?i)^(?:(127(\.\d{1,3}){1,3}|localhost|::1|0:0:0:0:0:0:0:1|ip6-localhost))\z");
re!(ADDR_ENV, r"^(?:(?:[A-Z0-9]+_)*(?:HOST|HOSTNAME|BIND|BIND_ADDR|BIND_ADDRESS|LISTEN|LISTEN_ADDR|LISTEN_ADDRESS|ADDR|ADDRESS))\z");
re!(SCHEME, r"^[a-z]+://");
re!(PUBLISH_ALL, r"^(?:-[a-zA-Z]*P[a-zA-Z]*)\z");
re!(PUBLISH_P, r"^(?:-[a-zA-Z]+p)\z");
re!(PUBLISH_GLUED, r"^(?:-p\d.*)\z");
re!(PROTOCOL, r"/(tcp|udp|sctp)(?=\n?\z)");
re!(PORTS, r"^(?:\d*(-\d+)?)\z");
re!(DIGITS, r"^(?:\d+)\z");

const WILDCARD: [&str; 5] = ["0.0.0.0", "::", "*", "::0", "0:0:0:0:0:0:0:0"];
const BIND_FLAGS: [&str; 16] = [
    "--host", "--hostname", "--bind", "-b", "--ip", "--listen", "--address", "--addr", "--bind-address", "--bind-addr",
    "--listen-address", "--listen-addr", "--http-address", "--interface", "-H", "-H",
];
const TUNNEL_HOSTS: [&str; 4] = ["serveo.net", "localhost.run", "pinggy.io", "pinggy.link"];

/// Drop heredoc bodies (text, not commands) unless the line feeds them to a shell.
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

/// Rewrite $'...' (outside other quotes) into the single-quoted word it decodes to.
fn decode_ansi_c(w: &mut Work, text: &str) -> R<String> {
    w.take(text.len())?;
    let t = chars(text);
    let n = t.len();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut single, mut double) = (0, false, false);
    while i < n {
        let c = t[i];
        if c == '\\' && !single && i + 1 < n {
            out.push(t[i]);
            out.push(t[i + 1]);
            i += 2;
        } else if c == '\'' && !double {
            single = !single;
            out.push(c);
            i += 1;
        } else if c == '"' && !single {
            double = !double;
            out.push(c);
            i += 1;
        } else if c == '$' && pyutil::at(&t, i + 1) == '\'' && !single && !double {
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
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

fn segments(w: &mut Work, cmd: &str) -> R<Read<Vec<String>>> {
    let un = unheredoc(w, cmd)?;
    let text = decode_ansi_c(w, &un)?.replace('`', " ; ");
    shell::whole_or_lines(w, &text, shell::lex_words)
}

/// (name, value) assignments and the words of every simple command, following sh -c and eval.
type Sink<'s> = dyn FnMut(Vec<(String, String)>, Vec<String>) -> R<Option<Hit>> + 's;

fn commands(w: &mut Work, perl_env: bool, cmd: &str, depth: usize, sink: &mut Sink) -> R<Option<Hit>> {
    for seg in segments(w, cmd)?.decide(OnUnread::JudgeTheRest)? {
        let (env, words) = shell::unwrap(w, &seg, shell::wrappers, perl_env)?;
        if words.is_empty() {
            if !env.is_empty() {
                if let Some(h) = sink(env, Vec::new())? {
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
                    w.take(words[j + 1].len())?;
                    if let Some(h) = commands(w, perl_env, &words[j + 1], depth + 1, sink)? {
                        return Ok(Some(h));
                    }
                    break;
                }
            }
        } else if depth < 4 && name == "eval" {
            let text = words[1..].join(" ");
            w.take(text.len())?;
            if let Some(h) = commands(w, perl_env, &text, depth + 1, sink)? {
                return Ok(Some(h));
            }
            continue;
        }
        if let Some(h) = sink(env, words)? {
            return Ok(Some(h));
        }
    }
    Ok(None)
}

fn host_part(value: &str) -> R<String> {
    let v = strip(value).trim_matches(['"', '\'']);
    let v = re::sub(&SCHEME, v, |_| String::new())?;
    if let Some(rest) = v.strip_prefix('[') {
        // v[1:v.find("]")]
        return Ok(rest.find(']').map_or(rest, |k| &rest[..k]).to_string());
    }
    if v.matches(':').count() == 1 {
        return Ok(v.split(':').next().unwrap_or("").to_string());
    }
    Ok(v)
}

fn is_wild(value: &str) -> R<bool> {
    let h = host_part(value)?;
    Ok(WILDCARD.contains(&h.as_str()) || ((h.is_empty() || h == "0") && value.contains(':')))
}

fn is_loopback(value: &str) -> R<bool> {
    Ok(re::has(&LOOPBACK, &host_part(value)?)?)
}

/// (flag, value) for `--flag value`, `--flag=value`; value None when the flag stands alone.
fn flag_values<'a>(words: &'a [String], flags: &[&str]) -> Vec<(&'a str, Option<&'a str>)> {
    let mut out = Vec::new();
    for (i, x) in words.iter().enumerate() {
        match x.split_once('=') {
            Some((name, val)) if flags.contains(&name) => out.push((name, Some(val))),
            _ if flags.contains(&x.as_str()) => {
                let next = words.get(i + 1).filter(|n| !n.starts_with('-')).map(String::as_str);
                out.push((x.as_str(), next));
            }
            _ => {}
        }
    }
    out
}

fn docker_publish(w: &mut Work, words: &[String]) -> R<Option<String>> {
    let sub: Vec<&str> = words.iter().skip(1).take(3).map(String::as_str).filter(|x| !x.starts_with('-')).collect();
    let one = matches!(sub.first(), Some(&"run") | Some(&"create"));
    let two = sub.len() >= 2 && matches!((sub[0], sub[1]), ("container", "run") | ("container", "create") | ("service", "create") | ("compose", "run"));
    if !(one || two) {
        return Ok(None);
    }
    for (i, x) in words.iter().enumerate() {
        w.take(x.len())?;
        let mut specs: Vec<&str> = Vec::new();
        if x == "-P" || x == "--publish-all" || re::has(&PUBLISH_ALL, x)? {
            return Ok(Some(format!("`{x}` publishes every exposed port on all interfaces")));
        }
        if x == "-p" || x == "--publish" || re::has(&PUBLISH_P, x)? {
            specs.push(words.get(i + 1).map_or("", String::as_str));
        } else if x.starts_with("--publish=") {
            specs.push(x.split_once('=').map_or("", |p| p.1));
        } else if re::has(&PUBLISH_GLUED, x)? {
            specs.push(&x[2..]);
        }
        for spec in specs {
            w.take(spec.len())?;
            if spec.contains("published=") || spec.contains("target=") {
                return Ok(Some(format!("`--publish {spec}` opens the port on every node interface")));
            }
            let s = re::sub(&PROTOCOL, spec, |_| String::new())?;
            let (ip, ports): (Option<String>, Vec<String>) = if s.starts_with('[') {
                let c = chars(&s);
                // Python's s[1:find] and s[find + 2:], where find is -1 when there is no ]
                let k = pyutil::find(&c, ']', 0);
                let ip = st(pyutil::sl(&c, 1, k.unwrap_or(c.len() - 1)));
                let rest = st(pyutil::sl(&c, k.map_or(1, |k| k + 2), c.len()));
                (Some(ip), rest.split(':').map(String::from).collect())
            } else {
                let parts: Vec<String> = s.split(':').map(String::from).collect();
                if parts.len() == 3 {
                    (Some(parts[0].clone()), parts[1..].to_vec())
                } else {
                    (None, parts)
                }
            };
            let mut all = true;
            for p in &ports {
                all &= re::has(&PORTS, p)?;
            }
            if !all || ports.last().is_none_or(|p| p.is_empty()) {
                continue;
            }
            let loopback = match &ip {
                Some(ip) => is_loopback(ip)?,
                None => false,
            };
            if !loopback {
                let shown = match &ip {
                    Some(ip) if !ip.is_empty() && !is_wild(&format!("{ip}:0"))? => ip.clone(),
                    _ => "every interface".to_string(),
                };
                return Ok(Some(format!("`-p {spec}` publishes the port on {shown}")));
            }
        }
    }
    Ok(None)
}

fn hit(cls: &'static str, what: String, instead: impl Into<String>) -> R<Option<Hit>> {
    Ok(Some(Hit { cls, what, instead: instead.into() }))
}

fn judge(w: &mut Work, env: Vec<(String, String)>, words: Vec<String>) -> R<Option<Hit>> {
    let mut env = env;
    if words.first().is_some_and(|x| x == "export") {
        for x in &words[1..] {
            if let Some((k, v)) = shell::assignment(x) {
                w.take(env.len())?;
                match env.iter_mut().find(|e| e.0 == k) {
                    Some(e) => e.1 = v.to_string(),
                    None => env.push((k.to_string(), v.to_string())),
                }
            }
        }
    }
    for (k, v) in &env {
        w.take(k.len() + v.len())?;
        if re::has(&ADDR_ENV, k)? && is_wild(v)? {
            return hit(
                "wildcard-bind",
                format!("`{k}={v}` makes the server listen on every network interface, so anyone on the same network can reach it."),
                format!("set {k}=127.0.0.1 (or localhost)."),
            );
        }
    }
    if words.is_empty() {
        return Ok(None);
    }
    w.take(words.iter().map(|x| x.len() + 8).sum())?;
    let name = basename(&words[0]);
    let has = |x: &str| words.iter().any(|y| y == x);
    let all_loopback = |binds: &[&str]| -> R<bool> {
        for b in binds {
            if !is_loopback(b)? {
                return Ok(false);
            }
        }
        Ok(!binds.is_empty())
    };
    let values = |flags: &[&str]| -> Vec<&str> {
        flag_values(&words, flags).into_iter().filter_map(|x| x.1).filter(|v| !v.is_empty()).collect()
    };

    if (has("-m") && has("http.server")) || has("-mhttp.server") || has("SimpleHTTPServer") {
        let binds = values(&["--bind", "-b"]);
        if !all_loopback(&binds)? {
            let how = binds.first().map_or("with no --bind listens on every interface".to_string(), |b| format!("is bound to {b}"));
            return hit(
                "static-server",
                format!("`python -m http.server` {how}, publishing the directory to the whole network."),
                "add a loopback bind: `python3 -m http.server 8000 --bind 127.0.0.1`.",
            );
        }
    }
    if name == "http-server" || name == "serve" {
        let flags: &[&str] = if name == "serve" { &["-l", "--listen"] } else { &["-a", "--address"] };
        if !all_loopback(&values(flags))? {
            return hit(
                "static-server",
                format!("`{name}` listens on every interface unless given a loopback address, publishing the directory to the whole network."),
                "`http-server -a 127.0.0.1` or `serve -l tcp://127.0.0.1:3000`.",
            );
        }
    }
    if name == "php" {
        if let Some(i) = words.iter().position(|x| x == "-S") {
            if i + 1 < words.len() && !is_loopback(&words[i + 1])? {
                return hit("static-server", format!("`php -S {}` serves beyond this machine.", words[i + 1]), "`php -S 127.0.0.1:8000`.");
            }
        }
    }
    if let Some(i) = words.iter().position(|x| x == "runserver") {
        if let Some(pos) = words[i + 1..].iter().find(|x| !x.starts_with('-')) {
            if (pos.contains(':') || pos.contains('.')) && !re::has(&DIGITS, pos)? && !is_loopback(pos)? {
                return hit("wildcard-bind", format!("`runserver {pos}` listens beyond this machine."), "`runserver 127.0.0.1:8000` (or just the port).");
            }
        }
    }
    for (flag, val) in flag_values(&words, &BIND_FLAGS) {
        match val {
            None if flag == "--host" => {
                return hit(
                    "wildcard-bind",
                    "a bare `--host` makes the dev server listen on every interface, so anyone on the same network can reach it.".into(),
                    "drop it, or use `--host 127.0.0.1`.",
                );
            }
            Some(v) if is_wild(v)? => {
                return hit(
                    "wildcard-bind",
                    format!("`{flag} {v}` makes the server listen on every network interface, so anyone on the same network can reach it."),
                    format!("use `{flag} 127.0.0.1` (or localhost)."),
                );
            }
            _ => {}
        }
    }
    let args = &words[1..];
    let first = args.first().map(String::as_str);
    let any = |x: &str| args.iter().any(|a| a == x);
    let tunnel = if name == "ngrok" && first.is_some_and(|a| ["http", "tcp", "tls", "start", "tunnel"].contains(&a)) {
        Some("ngrok")
    } else if name == "cloudflared" && (any("run") || args.iter().any(|a| a == "--url" || a.starts_with("--url="))) {
        Some("cloudflared")
    } else if (name == "lt" || name == "localtunnel") && args.iter().any(|a| a == "-p" || a == "--port" || a.starts_with("--port=")) {
        Some("localtunnel")
    } else if name == "tailscale" && any("funnel") && !(any("status") || any("reset") || any("off")) {
        Some("tailscale funnel")
    } else if name == "bore" && first == Some("local") {
        Some("bore")
    } else if name == "zrok" && first == Some("share") && args.get(1).is_some_and(|a| a == "public") {
        Some("zrok")
    } else if (name == "ssh" || name == "autossh")
        && args.iter().any(|a| a.starts_with("-R"))
        && args.iter().any(|a| TUNNEL_HOSTS.iter().any(|h| a.contains(h)))
    {
        Some("ssh reverse tunnel")
    } else {
        None
    };
    if let Some(t) = tunnel {
        return hit(
            "public-tunnel",
            format!("`{t}` opens a public URL to a local port, reachable by anyone on the internet."),
            "keep the server on 127.0.0.1. If the user wants a public tunnel, they can start it themselves in their own terminal.",
        );
    }
    if ["docker", "podman", "nerdctl"].contains(&name) {
        if let Some(why) = docker_publish(w, &words)? {
            return hit("docker-publish", format!("{why}, so anyone on the same network can reach the container."), "bind it to loopback: `-p 127.0.0.1:8080:80`.");
        }
    }
    Ok(None)
}

pub fn find(cmd: &str, perl_env: bool) -> R<Option<Hit>> {
    let mut w = Work::default();
    // the judging of each command has its own share, as the walk holds the other
    let mut judged = Work::default();
    commands(&mut w, perl_env, cmd, 0, &mut |env, words| judge(&mut judged, env, words))
}
