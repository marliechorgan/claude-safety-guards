//! Test program: one JSON request per line on stdin, one JSON answer per line. It only reads text.
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use swarm_judge::{extras, unmask};

fn reader(cmd: &str) -> Value {
    let (plain, status) = unmask::plain_status(cmd);
    let mut w = extras::Work::new();
    let misread = extras::misread(&mut w, cmd).ok();
    let further = extras::further(&mut w, cmd).ok().map(|v| {
        v.iter().map(|f| json!([f.first, f.lines, f.whole, f.added])).collect::<Vec<_>>()
    });
    let status = match status {
        unmask::Status::Plain => "plain",
        unmask::Status::Nothing => "nothing",
        unmask::Status::Unsure => "unsure",
        unmask::Status::GaveUp => "gave_up",
    };
    json!({"plain": plain, "status": status, "misread": misread, "further": further})
}

fn answer(req: &Value) -> Value {
    match req["mode"].as_str() {
        Some("reader") => reader(req["cmd"].as_str().unwrap_or("")),
        Some("py") => swarm_judge::pyast::answer(req),
        Some("judge") => {
            // this call's own environment, as a hook process would have it
            let own: Vec<(&String, &str)> =
                req["env"].as_object().map_or(Vec::new(), |o| o.iter().filter_map(|(k, v)| Some((k, v.as_str()?))).collect());
            let before: Vec<Option<std::ffi::OsString>> = own.iter().map(|(k, _)| std::env::var_os(k)).collect();
            for (k, v) in &own {
                std::env::set_var(k, v);
            }
            let settings = swarm_judge::Settings {
                guard: swarm_judge::Which::parse(req["guard"].as_str().unwrap_or("git-guard")).unwrap_or_default(),
                ..swarm_judge::disk::settings()
            };
            let payload = req["payload"].as_str().unwrap_or("");
            let verdict = swarm_judge::judge(payload.as_bytes(), &settings, &swarm_judge::disk::Disk);
            for ((k, _), was) in own.iter().zip(before) {
                match was {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
            match verdict {
                swarm_judge::Verdict::Allow { .. } => json!({"code": 0, "rule": ""}),
                swarm_judge::Verdict::Block { rule, .. } => json!({"code": 2, "rule": rule}),
            }
        }
        // the same calls, judged over and over in this one process: how many a second
        Some("bench") => {
            let calls: Vec<&str> = req["payloads"].as_array().map_or(Vec::new(), |a| a.iter().filter_map(Value::as_str).collect());
            let settings = swarm_judge::Settings { allow_force_with_lease: true, ..swarm_judge::disk::settings() };
            let seconds = req["seconds"].as_f64().unwrap_or(5.0);
            let cpu = || unsafe {
                let mut t: libc::timespec = std::mem::zeroed();
                libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t);
                t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
            };
            let (begun, wall) = (cpu(), std::time::Instant::now());
            let (mut n, mut blocked) = (0u64, 0u64);
            while !calls.is_empty() && cpu() - begun < seconds {
                for c in &calls {
                    blocked += u64::from(swarm_judge::judge(c.as_bytes(), &settings, &swarm_judge::disk::Disk).blocked());
                    n += 1;
                }
            }
            json!({"judged": n, "blocked": blocked, "cpu": cpu() - begun, "wall": wall.elapsed().as_secs_f64()})
        }
        _ => json!({"error": "unknown mode"}),
    }
}

fn main() {
    // the parser is recursive: a large stack, as the hook program has
    let work = std::thread::Builder::new().stack_size(256 << 20).spawn(serve);
    std::process::exit(if work.is_ok_and(|t| t.join().is_ok()) { 0 } else { 2 });
}

fn serve() {
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let res = std::panic::catch_unwind(|| {
            serde_json::from_str::<Value>(&line).map(|r| answer(&r)).unwrap_or_else(|_| json!({"error": "bad request"}))
        });
        let res = res.unwrap_or_else(|_| json!({"error": "panic"}));
        if writeln!(out, "{res}").is_err() || out.flush().is_err() {
            break;
        }
    }
}
