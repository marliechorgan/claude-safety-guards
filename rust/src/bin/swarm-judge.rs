//! The hook program: swarm-judge GUARD... < call. It ends with 0 (allow) or 2 (refuse), whatever happens.
//!
//! The judging runs in a child process, so that a fault no handler in the same process could catch (a stack that
//! overflows, memory that runs out) is still a refusal.

use std::ffi::CString;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use swarm_judge::{disk, ordinary, record, Which, MAX_PAYLOAD};

const ALL: [Which; 7] =
    [Which::Command, Which::Config, Which::Egress, Which::Git, Which::ListenBind, Which::IcloudWalk, Which::Credential];
/// Which guard judges now, one more than its place in ALL; 0 for none.
static JUDGING: AtomicUsize = AtomicUsize::new(0);
const CPU_SECONDS: libc::rlim_t = 20;
const BACKSTOP_SECONDS: i32 = 570;
const STACK: usize = 256 << 20;

fn refuse(message: &str) -> ! {
    let _ = std::io::stderr().write_all(message.as_bytes());
    // _exit: nothing that runs at exit can change the answer
    unsafe { libc::_exit(2) }
}

/// The Python program that judges what this one leaves to it.
fn judge_py() -> Option<(CString, CString)> {
    let python = std::env::var("SWARM_PYTHON").ok().filter(|p| p.starts_with('/'))?;
    let judge = std::env::current_exe().ok()?.canonicalize().ok()?.parent()?.join("judge.py");
    (std::path::Path::new(&python).is_file() && judge.is_file()).then_some(())?;
    Some((CString::new(python).ok()?, CString::new(judge.as_os_str().as_encoded_bytes()).ok()?))
}

/// The answer of judge.py on the same call and the same guards. Only its 0 allows: a Python that is gone, that does not start or that
/// ends in any other way refuses.
fn ask_python(raw: &[u8]) -> ! {
    let Some((python, judge)) = judge_py() else { broke("the Python that judges it is gone") };
    let mut args = vec![python.clone(), c"-I".into(), c"-S".into(), judge];
    args.extend(std::env::args().skip(1).filter_map(|a| CString::new(a).ok()));
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut pipe = [0i32; 2];
    let mut status = 0;
    unsafe {
        if libc::pipe(pipe.as_mut_ptr()) != 0 {
            broke("no pipe");
        }
        let pid = libc::fork();
        if pid < 0 {
            broke("no process to hand the call on");
        }
        if pid == 0 {
            libc::dup2(pipe[0], 0);
            libc::close(pipe[0]);
            libc::close(pipe[1]);
            for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGALRM, libc::SIGPIPE] {
                libc::signal(s, libc::SIG_DFL);
            }
            libc::execv(python.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
        PYTHON_JUDGES.store(true, Ordering::Relaxed);
        CHILD.store(pid, Ordering::Relaxed);
        // a Python that ends before it has read everything shows in how it ends
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::close(pipe[0]);
        let mut rest = raw;
        while !rest.is_empty() {
            let n = libc::write(pipe[1], rest.as_ptr().cast(), rest.len());
            if n <= 0 {
                break;
            }
            rest = &rest[n as usize..];
        }
        libc::close(pipe[1]);
        if libc::waitpid(pid, &mut status, 0) != pid {
            broke("the answer of the Python was lost");
        }
    }
    if libc::WIFEXITED(status) && matches!(libc::WEXITSTATUS(status), 0 | 2) {
        unsafe { libc::_exit(libc::WEXITSTATUS(status)) }
    }
    broke("the Python that judges it ended without an answer")
}

fn broke(what: &str) -> ! {
    if IN_CHILD.load(Ordering::Relaxed) && PYTHON.load(Ordering::Relaxed) {
        unsafe { libc::_exit(ASK_PYTHON) }
    }
    refuse(&format!(
        "BLOCKED by judge [guard-broke]: {} stopped before it could judge this call ({what}), so the call is refused rather than waved through unchecked.\nDO THIS INSTEAD: try the call once more. If plain commands are refused too, stop and tell the user: the guards' files need repair.\n",
        match JUDGING.load(Ordering::Relaxed) {
            0 => "the program".to_string(),
            n => format!("the guard '{}'", ALL[n - 1].name()),
        }
    ))
}

/// How the process that judges ends when the Python has to answer too: the call is odd, a limit was reached, or something broke.
const ASK_PYTHON: i32 = 3;
/// Whether a Python has to be asked: the launcher names it in SWARM_PYTHON, and judge.py lies beside this program. Once it is named, a call
/// that needs it is refused when it cannot be asked. Without the name this program answers alone; the comparisons use that.
static PYTHON: AtomicBool = AtomicBool::new(false);
static IN_CHILD: AtomicBool = AtomicBool::new(false);
/// CHILD is judge.py now, which has a process of its own to stop.
static PYTHON_JUDGES: AtomicBool = AtomicBool::new(false);

/// The process that judges, for on_stop.
static CHILD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn on_stop(_: libc::c_int) {
    let child = CHILD.load(Ordering::Relaxed);
    unsafe {
        if child > 0 {
            libc::kill(child, if PYTHON_JUDGES.load(Ordering::Relaxed) { libc::SIGTERM } else { libc::SIGKILL });
        }
        libc::_exit(2)
    }
}

fn ready(fd: i32, milliseconds: i32) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, milliseconds) > 0 }
}

/// The hook's input. A device (a terminal, /dev/null) is no input.
fn read_call() -> Vec<u8> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(0, &mut st) } != 0 || !matches!(st.st_mode & libc::S_IFMT, libc::S_IFIFO | libc::S_IFSOCK | libc::S_IFREG) {
        return Vec::new();
    }
    let start = std::time::Instant::now();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let left = BACKSTOP_SECONDS as i64 * 1000 - start.elapsed().as_millis() as i64;
        if left <= 0 {
            refuse("BLOCKED by judge [CALL_TOO_LONG]: this tool call was not read to its end, so it is refused.\n");
        }
        if !ready(0, left as i32) {
            continue;
        }
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        if n == 0 {
            return out;
        }
        if n < 0 {
            broke("its input could not be read");
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() > MAX_PAYLOAD {
            return out; // judge() refuses it for its length
        }
    }
}

fn child(raw: Vec<u8>, guards: Vec<Which>) -> ! {
    IN_CHILD.store(true, Ordering::Relaxed);
    let python = PYTHON.load(Ordering::Relaxed);
    unsafe {
        let limit = libc::rlimit { rlim_cur: CPU_SECONDS, rlim_max: CPU_SECONDS + 1 };
        libc::setrlimit(libc::RLIMIT_CPU, &limit);
    }
    // the tests' seam: it can only make a lowered budget run out
    if let Some(d) = std::env::var("CLAUDE_SAFETY_TEST_DELAY_SECONDS").ok().and_then(|v| v.parse::<f64>().ok()) {
        if d > 0.0 {
            std::thread::sleep(std::time::Duration::from_secs_f64(d.min(60.0)));
        }
    }
    let work = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || {
            // as judge.py: a relative path in a command is never read from the folder this program was started in
            let _ = std::env::set_current_dir("/");
            let odd = python && !(ordinary::call(&raw) && ordinary::surroundings());
            let mut settings = disk::settings();
            let begun = std::time::Instant::now();
            if !odd {
                record::started(&raw, &guards); // judge.py writes its own
            }
            let asked = guards.clone();
            let mut looks = Vec::with_capacity(guards.len());
            for guard in guards {
                JUDGING.store(ALL.iter().position(|g| *g == guard).map_or(0, |n| n + 1), Ordering::Relaxed);
                settings.guard = guard;
                looks.push((guard, swarm_judge::look(&raw, &settings, &disk::Disk)));
            }
            JUDGING.store(0, Ordering::Relaxed);
            // A refusal by a rule stands. Only what this program would allow, or could not finish, is asked of the Python as well, so an odd
            // call is refused when either of the two refuses it.
            let refused = |name: &dyn Fn(&str) -> bool| {
                looks.iter().any(|(_, l)| matches!(&l.verdict, swarm_judge::Verdict::Block { rule, .. } if name(rule)))
            };
            let (too_much, by_rule) = (refused(&|r| r == "TOO_COMPLEX"), refused(&|r| r != "TOO_COMPLEX" && r != "UNREADABLE"));
            if python && !by_rule && (odd || too_much || ordinary::limit_reached()) {
                return ASK_PYTHON;
            }
            if odd {
                record::started(&raw, &asked);
            }
            let text = swarm_judge::refusal(&looks);
            if let Some(t) = &text {
                let _ = std::io::stderr().write_all(t.as_bytes());
            }
            record::finished(&raw, &looks, begun.elapsed().as_millis() as u64);
            if text.is_some() { 2 } else { 0 }
        });
    let code = match work.map(|t| t.join()) {
        Ok(Ok(code)) => code,
        _ => broke("no thread to judge on"),
    };
    unsafe { libc::_exit(code) }
}

fn main() {
    // any panic, on any thread, refuses
    std::panic::set_hook(Box::new(|info| broke(&format!("it failed: {info}").chars().take(200).collect::<String>())));
    let stop = on_stop as extern "C" fn(libc::c_int) as usize;
    for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGALRM, libc::SIGPIPE] {
        unsafe { libc::signal(s, stop) };
    }
    // a name that is not a guard refuses, and so does no name at all
    let mut guards: Vec<Which> = Vec::new();
    for arg in std::env::args().skip(1) {
        let name = arg.rsplit('/').next().unwrap_or("").to_string();
        let g = Which::parse(&name).unwrap_or_else(|| broke("it was asked for a guard this program does not hold"));
        if !guards.contains(&g) {
            guards.push(g);
        }
    }
    if guards.is_empty() {
        broke("no guard was named");
    }
    let raw = read_call();
    PYTHON.store(std::env::var_os("SWARM_PYTHON").is_some_and(|p| !p.is_empty()), Ordering::Relaxed);
    let mut pipe = [0i32; 2];
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        broke("no pipe");
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        broke("no process to judge in");
    }
    if pid == 0 {
        unsafe { libc::close(pipe[0]) };
        child(raw.clone(), guards); // the write end closes when the child ends
    }
    CHILD.store(pid, Ordering::Relaxed);
    unsafe { libc::close(pipe[1]) };
    let start = std::time::Instant::now();
    // CONTRACT.md: a CLAUDE_SAFETY_BUDGET_SECONDS in the environment keeps a clock, which can only make this stricter
    let budget = disk::lowered("CLAUDE_SAFETY_BUDGET_SECONDS", 5.0);
    let most = budget.map_or(BACKSTOP_SECONDS as i64 * 1000, |s| (s * 1000.0) as i64);
    loop {
        let left = most - start.elapsed().as_millis() as i64;
        if left <= 0 {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            if let Some(s) = budget {
                refuse(&format!("BLOCKED by judge [TOO_COMPLEX]: judging it took longer than {s} seconds, so it is refused.\n"));
            }
            broke("it did not finish judging and was not working");
        }
        if ready(pipe[0], left as i32) {
            break;
        }
    }
    let mut status = 0;
    if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        broke("its answer was lost");
    }
    if libc::WIFEXITED(status) && matches!(libc::WEXITSTATUS(status), 0 | 2) {
        unsafe { libc::_exit(libc::WEXITSTATUS(status)) }
    }
    // it left the call to the Python, or was ended by the system: a limit, a stack or memory that ran out
    if PYTHON.load(Ordering::Relaxed) && (libc::WIFSIGNALED(status) || libc::WEXITSTATUS(status) == ASK_PYTHON) {
        CHILD.store(0, Ordering::Relaxed);
        ask_python(&raw);
    }
    if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGXCPU {
        refuse("BLOCKED by judge [TOO_COMPLEX]: judging it took more processor time than the check allows, so it is refused.\n");
    }
    broke("the check ended without an answer")
}
