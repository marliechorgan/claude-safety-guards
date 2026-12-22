#!/usr/bin/env python3
"""judge.py: judge one tool call with several guards from one program, and record what each decided.

    python3 -I -S guards/judge.py command-guard.sh config-guard.sh ... < payload

guard-run.sh runs one guard and starts one bash and three or more Pythons to do it. This reads the call once, runs the
plain-spelling library once, and runs each guard's own Python, unchanged and taken from its .sh file when the call is
judged, in a forked child. The guards' rules stay in one place, and one guard cannot disturb another.

Same answers and same log rows as guard-run.sh for each guard, and the call gets the strictest of them: exit 2 if any
guard blocks, else an ask, else exit 0. Where this program or a guard cannot do its job the call is refused, with the
reason, the guard's name and the way back: a guard or library that is missing, cut off, broken or of a shape this does not
know, a second look that broke, a payload that never came, a stop signal, an error here. Once running it exits with no
other code, so a refusal does not depend on the hook's "onFailure" setting.

Time on the clock is never a reason to refuse: on a busy machine a guard waits for its turn for as long as that takes.
What is limited is work, 20 s of processor time for each guard and for the library. One backstop, 570 s, is there for a
guard that hangs without working; it is just inside the 600 s Claude Code gives a hook with no timeout of its own.

Children are reached through pipes, so no temp folder is needed and a full disk changes no answer, with one exception:
a command that is judged in pieces (one with a $( ) or the like) needs an unnamed file and is refused then. The Python in the
guards is compiled for each call and never kept: a stored copy would be one more file an agent could change.
CONTRACT.md, "One program for several guards", has the rules.
"""
import atexit
import os
import sys


def _fell_off_the_end():
    # A copy of this file cut off between two lines would define a few functions and exit 0, which allows. The whole
    # file always leaves through os._exit on its last lines.
    try:
        os.write(2, b"BLOCKED by judge [judge-incomplete]: the safety plugin's file 'judge.py' is cut off, so this tool call "
                    b"is refused rather than waved through unchecked.\n"
                    b"DO THIS INSTEAD: ask the user to reinstall the safety plugin.\n")
    finally:
        os._exit(2)


atexit.register(_fell_off_the_end)


def stream(fd):
    return open(fd, "r" if fd == 0 else "w", encoding="utf-8", errors="backslashreplace" if fd else "replace", closefd=False)


# A hook can be started with its input or output closed. Python then sets sys.stdout to None, every child would inherit that,
# and a guard that cannot print its refusal breaks. The number is also free for the next file anything opens: importing
# tempfile makes Apple's Python 3.9 open /dev/urandom, which once landed on 0 and was read as the call, without end. So this
# comes before the other imports, and a descriptor that was closed at the start is never read or written here.
CLOSED = set()
for _fd, _name in enumerate(("stdin", "stdout", "stderr")):
    try:
        os.fstat(_fd)
        if getattr(sys, _name) is None:
            CLOSED.add(_fd)                     # closed when Python started, and since taken by some other file
    except OSError:
        CLOSED.add(_fd)
    if _fd in CLOSED:
        _null = os.open(os.devnull, os.O_RDWR)
        if _null != _fd:
            os.dup2(_null, _fd)
            os.close(_null)
        setattr(sys, _name, stream(_fd))

import ast
import bisect
import contextlib
import fcntl
import fnmatch
import functools
import glob
import hashlib
import importlib.util
import io
import json
import re
import resource
import select
import shlex
import signal
import stat
import tempfile
import time

START = time.monotonic_ns()
# Three guards import the settings reader. Python would keep a compiled copy beside it, and next time run that copy
# instead: a file an agent could plant. So the children neither write one nor look where one could be.
sys.dont_write_bytecode, sys.pycache_prefix = True, "/dev/null/none"
# Not used here. One import before the forks, while Python's own compiled copies still count, is cheaper than one in every child.
GUARDS_USE = ast, bisect, fnmatch, functools, glob, importlib.util, shlex
HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.normpath(os.path.join(HERE, "..", "lib"))
# What each guard's shell part works out before its Python starts: variable -> (setting, wants the call's folder).
# tests/test_judge.py fails when a guard's shell part changes, so this table is looked at again.
SETTINGS = {
    "command-guard": {}, "git-guard": {}, "icloud-walk-guard": {}, "listen-bind-guard": {},
    "config-guard": {"CG_CONTROL": ("control_files", True), "CG_SECRETS": ("secret_patterns", True)},
    "credential-guard": {"CG_PATHS": ("credential_paths", True)},
    "egress-guard": {"EGRESS_ALLOWED": ("egress_allowed_hosts", False)},
}
WORKED = {"credential-guard": "CG_PATHS_SET"}       # set to 1 when the setting could be read, 0 when not
LAUNCH = re.compile(r"""^((?:[A-Z_]+="\$[A-Z_]+" )*)python3 -I -S ("\$JUDGE"|"\$@") "\$0" 3< <\(printf '%s' "\$HOOK_INPUT"\) <<'PY'\n""", re.M)
# How each guard's Python is started and how its exit code is read: the lines from JUDGE=- to the start line, and all lines after the
# Python. The first 16 digits of their SHA-256, as in this release. A guard with any other start or ending is not one this program
# knows how to run, so it is refused. tests/test_judge.py names the new number after a change; look at the change first.
LAUNCHERS = {
    "command-guard": "fc69504ba2ee4358",
    "config-guard": "408c32813651fc92",
    "credential-guard": "4531c92debf7536e",
    "egress-guard": "d58e98e77278677a",
    "git-guard": "da2d31b11158572b",
    "icloud-walk-guard": "60f0e3bb226e6960",
    "listen-bind-guard": "8f9fec166dcc4dc0",
}
# With one of these in the payload the launcher hands the guard's Python to lib/extras.py, which judges the command in pieces too.
MARKS = re.compile(rb"""<<|[$<>]\(|`|\$\{|\#|\\u|['"\\][<>;&|()]|['"\\][0-9]+[<>]""")
PIECES_ALLOW = 10                                   # how extras.py ends when it allows. A 0 is not its answer
STOPS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
INSTEAD = "DO THIS INSTEAD: "
BACK = (INSTEAD + "try the call once more. If plain commands are refused too, stop and tell the user: the guards' files need "
        "repair, and every call they judge is refused until then. In their own terminal, `claude plugin uninstall "
        "safety@swarm-protect` and then `claude plugin install safety@swarm-protect` puts the files back, `claude plugin disable "
        "safety@swarm-protect` works without them meanwhile, and for a managed copy managed/install.sh does both "
        "(--uninstall removes it).\n")
CHANGED = (INSTEAD + "stop and tell the user: reinstalling the plugin puts the release's own file back. For a managed copy, "
           "managed/install.sh does, and managed/install.sh --separate-guards runs the guards without this program.\n")
SPLIT = (INSTEAD + "split it into smaller commands (put long data in a file first and refer to the file), or ask the "
         "person to run it themselves.\n")

# --- the shortcut: a command made only of plain words never starts the library -------------------------------------------
# The same rule as _may_hide in guard-run.sh, read from the parsed command. It may only err toward "maybe".
# tests/test_precheck_sound.py runs both over the same commands.
PLAIN = re.compile(r"[A-Za-z0-9 ^%+,./:=@_~$&-]*")
SHAPES = re.compile(
    r"\$([^A-Za-z_]|$)|\$IFS|(^|[ &])[A-Za-z_][A-Za-z0-9_]*[+]?=|(^|[^&<>|])&([^&>]|$)|&&\s*$"
    r"|(^|[^A-Za-z0-9_.-])(sudo|doas|env|command|builtin|exec|nohup|nice|ionice|timeout|gtimeout|time|stdbuf|setsid|busybox|sh"
    r"|bash|zsh|dash|ksh|eval|coproc|trap|awk|gawk|mawk|nawk|sed|xargs|[Pp][Ee][Rr][Ll][0-9.]*)($|[^A-Za-z0-9_.-])")


def may_hide(command, payload_size):
    return payload_size > 4096 or not PLAIN.fullmatch(command) or bool(SHAPES.search(command))


# --- children ----------------------------------------------------------------------------------------------------------
class Stopped(BaseException):
    """Claude Code (or anyone) sent a stop signal."""


def on_stop(signum, _frame):
    raise Stopped(signum)


OURS = set()                    # this process's ends of the children's pipes: a new child must not keep them open


class Child:
    """A forked child running fn(), with `payload` on descriptor 3 and its output collected here."""

    def __init__(self, payload, env, fn):
        self.rc = self.ended = None             # exit code (128 + n for signal n) and when it was known
        self.text = [b"", b""]                  # stdout, stderr
        self.todo = memoryview(payload)
        pipes = [os.pipe() for _ in range(4)]   # payload in; stdout, stderr and "still alive" out
        signal.pthread_sigmask(signal.SIG_BLOCK, STOPS)
        try:
            self.pid = os.fork()
            if not self.pid:
                self._child(pipes, env, fn)
        finally:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, STOPS)
        (r, self.feed), (self.out, a), (self.err, b), (self.alive, c) = pipes
        for fd in (r, a, b, c):
            os.close(fd)
        OURS.update((self.feed, self.out, self.err, self.alive))
        for fd in (self.feed, self.out, self.err):
            os.set_blocking(fd, False)
        self._write()

    def _child(self, pipes, env, fn):
        code = 1
        try:
            for s in STOPS:
                signal.signal(s, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, STOPS)
            with contextlib.suppress(OSError):
                os.setpgid(0, 0)                # so that stopping it also stops what it started
            for fd in OURS:
                os.close(fd)
            (r, w), (o, a), (e, b), (l, c) = pipes
            keep = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in (os.open(os.devnull, os.O_RDWR), a, b, r, c)]
            for fd in (r, w, o, a, e, b, l, c):
                os.close(fd)
            for n, fd in enumerate(keep[:4]):   # keep[4] stays open until the child, and all it forked, have ended
                os.dup2(fd, n)
                os.close(fd)
            sys.stdin, sys.stdout, sys.stderr = stream(0), stream(1), stream(2)     # its own, whatever this process had
            sys.__stdout__, sys.__stderr__ = sys.stdout, sys.stderr
            os.environ.update(env)
            code = fn()
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            if code == 1 and not isinstance(e.code, int):
                sys.stderr.write("%s\n" % (e.code,))
        except BaseException:
            import traceback
            traceback.print_exc()
        finally:
            with contextlib.suppress(Exception):
                sys.stdout.flush()
            with contextlib.suppress(Exception):
                sys.stderr.flush()
            os._exit(code & 0xFF)

    def fds(self):
        """What to wait for: {descriptor: event}."""
        want = {self.out: select.POLLIN, self.err: select.POLLIN, self.alive: select.POLLIN, self.feed: select.POLLOUT}
        want.pop(None, None)
        return want if self.rc is None else {}

    def _close(self, name):
        fd = getattr(self, name)
        if fd is not None:
            os.close(fd)
            OURS.discard(fd)
            setattr(self, name, None)

    def _write(self):
        try:
            while self.todo:
                self.todo = self.todo[os.write(self.feed, self.todo[:65536]):]
        except BlockingIOError:
            return
        except OSError:                         # it stopped reading, or has gone
            pass
        self._close("feed")

    def _read(self, name, n):
        while getattr(self, name) is not None:
            try:
                data = os.read(getattr(self, name), 65536)
            except BlockingIOError:
                return
            if not data:
                self._close(name)
            self.text[n] += data

    def ready(self, fd):
        if fd == self.feed:
            self._write()
        elif fd == self.out:
            self._read("out", 0)
        elif fd == self.err:
            self._read("err", 1)
        elif fd == self.alive:
            self._read("out", 0)
            self._read("err", 1)
            status = os.waitpid(self.pid, 0)[1]
            self.rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)
            self.ended = time.monotonic_ns()
            for name in ("alive", "out", "err", "feed"):
                self._close(name)

    def stop(self):
        """Kill it, without waiting for it to be gone."""
        if self.rc is None:
            for kill in (os.killpg, os.kill):
                with contextlib.suppress(OSError):
                    kill(self.pid, signal.SIGKILL)


# --- the guards and the library, as they are on disk ---------------------------------------------------------------------
def load(name):
    """A file of lib/ run as a module. Not imported: an import would also read a compiled copy left beside it."""
    path = os.path.join(LIB, name)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    space = {"__name__": name[:-3], "__file__": path, "__builtins__": __builtins__}
    exec(compile(text, path, "exec"), space)
    return space


def source(name):
    """The Python inside guards/<name>.sh; None when the file is not there, not whole or of another shape; False when it is whole
    but the lines that start its Python, or read its answer, are not this release's."""
    path = os.path.join(HERE, name + ".sh")
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, ValueError):
        return None
    if name not in SETTINGS or not os.access(path, os.X_OK):
        return None
    other = False if "\nPY\n" in text and text.endswith('\nexit "$RC"\n') else None
    found = list(LAUNCH.finditer(text))
    if not found:
        return other
    begin = found[-1].end()
    end, start = text.find("\nPY\n", begin) + 1, text.find("\nJUDGE=-\n") + 1
    given = re.findall(r"([A-Z_]+)=", found[-1].group(1))
    if sorted(given) != sorted(list(SETTINGS[name]) + ([WORKED[name]] if name in WORKED else [])):
        return other
    if not end or not start or hashlib.sha256((text[start:begin] + text[end:]).encode()).hexdigest()[:16] != LAUNCHERS[name]:
        return other
    return "\n" * text.count("\n", 0, begin) + text[begin:end]     # tracebacks keep the .sh file's line numbers


def lowered(name, most):
    """A limit. The tests lower it through the environment; nothing can raise it."""
    try:
        v = float(os.environ.get(name) or most)
    except ValueError:
        return most
    return min(v, most) if v > 0 else most


# Ten times the slowest honest command measured (1.8 s: 230 KB of quoted code), rounded up. The guards alone allow 5 s.
CPU_SECONDS = 20
BACKSTOP_SECONDS = 570
MOST_BYTES = 10 << 20            # of one tool call; the biggest in the case files is about 24 KB


SET_TIMER = signal.setitimer


def count_work_not_waiting(clock):
    """Hold a guard, or the library, to processor time instead of time on the clock, which on a busy machine passes while
    it waits for its turn. Every process a guard forks to judge in inherits the limit, and one that reaches it is ended by
    the system even inside one long C call; the guard reports that as a refusal, as it does its own timer. The guard's
    timer is moved to `clock`, when this program refuses anyway. A budget lowered in the environment (the tests do) keeps
    the guard's own clock as well, so the environment can still only make it stricter."""
    try:
        most = max(1, int(lowered("CLAUDE_SAFETY_CPU_SECONDS", CPU_SECONDS)))
        resource.setrlimit(resource.RLIMIT_CPU, (most, most + 1))
    except (ValueError, OSError):               # a lower limit is already set for this process: keep the guard's clock too
        return
    if os.environ.get("CLAUDE_SAFETY_BUDGET_SECONDS"):
        return
    signal.setitimer = lambda which, seconds, interval=0.0: SET_TIMER(
        which, max(seconds, clock) if which == signal.ITIMER_REAL and seconds > 0 else seconds, interval)


def run_guard(code, name, clock, extras):
    count_work_not_waiting(clock)
    sys.setrecursionlimit(sys.getrecursionlimit() + 20)     # the calls above it here: a guard gets the depth it has alone
    sys.argv = ["-"]
    if isinstance(code, str):                   # it did not compile: let that happen here, as the guard's own failure
        code = compile(code, name + ".sh", "exec", dont_inherit=True)
    if extras:
        return run_in_pieces(extras, code, name)
    exec(code, {"__name__": "__main__", "__builtins__": __builtins__})
    return 0


def run_in_pieces(extras, code, name):
    """What the launcher does with lib/extras.py. Its Judge ends this process itself, with 10 when it allows."""
    path = os.path.join(LIB, "extras.py")
    sys.argv = [path, name + ".sh"]
    space = {"__name__": "extras", "__file__": path, "__builtins__": __builtins__}
    exec(extras, space)

    class Judge(space["Judge"]):
        def wait(self, pid):
            signal.setitimer = SET_TIMER        # its own clock, CLAUDE_SAFETY_CLOCK_SECONDS, is not the guard's: it holds
            space["Judge"].wait(self, pid)

    with os.fdopen(3, "rb") as fh:
        payload = fh.read()
    Judge(code, payload, name + ".sh").start()
    return 0                                    # it came back without an answer, which is a refusal


def library_text(name="unmask.py"):
    """A file of lib/, or None when it is missing or does not end on its last line."""
    try:
        with open(os.path.join(LIB, name), encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, ValueError):
        return None
    return text if text.rstrip("\n").endswith("\n# guard-end") else None


def run_library(text, command, clock):
    """Print the plain spelling as JSON; exit 3 when the library gave up. Its own main() reads the whole call and reports
    any error of its own as "nothing to see", so a field nested too deep for it would switch the second look off. Here it
    is given the command alone, and an error is an error."""
    count_work_not_waiting(clock)
    space = {"__name__": "unmask", "__file__": os.path.join(LIB, "unmask.py"), "__builtins__": __builtins__}
    exec(compile(text, "unmask.py", "exec", dont_inherit=True), space)
    try:
        plain, gave_up = space["plain_result"](command)
        if gave_up:
            return 3
        sys.stdout.write(json.dumps(plain))
    except (RecursionError, MemoryError):
        return 3
    return 0


def setting(cfg, key, cwd):
    """What `safety-config.py get KEY [CWD]` prints, and whether it worked."""
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cfg["main"](["get", key] + ([cwd] if cwd is not None else []))
    except Exception:
        rc = 1
    return out.getvalue().rstrip("\n"), rc == 0


# --- reading a guard's answer --------------------------------------------------------------------------------------------
def parse(raw):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, RecursionError, MemoryError):       # broken, or nested deeper than this Python reads
        return None


def decision(out):
    """deny, ask or none: the structured decision a guard printed, and its reason."""
    d = parse(out) if out else None
    if not isinstance(d, dict):
        return "none", ""
    hso = d.get("hookSpecificOutput")
    hso = hso if isinstance(hso, dict) else {}
    pd = hso.get("permissionDecision")
    if pd == "deny" or d.get("decision") == "block":
        return "deny", str(hso.get("permissionDecisionReason") or d.get("reason") or "refused")
    return ("ask" if pd == "ask" else "none"), ""


def verdict(rc, out):
    if rc == 2:
        return "block"
    if rc != 0 or (out.strip() and not isinstance(parse(out), dict)):
        return "break"                          # an allow is exit 0 with nothing said, or one JSON object
    return {"deny": "block", "ask": "ask"}.get(decision(out)[0], "allow")


class Look:
    """One guard on this call: what is running for it and what it decided."""

    def __init__(self, name):
        self.name = name
        self.verdict = None                     # allow, block, ask, break, absent; None while undecided
        self.rc, self.out, self.err = 0, b"", b""
        self.judged = self.via = self.as_ = self.shared = ""
        self.second_look = "skipped"
        self.marks = [START, None, None, None, None]
        self.kid = self.env = self.code = None
        self.pieces = False                     # whether the child that runs now goes through extras.py

    def decide(self, verdict, rc, out, err, second_look=None):
        self.verdict, self.rc, self.out, self.err = verdict, rc, out, err
        self.second_look = second_look or self.second_look

    def refuse(self, why, advice=SPLIT, cls="TOO_COMPLEX", second_look="refused"):
        """Too much work, the backstop, or a second look that broke. `why` is the same for every guard it stops, so it is
        shown once, with their names."""
        self.shared = why
        self.via = "plain" if self.marks[1] else ""
        self.decide("block", 2, b"", (
            "BLOCKED by %s [%s]: %s, so it is refused rather than let through unchecked.\n%s"
            % (self.name, cls, why, advice)).encode(), second_look if self.via else None)


# --- one call ------------------------------------------------------------------------------------------------------------
class Call:
    def __init__(self, names):
        self.looks = [Look(n) for n in names]
        self.end = lowered("CLAUDE_SAFETY_BACKSTOP_SECONDS", BACKSTOP_SECONDS)
        self.data, self.raw, self.kids, self.rows = None, b"", [], []
        self.library = self.plain = self.extras = None

    def left(self):
        return self.end - (time.monotonic_ns() - START) / 1e9

    def start(self, payload, env, fn):
        k = Child(payload, env, fn)
        self.kids.append(k)
        return k

    def read_call(self):
        """The hook's input, or b"" when there is none; None after refusing one that is too long or does not end. Claude Code
        sends it down a pipe or a socket and ends it. A device (a terminal, /dev/null, /dev/urandom) is no input."""
        kind = os.fstat(0).st_mode
        if 0 in CLOSED or not (stat.S_ISFIFO(kind) or stat.S_ISSOCK(kind) or stat.S_ISREG(kind)):
            return b""
        parts, size, why = [], 0, None
        while not why:
            left = self.left()
            if left <= 0:
                why = "its input did not end within %d seconds" % self.end
            elif select.select([0], [], [], left)[0]:
                part = os.read(0, 1 << 16)
                if not part:
                    return b"".join(parts)
                parts.append(part)
                size += len(part)
                if size > MOST_BYTES:
                    why = "it is over the %d MB read here" % (MOST_BYTES >> 20)
        for x in self.looks:
            x.shared = "input"
            x.decide("block", 2, b"", (
                "BLOCKED by %s [CALL_TOO_LONG]: this tool call was not read to its end, because %s, so it is refused rather than "
                "let through unchecked.\n%swrite the content in smaller parts, or ask the person to do it themselves.\n"
                % (x.name, why, INSTEAD)).encode())
        return None

    def judge(self):
        raw = self.read_call()
        if raw is None:
            return
        self.raw = raw
        if not self.raw.strip():
            for x in self.looks:
                x.shared = "no payload"
                x.decide("absent", 2, b"", (
                    "BLOCKED by judge [no-payload]: the guards received no tool call to judge, so this call is refused rather "
                    "than waved through unchecked.\n" + INSTEAD + "ask the user to restart Claude Code.\n").encode())
            return
        self.data = parse(self.raw)
        if not isinstance(self.data, dict):
            for x in self.looks:                # each guard says the same of a call it cannot read
                x.shared = "unreadable"
                x.decide("block", 2, b"", (
                    "BLOCKED by %s [UNREADABLE]: this tool call could not be read, so it is refused rather than let through "
                    "unchecked.\n%ssend the call again in its usual form, or ask the person to run it themselves.\n"
                    % (x.name, INSTEAD)).encode())
            return
        os.environ.setdefault("CLAUDE_PROJECT_DIR", os.environ.get("PWD") or os.getcwd())
        os.environ["PYTHONNOUSERSITE"] = "1"
        os.environ["SAFETY_CFG_LIB"] = os.path.join(LIB, "safety-config.py")
        with contextlib.suppress(OSError):
            os.chdir("/")
        self.note_start()
        self.start_all()
        while self.advance():
            if self.left() <= 0:
                self.out_of_time()
                break
            self.pump(self.left())
        if self.settings_on_disk() != self.settings:
            for x in self.looks:
                if x.verdict in ("allow", "ask"):
                    x.shared = "changed"
                    x.decide("absent", 2, b"", (
                        "BLOCKED by judge [settings-changed]: the safety plugin's files or its settings file changed or went "
                        "away while this call was judged, so a guard may have used other settings and the call is refused "
                        "rather than waved through.\n" + BACK).encode())

    def settings_on_disk(self):
        """The settings reader and the settings file. Three guards read them again in their own process, and fall back to
        built-in settings without a word when they are gone, as when an update removes this folder during a call."""
        found = []
        for path in (os.path.join(LIB, "safety-config.py"), self.cfg["config_file"]()):
            try:
                with open(path or "", "rb") as fh:
                    found.append((path, fh.read()))
            except OSError:
                found.append((path, None))
        return found

    def pump(self, seconds):
        """Wait at most that long for something from the children, and take in what has come."""
        waiting = {fd: (k, ev) for k in self.kids for fd, ev in k.fds().items()}
        poll = select.poll()
        for fd, (_, ev) in waiting.items():
            poll.register(fd, ev)
        for fd, _ in poll.poll(max(0, seconds * 1000)):
            if fd in waiting[fd][0].fds():              # an earlier one in this list may have closed it
                waiting[fd][0].ready(fd)

    def start_all(self):
        data = self.data
        ti = data.get("tool_input")
        command = ti.get("command") if isinstance(ti, dict) else None
        if data.get("tool_name") in ("Bash", "Monitor") and isinstance(command, str) and command \
                and "tool_response" not in data and data.get("hook_event_name") != "PostToolUse" \
                and may_hide(command, len(self.raw)):
            for x in self.looks:
                x.second_look = "not-needed"
            text = library_text()
            self.library = False
            if text:
                # A call over 8 MiB is refused as too much to read, as the library itself does when it reads the call.
                self.library = self.start(b"", {}, lambda: run_library(text, command, self.left() + 1)
                                          if len(self.raw) <= 8 << 20 else 3)
        self.payload = self.raw.rstrip(b"\n")          # as bash's $(cat) hands it to a guard
        cwd = data.get("cwd")
        cwd = cwd.rstrip("\n") if isinstance(cwd, str) else ""
        self.cfg = load("safety-config.py")
        try:
            tempfile.gettempdir()                       # writes a file to find out, and is remembered for the guards
        except OSError:
            tempfile.tempdir = "/tmp"                   # no room to write one: two guards would break on asking
        self.cfg["main"], self.cfg["config_file"]       # a cut-off copy without them is an error here, so a refusal
        self.settings = self.settings_on_disk()
        for x in self.looks:
            text = source(x.name)
            if text is False:
                x.shared = "changed guard"
                x.decide("absent", 2, b"", (
                    "BLOCKED by judge [guard-changed]: the file of the guard '%s' is whole, but the lines around its rules were "
                    "changed and are not this release's, so this program does not know how to run it and refuses the call.\n%s"
                    % (x.name, CHANGED)).encode())
                continue
            if text is None:
                x.shared = "absent"
                x.decide("absent", 2, b"", (
                    "BLOCKED by judge [guard-absent]: the guard '%s' is missing, not executable, empty, truncated or not one "
                    "this program knows, so this tool call is refused rather than waved through unchecked.\n%s"
                    % (x.name, BACK)).encode())
                continue
            if self.pieces_code(self.payload) is False:
                self.no_extras(x)
                continue
            x.env = {}
            for var, (key, wants_cwd) in SETTINGS[x.name].items():
                x.env[var], worked = setting(self.cfg, key, (cwd or "/") if wants_cwd else None)
                if x.name in WORKED:
                    x.env[WORKED[x.name]] = "1" if worked else "0"
            if x.env.get("CG_PATHS_SET") == "1" and not x.env["CG_PATHS"]:
                x.marks[1] = time.monotonic_ns()        # credential-guard switched off in the settings: it allows
                if self.library is None:
                    x.decide("allow", 0, b"", b"")
                continue
            try:
                x.code = compile(text, x.name + ".sh", "exec", dont_inherit=True)
            except Exception:
                x.code = text
            self.run(x, self.payload, x.env)
            self.pump(0)                                # note the time of one that has already finished

    def pieces_code(self, payload):
        """lib/extras.py compiled, None when this payload does not need it, False when it is needed and is not whole."""
        if not MARKS.search(payload):
            return None
        if self.extras is None:
            self.extras = False
            text = library_text("extras.py")
            if text:
                with contextlib.suppress(Exception):
                    self.extras = compile(text, "extras.py", "exec", dont_inherit=True)
        return self.extras

    def no_extras(self, x):
        x.shared = "extras"
        x.decide("absent", 2, b"", (
            "BLOCKED by judge [library-incomplete]: the safety plugin's library 'extras.py' is missing, empty or cut off, so this "
            "command cannot be judged and is refused rather than waved through.\n" + BACK).encode())

    def run(self, x, payload, env):
        """Start this guard on a payload, through extras.py when its launcher would."""
        extras = self.pieces_code(payload)
        x.pieces = bool(extras)
        clock = str(max(1, int(self.left() - 7)))       # as guard-run.sh: what is left once the whole command had its 5 seconds
        x.kid = self.start(payload, dict(env, CLAUDE_SAFETY_CLOCK_SECONDS=clock),
                           lambda: run_guard(x.code, x.name, self.left() + 1, extras))

    def finished(self, x):
        """The guard's child, its exit code read as the launcher reads it: only a 10 from extras.py is an allow."""
        k, x.kid = x.kid, None
        if x.pieces and k.rc == PIECES_ALLOW:
            k.rc = 0
        elif x.pieces and k.rc == 0:
            x.shared = "no answer"
            k.rc, k.text = 2, [b"", (
                "BLOCKED by %s [library-incomplete]: the safety plugin's library 'extras.py' ended without an answer, so this "
                "command was not judged and is refused.\n%s" % (x.name, BACK)).encode()]
        return k

    def advance(self):
        """Take in what has finished and start what can start. False when every guard has decided."""
        for x in self.looks:
            if x.kid and x.kid.rc is not None:
                if x.marks[1] is None:
                    self.first_done(x)
                else:
                    self.second_done(x)
            if x.verdict is None and x.kid is None:
                self.second_look(x)
        return any(x.verdict is None for x in self.looks)

    def first_done(self, x):
        k = self.finished(x)
        x.marks[1] = k.ended
        x.rc, x.out, x.err = k.rc, k.text[0], k.text[1]
        v = verdict(k.rc, k.text[0])
        if v != "allow" or self.library is None:
            x.verdict = v

    def second_look(self, x):
        """The first run allowed a command that may be disguised: judge its plain spelling too, once the library has it.
        It can add a block and never removes one."""
        lib = self.library
        if lib is False:
            x.marks[2] = time.monotonic_ns()
            x.via, x.as_, x.shared = "plain", "judge.py", "library"
            x.decide("block", 2, b"", (
                "BLOCKED by judge [library-incomplete]: the safety plugin's library 'unmask.py' is missing, empty or cut off, so "
                "this command cannot be checked for disguises and is refused rather than waved through.\n" + BACK).encode(),
                "refused")
            return
        if lib.rc is None:
            return
        x.marks[2] = time.monotonic_ns()
        if lib.rc in (3, 128 + signal.SIGXCPU):         # it gave up, or the system ended it at the processor limit
            x.refuse("working out what it would run took more work than the check allows")
        elif lib.rc > 128:
            x.refuse("working out what it would run was stopped before it finished")
        elif lib.rc != 0:                       # it broke: nobody looked for a disguise, which is never an allow
            self.note_break(x, lib.rc, lib.text[1], "the plain-spelling library broke: exit %d; " % lib.rc)
            x.refuse("working out what it would run ended in an error (exit %d)" % lib.rc, BACK, "second-look-broke", "broke")
        else:
            if self.plain is None and not self.read_plain(lib.text[0]):
                x.refuse("the plain spelling of what it would run could not be read")
                return
            if not self.plain:
                x.decide("allow", 0, x.out, x.err, "nothing")
                return
            if x.code is None:                  # switched off: it allows this spelling too
                x.decide("allow", 0, b"", b"", "judged")
                return
            if self.left() < 1:
                x.refuse("judging what it would run needs more time than is left")
                return
            if self.pieces_code(self.plain_call) is False:
                x.via = "plain"
                self.no_extras(x)
                return
            self.run(x, self.plain_call, dict(x.env, **self.second_env()))

    def read_plain(self, out):
        """Take the library's answer: the same call with only the command replaced, or nothing to see ("" or the same
        command). False when there is no telling."""
        try:
            plain = json.loads(out.decode("utf-8"))
            if not isinstance(plain, str):
                return False
            if not plain.strip() or plain == self.data["tool_input"]["command"]:
                self.plain = ""
                return True
            self.plain_call = json.dumps(dict(self.data, tool_input=dict(self.data["tool_input"], command=plain))).encode()
            self.plain = plain
            return True
        except (ValueError, RecursionError, MemoryError):
            return False

    def second_env(self):
        # No rows of its own: a guard's override row is written once, by the first run. Nothing can be made under /dev/null.
        env = dict(NO_ROWS)
        cfg = self.cfg["config_file"]()         # may have been found through CLAUDE_PLUGIN_DATA
        if cfg:
            env["CLAUDE_SAFETY_CONFIG"] = cfg
        return env

    def second_done(self, x):
        k = self.finished(x)
        x.marks[3] = k.ended
        v = verdict(k.rc, k.text[0])
        if v in ("block", "ask"):
            x.via, x.judged = "plain", self.plain
            x.decide(v, k.rc, k.text[0], k.text[1], "judged")
        elif v == "break":
            self.note_break(x, k.rc, k.text[1], "the plain-spelling run broke: ")
            x.refuse("this guard ended in an error on what the command would run (exit %d)" % k.rc, BACK, "second-look-broke", "broke")
        else:
            x.decide("allow", 0, x.out, x.err, "judged")

    def note_start(self):
        """One line before anything is judged. A process killed outright writes nothing afterwards, so a start with no row
        in calls-*.jsonl is a call that was killed. Never waits: a log that would block is skipped."""
        d = self.data
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        row = {"ts": ts, "tool_use_id": str(d.get("tool_use_id") or ""), "session_id": str(d.get("session_id") or ""),
               "event": str(d.get("hook_event_name") or ""), "tool": str(d.get("tool_name") or ""),
               "guards": [x.name + ".sh" for x in self.looks]}
        with contextlib.suppress(OSError):
            os.makedirs(log_folder(), exist_ok=True)
            fd = os.open(os.path.join(log_folder(), "started-%s.jsonl" % ts[:10]),
                         os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK, 0o666)
            try:
                os.write(fd, (json.dumps(row) + "\n").encode())
            finally:
                os.close(fd)

    def out_of_time(self):
        """The backstop. Only something that hangs without working gets here."""
        for x in self.looks:
            if x.verdict is None:
                if x.marks[1] is None:
                    x.refuse("it did not finish judging within %d seconds and was not working" % self.end, BACK)
                elif x.kid is None:
                    x.refuse("working out what it would run did not finish within %d seconds" % self.end, BACK)
                else:
                    x.refuse("it did not finish judging the plain spelling within %d seconds" % self.end, BACK)

    # --- what the call gets, and the log rows ----------------------------------------------------------------------------
    def answer(self):
        """(exit code, stdout, stderr)"""
        blocks = [x for x in self.looks if x.verdict in ("block", "absent", "break")]
        if blocks:
            shown, text = set(), b""
            for x in blocks:
                if x.shared:
                    if x.shared in shown:
                        continue
                    shown.add(x.shared)
                    others = [y.name for y in blocks if y.shared == x.shared and y is not x]
                    if others:
                        text += ("The refusal below is also for: %s.\n" % ", ".join(others)).encode()
                text += self.opening(x) + self.reason(x)
            return 2, b"", text
        said = [x for x in self.looks if x.verdict == "ask"] or [x for x in self.looks if x.out]
        return 0, said[0].out if said else b"", b"".join(self.opening(x) + x.err for x in self.looks)

    def reason(self, x):
        if x.verdict == "break":
            said = [s for s in x.err.decode("utf-8", "replace").splitlines() if s.strip()]
            return ("BLOCKED by judge [guard-broke]: the guard '%s' stopped before it could judge this call (exit %d%s), so the "
                    "call is refused rather than waved through unchecked. The other guards did judge it.\n%s"
                    % (x.name, x.rc, ": " + said[-1].strip()[:200] if said else "", BACK)).encode("utf-8", "replace")
        return x.err if x.rc == 2 else (decision(x.out)[1] + "\n").encode("utf-8", "replace")     # a JSON deny

    def opening(self, x):
        if not x.judged:
            return b""
        try:
            return load("record.py")["judged_line"](x.judged).encode("utf-8", "replace")
        except Exception:                       # the block stands without its first line
            return b""

    def row(self, x, **more):
        return dict({"guard": os.path.join(HERE, x.name + ".sh"), "runner": os.path.join(HERE, "judge.py"),
                     "data": self.data if isinstance(self.data, dict) else {}, "second_look": x.second_look,
                     "marks": x.marks[:4] + [time.monotonic_ns()], "logdir": log_folder()}, **more)

    def note_break(self, x, rc, err, prefix):
        self.rows.append(self.row(x, verdict="break", rc=rc, err=err.decode("utf-8", "replace"), prefix=prefix))

    def final_rows(self, undecided):
        for x in self.looks:
            v = x.verdict or undecided[0]
            rc = x.rc if x.verdict else undecided[1]
            hint = "allow" if v == "block" and x.rc == 0 else v      # a JSON deny: record.py reads its reason from stdout
            self.rows.append(self.row(x, verdict=hint, rc=rc, out=x.out.decode("utf-8", "replace"),
                                      err=x.err.decode("utf-8", "replace"), via=x.via, final=True, **{"as": x.as_}))


def log_folder():
    chosen = os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
    return chosen or os.path.join(os.path.expanduser("~"), ".local", "state", "claude-safety")


NO_ROWS = {"CLAUDE_SAFETY_LOG_DIR": "/dev/null/none", "CLAUDE_PLUGIN_DATA": "/dev/null/none"}


def write_rows(rows, seconds):
    """A detached process writes the rows, so they never hold up the call: an allowed call does not wait at all, any other
    waits at most `seconds` so that its reason is on disk when Claude reads it."""
    r, w = os.pipe()
    if os.fork():
        os.close(w)
        if seconds > 0:
            select.select([r], [], [], seconds)
        return
    try:
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for n in range(3):
            os.dup2(null, n)
        record = load("record.py")["record"]
        for row in rows:
            with contextlib.suppress(Exception):
                record(row)
    finally:
        os._exit(0)


def emit(fd, data):
    while data and fd not in CLOSED:
        data = data[os.write(fd, data):]


def main(argv):
    names = []
    for a in argv:
        name = os.path.basename(a)
        name = name[:-3] if name.endswith(".sh") else name
        if name not in names:
            names.append(name)
    call = Call(names)
    undecided = ("absent", 2)                   # what is recorded for a guard with no verdict of its own
    try:
        if not names:
            raise ValueError("no guard named")
        for s in STOPS:
            signal.signal(s, on_stop)
        call.judge()
        code, out, err = call.answer()
    except Stopped as e:
        # A block already reached stands, whatever was still running.
        undecided = ("stopped", 128 + e.args[0])
        code, out, err = 2, b"", (
            "BLOCKED by judge [stopped]: the check was ended by signal %d before it finished, so this call is refused.\n"
            % e.args[0] + INSTEAD + "try the call once more.\n").encode()
        if any(x.verdict == "block" for x in call.looks):
            err = call.answer()[2]
    except BaseException as e:                  # this program itself failed: what it had not judged is refused
        why = ("BLOCKED by judge [judge-broke]: %s, so this call is refused rather than waved through unchecked.\n"
               % type(e).__name__ + BACK).encode()
        for x in call.looks:
            if x.verdict is None:
                x.shared = "broke"
                x.decide("absent", 2, b"", why)
        code, out, err = 2, b"", call.answer()[2] or why
    for s in STOPS:
        signal.signal(s, signal.SIG_IGN)        # decided: a late signal must not change the answer
    for k in call.kids:
        k.stop()
    try:
        emit(1, out)
        emit(2, err)
    except OSError:
        code = code or (2 if out else 0)        # an ask nobody received is a refusal
    if out and 1 in CLOSED:
        code = 2
    with contextlib.suppress(Exception):
        call.final_rows(undecided)
        quiet = code == 0 and not out and len(call.rows) == len(call.looks)     # allowed, with no break to report
        write_rows(call.rows, 0 if quiet else min(3, max(0.2, call.left() + 0.5)))
    return code


if __name__ == "__main__":
    CODE = 2
    try:
        CODE = main(sys.argv[1:])
    finally:
        os._exit(CODE)
# guard-end
