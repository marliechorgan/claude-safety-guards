#!/usr/bin/env python3
"""judge.py: judge one tool call with several guards from one program.

    python3 -I -S guards/judge.py command-guard config-guard ... < payload

PROTOTYPE, not wired in hooks/hooks.json. guard-run.sh starts one bash and three or more Pythons for every guard; this
reads the call once, runs the plain-spelling library once, and runs each guard's own Python, unchanged and taken from
its .sh file, in a forked child. The guards' rules stay in one place, and one guard cannot disturb another.

Same answers as the wrapper: exit 2 blocks, an "ask" on stdout asks, a guard that is missing, cut off or out of time
refuses. Anything this cannot do itself (a guard whose shell part it does not know) also refuses.
Not here yet: the logs, and standing down for the managed copy.
"""
import contextlib
import importlib.util
import io
import json
import os
import select
import shutil
import signal
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "lib")
LIMIT = 25.0                    # seconds for everything; the hook itself has 30
OPEN = "<<'PY'\n"
# What each guard's shell part works out before its Python starts: variable -> (setting, wants the call's folder).
SETTINGS = {
    "command-guard": {}, "git-guard": {}, "icloud-walk-guard": {}, "listen-bind-guard": {},
    "config-guard": {"CG_CONTROL": ("control_files", True), "CG_SECRETS": ("secret_patterns", True)},
    "credential-guard": {"CG_PATHS": ("credential_paths", True)},
    "egress-guard": {"EGRESS_ALLOWED": ("egress_allowed_hosts", False)},
}
LIB_BROKEN = 4                  # the plain-spelling library is missing or cut off: nothing can be checked for disguises
START = time.monotonic()


def left():
    return LIMIT - (time.monotonic() - START)


def refusal(guard, why):
    return ("BLOCKED by %s [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit and is refused rather "
            "than let through unchecked.\nDO THIS INSTEAD: split it into smaller commands (put long data in a file first "
            "and refer to the file), or ask the person to run it themselves.\n" % (guard, why))


def absent(guard):
    return ("BLOCKED by judge [guard-absent]: the guard '%s' is missing, empty or truncated, so this tool call is refused "
            "rather than waved through unchecked.\nDO THIS INSTEAD: ask the user to reinstall the safety plugin.\n" % guard)


def source(guard):
    """The Python inside guards/<guard>.sh, or None when the file is not whole."""
    try:
        with open(os.path.join(HERE, guard + ".sh"), encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, ValueError):
        return None
    at = text.rfind("python3 -I -S - 3< <(printf '%s' \"$HOOK_INPUT\") " + OPEN)
    if guard not in SETTINGS or at < 0 or not text.endswith("\nPY\n"):
        return None
    begin = text.index(OPEN, at) + len(OPEN)
    return "\n" * text.count("\n", 0, begin) + text[begin:-3]      # tracebacks keep the .sh file's line numbers


def load_settings():
    spec = importlib.util.spec_from_file_location("safety_config", os.path.join(LIB, "safety-config.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def setting(mod, key, cwd):
    """What `safety-config.py get KEY [CWD]` prints, and whether it worked."""
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = mod.main(["get", key] + ([cwd] if cwd is not None else []))
    except Exception:
        rc = 1
    return out.getvalue().rstrip("\n"), rc == 0


class Child:
    """One forked child running fn(), its output in files under work."""

    def __init__(self, work, name, payload, env, fn):
        self.name = name
        self.paths = [os.path.join(work, name + s) for s in (".out", ".err")]
        self.done = self.rc = None
        r, w = os.pipe()                        # closes when the child ends, so the parent can wait on it with a limit
        self.pid = os.fork()
        if self.pid:
            os.close(w)
            self.fd = r
            return
        code = 1
        try:
            os.setpgid(0, 0)
            fds = [os.open(os.devnull, os.O_RDONLY)]
            fds += [os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600) for p in self.paths]
            fds.append(os.open(payload, os.O_RDONLY))
            fds = [os.dup(f) if f < 4 else f for f in fds]      # clear of 0 to 3 before they are replaced
            w = os.dup(w) if w < 4 else w
            for n, f in enumerate(fds):
                os.dup2(f, n)
            os.set_inheritable(w, False)
            os.environ.update(env)
            code = fn()
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            if e.code is not None and not isinstance(e.code, int):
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

    def wait(self, seconds):
        """The exit code, or None when it had to be stopped."""
        if self.done:
            return self.rc
        ready = select.select([self.fd], [], [], max(0.0, seconds))[0]
        if not ready:
            self.stop()
            return None
        self._reap()
        return self.rc

    def _reap(self):
        os.close(self.fd)
        status = os.waitpid(self.pid, 0)[1]
        self.rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)
        self.done = True

    def stop(self):
        if not self.done:
            with contextlib.suppress(OSError):
                os.killpg(self.pid, signal.SIGKILL)
            with contextlib.suppress(OSError):
                os.kill(self.pid, signal.SIGKILL)
            self._reap()
            self.rc = None

    def text(self, n):
        try:
            with open(self.paths[n], encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""


def run_guard(code):
    sys.argv = ["-"]
    exec(code, {"__name__": "__main__", "__builtins__": __builtins__})
    return 0


def run_library(path):
    ns = {"__name__": "unmask", "__builtins__": __builtins__, "__file__": path}
    try:
        with open(os.path.join(LIB, "unmask.py"), encoding="utf-8") as fh:
            text = fh.read()
        if not text.rstrip().endswith("# guard-end"):
            return LIB_BROKEN
        exec(compile(text, "unmask.py", "exec"), ns)
    except Exception:
        return LIB_BROKEN
    return ns["main"](["unmask.py", "--payload", path])


def decision(out):
    try:
        d = json.loads(out or "{}")
    except ValueError:
        return "none"
    if not isinstance(d, dict):
        return "none"
    hso = d.get("hookSpecificOutput")
    pd = hso.get("permissionDecision") if isinstance(hso, dict) else None
    if pd == "deny" or d.get("decision") == "block":
        return "deny"
    return "ask" if pd == "ask" else "none"


def verdict(rc, out):
    if rc == 2:
        return "block"
    if rc != 0:
        return "break"                          # Claude Code lets the call run: the guard protected nothing
    return {"deny": "block", "ask": "ask"}.get(decision(out), "allow")


def plain_ok(a, b):
    """The library's payload differs from the call only in its command."""
    try:
        ta, tb = a["tool_input"], b["tool_input"]
        ca, cb = ta["command"], tb["command"]
        return bool(a["tool_name"] in ("Bash", "Monitor") and b["tool_name"] == a["tool_name"] and "tool_response" not in a
                    and a.get("hook_event_name") != "PostToolUse" and isinstance(ca, str) and isinstance(cb, str)
                    and cb.strip() and cb != ca and dict(a, tool_input=dict(ta, command=cb)) == b)
    except Exception:
        return False


def main(guards):
    raw = sys.stdin.buffer.read()
    if not raw or not guards:
        sys.stderr.write("BLOCKED by judge [no-payload]: no tool call to judge, so this call is refused rather than waved "
                         "through unchecked.\nDO THIS INSTEAD: ask the user to restart Claude Code.\n")
        return 2
    os.environ.setdefault("CLAUDE_PROJECT_DIR", os.environ.get("PWD") or os.getcwd())
    os.environ["PYTHONNOUSERSITE"] = "1"
    os.environ["SAFETY_CFG_LIB"] = os.path.normpath(os.path.join(LIB, "safety-config.py"))
    os.chdir("/")
    work = tempfile.mkdtemp(prefix="judge.")
    kids = []
    try:
        return judge(guards, raw, work, kids)
    finally:
        for k in kids:
            k.stop()
        shutil.rmtree(work, ignore_errors=True)


def judge(guards, raw, work, kids):
    first = os.path.join(work, "in")
    with open(first, "wb") as fh:
        fh.write(raw)
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        data = None
    cwd = data.get("cwd") if isinstance(data, dict) else ""
    cwd = cwd.rstrip("\n") if isinstance(cwd, str) and cwd.rstrip("\n") else "/"
    mod = load_settings()
    envs, codes, res = {}, {}, {}

    def start(g, payload, tag, extra):
        k = Child(work, g + tag, payload, dict(envs[g], **extra), lambda: run_guard(codes[g]))
        kids.append(k)
        return k

    shell = isinstance(data, dict) and data.get("tool_name") in ("Bash", "Monitor")
    lib = None
    if shell and data.get("hook_event_name") != "PostToolUse":
        lib = Child(work, "library", first, {}, lambda: run_library(first))
        kids.append(lib)
    running = {}
    for g in guards:
        text = source(g)
        if text is None:
            res[g] = ("block", "", absent(g))
            continue
        envs[g] = {}
        for var, (key, wants) in SETTINGS[g].items():
            envs[g][var], ok = setting(mod, key, cwd if wants else None)
            if g == "credential-guard":
                envs[g]["CG_PATHS_SET"] = "1" if ok else "0"
        if g == "credential-guard" and envs[g]["CG_PATHS_SET"] == "1" and not envs[g]["CG_PATHS"]:
            res[g] = ("allow", "", "")          # switched off in the settings
            continue
        codes[g] = compile(text, g + ".sh", "exec")
        running[g] = start(g, first, "", {})
    for g, k in running.items():
        rc = k.wait(left())
        res[g] = ("block", "", refusal(g, "judging it did not finish in the time available")) if rc is None else \
            (verdict(rc, k.text(0)), k.text(0), k.text(1))

    again = [g for g in running if res[g][0] == "allow"]
    if lib is not None and again:
        rc = lib.wait(left() - 1)
        why = None
        if rc is None:
            why = "working out what it would run did not finish in the time available"
        elif rc > 128:
            why = "working out what it would run was stopped before it finished"
        elif rc == 3:
            why = "working out what it would run took more work than the check allows"
        if rc == LIB_BROKEN:
            for g in again:
                res[g] = ("block", "", "")
            res[again[0]] = ("block", "", (
                "BLOCKED by judge [library-incomplete]: the safety plugin's library 'unmask.py' is missing or cut off, so "
                "this command cannot be checked for disguises and is refused rather than waved through.\n"
                "DO THIS INSTEAD: ask the user to reinstall the safety plugin (reinstalling restores the file).\n"))
        elif why:
            for g in again:
                res[g] = ("block", "", refusal(g, why))
        elif rc == 0 and lib.text(0):
            second = os.path.join(work, "in2")
            with open(second, "w", encoding="utf-8") as fh:
                fh.write(lib.text(0))
            try:
                plain = json.loads(lib.text(0))
            except ValueError:
                plain = None
            if plain_ok(data, plain):
                nolog = os.path.join(work, "nolog")
                quiet = {"CLAUDE_SAFETY_LOG_DIR": nolog, "CLAUDE_PLUGIN_DATA": nolog}
                os.makedirs(nolog, exist_ok=True)
                cfg = mod.config_file()         # found through CLAUDE_PLUGIN_DATA, which the second run hides
                if cfg:
                    quiet["CLAUDE_SAFETY_CONFIG"] = cfg
                more = {g: start(g, second, "-plain", quiet) for g in again}
                for g, k in more.items():
                    rc = k.wait(left() - 0.5)
                    if rc is None:
                        res[g] = ("block", "", refusal(g, "judging what it would run did not finish in the time available"))
                        continue
                    v = verdict(rc, k.text(0))
                    if v in ("block", "ask"):
                        res[g] = (v, k.text(0), "Judged as (disguise removed): %s\n" % plain["tool_input"]["command"][:300]
                                  + k.text(1))

    if os.environ.get("JUDGE_TRACE"):
        with open(os.environ["JUDGE_TRACE"], "w") as fh:
            json.dump({g: [res[g][0], res[g][2]] for g in guards}, fh)
    blocks = [g for g in guards if res[g][0] == "block"]
    if blocks:
        sys.stderr.write("".join(res[g][2] or res[g][1] for g in blocks))
        return 2
    asks = [res[g][1] for g in guards if res[g][0] == "ask"]
    if asks:
        sys.stdout.write(asks[0])
        return 0
    sys.stderr.write("".join(res[g][2] for g in guards))
    return 0


if __name__ == "__main__":
    try:
        CODE = main(sys.argv[1:])
        sys.stdout.flush()
        sys.stderr.flush()
    except BaseException as exc:                # this program itself failed: nothing was judged, so refuse
        with contextlib.suppress(Exception):
            sys.stderr.write("BLOCKED by judge [broke]: %s, so this call is refused rather than waved through unchecked.\n"
                             "DO THIS INSTEAD: ask the user to reinstall the safety plugin.\n" % type(exc).__name__)
            sys.stderr.flush()
        CODE = 2
    os._exit(CODE)
# guard-end
