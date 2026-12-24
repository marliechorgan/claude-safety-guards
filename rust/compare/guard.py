#!/usr/bin/env python3
"""guard.py SOURCE START COUNT [--seed N] [--show N] [--diffs FILE]: the whole call, judged by Python and by Rust.

The referee is guards/judge.py with git-guard.sh. It is imported once and forked for each call; only the writing of log rows
is taken out. SOURCE "cases" runs the two programs themselves, one process each, on every git-guard case with its settings.
Any other source gives commands, judged in a made-up repository (so that "does this branch exist" has an answer) and, with
--lease, under a config that refuses --force-with-lease. Nothing in a command is run.

Exit 1 on any difference in verdict or rule, but for a call both refuse where the scripts gave up and the program names a rule. SWARM_BATCH / SWARM_JUDGE name other Rust programs (for a planted fault).
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import inputs  # noqa: E402
from reader import Rust  # noqa: E402

JUDGE_PY = os.path.join(ROOT, "guards", "judge.py")
RUST_JUDGE = os.environ.get("SWARM_JUDGE", os.path.join(ROOT, "rust", "target", "release", "swarm-judge"))
BLOCKED = re.compile(r"^BLOCKED by [\w.-]+ \[([^\]]+)\]", re.M)


def rule_of(code, err):
    m = BLOCKED.search(err)
    return [code, m.group(1) if m else ""]


def sandbox():
    """A throwaway home and a repository with branches main and topic (loose) and old (packed)."""
    # not under /tmp or TMPDIR: those are default delete roots, so cases about leaving them would pass for the wrong reason
    top = os.path.realpath(tempfile.mkdtemp(prefix="swarm-compare-", dir="/var/tmp"))
    os.makedirs(os.path.join(top, "tmp"))
    home, repo = os.path.join(top, "home"), os.path.join(top, "repo")
    heads = os.path.join(repo, ".git", "refs", "heads")
    os.makedirs(heads)
    os.makedirs(home)
    for name in ("main", "topic"):
        with open(os.path.join(heads, name), "w") as fh:
            fh.write("0" * 40 + "\n")
    with open(os.path.join(repo, ".git", "packed-refs"), "w") as fh:
        fh.write("0" * 40 + " refs/heads/old\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_", "SWARM_", "GIT_"))}
    # icloud-walk-guard judges only on macOS unless told otherwise
    env.update(CLAUDE_SAFETY_FORCE_PLATFORM="darwin")
    env.update(HOME=home, CLAUDE_SAFETY_LOG_DIR="/dev/null/none", CLAUDE_PLUGIN_DATA="/dev/null/none", PWD=repo,
               TMPDIR=os.path.join(top, "tmp"), CLAUDE_SAFETY_CONFIG=os.path.join(ROOT, "tests", "config.test.json"))
    if os.environ.get("HYBRID"):            # as installed: an odd call is handed on to the Python beside the program
        env["SWARM_PYTHON"] = os.environ["HYBRID"]
    return top, home, repo, env


def warm():
    """Compile the referee's patterns once, before it forks: re keeps them, and every child inherits them. Only speed
    changes; without this each case compiles them again."""
    import ast
    sources = []
    with open(os.path.join(ROOT, "guards", inputs.GUARD + ".sh"), encoding="utf-8") as fh:
        sources.append(fh.read().split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0])
    for name in ("extras.py", "unmask.py"):
        with open(os.path.join(ROOT, "lib", name), encoding="utf-8") as fh:
            sources.append(fh.read())
    for source in sources:
        for node in ast.walk(ast.parse(source)):
            f = getattr(node, "func", None)
            if not (isinstance(node, ast.Call) and getattr(getattr(f, "value", None), "id", "") == "re" and node.args
                    and isinstance(node.args[0], ast.Constant)):
                continue
            flags = 0
            for a in node.args[1:]:
                for x in ast.walk(a):
                    if isinstance(x, ast.Attribute) and getattr(x.value, "id", "") == "re":
                        v = getattr(re, x.attr)
                        flags |= v if isinstance(v, re.RegexFlag) else 0
            if isinstance(node.args[0].value, str):
                re.compile(node.args[0].value, flags)


class Python:
    def __init__(self, env):
        os.environ.clear()
        os.environ.update(env)
        tempfile.tempdir = None                 # worked out before the environment changed
        with open(JUDGE_PY, encoding="utf-8") as fh:
            code = compile(fh.read(), JUDGE_PY, "exec")
        self.mod = {"__name__": "judge_as_module", "__file__": JUDGE_PY}
        exec(code, self.mod)
        import atexit
        atexit.unregister(self.mod["_fell_off_the_end"])
        self.mod["write_rows"] = lambda rows, seconds: None
        warm()
        # the guards' Python is compiled once for the same text, not once a call
        import functools
        self.mod["compile"] = functools.lru_cache(maxsize=None)(compile)
        for name in (inputs.GUARD,):
            self.mod["compile"](self.mod["source"](name), name + ".sh", "exec", dont_inherit=True)
        for name in ("extras.py", "unmask.py"):
            args = ("exec",)
            self.mod["compile"](self.mod["library_text"](name), name, *args, dont_inherit=True)

    def ask(self, payload, extra):
        r_in, w_in = os.pipe()
        r_err, w_err = os.pipe()
        sys.stdout.flush()
        pid = os.fork()
        if not pid:
            code = 99
            try:
                null = os.open(os.devnull, os.O_RDWR)
                os.dup2(r_in, 0)
                os.dup2(null, 1)
                os.dup2(w_err, 2)
                for fd in (r_in, w_in, r_err, w_err, null):
                    os.close(fd)
                os.environ.update(extra)
                self.mod["START"] = time.monotonic_ns()
                if LINES is not None:
                    sys.settrace(note_line)
                code = self.mod["main"]([inputs.GUARD + ".sh"])
            finally:
                os._exit(code)
        os.close(r_in)
        os.close(w_err)
        data = payload.encode("utf-8")
        try:
            while data:
                data = data[os.write(w_in, data[:65536]):]
        except BrokenPipeError:
            pass
        os.close(w_in)
        err = b""
        while True:
            part = os.read(r_err, 65536)
            if not part:
                break
            err += part
        os.close(r_err)
        status = os.waitpid(pid, 0)[1]
        code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)
        return rule_of(code, err.decode("utf-8", "replace"))


LINES = None            # with --lines FILE: one byte for each line of the guard's .sh file, set when its Python ran there


def note_line(frame, event, _arg):
    if not frame.f_code.co_filename.endswith(("-guard.sh", "guard")):
        return None
    LINES[frame.f_lineno] = 1
    return note_line


def lines_not_run(path):
    """The lines of the guard's Python that hold code and that nothing in this run reached."""
    with open(os.path.join(ROOT, "guards", inputs.GUARD + ".sh"), encoding="utf-8") as fh:
        text = fh.read()
    begin = text.rfind("<<'PY'\n") + 6
    body = "\n" * text.count("\n", 0, begin) + text[begin:text.find("\nPY\n", begin) + 1]
    todo, code = [compile(body, "x", "exec")], set()
    while todo:
        c = todo.pop()
        code.update(n for _, _, n in c.co_lines() if n)
        todo += [x for x in c.co_consts if hasattr(x, "co_lines")]
    rows = text.split("\n")
    with open(path, "a", encoding="utf-8") as fh:
        for n in sorted(code):
            if LINES[n]:
                fh.write("%d\n" % n)
    with open(path, encoding="utf-8") as fh:
        ran = {int(x) for x in fh}
    left = sorted(code - ran)
    with open(path + ".left", "w", encoding="utf-8") as fh:
        fh.writelines("%d: %s\n" % (n, rows[n - 1]) for n in left)
    print("lines of %s with code: %d, not reached yet: %d" % (inputs.GUARD, len(code), len(left)))


GAVE_UP = "refused by both, the scripts gave up"


def kind(py, rs):
    if py[0] == 2 and rs[0] == 0:
        return "refusal lost"
    if py[0] == 0 and rs[0] == 2:
        return "refusal added"
    if py[0] != rs[0]:
        return "broke"
    # both refuse: the scripts because they gave up (which some versions of Python do sooner), the program by a rule
    return GAVE_UP if py[1] == "TOO_COMPLEX" else "other rule"


def run_cases(show, part=0, parts=1):
    top, home, repo, env = sandbox()
    cwd = os.path.join(top, "work")
    os.makedirs(cwd)

    def expand(x):
        if isinstance(x, str):
            return x.replace("$HOME", home).replace("$CWD", cwd)
        if isinstance(x, list):
            return [expand(i) for i in x]
        if isinstance(x, dict):
            return {k: expand(v) for k, v in x.items()}
        return x

    n, diffs, wrong_py, wrong_rs = 0, [], [], []
    for at, (name, case) in enumerate(inputs.case_files(only_git=True)):
        if at % parts != part:
            continue
        if case.get("platforms") and sys.platform not in case["platforms"]:
            continue
        payload = expand(case["payload"])
        payload.setdefault("cwd", cwd)
        cenv = dict(env, **{k: v.replace("$TESTS", os.path.join(ROOT, "tests")) for k, v in case.get("env", {}).items()})
        answers = []
        for argv in ([sys.executable, "-I", "-S", JUDGE_PY, inputs.GUARD + ".sh"], [RUST_JUDGE, inputs.GUARD]):
            p = subprocess.run(argv, input=json.dumps(payload), capture_output=True, text=True, env=cenv, cwd=cwd, timeout=60)
            answers.append(rule_of(p.returncode, p.stderr))
        n += 1
        want = 0 if case["expect"] == "allow" else 2
        if answers[0][0] != want:
            wrong_py.append(name + ": " + case["name"])
        if answers[1][0] != want:
            wrong_rs.append(name + ": " + case["name"])
        if answers[0] != answers[1]:
            diffs.append((name + ": " + case["name"], answers, payload))
    for name, (py, rs), payload in diffs[:show]:
        print("---- %s: py %s rust %s\n  %s" % (name, py, rs, json.dumps(payload)[:400]))
    print("cases: %d compared, %d differ | not as the case expects: python %d, rust %d %s" % (
        n, len(diffs), len(wrong_py), len(wrong_rs), wrong_rs[:8]))
    return 1 if diffs or not n else 0


def main(argv):
    def opt(name, default):
        return argv[argv.index(name) + 1] if name in argv else default

    source, start, count = argv[0], int(argv[1]), int(argv[2])
    inputs.set_guard(opt("--guard", "git-guard"))
    seed, show = int(opt("--seed", 1)), int(opt("--show", 3))
    if source == "cases":
        return run_cases(show, start, count or 1)       # cases K N: every N-th case from K
    top, home, repo, env = sandbox()
    lease = os.path.join(top, "lease.json")
    with open(lease, "w") as fh:
        json.dump(inputs.OTHER_CONFIG, fh)
    for path in inputs.ON_DISK:                 # empty files and folders (a / at the end), and links (a -> b), below the home
        path, _, to = path.partition(" -> ")
        full = os.path.join(home if not path.startswith("repo/") else top, path)
        os.makedirs(full if path.endswith("/") else os.path.dirname(full), exist_ok=True)
        if to:
            os.symlink(to, full)
        elif not path.endswith("/"):
            open(full, "w").close()
    cmds = inputs.take(source, start, count, seed)
    diffs_file = opt("--diffs", os.path.join(tempfile.gettempdir(), "swarm-diffs-%s.jsonl" % source))
    rust_env = dict(os.environ)
    lines_file = opt("--lines", None)
    if lines_file:
        import mmap
        global LINES
        LINES = mmap.mmap(-1, 1 << 16)
    python = Python(env)
    batch = os.environ.pop("SWARM_BATCH", None) or rust_env.get("SWARM_BATCH")
    rust = Rust()
    if batch:
        import reader
        reader.BATCH = batch
    n, kinds, shown, blocked, rules = 0, {}, 0, 0, {}
    for k, cmd in enumerate(cmds, start):
        try:
            cmd.encode("utf-8")
        except UnicodeError:
            continue
        tight = k % 11 == 3
        unattended = k % 13 == 5
        if source == "extra":
            tight, unattended = k % 3 == 1, k % 3 == 2
        tool, tool_input = ("Monitor" if k % 17 == 7 else "Bash"), {"command": cmd}
        if k % 19 == 11 and source != "extra":
            tool, tool_input = inputs.other_tool(k, cmd) or (tool, tool_input)
        payload = json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": home if k % 23 == 9 and source != "extra" else repo})
        extra = {}
        if tight:
            extra["CLAUDE_SAFETY_CONFIG"] = lease
        if unattended:
            extra["CLAUDE_SAFETY_UNATTENDED"] = "1"
        py = python.ask(payload, extra)
        ans = rust.ask({"mode": "judge", "guard": inputs.GUARD, "payload": payload, "env": extra})
        rs = [ans.get("code", -1), ans.get("rule", ans.get("error", ""))]
        n += 1
        if n % 100 == 0:
            print("... %d of %d, %d differ, at %s" % (n, len(cmds), sum(kinds.values()), time.strftime("%H:%M:%S")), flush=True)
        blocked += py[0] == 2
        rules[py[1]] = rules.get(py[1], 0) + 1
        if py != rs:
            what = kind(py, rs)
            kinds[what] = kinds.get(what, 0) + 1
            with open(diffs_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": source, "seed": seed, "n": k, "kind": what, "py": py, "rust": rs, "cmd": cmd, "payload": payload, "env": extra}) + "\n")
            if shown < show:
                shown += 1
                print("---- %s %d: %s, py %s rust %s\n  %r" % (source, k, what, py, rs, cmd[:500]))
    if lines_file:
        lines_not_run(lines_file)
    print("%s %d+%d: %d compared, %d differ %s | python refused %d, by rule %s" % (
        source, start, count, n, sum(kinds.values()), kinds or "", blocked, {r: v for r, v in rules.items() if r}))
    return 1 if set(kinds) - {GAVE_UP} or (not n and start == 0) else 0         # a slice past the end of a source holds nothing


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
