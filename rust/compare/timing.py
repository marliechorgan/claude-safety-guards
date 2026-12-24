#!/usr/bin/env python3
"""timing.py ls | cases | stress | bench | rates: processor time of the two programs, and the in-process rate.

Processor time is user plus system of the program and every child it waited for (os.wait4). Log rows are off (the Python
writes them in a detached process that is not counted, which flatters the Python).
"""
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import guard  # noqa: E402
import inputs  # noqa: E402

PYTHON = sys.executable
PROGRAMS = {"python": [PYTHON, "-I", "-S", guard.JUDGE_PY, "git-guard.sh"], "rust": [guard.RUST_JUDGE]}


def once(argv, payload, env, cwd):
    """(processor ms, clock ms, exit code, rule) of one process."""
    with tempfile.TemporaryFile() as fin, tempfile.TemporaryFile() as ferr:
        fin.write(payload)
        fin.seek(0)
        begun = time.monotonic()
        p = subprocess.Popen(argv, stdin=fin, stdout=subprocess.DEVNULL, stderr=ferr, env=env, cwd=cwd)
        _, status, ru = os.wait4(p.pid, 0)
        wall = time.monotonic() - begun
        p.returncode = os.waitstatus_to_exitcode(status)
        ferr.seek(0)
        code, rule = guard.rule_of(p.returncode, ferr.read().decode("utf-8", "replace"))
    return (ru.ru_utime + ru.ru_stime) * 1000, wall * 1000, code, rule, ru.ru_maxrss / (1e3 if sys.platform == "linux" else 1e6)


def spread(v):
    v = sorted(v)
    return "middle %.1f, 95th %.1f, slowest %.1f ms" % (v[len(v) // 2], v[int(len(v) * 0.95)], v[-1])


def stress():
    """Commands built to be costly. None of them is run."""
    body = "def f(x):\n    return x + 1  # it's a \"test\" $(x) `y`\n" * 500
    return {
        "a 30 KB here-document of code": "cat > a.py <<'EOF'\n%sEOF\ngit status" % body,
        "a here-document to python, 30 KB": "python3 - <<'EOF'\n%sEOF" % body,
        "5,000 commands on one line": "; ".join(["echo a"] * 5000),
        "5,000 lines with $( )": "\n".join(["x=$(echo a)"] * 5000),
        "200 KB of one word": "echo " + "a" * 200000,
        "200 KB of quoted text": "echo '%s'" % ("a b; " * 40000),
        "600 nested $(": "echo " + "$(" * 600 + "ls" + ")" * 600,
        "600 nested ${a:-": "echo " + "${a:-" * 600 + "x" + "}" * 600,
        "3,000 nested subshells": "(" * 3000 + "ls" + ")" * 3000,
        "3,000 coproc": "coproc " * 3000 + "ls",
        "brace product": "echo " + "{a,b}" * 40,
        "200 KB of $( openers": "$(" * 100000,
        "200 KB of quotes": "\"'" * 100000,
        "20,000 system( calls": "python3 -c \"" + "system(" * 20000 + "\"",
        "variable doubling": "a=xxxxxxxxxx; " + "a=$a$a; " * 40 + "$a",
        "printf repeating": "printf '%s' " % ("%s" + "x" * 2000) + "a " * 20000 + "| sh",
        "over the size limit": "echo " + "a" * 270000,
    }


def main(argv):
    what = argv[0]
    top, home, repo, env = guard.sandbox()

    def payload(cmd):
        return json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": repo}).encode()

    if what == "ls":
        for name, cmd in (("ls", "ls"), ("git status", "git status"), ("refused", "git reset --hard"), ("quoted", "echo 'a b' && ls")):
            got = {k: [] for k in PROGRAMS}
            for _ in range(30):
                for k, a in PROGRAMS.items():
                    got[k].append(once(a, payload(cmd), env, repo))
            for k in PROGRAMS:
                print("%-12s %-7s processor %s | clock middle %.1f ms" % (
                    name, k, spread([g[0] for g in got[k]]), sorted(g[1] for g in got[k])[15]))
    elif what == "cases":
        got, diff = {k: [] for k in PROGRAMS}, 0
        for _, case in inputs.case_files(only_git=True):
            if case.get("env"):
                continue
            p = json.dumps(dict(case["payload"], cwd=repo)).replace("$HOME", home).replace("$CWD", repo).encode()
            both = [once(a, p, env, repo) for a in PROGRAMS.values()]
            diff += both[0][2:4] != both[1][2:4]
            for k, g in zip(PROGRAMS, both):
                got[k].append(g[0])
        print("cases: %d each, %d answers differ" % (len(got["rust"]), diff))
        for k in PROGRAMS:
            print("  %-7s processor %s" % (k, spread(got[k])))
    elif what == "stress":
        for name, cmd in stress().items():
            p = payload(cmd)
            out = []
            for k, a in PROGRAMS.items():
                cpu, wall, code, rule, rss = once(a, p, env, repo)
                out.append("%s %7.0f ms %4.0f MB %d %-12s" % (k, cpu, rss, code, rule))
            print("%-36s %3d KB  %s" % (name, len(cmd) // 1000, " | ".join(out)), flush=True)
    elif what == "bench":
        calls = []
        for _, case in inputs.case_files(only_git=True):
            if not case.get("env"):
                calls.append(json.dumps(dict(case["payload"], cwd=repo)).replace("$HOME", home).replace("$CWD", repo))
        batch = os.path.join(os.path.dirname(guard.RUST_JUDGE), "swarm-batch")
        for name, some in (("git-guard cases", calls), ("ls alone", [payload("ls").decode()])):
            p = subprocess.run([batch], input=json.dumps({"mode": "bench", "payloads": some, "seconds": 8}) + "\n",
                               capture_output=True, text=True, env=env)
            r = json.loads(p.stdout)
            print("%s: %d judged in %.1f s of processor (%.1f s on the clock): %.0f a second, %d refused" % (
                name, r["judged"], r["cpu"], r["wall"], r["judged"] / r["cpu"], r["blocked"]))
    elif what == "rates":
        rates(repo, home, env)
    return 0


def warm_judge():
    """The Python guard kept loaded in one interpreter, no process started: its own find(), the plain spelling and the
    further texts. The guard's last two statements (the budget fork and the exit) are left out, and so is the canary,
    which flatters the Python."""
    import types
    with open(os.path.join(guard.ROOT, "guards", "git-guard.sh"), encoding="utf-8") as fh:
        source = fh.read().split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    assert source.count("\nstart_budget()\n") == 1
    source = source.replace("\nstart_budget()\n", "\n").rsplit("\nsys.exit(", 1)[0]
    g = {"__name__": "warm"}
    exec(compile(source, "git-guard", "exec"), g)
    import reader

    def find(cmd, cwd):
        g["PERL_ENV"][0] = g["perl_env_named"](cmd)
        try:
            return g["find"](cmd, cwd)
        except Exception:
            return None

    def judge(cmd, cwd):
        if not cmd.strip():
            return False
        if find(cmd, cwd):
            return True
        if reader.extras.misread(cmd):
            for first, lines, _ in reader.extras.further(cmd):
                for text in reader.extras.texts(first, lines):
                    plain = reader.unmask.plain_result(text)[0]
                    if find(text, cwd) or plain and plain != text and find(plain, cwd):
                        return True
        plain = reader.unmask.plain_result(cmd)[0]
        return bool(plain and plain != cmd and find(plain, cwd))

    return judge


def rates(repo, home, env):
    """Commands a second on the git-guard case files: Rust in one program, Python warm in one, Python forked per call."""
    import resource
    calls = []
    for _, case in inputs.case_files(only_git=True):
        c = inputs.command_of(case)
        if c is not None and not case.get("env"):
            calls.append(c.replace("$HOME", home).replace("$CWD", repo))
    payloads = [json.dumps({"tool_name": "Bash", "tool_input": {"command": c}, "cwd": repo}) for c in calls]

    def cpu():
        return sum(u.ru_utime + u.ru_stime for u in map(resource.getrusage, (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)))

    def measure(name, items, one):
        begun, wall, n, blocked = cpu(), time.monotonic(), 0, 0
        while time.monotonic() - wall < 20:
            for x in items:
                blocked += one(x)
                n += 1
        print("%-28s %7d judged, %8.0f a second of processor, %8.0f a second on the clock, %.1f%% refused" % (
            name, n, n / (cpu() - begun), n / (time.monotonic() - wall), 100 * blocked / n), flush=True)

    batch = os.path.join(os.path.dirname(guard.RUST_JUDGE), "swarm-batch")
    p = subprocess.run([batch], input=json.dumps({"mode": "bench", "payloads": payloads, "seconds": 20}) + "\n",
                       capture_output=True, text=True, env=env)
    r = json.loads(p.stdout)
    print("%-28s %7d judged, %8.0f a second of processor, %8.0f a second on the clock, %.1f%% refused" % (
        "Rust in one program", r["judged"], r["judged"] / r["cpu"], r["judged"] / r["wall"], 100 * r["blocked"] / r["judged"]))
    referee = guard.Python(env)
    judge = warm_judge()
    measure("Python warm in one program", calls, lambda c: judge(c, repo))
    measure("Python, forked for each call", payloads, lambda p: referee.ask(p, {})[0] == 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
