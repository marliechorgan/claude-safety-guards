#!/usr/bin/env python3
"""test_judge.py: guards/judge.py gives every guard's test case the answer the case expects.

    python3 tests/test_judge.py [workers [every-nth-case]]

A shell case is judged with all the shell guards at once, as the hook would run them, and the guard the case belongs to
is read from the trace; any other case is judged by that guard alone. Then planted faults: each must be refused.
"""
import concurrent.futures
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from run_cases import expand  # noqa: E402

SHELL = ["command-guard", "config-guard", "egress-guard", "git-guard", "listen-bind-guard", "icloud-walk-guard",
         "credential-guard"]


def call(judge, guards, payload, env, cwd, spare):
    fd, trace = tempfile.mkstemp(dir=spare)
    os.close(fd)
    p = subprocess.run(["python3", "-I", "-S", judge] + guards, input=payload, capture_output=True, text=True,
                       env=dict(env, JUDGE_TRACE=trace), cwd=cwd, timeout=60)
    text = open(trace).read()
    os.unlink(trace)
    return p, json.loads(text) if text else {}


def main(argv):
    workers = int(argv[0]) if argv else 4
    parent = "/var/tmp" if os.access("/var/tmp", os.W_OK) else None      # see run_cases.py
    base = tempfile.mkdtemp(prefix="safety-tests-", dir=parent)
    home, cwd, logs, tmp = (os.path.join(base, d) for d in ("home", "work", "logs", "tmp"))
    for d in (home, cwd, logs, tmp):
        os.makedirs(d)
    env = {"HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin", "TMPDIR": tmp,
           "CLAUDE_SAFETY_LOG_DIR": logs, "CLAUDE_SAFETY_CONFIG": os.path.join(HERE, "config.test.json")}
    judge = os.path.join(ROOT, "guards", "judge.py")
    jobs = []
    for f in sorted(glob.glob(os.path.join(HERE, "*.cases.json"))):
        guard = os.path.basename(f).split(".")[0]
        if guard in SHELL:
            jobs += [(guard, c) for c in json.load(open(f, encoding="utf-8"))
                     if "platforms" not in c or sys.platform in c["platforms"]]

    jobs = jobs[::int(argv[1]) if len(argv) > 1 else 1]

    def one(job):
        guard, c = job
        payload = expand(c["payload"], home, cwd)
        payload.setdefault("cwd", cwd)
        cenv = dict(env, **{k: v.replace("$TESTS", HERE) for k, v in c.get("env", {}).items()})
        guards = SHELL if payload.get("tool_name") in ("Bash", "Monitor") else [guard]
        p, trace = call(judge, guards, json.dumps(payload), cenv, cwd, logs)
        got, said = trace.get(guard, ["no-trace", p.stderr])
        # The case files know allow and block; an ask is written there as an allow (exit 0).
        got = {"ask": "allow"}.get(got, got)
        bad = got != c["expect"] or ("says" in c and c["says"] not in said)
        overall = 2 if any(v[0] == "block" for v in trace.values()) else 0
        if p.returncode != overall:
            bad, got = True, "%s but exit %s" % (got, p.returncode)
        return (guard, c["name"], c["expect"], got, said[:160]) if bad else None

    fails = 0
    try:
        with concurrent.futures.ThreadPoolExecutor(workers) as pool:
            for r in pool.map(one, jobs):
                if r:
                    fails += 1
                    print("FAIL %s :: %s: expected %s, got %s | %s" % r)
        print("cases: %d/%d" % (len(jobs) - fails, len(jobs)))

        # Planted faults, in a copy: each must be refused, and say so.
        ls = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": cwd})
        may = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                          "tool_input": {"command": "{rm,-rf,~/Documents}"}, "cwd": cwd})

        def plant(name, payload, want, change):
            nonlocal fails
            copy = os.path.join(base, "copy")
            shutil.rmtree(copy, ignore_errors=True)
            for d in ("guards", "lib"):
                shutil.copytree(os.path.join(ROOT, d), os.path.join(copy, d))
            change(copy)
            p, _ = call(os.path.join(copy, "guards", "judge.py"), SHELL, payload, env, cwd, logs)
            ok = (p.returncode, bool(p.stderr)) == want
            fails += not ok
            print("%s %s: exit %s %s" % ("ok  " if ok else "FAIL", name, p.returncode, p.stderr[:90].replace("\n", " ")))

        def edit(copy, path, fn):
            path = os.path.join(copy, path)
            text = open(path, encoding="utf-8").read()
            open(path, "w", encoding="utf-8").write(fn(text))

        plant("untouched copy allows ls", ls, (0, False), lambda c: None)
        plant("guard missing", ls, (2, True), lambda c: os.unlink(os.path.join(c, "guards", "git-guard.sh")))
        plant("guard empty", ls, (2, True), lambda c: edit(c, "guards/git-guard.sh", lambda t: ""))
        plant("guard cut off", ls, (2, True), lambda c: edit(c, "guards/git-guard.sh", lambda t: t[:len(t) // 2]))
        plant("library cut off", may, (2, True), lambda c: edit(c, "lib/unmask.py", lambda t: t[:len(t) // 2]))
        plant("library missing", may, (2, True), lambda c: os.unlink(os.path.join(c, "lib", "unmask.py")))
        plant("settings reader missing", ls, (2, True), lambda c: os.unlink(os.path.join(c, "lib", "safety-config.py")))
        plant("no payload", "", (2, True), lambda c: None)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("FAILED %d" % fails if fails else "OK")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
