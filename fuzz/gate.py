"""gate.py cases OLD_ROOT [GUARD...]: the first part of the five-minute gate that stands before a round.

Every test case of each guard that changed since OLD_ROOT, through judge.py with its start-up cost paid once (fuzz/warm.py). All guards count
as changed when judge.py or a library did, or the cases themselves. A refusal must be the guard's own: one by judge.py is an error.
The other parts are the lists that a round has too, on fewer commands and with JUDGE=warm: see .github/workflows/everything.yml."""
import concurrent.futures as cf
import glob
import json
import os
import re
import sys
import tempfile

import warm

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT + "/tests")
import run_cases  # noqa: E402


def text(path):
    if not os.path.exists(path):
        return b""
    with open(path, "rb") as fh:
        return fh.read()


def changed(old):
    names = [os.path.basename(f)[:-3] for f in sorted(glob.glob(ROOT + "/guards/*-guard.sh"))]
    names = [n for n in names if n in warm.SHELL]
    shared = ["guards/judge.py", "guards/guard-run.sh"] + ["lib/" + os.path.basename(f) for f in glob.glob(ROOT + "/lib/*.py")] + ["tests/config.test.json", "tests/run_cases.py"]
    if any(text(ROOT + "/" + f) != text(old + "/" + f) for f in shared):
        return names
    return [n for n in names if text("%s/guards/%s.sh" % (ROOT, n)) != text("%s/guards/%s.sh" % (old, n))
            or any(text(f) != text(old + "/tests/" + os.path.basename(f)) for f in glob.glob("%s/tests/%s.*cases.json" % (ROOT, n)))]


def some(jobs):
    """The cases of one worker: [what went wrong]."""
    out = []
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        w = warm.Warm(ROOT, d, folders=())
        for name, guard, c in jobs:
            env = dict({k: v.replace("$TESTS", ROOT + "/tests") for k, v in (c.get("env") or {}).items()})
            env.setdefault("CLAUDE_SAFETY_CONFIG", ROOT + "/tests/config.test.json")
            env.setdefault("CLAUDE_SAFETY_FORCE_PLATFORM", "")
            env = {k: v for k, v in env.items() if v}
            data = run_cases.expand(c["payload"], d + "/home", w.work)
            data.setdefault("cwd", w.work)
            code, said = w.ask(data, [guard], env)
            who = {g for g, _ in warm.BLOCKED.findall(said)}
            want = {"allow": 0, "block": 2}[c["expect"]]
            if code != want or code == 2 and who - {guard} or c.get("says", "") not in said:
                out.append("%s: %s: wanted %s, got %s %s" % (guard, name, c["expect"], code, said[:160].replace("\n", " ")))
        out += ["no proof: " + x for x in w.prove()]
    return out


def cases(old, only=()):
    names, jobs = list(only) or changed(old), []
    print("changed since the last release: %s" % (", ".join(names) or "no guard"))
    for n in names or warm.SHELL[:1]:                   # with nothing changed one guard is asked, so that this never says nothing
        for f in sorted(glob.glob("%s/tests/%s.*cases.json" % (ROOT, n))):
            jobs += [(c["name"], n, c) for c in json.loads(text(f)) if sys.platform in c.get("platforms", [sys.platform])]
    k = int(os.environ.get("JOBS") or os.cpu_count() or 2)
    if os.environ.get("ONLY"):
        jobs = jobs[::int(os.environ["ONLY"])]
    with cf.ProcessPoolExecutor(k) as pool:
        bad = [x for got in pool.map(some, [jobs[i::k * 3] for i in range(k * 3)]) for x in got]
    for x in bad[:60]:
        print("WRONG " + re.sub(r"/var/tmp/\w+", "$BASE", x))
    print("%d cases of %d guards, %d wrong" % (len(jobs), len(names) or 1, len(bad)))
    return 1 if bad or not jobs else 0


if __name__ == "__main__":
    sys.exit(cases(os.path.abspath(sys.argv[2]), sys.argv[3:]))
