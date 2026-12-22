#!/usr/bin/env python3
"""run_cases.py: run every guard's test cases through the wrapper, as Claude Code would.

  python3 tests/run_cases.py [guard-name | case-file-name ...] [-v] [-j N]

Each tests/<guard>.cases.json (or tests/<guard>.<topic>.cases.json, which judges <guard> too)
holds [{"name", "payload", "expect": "allow"|"block", "why"}], with optional "env" (a $TESTS in
a value becomes this tests folder), "platforms" (the sys.platform values a case applies to) and,
for PostToolUse
guards, "out" ("none"|"context"|"rewrite"), "contains" and "lacks" (text the output must or must
not hold). "says" is text the refusal a block prints must hold.
$HOME and $CWD inside a payload are replaced by a throwaway home and working directory, and
the guards run with HOME pointed there too, so no real file is ever read or touched. Guards
judge commands; nothing in a payload is executed. Exit 0 when every case matches.

-j N judges N cases at a time: every processor on a CI machine, 2 anywhere else. The answers are
printed in the order of the files whatever N is.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WRAPPER = os.path.join(ROOT, "guards", "guard-run.sh")


def expand(obj, home, cwd):
    if isinstance(obj, str):
        return obj.replace("$HOME", home).replace("$CWD", cwd)
    if isinstance(obj, list):
        return [expand(x, home, cwd) for x in obj]
    if isinstance(obj, dict):
        return {k: expand(v, home, cwd) for k, v in obj.items()}
    return obj


def judge(c, script, env, home, cwd):
    """Run one case. Returns (what it should be, what it was, the first line of what the guard said)."""
    payload = expand(c["payload"], home, cwd)
    payload.setdefault("cwd", cwd)
    cenv = dict(env, **{k: v.replace("$TESTS", HERE) for k, v in c.get("env", {}).items()})
    p = subprocess.run(["bash", WRAPPER, script], input=json.dumps(payload),
                       capture_output=True, text=True, env=cenv, cwd=cwd, timeout=60)
    got = {0: "allow", 2: "block"}.get(p.returncode, f"break(rc={p.returncode})")
    want = c["expect"]
    if "out" in c:
        # PostToolUse guards: what they print matters, not only the exit code.
        o = p.stdout.strip()
        kind = "none" if not o else ("rewrite" if "updatedToolOutput" in o else "context")
        missing = [x for x in c.get("contains", []) if x not in o]
        present = [x for x in c.get("lacks", []) if x in o]
        got += f"/{kind}" + "".join(f" missing:{x}" for x in missing) + "".join(f" has:{x}" for x in present)
        want += f"/{c['out']}"
    if "says" in c and c["says"] not in p.stderr:
        got += f" without saying: {c['says']}"
    return want, got, (p.stderr.strip().splitlines() or [""])[0][:200]


def main(argv):
    verbose = "-v" in argv
    workers = (os.cpu_count() or 2) if os.environ.get("CI") else 2
    if "-j" in argv:
        i = argv.index("-j")
        workers = max(1, int(argv[i + 1]))
        argv = argv[:i] + argv[i + 2:]
    names = [a for a in argv if not a.startswith("-")]
    files = sorted(glob.glob(os.path.join(HERE, "*.cases.json")))
    if names:
        files = [f for f in files if os.path.basename(f).split(".cases.json")[0] in names
                 or os.path.basename(f).split(".")[0] in names]
    if not files:
        print("no case files found", file=sys.stderr)
        return 2
    # Not under /tmp: that is a default delete root, so on Linux (where mkdtemp uses /tmp) every
    # path beside the fake TMPDIR would be allowed and cases about leaving TMPDIR would pass vacuously.
    parent = "/var/tmp" if os.access("/var/tmp", os.W_OK) else None
    base = tempfile.mkdtemp(prefix="safety-tests-", dir=parent)
    home, cwd, logs = (os.path.join(base, d) for d in ("home", "work", "logs"))
    for d in (home, cwd, logs):
        os.makedirs(d)
    env = {"HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin",
           "TMPDIR": os.path.join(base, "tmp"), "CLAUDE_SAFETY_LOG_DIR": logs,
           "CLAUDE_SAFETY_CONFIG": os.path.join(HERE, "config.test.json")}
    os.makedirs(env["TMPDIR"])
    total = fails = 0
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        for f in files:
            stem = os.path.basename(f).split(".cases.json")[0]
            guard = stem.split(".")[0]      # command-guard.gaps.cases.json judges command-guard
            script = os.path.join(ROOT, "guards", guard + ".sh")
            if not os.path.exists(script):
                script = os.path.join(ROOT, "guards", guard + ".py")
            cases = json.load(open(f, encoding="utf-8"))
            # a case about one OS's paths, such as macOS's /private spelling, runs on that OS only
            cases = [c for c in cases if "platforms" not in c or sys.platform in c["platforms"]]
            grun = len(cases)
            total += grun
            gfail = 0
            for c, (want, got, said) in zip(cases, pool.map(lambda c: judge(c, script, env, home, cwd), cases)):
                if got != want:
                    fails += 1
                    gfail += 1
                    print(f"FAIL {stem} :: {c['name']}: expected {want}, got {got}")
                    if said:
                        print("     " + said)
                elif verbose:
                    print(f"ok   {stem} :: {c['name']}")
            print(f"{stem}: {grun - gfail}/{grun} passed")
    finally:
        pool.shutdown(cancel_futures=True)
        shutil.rmtree(base, ignore_errors=True)
    print(f"TOTAL {total - fails}/{total} passed")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
