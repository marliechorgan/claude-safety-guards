#!/usr/bin/env python3
"""run_cases.py: run every guard's test cases through the wrapper, as Claude Code would.

  python3 tests/run_cases.py [guard-name | case-file-name ...] [-v]

Each tests/<guard>.cases.json (or tests/<guard>.<topic>.cases.json, which judges <guard> too)
holds [{"name", "payload", "expect": "allow"|"block", "why"}], with optional "env" (a $TESTS in
a value becomes this tests folder), "platforms" (the sys.platform values a case applies to) and,
for PostToolUse
guards, "out" ("none"|"context"|"rewrite"), "contains" and "lacks" (text the output must or must
not hold). "says" is text the refusal a block prints must hold. "home" gives the case a home folder
of its own: {"Documents": "marker"} makes that folder and sets that extended attribute on it (macOS),
"" sets none, and "-> path" makes a link to another folder in the same home.
$HOME and $CWD inside a payload are replaced by a throwaway home and working directory, and
the guards run with HOME pointed there too, so no real file is ever read or touched. Guards
judge commands; nothing in a payload is executed. Exit 0 when every case matches.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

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


def make_home(base, folders):
    home = tempfile.mkdtemp(prefix="home-", dir=base)
    for name, mark in folders.items():
        path = os.path.join(home, name)
        if mark.startswith("-> "):
            os.symlink(os.path.join(home, mark[3:]), path)
            continue
        os.makedirs(path)
        if mark:
            subprocess.run(["/usr/bin/xattr", "-w", mark, "1", path], check=True)
    return home


def main(argv):
    verbose = "-v" in argv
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
    try:
        for f in files:
            stem = os.path.basename(f).split(".cases.json")[0]
            guard = stem.split(".")[0]      # command-guard.gaps.cases.json judges command-guard
            script = os.path.join(ROOT, "guards", guard + ".sh")
            if not os.path.exists(script):
                script = os.path.join(ROOT, "guards", guard + ".py")
            cases = json.load(open(f, encoding="utf-8"))
            gfail = grun = 0
            for c in cases:
                if "platforms" in c and sys.platform not in c["platforms"]:
                    continue  # a case about one OS's paths, such as macOS's /private spelling
                total += 1
                grun += 1
                chome = make_home(base, c["home"]) if "home" in c else home
                payload = expand(c["payload"], chome, cwd)
                payload.setdefault("cwd", cwd)
                cenv = dict(env, HOME=chome)
                cenv.update({k: v.replace("$TESTS", HERE) for k, v in c.get("env", {}).items()})
                p = subprocess.run(["bash", WRAPPER, script], input=json.dumps(payload),
                                   capture_output=True, text=True, env=cenv, cwd=cwd, timeout=30)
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
                if got != want:
                    fails += 1
                    gfail += 1
                    print(f"FAIL {stem} :: {c['name']}: expected {want}, got {got}")
                    if p.stderr.strip():
                        print("     " + p.stderr.strip().splitlines()[0][:200])
                elif verbose:
                    print(f"ok   {stem} :: {c['name']}")
            print(f"{stem}: {grun - gfail}/{grun} passed")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print(f"TOTAL {total - fails}/{total} passed")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
