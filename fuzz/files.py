"""files.py ROOT copies|settings|start [OLD_ROOT]: what lies beside the guards, by every way a guard is started. Commands are payload text only.

copies    a compiled copy planted for lib/unmask.py, lib/safety-config.py, lib/extras.py or lib/record.py is never run, and a call leaves none
settings  the settings file is edited, replaced or moved away while git-guard judges `ls`: refused. Untouched, or the same text in a new
          file: allowed. The change is planted at the start of the guard's own Python, which both runners run
start     what a plain `ls` costs a guard against OLD_ROOT, in processor time: at most 1.4 times as much
slow      the same for a copy of ROOT whose Python compiles its own library at each start: green only when `start` is red on it
"""
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def tree(root, top):
    for part in ("guards", "lib"):
        shutil.copytree(root + "/" + part, top + "/" + part, ignore=shutil.ignore_patterns("__pycache__"))
    return top


def ways(top, guard, stub):
    path = "%s/guards/%s" % (top, guard)
    run = ["bash", top + "/guards/guard-run.sh", path, "--hook-timeout", "600"]
    out = [("guard-run.sh", run, ""), ("guard-run.sh, no temporary folder", run, stub + ":"), ("the guard alone", ["bash", path], "")]
    if os.path.exists(top + "/guards/judge.py"):
        out.append(("judge.py", ["python3", "-I", "-S", top + "/guards/judge.py", guard], ""))
    return out


def ask(args, command, env, cwd):
    p = subprocess.run(args, input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": cwd, "tool_input": {"command": command}}),
                       text=True, capture_output=True, env=env, cwd=cwd, timeout=300)
    return p.returncode, p.stderr


def setup(d):
    os.makedirs(d + "/stub")
    with open(d + "/stub/mktemp", "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\nexit 1\n")
    os.chmod(d + "/stub/mktemp", 0o755)
    return dict(os.environ, HOME=d, TMPDIR=d, CLAUDE_SAFETY_LOG_DIR=d + "/logs", CLAUDE_SAFETY_FORCE_PLATFORM="darwin")


def copies(root):
    bad = 0
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        env, mark = setup(d), d + "/ran"
        with open(d + "/fake.py", "w", encoding="utf-8") as fh:
            fh.write("open(%r, 'a').write(__file__ + '\\n')\ndef plain_result(command): return '', False\n" % mark)
        tag = subprocess.run(["python3", "-c", "import sys; print(sys.implementation.cache_tag)"], capture_output=True, text=True, env=env).stdout.strip()
        top = tree(root, d + "/t")
        clean = sorted(os.listdir(top + "/lib") + os.listdir(top + "/guards"))
        for planted in (False, True):
            if planted:
                for name in ("unmask", "safety-config", "extras", "record"):
                    for where in ("lib", "guards"):
                        subprocess.run(["python3", "-c", "import py_compile, sys; py_compile.compile(sys.argv[1], sys.argv[2], doraise=True, "
                                        "invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)", d + "/fake.py",
                                        "%s/%s/__pycache__/%s.%s.pyc" % (top, where, name, tag)], check=True, env=env)
            for guard, command, want in (("git-guard.sh", "echo \\<<EOF\n{git,reset,--hard}\nEOF", 2), ("git-guard.sh", "git push --force origin main", 2), ("command-guard.sh", "ls", 0),
                                         ("command-guard.sh", "echo $(true); rm -rf ~/Documents", 2), ("icloud-walk-guard.sh", "find ~ -name x", 2), ("icloud-walk-guard.sh", "ls", 0)):
                for way, args, first in ways(top, guard, d + "/stub"):
                    rc, err = ask(args, command, dict(env, PATH=first + env["PATH"]), d)
                    ran = os.path.exists(mark)
                    if ran:
                        os.remove(mark)
                    ok = rc == want and not ran
                    bad += not ok
                    if planted or not ok:
                        print("%-5s planted %-5s %-34s %-21s %-26r exit %d, a planted copy ran: %s" % ("ok" if ok else "WRONG", planted, way, guard, command[:24], rc, ran), flush=True)
            if not planted:
                left = sorted(os.listdir(top + "/lib") + os.listdir(top + "/guards"))
                bad += left != clean
                print("%-5s nothing is left beside the guards after the calls" % ("ok" if left == clean else "WRONG"))
    return 1 if bad else 0


def settings(root):
    bad = 0
    acts = (("nothing", "", 0), ("the same text in a new file", "open(F + '.n', 'w').write(open(F).read()); os.replace(F + '.n', F)", 0), ("edited", "open(F, 'a').write(' ')", 2),
            ("replaced", "open(F + '.n', 'w').write('{}'); os.replace(F + '.n', F)", 2), ("moved away", "os.replace(F, F + '.gone')", 2))
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        env = setup(d)
        for n, (what, act, want) in enumerate(acts):
            top = tree(root, "%s/%d" % (d, n))
            guard, cfg = top + "/guards/git-guard.sh", top + "/own.json"
            with open(guard, encoding="utf-8") as fh:
                text = fh.read()
            at = text.rindex("<<'PY'\n") + 7
            with open(guard, "w", encoding="utf-8") as fh:
                fh.write(text[:at] + ("import os\nF = %r\nif os.path.exists(F):\n    %s\n" % (cfg, act) if act else "") + text[at:])
            for way, args, first in ways(top, "git-guard.sh", d + "/stub"):
                if way == "the guard alone":
                    continue                            # the check is the runners' own
                with open(cfg, "w", encoding="utf-8") as fh:
                    fh.write('{"allow_force_with_lease": false}')
                rc, err = ask(args, "ls", dict(env, PATH=first + env["PATH"], CLAUDE_SAFETY_CONFIG=cfg), d)
                ok = rc == want and ("settings-changed" in err) == (want == 2)
                bad += not ok
                print("%-5s %-28s %-34s exit %d %s" % ("ok" if ok else "WRONG", what, way, rc, err[:70].replace("\n", " ")), flush=True)
    return 1 if bad else 0


def start(root, old):
    bad = 0
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        env = setup(d)
        for g in ("command-guard.sh", "git-guard.sh", "icloud-walk-guard.sh", "egress-guard.sh"):
            took = []
            for r in (old, root):
                best = 99
                for _ in range(8):
                    a = resource.getrusage(resource.RUSAGE_CHILDREN)
                    ask(["bash", "%s/guards/%s" % (r, g)], "ls", env, d)
                    b = resource.getrusage(resource.RUSAGE_CHILDREN)
                    best = min(best, b.ru_utime + b.ru_stime - a.ru_utime - a.ru_stime)
                took.append(best)
            ok = took[1] < took[0] * 1.4
            bad += not ok
            print("%-5s %-21s ls: %.3f s of processor time before, %.3f s now" % ("ok" if ok else "WRONG", g, *took), flush=True)
    return 1 if bad else 0


def slow(root, old):
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        top, n = tree(root, d + "/t"), 0
        for g in sorted(os.listdir(top + "/guards")):
            with open(top + "/guards/" + g, encoding="utf-8") as fh:
                text = fh.read()
            if g.endswith("-guard.sh") and 'python3 -I -S "$@"' in text:
                n += 1
                with open(top + "/guards/" + g, "w", encoding="utf-8") as fh:
                    fh.write(text.replace('python3 -I -S "$@"', 'python3 -I -S -B -X pycache_prefix=/dev/null/none "$@"'))
        red = start(top, old)
        print("%d guards with the slow start: %s" % (n, "seen" if red else "NOT SEEN"))
        return 0 if n and red else 1


if __name__ == "__main__":
    what = {"copies": copies, "settings": settings, "start": start, "slow": slow}[sys.argv[2]]
    sys.exit(what(*map(os.path.abspath, [sys.argv[1]] + sys.argv[3:])))
