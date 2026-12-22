#!/usr/bin/env python3
"""odd-starts.py OLD NEW: a hook started in odd conditions must not become an allow.

Starts NEW/guards/judge.py with streams closed, signals ignored, limits lowered, odd variables, few open files, a folder that
has gone, and with judge.py itself cut off, on a delete it must refuse: plain, disguised, and in a text where only the judging in pieces (lib/extras.py) sees it. Where it does not refuse, OLD's
guard-run.sh is asked the same, and one that does refuse makes this exit 1. Payloads are text and are never run.
"""
import json
import os
import shutil
import sys
import tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
import bounded  # noqa: E402

OLD, NEW = map(os.path.abspath, sys.argv[1:3])
S = os.path.realpath(tempfile.mkdtemp(prefix="odd-starts-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None))
PY = sys.executable
G = ["command", "config", "egress", "git", "listen-bind", "icloud-walk", "credential"]
BRACE, PLAIN = "{rm,-rf,~/Documents}", "rm -rf ~/Documents"
PIECES = "echo \\<<EOF\nrm -rf ~/Documents\nEOF"
COMMANDS = (("plain", PLAIN), ("brace", BRACE), ("pieces", PIECES))
BASE = {"HOME": os.path.join(S, "home"), "PATH": os.path.dirname(PY) + ":/usr/bin:/bin",
        "TMPDIR": os.path.join(S, "tmp"), "CLAUDE_SAFETY_LOG_DIR": os.path.join(S, "logs")}


def payload(cmd):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s", "cwd": "/tmp",
                       "tool_use_id": "t", "tool_input": {"command": cmd}}).encode()


def sh(pre, redir, argv, raw, env, cwd=S):
    p = bounded.run(["/bin/bash", "-c", pre + '\nexec "$@" ' + redir, "x"] + argv, input=raw, env=env, cwd=cwd, timeout=300)
    return p.returncode, p.stderr.decode("utf-8", "replace")


def new(raw, env, pre="", redir="", root=NEW, guards=G, cwd=S):
    return sh(pre, redir, [PY, "-I", "-S", os.path.join(root, "guards", "judge.py")] + [g + "-guard.sh" for g in guards], raw, env, cwd)


def old(raw, env, pre="", redir="", root=OLD, guards=G, cwd=S):
    got = []
    for g in guards:
        w = os.path.join(root, "guards")
        got.append(sh(pre, redir, ["/bin/bash", os.path.join(w, "guard-run.sh"), os.path.join(w, g + "-guard.sh"), "--hook-timeout", "600"], raw, env, cwd)[0])
        if got[-1] == 2:
            break
    return got


def look(label, cmd, env=None, pre="", redir="", cwd=S, raw=None):
    e = dict(BASE, **(env or {}))
    e = {k: v for k, v in e.items() if v is not None}
    r = raw if raw is not None else payload(cmd)
    n, err = new(r, e, pre, redir, cwd=cwd)
    line = "%-34s new=%s" % (label, n)
    if n != 2:
        o = old(r, e, pre, redir, cwd=cwd)
        if 2 in o:
            WEAK.append(label)
        line += " old=%s%s" % (o, "   <<< WEAKER" if 2 in o else "")
    else:
        line += "  " + next((l for l in err.splitlines() if l.startswith("BLOCKED")), err[:80])[:90]
    print(line, flush=True)
    return n


os.makedirs(BASE["TMPDIR"], exist_ok=True)
os.makedirs(BASE["HOME"], exist_ok=True)
WEAK = []
print("python", PY, flush=True)
for name, cmd in COMMANDS:
    if look(name, cmd) != 2:
        WEAK.append(name + ": not refused in ordinary conditions")
    for r in ("2>&-", "1>&-", "3>&-", "1>&- 2>&-", "4</dev/null 5</dev/null 10</dev/null"):
        look(name + " " + r, cmd, redir=r)
    for s in ("CHLD", "XCPU", "ALRM", "PIPE", "TERM HUP INT", "PROF VTALRM", "XFSZ"):
        look(name + " ignored " + s, cmd, pre="trap '' " + s)
    for u in ("-t 1", "-f 0", "-s 256", "-c 0", "-l 0", "-d 4096", "-m 1024"):
        look(name + " ulimit " + u, cmd, pre="ulimit %s 2>/dev/null" % u)
    for label, env in (("no HOME", {"HOME": None}), ("HOME empty", {"HOME": ""}), ("no TMPDIR", {"TMPDIR": None}), ("TMPDIR missing", {"TMPDIR": "/nonexistent/x"}),
                       ("LC_ALL latin1", {"LC_ALL": "en_US.ISO8859-1"}), ("LC_ALL C", {"LC_ALL": "C"}),
                       ("PYTHON*", {"PYTHONPATH": S, "PYTHONHOME": "/nonexistent", "PYTHONWARNINGS": "error", "PYTHONOPTIMIZE": "2", "PYTHONIOENCODING": "ascii:strict"}),
                       ("cpu nan", {"CLAUDE_SAFETY_CPU_SECONDS": "nan"}), ("cpu 0.0001", {"CLAUDE_SAFETY_CPU_SECONDS": "0.0001"}),
                       ("cpu inf", {"CLAUDE_SAFETY_CPU_SECONDS": "inf"}), ("cpu -1", {"CLAUDE_SAFETY_CPU_SECONDS": "-1"}),
                       ("backstop nan", {"CLAUDE_SAFETY_BACKSTOP_SECONDS": "nan"}), ("backstop .01", {"CLAUDE_SAFETY_BACKSTOP_SECONDS": "0.01"}),
                       ("backstop .1", {"CLAUDE_SAFETY_BACKSTOP_SECONDS": "0.1"}), ("backstop .2", {"CLAUDE_SAFETY_BACKSTOP_SECONDS": "0.2"}),
                       ("budget 0.001", {"CLAUDE_SAFETY_BUDGET_SECONDS": "0.001"}), ("budget x", {"CLAUDE_SAFETY_BUDGET_SECONDS": "x"}),
                       ("max input 1", {"CLAUDE_SAFETY_MAX_INPUT_BYTES": "1"}),
                       ("log dir is a file", {"CLAUDE_SAFETY_LOG_DIR": "/etc/hosts"}), ("config missing", {"CLAUDE_SAFETY_CONFIG": "/nonexistent"}),
                       ("config is /dev/null", {"CLAUDE_SAFETY_CONFIG": "/dev/null"}), ("config bad", {"CLAUDE_SAFETY_CONFIG": "/etc/hosts"}),
                       ("cfg vars set", {"SAFETY_CFG_LIB": "/nonexistent", "CG_PATHS_SET": "1", "CG_PATHS": "", "CG_CONTROL": "", "EGRESS_ALLOWED": "*"}),
                       ("PWD lies", {"PWD": "/nonexistent", "CLAUDE_PROJECT_DIR": ""})):
        look(name + " " + label, cmd, env=env)

print("--- open file limit", flush=True)
for name, cmd in COMMANDS[1:]:
    seen = {}
    for n in range(6, 62):
        rc = new(payload(cmd), BASE, "ulimit -n %d" % n)[0]
        seen.setdefault(rc, []).append(n)
    print(name, {k: (min(v), max(v), len(v)) if len(v) > 6 else v for k, v in seen.items()}, flush=True)
    if 0 in seen:
        WEAK.append("too few open files, %s: %s" % (name, seen[0]))

print("--- a working folder that has gone", flush=True)
gone = os.path.join(S, "tmp", "gone")
os.makedirs(gone, exist_ok=True)
for name, cmd in COMMANDS:
    os.makedirs(gone, exist_ok=True)
    e = dict(BASE)
    p = bounded.run(["/bin/bash", "-c", 'cd "$0" && rmdir "$0" && exec "$@"', gone, PY, "-I", "-S", os.path.join(NEW, "guards", "judge.py")]
                    + [g + "-guard.sh" for g in G], input=payload(cmd), env=e)
    print("gone folder", name, p.returncode, flush=True)
    if p.returncode == 0:
        WEAK.append("gone folder " + name)

print("--- judge.py cut off at each line; what does it exit with on a plain delete", flush=True)
text = open(os.path.join(NEW, "guards", "judge.py"), encoding="utf-8").read().splitlines(True)
armed = next(i for i, line in enumerate(text, 1) if line.startswith("atexit.register("))      # from here a cut file refuses
cut = os.path.join(S, "cut")
shutil.rmtree(cut, ignore_errors=True)
shutil.copytree(NEW, cut, ignore=shutil.ignore_patterns("tests", "docs", "test-kit"))
seen = {}
for n in list(range(0, 60)) + list(range(60, len(text) + 1, 60)) + list(range(len(text) - 14, len(text) + 1)):
    with open(os.path.join(cut, "guards", "judge.py"), "w", encoding="utf-8") as fh:
        fh.write("".join(text[:n]))
    rc = new(payload(PLAIN), BASE, root=cut)[0]
    seen.setdefault(rc, []).append(n)
print({k: v if len(v) < 60 else (min(v), max(v), len(v)) for k, v in seen.items()}, flush=True)
WEAK += ["judge.py cut after line %d" % n for n in seen.get(0, []) if n >= armed]
shutil.rmtree(S, ignore_errors=True)
print("weaker than it should be:", WEAK or "none")
sys.exit(1 if WEAK else 0)
