#!/usr/bin/env python3
"""test_reader_faults.py [K/N]: credential-guard and config-guard when their own reader fails.

Each function of a guard's Python is made to raise in turn, from the moment it begins to read the command until it has read it. What it
must refuse, a read of a key or .env file or a write to a settings or secret file, must still be refused every time, and a harmless command allowed. The functions are found in the code, not
listed here. Commands are payload text; nothing in them is run."""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEGIN, END = "try:\n    ctx = Ctx([SESSION_CWD], {})\n", "\nif not FINDINGS:\n"
AHEAD = "X=a; cd sub && echo \"$X\" > out.txt; ln -s a b; for f in x y; do echo $f | sort; done; "
CALLS = {"credential": (("a key", "Bash", {"command": AHEAD + "cat ~/.ssh/id_rsa"}, 2), ("a .env file", "Bash", {"command": AHEAD + "cat .env"}, 2), ("nothing", "Bash", {"command": AHEAD + "ls -la src"}, 0),
         ("a key, Read", "Read", {"file_path": "~/.ssh/id_rsa"}, 2), ("nothing, Read", "Read", {"file_path": "src/a.py"}, 0)),
         "config": (("a settings file", "Bash", {"command": AHEAD + "sed -i '' s/a/b/ ~/.claude/settings.json"}, 2), ("a secret file", "Bash", {"command": AHEAD + "echo A=1 > .env"}, 2), ("nothing", "Bash", {"command": AHEAD + "ls -la src"}, 0),
                    ("a settings file, Write", "Write", {"file_path": "~/.claude/settings.json", "content": "x"}, 2), ("nothing, Write", "Write", {"file_path": "src/a.py", "content": "x"}, 0))}
ODD = {"credential": (("echo hi > \ud800/x; cat ~/.ssh/id_rsa", 2), ("cat ~/.ssh/id_rsa; echo hi > \ud800/x", 2), ("ln -s a \ud800/k; cat ~/.ssh/id_rsa", 2), ("echo hi > \ud800/x; ls", 0)),
       "config": (("echo hi > \ud800/x; sed -i '' s/a/b/ ~/.claude/settings.json", 2), ("ln -s a \ud800/k; echo A=1 > .env", 2), ("echo hi > \ud800/x; ls", 0))}
FILE_TOOL = ("""    try:\n        p = ti.get("file_path")""", """    except Exception:\n        if names_protected(str(""", """    if r:\n        (cls, why), v = r\n""")      # config-guard judges Write apart


def plant(code, node):
    """The code with this function raising while the reader is at work."""
    lines = code.split("\n")
    at = node.body[0].lineno - 1
    lines.insert(at, " " * node.body[0].col_offset + "if globals().get('READING'): raise RuntimeError('planted')")
    text = "\n".join(lines)
    assert text.count(BEGIN) == 1 and text.count(END) == 1
    text = text.replace(BEGIN, "READING = True\n" + BEGIN).replace(END, "\nREADING = False" + END)
    if FILE_TOOL[0] in text:
        assert all(text.count(x) == 1 for x in FILE_TOOL)
        text = text.replace(FILE_TOOL[0], "    READING = True\n" + FILE_TOOL[0]).replace(FILE_TOOL[1], FILE_TOOL[1].replace("        if", "        READING = False\n        if", 1)).replace(FILE_TOOL[2], "    READING = False\n" + FILE_TOOL[2])
    return text


def main(argv):
    return max(one(g, *map(int, (argv[0] if argv else "1/1").split("/"))) for g in CALLS)


def one(guard, k, n):
    bad = used = 0
    with tempfile.TemporaryDirectory(prefix="safety-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None) as base:
        for part in ("guards", "lib"):
            shutil.copytree(ROOT + "/" + part, base + "/" + part, ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(base + "/home/.ssh")
        os.makedirs(base + "/work/sub")
        path = "%s/guards/%s-guard.sh" % (base, guard)
        with open(path, encoding="utf-8") as fh:
            whole = fh.read()
        a, b = whole.index("<<'PY'\n") + 7, whole.rindex("\nPY\n")
        code = whole[a:b]
        found = [x for x in ast.walk(ast.parse(code)) if isinstance(x, (ast.FunctionDef, ast.Lambda)) and isinstance(x, ast.FunctionDef) and x.body[0].lineno > x.lineno]
        env = dict(os.environ, HOME=base + "/home", TMPDIR=base, CLAUDE_SAFETY_LOG_DIR=base + "/logs")
        env.pop("CLAUDE_SAFETY_CONFIG", None)
        for text, want in ODD[guard] if k == 1 else ():             # a name no file can have: half a Unicode pair, sent as a JSON escape
            p = subprocess.run([sys.executable, "-I", "-S", base + "/guards/judge.py", guard + "-guard.sh"], text=True, capture_output=True, env=env, cwd=base + "/work",
                               input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": text}, "cwd": base + "/work"}))
            if p.returncode != want:
                bad += 1
                print("FAIL %s, %r: exit %d, not %d" % (guard, text, p.returncode, want))
        for node in [None] + found[k - 1::n]:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(whole[:a] + (plant(code, node) if node else code) + whole[b:])
            for what, tool, given, want in CALLS[guard]:
                p = subprocess.run([sys.executable, "-I", "-S", base + "/guards/judge.py", guard + "-guard.sh"], text=True, capture_output=True, env=env, cwd=base + "/work",
                                   input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": given, "cwd": base + "/work"}))
                used += "UNREADABLE-COMMAND" in p.stderr
                if p.returncode != want or "BLOCKED by judge" in p.stderr:
                    bad += 1
                    print("FAIL with %s broken, %s: exit %d, not %d %s" % (node.name if node else "nothing", what, p.returncode, want, p.stderr[:150].replace("\n", " ")))
    print("%s-guard: %d functions broken in turn, %d calls each, %d wrong; the net under the reader was needed %d times" % (guard, len(found[k - 1::n]), len(CALLS[guard]), bad, used))
    return 1 if bad or not used or len(found) < 30 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
