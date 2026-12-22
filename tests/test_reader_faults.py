#!/usr/bin/env python3
"""test_reader_faults.py [K/N]: credential-guard when its own reader fails.

Each function of the guard's Python is made to raise in turn, from the moment it begins to read the command until it has read it. A read
of a key and one of a .env file must still be refused every time, and a harmless command allowed. The functions are found in the code, not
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
CALLS = (("a key", "Bash", {"command": AHEAD + "cat ~/.ssh/id_rsa"}, 2), ("a .env file", "Bash", {"command": AHEAD + "cat .env"}, 2), ("nothing", "Bash", {"command": AHEAD + "ls -la src"}, 0),
         ("a key, Read", "Read", {"file_path": "~/.ssh/id_rsa"}, 2), ("nothing, Read", "Read", {"file_path": "src/a.py"}, 0))


def plant(code, node):
    """The code with this function raising while the reader is at work."""
    lines = code.split("\n")
    at = node.body[0].lineno - 1
    lines.insert(at, " " * node.body[0].col_offset + "if globals().get('READING'): raise RuntimeError('planted')")
    text = "\n".join(lines)
    assert text.count(BEGIN) == 1 and text.count(END) == 1
    return text.replace(BEGIN, "READING = True\n" + BEGIN).replace(END, "\nREADING = False" + END)


def main(argv):
    k, n = map(int, (argv[0] if argv else "1/1").split("/"))
    bad = used = 0
    with tempfile.TemporaryDirectory(prefix="safety-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None) as base:
        for part in ("guards", "lib"):
            shutil.copytree(ROOT + "/" + part, base + "/" + part, ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(base + "/home/.ssh")
        os.makedirs(base + "/work/sub")
        path = base + "/guards/credential-guard.sh"
        with open(path, encoding="utf-8") as fh:
            whole = fh.read()
        a, b = whole.index("<<'PY'\n") + 7, whole.rindex("\nPY\n")
        code = whole[a:b]
        found = [x for x in ast.walk(ast.parse(code)) if isinstance(x, (ast.FunctionDef, ast.Lambda)) and isinstance(x, ast.FunctionDef) and x.body[0].lineno > x.lineno]
        env = dict(os.environ, HOME=base + "/home", TMPDIR=base, CLAUDE_SAFETY_LOG_DIR=base + "/logs")
        env.pop("CLAUDE_SAFETY_CONFIG", None)
        for node in [None] + found[k - 1::n]:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(whole[:a] + (plant(code, node) if node else code) + whole[b:])
            for what, tool, given, want in CALLS:
                p = subprocess.run([sys.executable, "-I", "-S", base + "/guards/judge.py", "credential-guard.sh"], text=True, capture_output=True, env=env, cwd=base + "/work",
                                   input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": given, "cwd": base + "/work"}))
                used += "UNREADABLE-COMMAND" in p.stderr
                if p.returncode != want or "BLOCKED by judge" in p.stderr:
                    bad += 1
                    print("FAIL with %s broken, %s: exit %d, not %d %s" % (node.name if node else "nothing", what, p.returncode, want, p.stderr[:150].replace("\n", " ")))
    print("%d functions broken in turn, %d calls each, %d wrong; the net under the reader was needed %d times" % (len(found[k - 1::n]), len(CALLS), bad, used))
    return 1 if bad or not used or len(found) < 30 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
