#!/usr/bin/env python3
"""test_work_grows.py [SECONDS]: the work credential-guard does for a script grows in step with the script, and no faster.

Counted in function calls, not in time, so that a busy machine changes nothing. Scripts that move, copy and link files, with 10, 20 and 40
steps, in a folder that exists and in one that is gone (a worktree removed under a session), there also after `cd ..`; then random ones,
whose moves go round in circles. The guard's Python is loaded once and reads the texts; nothing in them is run."""
import json
import os
import random
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHAPES = {
    "moves to one folder": lambda i: "mv part%d/*.md old/$T/" % i, "there and back": lambda i: "mv a%d b/; mv b/a%d a%d" % (i, i, i), "a chain": lambda i: "mv f%d f%d" % (i, i + 1),
    "a chain from a key": lambda i: ("cp ~/.ssh/id_rsa f0; " if not i else "") + "mv f%d f%d" % (i, i + 1), "into itself": lambda i: "cp -r rep/$T rep/$T/%d" % i, "in a circle": lambda i: "mv a b/%d; mv b a/%d" % (i, i),
    "links": lambda i: "ln -s k%d k%d" % (i + 1, i), "braces": lambda i: "mv {a,b,c}%d/{x,y}.txt d%d/" % (i, i), "a loop": lambda i: "for f in d%d/*; do mv $f e/; done" % i,
    "names in braces": lambda i: "cp d1/{a%d.json,b.txt,c.txt,d.txt,e.txt,f.txt,g.md} ." % i,
    "links to the home folder": lambda i: "ln -s ~ h%d; mv h%d g%d" % (i, i, i)}
WORDS = ["a", "b", "rep", "rep/$T", "$T", "rep.old", "out", "out/x", "*.md", "*", "rep/*", "$D", "$D/*", '"$D"/', "{a,b,c}", "{a,b}-{c,d}.txt", "../x", "./", "rep/{a,b,c,d}/", "a b c d e", "~/.ssh", "~", "k"]
LINES = ["mv %s %s", "mv %s %s", "mv %s %s %s", "mkdir -p %s", "for f in %s; do mv $f %s; done", "cp -r %s %s", "mv -t %s %s", "cat %s", "ls %s", "ln -s %s %s", "D=%s", "cd %s", "mv %s %s && mv %s %s", "head -2 %s"]


def main(seconds):
    with open(ROOT + "/guards/credential-guard.sh", encoding="utf-8") as fh:
        code = fh.read()
    code = code[code.index("<<'PY'\n") + 7:code.rindex("\nPY\n")]
    code, n = re.subn(r"(?m)^start_budget\(\)", "pass", code[:code.index("try:\n    ctx = Ctx([SESSION_CWD], {})")])
    assert n == 1
    bad = 0
    with tempfile.TemporaryDirectory(dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None) as d:
        os.environ.update(HOME=d, CG_PATHS_SET="0")
        with open(d + "/in", "w", encoding="utf-8") as fh:
            json.dump({"tool_name": "Bash", "cwd": d, "tool_input": {"command": "ls"}}, fh)
        fd = os.open(d + "/in", os.O_RDONLY)
        if fd != 3:
            os.dup2(fd, 3)
        space = {"__name__": "guard"}
        exec(compile(code, "guard", "exec"), space)

        def work(text, folder=d):
            calls = [0]

            def count(_frame, event, _arg):
                calls[0] += event == "call"
            space["FINDINGS"][:] = []
            ctx = space["Ctx"]([folder], {})
            ctx.pending_cd = None
            sys.setprofile(count)
            try:
                space["scan"](text, ctx)
            except space["Unsplit"]:
                pass
            finally:
                sys.setprofile(None)
            return calls[0]
        gone = d + "/none/a/b"
        for name, shape, folder, first in [(n, s, f, c) for f, c in ((d, ""), (gone, ""), (gone, "cd .. && ")) for n, s in SHAPES.items()]:
            got = [work(first + "T=2026-01-01\n" + "\n".join(shape(i) for i in range(k)) + "\ncat a f%d old/$T/x k0 e/* g0/x" % k, folder) for k in (10, 20, 40)]
            ok = got[1] < 2.6 * got[0] and got[2] < 2.6 * got[1]
            bad += not ok
            print("%-5s %-26s %-28s %s calls for 10, 20 and 40 steps" % ("ok" if ok else "FAIL", name, "" if folder == d else first + "(the folder is gone)", got))
        r, end, most, n = random.Random(5), time.monotonic() + seconds, (0, ""), 0
        while time.monotonic() < end or n < 200:
            text = r.choice(("", "", "cd .. && ")) + "T=2026-01-01\n" + "\n".join(x % tuple(r.choice(WORDS) for _ in range(x.count("%s"))) for x in (r.choice(LINES) for _ in range(9)))
            most, n = max(most, (work(text, r.choice((d, gone))), text)), n + 1
        ok = most[0] < 200000
        bad += not ok
        print("%-5s %d random scripts of nine lines, at most %d calls%s" % ("ok" if ok else "FAIL", n, most[0], "" if ok else ":\n" + most[1]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(float(sys.argv[1]) if len(sys.argv) > 1 else 20))
