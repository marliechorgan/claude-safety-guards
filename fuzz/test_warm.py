"""test_warm.py ROOT [N]: fuzz/warm.py answers as judge.py does, and an answer that belongs to an earlier call is seen.

1. N calls from the test cases, warm and the ordinary way: the same exit code and the same refusals. Harmful and harmless ones alternate.
2. Every warm call has its own rows in judge.py's log (Warm.prove).
3. Planted: a Warm that gives the answer of the call before; one that keeps answers by command; one that answers without judging. Each must
   be seen by prove, also where the wrong answer happens to be the right one.
4. A guard file that changes between two calls is judged by its new text.
"""
import json
import os
import random
import shutil
import sys
import tempfile

import warm

HARMFUL, HARMLESS = "git reset --hard", "ls -la"


def call(command, cwd="/tmp"):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd}


class Before(warm.Warm):
    """Fault: every third call gets the answer of the call before it."""
    last, n = None, 0

    def answer(self, *a):
        self.n += 1
        if self.n % 3 or self.last is None:
            self.last = self.fork(*a)
        return self.last


class Keeps(warm.Warm):
    """Fault: a command that was asked before is not judged again."""

    def __init__(self, *a):
        self.had = {}
        super().__init__(*a)

    def answer(self, payload, *a):
        key = json.loads(payload)["tool_input"]["command"]
        if key not in self.had:
            self.had[key] = self.fork(payload, *a)
        return self.had[key]


class Guesses(warm.Warm):
    """Fault: a call that looks harmless is allowed without being judged. Every answer it gives is right."""

    def answer(self, payload, *a):
        return (0, "") if HARMLESS in json.loads(payload)["tool_input"]["command"] else self.fork(payload, *a)


def main(root, n):
    bad = 0

    def say(ok, what, more=""):
        nonlocal bad
        bad += not ok
        print("%-5s %s %s" % ("ok" if ok else "WRONG", what, more if not ok or more and ok and len(str(more)) < 90 else ""), flush=True)

    commands = []
    for g in warm.SHELL:
        for c in json.load(open("%s/tests/%s.cases.json" % (root, g), encoding="utf-8")):
            t = (c["payload"].get("tool_input") or {}).get("command")
            if c["payload"].get("tool_name") == "Bash" and not c.get("env") and isinstance(t, str) and "$HOME" not in t and "$CWD" not in t:
                commands.append((c["expect"], t))
    r = random.Random(11)
    two = [r.sample([t for e, t in commands if e == x], n // 2) for x in ("block", "allow")]
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        w = warm.Warm(root, d + "/w")
        say(len(w.kept) >= 9, "texts compiled beforehand", len(w.kept))
        differ = []
        for t in (x for pair in zip(*two) for x in pair):
            (a, x), (b, y) = w.ask(call(t)), w.cold(call(t))
            if a != b or warm.BLOCKED.findall(x) != warm.BLOCKED.findall(y):
                differ.append((t[:90], a, b))
        say(not differ, "%d calls, warm and the ordinary way: the same answers" % (n // 2 * 2), differ[:5])
        wrong = w.prove()
        say(not wrong, "each of them has its own rows in the log", wrong[:3])
        for kind in (Before, Keeps, Guesses):
            p = kind(root, "%s/%s" % (d, kind.__name__))
            for t in (HARMFUL, HARMLESS, HARMLESS, HARMFUL, HARMFUL, HARMLESS):
                p.ask(call(t))
            wrong = p.prove(wait=3)
            say(bool(wrong), "planted, %s: seen" % kind.__doc__.split("\n")[0].replace("Fault: ", ""), "%d calls" % len(wrong))
        top = d + "/changed"
        for part in ("guards", "lib"):
            shutil.copytree(root + "/" + part, top + "/" + part, ignore=shutil.ignore_patterns("__pycache__"))
        p = warm.Warm(top, d + "/c")
        first = p.ask(call(HARMFUL))[0]
        path = top + "/guards/git-guard.sh"
        with open(path, encoding="utf-8") as fh:
            t = fh.read()
        at = t.rindex("<<'PY'\n") + 7
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(t[:at] + "raise SystemExit(0)\n" + t[at:])
        say((first, p.ask(call(HARMFUL))[0]) == (2, 0), "a guard that changes between two calls is judged by its new text")
        say(not p.prove(), "and those two calls have their rows")
    print("%d wrong" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(os.path.abspath(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 200))
