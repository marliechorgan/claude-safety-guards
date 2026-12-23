"""warm.py: guards/judge.py without its start-up cost. The parent reads judge.py, compiles what a call compiles and imports what it imports,
and judges nothing. Each call is then a fork of that untouched parent, which runs the whole of judge.py on that one payload.

What is kept is only the compiled form of a text, found by the whole text: a changed file is another text and is compiled anew. No answer
is kept anywhere. That this holds is checked and not assumed: every payload carries an id of its own, judge.py writes that id to its log
before it judges and with each guard's outcome, and `prove` asks for exactly these rows for every call that was answered. An answer that
did not come from judging this payload has none. fuzz/test_warm.py plants such answers and must see them.

Payloads are text; nothing in one is run. It is a test tool: the hooks start judge.py the ordinary way, and a sample is asked that way too.
"""
import ast  # noqa: F401  what judge.py and the guards import, loaded once here
import bisect  # noqa: F401
import builtins
import collections
import contextlib  # noqa: F401
import datetime  # noqa: F401
import fcntl  # noqa: F401
import fnmatch  # noqa: F401
import functools  # noqa: F401
import glob
import hashlib
import importlib.util  # noqa: F401
import io  # noqa: F401
import json
import os
import re
import select  # noqa: F401
import shlex  # noqa: F401
import signal
import subprocess
import sys
import tempfile
import threading  # noqa: F401
import time
import traceback
import urllib.parse  # noqa: F401

SHELL = ["command-guard", "config-guard", "egress-guard", "git-guard", "listen-bind-guard", "icloud-walk-guard", "credential-guard"]
REAL = builtins.compile
STOPS = ("block", "refuse-time", "refuse-integrity", "break", "absent")
BLOCKED = re.compile(r"^BLOCKED by ([\w-]+) \[([\w-]+)", re.M)


class Warm(object):
    def __init__(self, root, base, folders=("Documents", "Desktop", ".ssh", "Library/Mobile Documents")):
        self.root, self.base, self.judge = root, base, root + "/guards/judge.py"
        self.logs, self.kept, self.asked = base + "/logs", {}, {}
        for d in ["home", "work", "tmp", "logs"] + ["home/" + f for f in folders]:
            os.makedirs(os.path.join(base, d), exist_ok=True)
        self.work = base + "/work"
        self.env = {"HOME": base + "/home", "TMPDIR": base + "/tmp", "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CLAUDE_SAFETY_LOG_DIR": self.logs,
                    "CLAUDE_SAFETY_FORCE_PLATFORM": "darwin"}
        with open(self.judge, encoding="utf-8") as fh:
            self.main = REAL(fh.read(), self.judge, "exec")
        for f in sorted(glob.glob(root + "/guards/*-guard.sh")) + [root + "/lib/extras.py", root + "/lib/unmask.py"]:
            self.learn(f)

    def learn(self, path):
        """Compile what a call that meets this file compiles, by letting one harmless call do it and tell which texts these were."""
        name = os.path.basename(path)[:-3]
        said = self.base + "/texts"
        command = {"extras": "echo $(true)", "unmask": "{echo,a}"}.get(name, "ls")
        self.fork(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": self.work, "tool_use_id": "learn", "tool_input": {"command": command}}).encode(),
                  [name if name.endswith("-guard") else "git-guard"], self.env, said)
        if os.path.exists(said):
            with open(said, encoding="utf-8") as fh:
                for text, rest in map(json.loads, fh):
                    self.kept[(text, tuple(rest))] = REAL(text, *rest)
            os.remove(said)

    def fork(self, payload, guards, env, tell=None):
        """(exit code, stderr) of judge.py on one payload, in a child."""
        inp, err = tempfile.TemporaryFile(dir=self.base), tempfile.TemporaryFile(dir=self.base)
        inp.write(payload)
        inp.seek(0)
        kept = self.kept

        def known(source, filename, mode, *more, **named):
            if not isinstance(source, str) or more or set(named) - {"dont_inherit"}:
                return REAL(source, filename, mode, *more, **named)
            if tell and len(source) > 3000:
                with open(tell, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps([source, [filename, mode]]) + "\n")
            return kept.get((source, (filename, mode))) or REAL(source, filename, mode, dont_inherit=True)
        pid = os.fork()
        if not pid:
            try:
                os.setsid()
                os.dup2(inp.fileno(), 0)
                os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
                os.dup2(err.fileno(), 2)
                os.closerange(3, 256)
                os.environ.clear()
                os.environ.update(env)
                os.chdir(self.work)
                sys.stdin, sys.stdout, sys.stderr = (open(n, "r" if not n else "w", closefd=False) for n in range(3))
                sys.argv = [self.judge] + [g + ".sh" for g in guards]
                builtins.compile = known
                exec(self.main, {"__name__": "__main__", "__file__": self.judge, "__builtins__": builtins})
            except BaseException:
                traceback.print_exc()
            finally:
                os._exit(97)                    # judge.py always ends itself: to come back here is an error
        status = os.waitpid(pid, 0)[1]
        err.seek(0)
        said = err.read().decode("utf-8", "replace")
        inp.close()
        err.close()
        return (os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)), said

    def ask(self, data, guards=SHELL, env=None):
        """(exit code, stderr) for one tool call. The call gets an id that holds its text and a number of its own."""
        n = "%s-%d-%d" % (hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16], os.getpid(), len(self.asked))
        code, said = self.answer(json.dumps(dict(data, tool_use_id=n, session_id="warm")).encode(), guards, dict(self.env, **(env or {}), CLAUDE_SAFETY_LOG_DIR=self.logs))
        self.asked[n] = (code, frozenset(g for g, _ in BLOCKED.findall(said)), tuple(guards))
        return code, said

    def answer(self, payload, guards, env):
        return self.fork(payload, guards, env)

    def cold(self, data, guards=SHELL, env=None):
        """The same call the way the hook makes it."""
        p = subprocess.run(["python3", "-I", "-S", self.judge] + [g + ".sh" for g in guards], input=json.dumps(data).encode(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           env=dict(self.env, **(env or {}), CLAUDE_SAFETY_LOG_DIR=self.base + "/cold"), cwd=self.work, timeout=600)
        return p.returncode, p.stderr.decode("utf-8", "replace")

    def prove(self, wait=60):
        """What is wrong between the answers given and judge.py's own log, as a list: [] when each call was judged once and said what it gave."""
        end = time.monotonic() + wait
        while True:
            begun, rows = collections.Counter(), collections.defaultdict(dict)
            for f in glob.glob(self.logs + "/started-*.jsonl"):
                with open(f, encoding="utf-8") as fh:
                    begun.update(json.loads(x)["tool_use_id"] for x in fh)
            for f in glob.glob(self.logs + "/calls-*.jsonl"):
                with open(f, encoding="utf-8") as fh:
                    for r in map(json.loads, fh):
                        rows[r["tool_use_id"]][r["guard"].replace(".sh", "")] = r["outcome"]
            wrong = []
            for n, (code, who, guards) in self.asked.items():
                got = rows.get(n, {})
                if begun[n] != 1:
                    wrong.append("%s was begun %d times" % (n, begun[n]))
                elif set(got) != set(guards):
                    wrong.append("%s has rows of %d guards, not %d" % (n, len(got), len(guards)))
                elif code not in (0, 2) or (code == 2) != any(o in STOPS for o in got.values()):
                    wrong.append("%s ended in %d, and its rows say %s" % (n, code, sorted(set(got.values()))))
                elif not {g for g, o in got.items() if o == "block"} <= {w for w in who} | ({"judge"} & who and set(guards)):
                    wrong.append("%s: %s refused, and the answer names %s" % (n, sorted(g for g, o in got.items() if o == "block"), sorted(who)))
            if not wrong or time.monotonic() > end:
                return wrong
            time.sleep(0.5)                     # the rows are written after the answer, by a program that is not waited for


def quiet_exit(_signum, _frame):
    raise SystemExit(1)


signal.signal(signal.SIGTERM, quiet_exit)
