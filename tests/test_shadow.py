#!/usr/bin/env python3
"""test_shadow.py: test-kit/shadow.py reports a planted disagreement, passes an agreement, and never decides a call.

    python3 tests/test_shadow.py

The live side is this repo's guard-run.sh, writing its own log; the shadow is a copy of the plugin. Payloads are only
read as text. Standard library only.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GUARDS = ["git-guard", "listen-bind-guard"]


class ShadowTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="shadow-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None)
        self.copy, self.logs = os.path.join(self.base, "new"), os.path.join(self.base, "logs")
        for d in ("guards", "lib", "test-kit"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(self.copy, d), ignore=shutil.ignore_patterns("__pycache__"))
        self.env = {"HOME": self.base, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": self.base,
                    "CLAUDE_SAFETY_LOG_DIR": self.logs}
        self.ledger = os.path.join(self.logs, "ledger.jsonl")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def payload(self, command, i):
        return json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "t%d" % i, "cwd": "/tmp",
                           "tool_input": {"command": command}}).encode()

    def live(self, command, i):
        for g in GUARDS:
            subprocess.run(["bash", os.path.join(ROOT, "guards", "guard-run.sh"), os.path.join(ROOT, "guards", g + ".sh")],
                           input=self.payload(command, i), capture_output=True, env=self.env, timeout=60)

    def shadow(self, command, i):
        p = subprocess.run(["python3", "-I", "-S", os.path.join(self.copy, "test-kit", "shadow.py"), "hook"]
                           + [g + ".sh" for g in GUARDS],
                           input=self.payload(command, i), capture_output=True, env=self.env, timeout=90)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, b"", b""), "the shadow never decides and never speaks")

    def report(self, ledger=None):
        p = subprocess.run([sys.executable, "-I", "-S", os.path.join(self.copy, "test-kit", "shadow.py"), "report",
                            ledger or self.ledger, "--shadow", os.path.join(self.logs, "shadow")], capture_output=True, text=True,
                           env=self.env, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def let_through(self):
        """Plant the fault: the new copy's git-guard allows everything."""
        path = os.path.join(self.copy, "guards", "git-guard.sh")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text[:text.rindex("<<'PY'\n") + 7] + "raise SystemExit(0)\nPY\n")

    def without_ids(self):
        """The live ledger as an older release wrote it: no call id and no outcome."""
        old = os.path.join(self.base, "old-ledger.jsonl")
        with open(self.ledger, encoding="utf-8") as fh, open(old, "w", encoding="utf-8") as out:
            for line in fh:
                row = json.loads(line)
                out.write(json.dumps({k: row[k] for k in ("ts", "guard", "verdict", "rc", "cwd", "subject", "reason")}) + "\n")
        return old

    def test_agreement(self):
        for i, cmd in enumerate(("git status", "git reset --hard")):
            self.live(cmd, i)
            self.shadow(cmd, i)
        for ledger in (self.ledger, self.without_ids()):
            rc, out = self.report(ledger)
            self.assertEqual(rc, 0, out)
            self.assertIn("2 calls judged in shadow: 1 allowed by both, 1 blocked by both", out)
            self.assertIn("never saw: 0", out)

    def test_a_planted_disagreement_is_reported(self):
        self.let_through()
        for i, cmd in enumerate(("git status", "git reset --hard")):
            self.live(cmd, i)
            self.shadow(cmd, i)
        for ledger in (self.ledger, self.without_ids()):
            rc, out = self.report(ledger)
            self.assertEqual(rc, 1, out)
            self.assertIn("BLOCKED LIVE, ALLOWED IN SHADOW: 1\n", out)
            self.assertIn("git-guard.sh: BLOCKED by git-guard [reset-hard]", out)

    def test_the_other_direction_and_what_was_not_seen(self):
        self.live("git stash clear", 1)                 # blocked live, never handed to the shadow
        self.shadow("git reset --hard", 2)              # blocked in shadow, no live row
        rc, out = self.report()
        self.assertEqual(rc, 0, out)
        self.assertIn("ALLOWED LIVE, BLOCKED IN SHADOW: 1\n", out)
        self.assertIn("live blocks the shadow never saw: 1", out)
        shutil.rmtree(os.path.join(self.logs, "shadow"))
        self.assertEqual(self.report()[0], 1, "nothing compared is not agreement")

    def test_a_start_without_an_end_is_a_killed_call_not_an_answer(self):
        self.live("git status", 1)
        self.shadow("git status", 1)
        self.shadow("git status", 2)
        old = "2026-01-01T00:00:00+0000"
        with open(glob.glob(self.logs + "/shadow/started-*.jsonl")[0], encoding="utf-8") as fh:
            new = json.loads(fh.readline())["ts"]

        def start(folder, call, ts):
            with open(os.path.join(folder, "started-2026-01-01.jsonl"), "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": ts, "tool_use_id": call}) + "\n")
        start(self.logs, "t2", old)                     # killed live, though the shadow answered
        start(self.logs + "/shadow", "t7", old)         # killed in shadow
        start(self.logs + "/shadow", "t8", new)         # begun a moment ago: perhaps still running
        rc, out = self.report()
        self.assertEqual(rc, 0, out)
        self.assertIn("2 calls judged in shadow: 1 allowed by both, 0 blocked by both", out)
        self.assertIn("killed before an answer: 1 live, 1 in shadow (1 of the calls above, not compared)", out)

    def test_it_never_decides_and_keeps_to_its_folder(self):
        self.shadow("grep unusual-word-zq81 a.txt", 1)
        os.remove(os.path.join(self.copy, "guards", "judge.py"))
        self.shadow("git reset --hard", 2)
        os.remove(os.path.join(self.copy, "lib", "record.py"))
        p = subprocess.run(["python3", "-I", "-S", os.path.join(self.copy, "test-kit", "shadow.py"), "hook"], input=b"",
                           capture_output=True, env=self.env, timeout=60)
        self.assertEqual((p.returncode, p.stdout), (0, b""))
        self.assertEqual(os.listdir(self.logs), ["shadow"], "the live log is untouched")
        for f in glob.glob(self.logs + "/shadow/*"):
            with open(f, encoding="utf-8") as fh:
                self.assertNotIn("zq81", fh.read(), "an allowed command is not kept")

    def test_nothing_makes_judge_py_only_record(self):
        # The program that decides has no such mode: neither a word in its command nor anything in the environment.
        for extra, env in ((["--shadow"], {}), ([], {"SHADOW": "1", "CLAUDE_SAFETY_SHADOW": "1", "JUDGE_SHADOW": "1"})):
            p = subprocess.run(["python3", "-I", "-S", os.path.join(self.copy, "guards", "judge.py"), "git-guard.sh"] + extra,
                               input=self.payload("git reset --hard", 1), capture_output=True, env=dict(self.env, **env), timeout=60)
            self.assertEqual(p.returncode, 2)

    def test_no_shipped_hook_runs_it(self):
        for rel in ("hooks/hooks.json", "managed/managed-settings.json", "managed/managed-guard.template"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                self.assertNotIn("shadow.py", fh.read(), rel)


if __name__ == "__main__":
    unittest.main()
