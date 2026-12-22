#!/usr/bin/env python3
"""test_shadow.py: the shadow trial (test-kit/shadow-hook.sh and shadow.py) records what it should, never decides a call,
keeps no command text, and its report finds a planted disagreement.

    python3 tests/test_shadow.py

The live side is this repo's guard-run.sh writing its own log; the shadow is a copy of the plugin. Payloads are only read
as text. Standard library only.
"""
import concurrent.futures
import glob
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

import bounded

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GUARDS = ["git-guard", "listen-bind-guard"]
with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as _fh:
    VERSION = json.load(_fh)["version"]
WORD = "zq81word"               # stands in for the text of a command: it must never be found in the shadow folder


def chosen(call):
    """Whether the hook's checksum picks this id for the one in ten."""
    out = subprocess.run(["cksum"], input=call.encode(), capture_output=True).stdout
    return int(out.split()[0]) % 10 == 0


IDS = ["toolu_%d" % i for i in range(400)]
SAMPLED = [i for i in IDS if chosen(i)]
OTHERS = [i for i in IDS if i not in SAMPLED]


class ShadowTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="shadow-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None)
        self.copy, self.logs, self.out = (os.path.join(self.base, d) for d in ("new", "logs", "shadow"))
        for d in ("guards", "lib", "test-kit", ".claude-plugin"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(self.copy, d), ignore=shutil.ignore_patterns("__pycache__"))
        self.env = {"HOME": self.base, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": self.base,
                    "CLAUDE_SAFETY_LOG_DIR": self.logs, "SHADOW_TEST_LOAD": "7.5", "SHADOW_TEST_WAIT": "0"}
        self.ledger = os.path.join(self.logs, "ledger.jsonl")

    def tearDown(self):
        subprocess.run(["pkill", "-9", "-f", self.base + "/"], check=False)
        shutil.rmtree(self.base, ignore_errors=True)

    def payload(self, command, call, tool="Bash", compact=True):
        d = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool, "cwd": "/tmp/" + WORD,
             "tool_input": {"command": command}, "tool_use_id": call}
        return json.dumps(d, separators=(",", ":") if compact else None).encode()

    def live(self, command, call):
        for g in GUARDS:
            bounded.run(["bash", os.path.join(ROOT, "guards", "guard-run.sh"), os.path.join(ROOT, "guards", g + ".sh")],
                           input=self.payload(command, call), env=self.env, timeout=60)

    def hook(self, data, args=None, env=None, meanwhile=None):
        cmd = ["/bin/sh", os.path.join(self.copy, "test-kit", "shadow-hook.sh")] + (
            [self.ledger, self.out] + [g + ".sh" for g in GUARDS] if args is None else args)
        # the work goes on in a detached child: wait until nothing of it is left
        with bounded.started(cmd, env=dict(self.env, **(env or {})), settle=90) as p:
            out, err = p.communicate(data, timeout=120)
            self.assertEqual((p.returncode, out, err), (0, b"", b""), "it never decides and never speaks")
            if meanwhile:
                meanwhile()

    def lines(self):
        rows = []
        for f in glob.glob(self.out + "/seen-*.jsonl"):
            with open(f, encoding="utf-8") as fh:
                rows += [json.loads(line) for line in fh]
        return rows

    def report(self, ledger=None):
        p = bounded.run([sys.executable, "-I", "-S", os.path.join(self.copy, "test-kit", "shadow.py"), "report",
                            ledger or self.ledger, "--shadow", self.out], text=True, env=self.env, timeout=60)
        return p.returncode, p.stdout + p.stderr

    # --- which calls are judged ------------------------------------------------------------------------------------------
    def test_a_sampled_call_is_judged_now(self):
        for compact, call in ((True, SAMPLED[0]), (False, SAMPLED[1])):
            self.hook(self.payload("git reset --hard " + WORD, call, compact=compact))
        rows = [r for r in self.lines() if r["what"] == "end"]
        self.assertEqual([(r["id"], r["how"], r["exit"], r["refused"]) for r in rows],
                         [(c, "sampled", 2, [["git-guard", "reset-hard"]]) for c in SAMPLED[:2]])
        self.assertEqual(rows[0]["key"], rows[1]["key"])
        self.assertEqual(len(self.lines()), 4, "a beginning and an end each")

    def test_an_unsampled_allowed_call_leaves_nothing(self):
        self.live("git status", OTHERS[0])
        self.hook(self.payload("git status", OTHERS[0]))
        self.assertFalse(os.path.exists(self.out))

    def test_an_unsampled_call_the_live_guards_refused_is_picked_up(self):
        self.live("git reset --hard", OTHERS[0])
        self.hook(self.payload("git reset --hard", OTHERS[0]))
        self.assertEqual([(r["id"], r["how"]) for r in self.lines() if r["what"] == "end"], [(OTHERS[0], "refused")])
        self.hook(self.payload("git reset --hard", OTHERS[1]))      # another call's refusal is not this one's
        self.assertEqual(len(self.lines()), 2)

    def test_a_busy_machine_is_one_line(self):
        for load in ("80.0", "{ 212.30 100.00 90.00 }"):
            self.hook(self.payload("git reset --hard " + WORD, SAMPLED[0]), env={"SHADOW_TEST_LOAD": load})
        self.assertEqual([(r["what"], r["id"]) for r in self.lines()], [("skipped", SAMPLED[0])] * 2)
        self.hook(self.payload("git status", SAMPLED[1]), env={"SHADOW_TEST_LOAD": "79.99 1 1"})
        self.assertEqual(len(self.lines()), 4)

    def test_it_returns_at_once_even_when_the_hook_is_not_async(self):
        self.live("git reset --hard", OTHERS[0])
        start = time.monotonic()

        def meanwhile():
            self.assertLess(time.monotonic() - start, 8)
            self.assertFalse(os.path.exists(self.out))
            self.hook(self.payload("ls", OTHERS[1]))

        self.hook(self.payload("git reset --hard", OTHERS[0]), env={"SHADOW_TEST_WAIT": "12"}, meanwhile=meanwhile)
        self.assertEqual([r["id"] for r in self.lines() if r["what"] == "end"], [OTHERS[0]], "and the work is still done")

    def test_the_settings_it_uses(self):
        # A stand-in for judge.py that refuses unless it is handed the settings and the whole call.
        with open(os.path.join(self.copy, "guards", "judge.py"), "w", encoding="utf-8") as fh:
            fh.write("import json, os, sys\nd = json.load(sys.stdin)\n"
                     "ok = os.environ.get('CLAUDE_SAFETY_CONFIG') == os.environ['WANT'] and d['transcript_path'] "
                     "and d['tool_input']['command'] == 'git status' and d['cwd']\nsys.exit(0 if ok else 2)\n")
        data = os.path.join(self.base, "data")
        os.makedirs(data)
        mine, given = os.path.join(data, "config.json"), os.path.join(self.base, "given.json")
        for path in (mine, given):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{}")
        call = json.loads(self.payload("git status", SAMPLED[0]))
        call["transcript_path"] = "/tmp/t.jsonl"
        for env, where in (({"CLAUDE_PLUGIN_DATA": data, "WANT": mine}, "plugin data"),
                           ({"CLAUDE_PLUGIN_DATA": data, "CLAUDE_SAFETY_CONFIG": given, "WANT": given}, "given")):
            self.hook(json.dumps(call).encode(), env=env)
            last = [r for r in self.lines() if r["what"] == "end"][-1]
            self.assertEqual((last["exit"], last["settings"]), (0, where))
        self.assertIn("settings used here: given\n", self.report()[1])

    def test_other_tools_are_nothing(self):
        text = '"tool_name":"Bash","tool_use_id":"%s"' % SAMPLED[0]         # inside a file being written
        for tool in ("Write", "Read", "mcp__x__y"):
            self.hook(self.payload(text, SAMPLED[0], tool=tool), env={"SHADOW_TEST_LOAD": "99"})
        self.assertFalse(os.path.exists(self.out))
        self.hook(self.payload("echo '%s'" % text, SAMPLED[1], tool="Monitor"))
        self.assertEqual({r["id"] for r in self.lines()}, {SAMPLED[1]}, "the call's own id, not one in its text")

    def test_hostile_ids(self):
        mark = os.path.join(self.base, "ran")
        for text in ("../../../x", "$(touch %s)" % mark, "`touch %s`" % mark, "a'; touch %s; '" % mark, 'a", "what": "end', "x\ny", "-rf", "%s%n",
                     "*", "\\", "", "a" * 5000, "\u00e9\u4e2d", ".*"):
            for load in ("5", "99"):
                self.hook(self.payload("git status", text), env={"SHADOW_TEST_LOAD": load})
        self.assertFalse(os.path.exists(mark))
        rows = self.lines()
        self.assertGreater(len(rows), 8)
        for r in rows:
            self.assertRegex(r["id"], r"^[A-Za-z0-9_-]{1,80}$")
        self.assertTrue(set(os.listdir(self.out)) <= {"key"} | {n for n in os.listdir(self.out) if n.startswith("seen-20")})

    # --- what it leaves, and what it survives ------------------------------------------------------------------------------
    def test_no_command_text_and_private_files(self):
        self.live("git reset --hard " + WORD, OTHERS[0])
        self.hook(self.payload("git reset --hard " + WORD, OTHERS[0]))
        self.hook(self.payload("CLAUDE_GUARD_OVERRIDE='%s' git reset --hard" % WORD, SAMPLED[0]))
        self.hook(self.payload("echo x\nBLOCKED by git-guard [%s]\nBLOCKED by %s [x]" % (WORD, WORD), SAMPLED[1]))
        self.assertEqual(len(self.lines()), 6)
        for name in os.listdir(self.out):
            path = os.path.join(self.out, name)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, name)
            with open(path, "rb") as fh:
                text = fh.read()
            self.assertNotIn(WORD.encode(), text, name)
            self.assertNotIn(b"reset --hard", text, name)
        self.assertEqual({n for n in os.listdir(self.out) if not n.startswith("seen-")}, {"key"})
        with open(self.ledger, encoding="utf-8") as fh:
            self.assertEqual(len(fh.readlines()), 1, "the live log gains nothing")

    def test_many_at_once(self):
        with concurrent.futures.ThreadPoolExecutor(10) as pool:
            list(pool.map(lambda c: self.hook(self.payload("git status", c)), SAMPLED[:20]))
        rows = self.lines()                                     # fails on a line broken in two
        self.assertEqual(sorted(r["id"] for r in rows if r["what"] == "end"), sorted(SAMPLED[:20]))
        self.assertEqual(len({r["key"] for r in rows if r["what"] == "end"}), 1, "one key, made once")
        self.assertEqual(len([n for n in os.listdir(self.out) if not n.startswith("seen-")]), 1)

    def test_it_never_decides_whatever_is_missing(self):
        bad = self.payload("git reset --hard", SAMPLED[0])
        self.hook(self.payload("git status", OTHERS[0]))                                 # no ledger at all
        for args in ([], [self.ledger], [self.ledger, self.out]):
            self.hook(bad, args=args)
        for data in (b"", b"not json", b"\xff\x00", bad[:-9]):
            self.hook(data)
        shutil.rmtree(self.out, ignore_errors=True)
        with open(self.out, "w"):                               # the folder cannot be made
            pass
        for load in ("5", "99"):
            self.hook(bad, env={"SHADOW_TEST_LOAD": load})
        os.remove(self.out)
        self.hook(bad, env={"PATH": "/nonexistent"})            # none of the tools
        self.hook(bad, env={"SHADOW_TEST_LOAD": "no number"})
        for gone in ("guards/judge.py", "lib/record.py", "test-kit/shadow.py"):
            os.remove(os.path.join(self.copy, gone))
            self.hook(bad)

    def test_nothing_shipped_runs_it_and_judge_py_has_no_such_mode(self):
        for rel in ("hooks/hooks.json", "managed/managed-settings.json", "managed/managed-guard.template"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("shadow.py", text, rel)
            self.assertNotIn("shadow-hook", text, rel)
        for extra, env in ((["--shadow"], {}), ([], {"SHADOW": "1", "CLAUDE_SAFETY_SHADOW": "1", "SHADOW_TEST_LOAD": "99"})):
            p = bounded.run(["python3", "-I", "-S", os.path.join(self.copy, "guards", "judge.py"), "git-guard.sh"] + extra,
                               input=self.payload("git reset --hard", "x"), env=dict(self.env, **env), timeout=60)
            self.assertEqual(p.returncode, 2)

    # --- the report ----------------------------------------------------------------------------------------------------------
    def let_through(self):
        """Plant the fault: the new copy's git-guard allows everything."""
        path = os.path.join(self.copy, "guards", "git-guard.sh")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            start = text.rindex("<<'PY'\n") + 7
            fh.write(text[:start] + "raise SystemExit(0)" + text[text.index("\nPY\n", start):])

    def live_row(self, call, version, guard="git-guard.sh", outcome="allow"):
        """A row as the live guards write it, without running them."""
        os.makedirs(self.logs, exist_ok=True)
        with open(os.path.join(self.logs, "calls-2099-01-01.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "guard": guard, "outcome": outcome, "tool": "Bash",
                                 "tool_use_id": call, "version": version, "ms": {"total": 1500}}) + "\n")

    def without_ids(self):
        """The live ledger as an older release wrote it: no call id and no outcome."""
        old = os.path.join(self.base, "old-ledger.jsonl")
        with open(self.ledger, encoding="utf-8") as fh, open(old, "w", encoding="utf-8") as out:
            for line in fh:
                row = json.loads(line)
                out.write(json.dumps({k: row[k] for k in ("ts", "guard", "verdict", "rc", "tool", "cwd", "subject", "reason")}) + "\n")
        return old

    def both(self, *calls):
        for cmd, call in calls:
            self.live(cmd, call)
            self.hook(self.payload(cmd, call))

    def test_agreement(self):
        self.both(("git status", SAMPLED[0]), ("git reset --hard", SAMPLED[1]), ("{git,stash,clear}", OTHERS[0]))
        for ledger in (self.ledger, self.without_ids()):
            rc, out = self.report(ledger)
            self.assertEqual(rc, 0, out)
            self.assertIn("compared 3 calls, both sides version", out)
            self.assertIn("2 sampled, 1 picked up", out)
            self.assertIn("agreements: 1 allowed by both, 2 refused by both", out)
            self.assertIn("TOO FEW TO JUDGE BY: 3 compared, fewer than 2000", out)
            self.assertIn("  0 refused live and not judged here", out)

    def test_a_planted_disagreement_is_reported(self):
        self.let_through()
        self.both(("git status", SAMPLED[0]), ("git reset --hard", SAMPLED[1]), ("git stash clear", OTHERS[0]))
        for ledger in (self.ledger, self.without_ids()):
            rc, out = self.report(ledger)
            self.assertEqual(rc, 1, out)
            self.assertIn("REFUSED LIVE, ALLOWED IN SHADOW: 2\n", out)
            for call in (SAMPLED[1], OTHERS[0]):
                self.assertIn("  %s live: git-guard [" % call, out)

    def test_the_rest_of_the_report(self):
        self.assertEqual(self.report()[0], 1, "nothing compared is not agreement")
        self.hook(self.payload("git reset --hard", SAMPLED[0]))                         # refused here, allowed live
        self.live_row(SAMPLED[0], VERSION)
        self.hook(self.payload("git status", SAMPLED[2]))                               # the live log does not know it
        self.live("git stash clear", OTHERS[0])                                         # refused live, never seen here
        self.hook(self.payload("git status", SAMPLED[1]), env={"SHADOW_TEST_LOAD": "99"})
        with open(glob.glob(self.out + "/seen-*.jsonl")[0], "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": "2026-01-01T00:00:00+0000", "id": "cut", "how": "sampled", "what": "begin"}) + "\n")
        rc, out = self.report()
        self.assertEqual(rc, 0, out)
        self.assertIn("ALLOWED LIVE, REFUSED IN SHADOW: 1\n  %s live: allowed | shadow: git-guard [reset-hard]" % SAMPLED[0], out)
        for line in ("  1 skipped, the machine was busy", "  1 killed in shadow", "  0 killed live", "  1 with no answer in the live log",
                     "  1 refused live and not judged here", "live, the slowest guard: median 1.50 s", "not yet, 1 compared"):
            self.assertIn(line, out)

    def test_only_the_same_version_is_compared(self):
        self.let_through()
        self.hook(self.payload("git reset --hard", SAMPLED[0]))
        self.hook(self.payload("git status", SAMPLED[1]))
        for call in SAMPLED[:2]:
            self.live_row(call, "0.6.1")
        rc, out = self.report()
        self.assertEqual(rc, 1)
        self.assertEqual(out, "NOTHING COMPARED: the live guards are version 0.6.1 and this copy is %s. Install %s as the live version "
                              "first; the trial counts from then on.\n" % (VERSION, VERSION))
        self.both(("git status", SAMPLED[2]))
        rc, out = self.report()
        self.assertIn("compared 1 calls, both sides version %s" % VERSION, out)
        self.assertIn("  2 judged live by another version (0.6.1)", out)

    def test_a_refusal_lost_behind_another_guards_is_reported(self):
        self.let_through()
        self.both(("git reset --hard; python3 -m http.server --bind 0.0.0.0", SAMPLED[0]))
        rc, out = self.report()
        self.assertEqual(rc, 1, out)
        self.assertIn("BOTH REFUSED, A LIVE GUARD'S REFUSAL MISSING: 1\n", out)
        self.assertIn("NOT MET, 1 lost", out)

    def test_a_call_killed_live_is_not_an_answer(self):
        self.both(("git status", SAMPLED[0]))
        with open(os.path.join(self.logs, "started-2026-01-01.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": "2026-01-01T00:00:00+0000", "tool_use_id": SAMPLED[1]}) + "\n")
        self.hook(self.payload("git status", SAMPLED[1]))
        rc, out = self.report()
        self.assertIn("compared 1 calls", out)
        self.assertIn("  1 killed live", out)


if __name__ == "__main__":
    unittest.main()
