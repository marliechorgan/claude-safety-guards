#!/usr/bin/env python3
"""test_guard_run.py: prove guard-run.sh's contract with throwaway guards.

  python3 tests/test_guard_run.py [-v]

Covers pass-through, the integrity gate, block/break logging, secret redaction in the
ledger, the portable temp file, and a JSON "deny" on exit 0 being recorded as a block.
Runs under /bin/bash (3.2 on macOS) when present. Standard library only.
"""
import glob
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
WRAPPER = os.path.join(os.path.dirname(HERE), "guards", "guard-run.sh")
BASH = "/bin/bash" if os.path.exists("/bin/bash") else "bash"
def lines(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


PAYLOAD = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls -la"}, "cwd": "/tmp"}) + "\n"


class GuardRunTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="guard-run-test-")
        self.logs = os.path.join(self.base, "logs")
        self.tmp = os.path.join(self.base, "tmp")
        os.makedirs(self.tmp)
        self.env = {"HOME": os.path.join(self.base, "home"), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                    "TMPDIR": self.tmp, "CLAUDE_SAFETY_LOG_DIR": self.logs}

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def guard(self, body, name="g.sh", mode=0o755):
        path = os.path.join(self.base, name)
        with open(path, "w") as fh:
            fh.write(body)
        os.chmod(path, mode)
        return path

    def run_wrapper(self, args, payload=PAYLOAD, env=None, cwd=None):
        return subprocess.run([BASH, WRAPPER] + args, input=payload, capture_output=True,
                              text=True, env=env or self.env, cwd=cwd or self.base, timeout=30)

    def ledger(self):
        path = os.path.join(self.logs, "ledger.jsonl")
        if not os.path.exists(path):
            return []
        return [json.loads(line) for line in lines(path)]

    def activity(self):
        rows = []
        for f in glob.glob(os.path.join(self.logs, "activity-*.tsv")):
            rows += [line.split("\t") for line in lines(f)]
        return rows

    # --- pass-through --------------------------------------------------------------
    def test_passthrough_exact(self):
        g = self.guard('#!/bin/bash\ncat\nprintf "note\\n" >&2\nexit 0\n')
        payload = PAYLOAD + "\n\ntrailing  spaces  \n"
        p = self.run_wrapper([g], payload=payload)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, payload)
        self.assertEqual(p.stderr, "note\n")
        self.assertEqual(self.ledger(), [], "an allow must not be logged")
        self.assertEqual(self.activity(), [])

    def test_exit_codes_pass_through_and_log(self):
        for rc, verdict in ((2, "block"), (1, "break"), (3, "break"), (127, "break")):
            g = self.guard('#!/bin/bash\necho "BLOCKED by g: no" >&2\nexit %d\n' % rc, name="g%d.sh" % rc)
            p = self.run_wrapper([g])
            self.assertEqual(p.returncode, rc)
            self.assertEqual(p.stderr, "BLOCKED by g: no\n")
            row = self.ledger()[-1]
            self.assertEqual((row["verdict"], row["rc"], row["guard"]), (verdict, rc, "g%d.sh" % rc))
            self.assertEqual(row["reason"], "BLOCKED by g: no")
            self.assertEqual(row["subject"], "ls -la")
            self.assertEqual(self.activity()[-1][1:], ["g%d.sh" % rc, verdict, "0"])

    def test_guard_arguments_forwarded(self):
        g = self.guard('#!/bin/bash\necho "$1|$2"\nexit 0\n')
        p = self.run_wrapper([g, "a b", "c"])
        self.assertEqual(p.stdout, "a b|c\n")

    def test_relative_guard_path_and_cwd_isolation(self):
        self.guard('#!/bin/bash\npwd\necho "$CLAUDE_PROJECT_DIR"\nexit 0\n', name="rel.sh")
        p = self.run_wrapper(["./rel.sh"], cwd=self.base)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.split("\n")[0], "/")
        self.assertEqual(os.path.realpath(p.stdout.split("\n")[1]), os.path.realpath(self.base))

    def test_unattended_recorded(self):
        g = self.guard("#!/bin/bash\nexit 2\n")
        self.run_wrapper([g], env=dict(self.env, CLAUDE_SAFETY_UNATTENDED="1"))
        self.assertEqual(self.ledger()[-1]["unattended"], "1")
        self.assertEqual(self.activity()[-1][3], "1")

    # --- integrity gate ------------------------------------------------------------
    def assert_absent(self, args):
        p = self.run_wrapper(args)
        self.assertEqual(p.returncode, 2)
        self.assertTrue(p.stderr.startswith("BLOCKED by guard-run [guard-absent]"), p.stderr)
        self.assertIn("DO THIS INSTEAD:", p.stderr)
        self.assertEqual(self.ledger()[-1]["verdict"], "absent")
        self.assertEqual(self.ledger()[-1]["subject"], "ls -la")

    def test_empty_payload_refused(self):
        guard = self.guard("#!/bin/bash\nexit 0\n")
        r = self.run_wrapper([guard], payload="")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no-payload", r.stderr)

    # --- a call larger than the wrapper reads (10 MB): finite inputs, one byte over and just under ---
    LIMIT = 10 * 1024 * 1024

    def big(self, size):
        head, tail = '{"tool_name": "Write", "tool_input": {"content": "', '"}}'
        return head + "x" * (size - len(head) - len(tail)) + tail

    def test_a_call_over_the_limit_is_refused(self):
        guard = self.guard("#!/bin/bash\nwc -c >&2\nexit 0\n")
        r = self.run_wrapper([guard], payload="x" * (self.LIMIT + 1))
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("BLOCKED by guard-run [payload-too-large]", r.stderr)
        self.assertIn("DO THIS INSTEAD:", r.stderr)
        self.assertEqual(self.activity()[-1][2], "absent")

    def test_a_call_just_under_the_limit_reaches_the_guard_whole(self):
        guard = self.guard("#!/bin/bash\nwc -c >&2\nexit 0\n")
        r = self.run_wrapper([guard], payload=self.big(self.LIMIT))
        self.assertEqual((r.returncode, r.stderr.strip()), (0, str(self.LIMIT)))

    def test_a_large_call_to_a_missing_guard_is_cut_and_refused(self):
        r = self.run_wrapper([os.path.join(self.base, "nope.sh")], payload="x" * (self.LIMIT * 2))
        self.assertEqual(r.returncode, 2)
        self.assertIn("[guard-absent]", r.stderr)

    def test_a_large_result_is_never_lost(self):
        guard = self.guard("#!/bin/bash\ncat > /dev/null\nexit 2\n", name="ingress-guard.sh")
        r = self.run_wrapper([guard], payload="x" * (self.LIMIT + 1))
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertIn("not scanned", json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"])
        self.assertEqual(self.activity()[-1][2], "break")
        self.assertIn("over 10 MB", self.ledger()[-1]["reason"])

    def test_gate_no_argument(self):
        self.assert_absent([])

    def test_gate_missing(self):
        self.assert_absent([os.path.join(self.base, "nope.sh")])

    def test_gate_not_executable(self):
        self.assert_absent([self.guard("#!/bin/bash\nexit 0\n", mode=0o644)])

    def test_gate_empty(self):
        self.assert_absent([self.guard("")])

    def test_gate_truncated(self):
        full = '#!/bin/bash\npython3 -I -S - <<\'PY\'\nimport sys\nsys.exit(2)\nPY\n'
        self.assert_absent([self.guard(full[: full.index("sys.exit") + 5])])

    def test_gate_directory(self):
        d = os.path.join(self.base, "dir.sh")
        os.makedirs(d)
        self.assert_absent([d])

    def test_gate_accepts_known_endings(self):
        endings = ["exit 0", "exit $RC", "fi", "esac", "done", "}", "PY", "# guard-end", "sys.exit(main())"]
        for i, last in enumerate(endings):
            # "exit 0" runs first, so only the gate's reading of the last line is under test
            g = self.guard("#!/bin/bash\nexit 0\n" + last + "\n\n", name="end%d.sh" % i)
            p = self.run_wrapper([g])
            self.assertEqual(p.returncode, 0, "%r rejected: %s" % (last, p.stderr))

    # --- secrets never reach the ledger ------------------------------------
    def test_subject_redacted_and_short(self):
        secrets = ["hunter2hunter2", "sk-ant-api03-AAAAbbbbCCCCddddEEEE", "ghp_0123456789abcdefghijABCDEFGHIJ",
                   "AKIAIOSFODNN7EXAMPLE", "s3cr3tvalue", "xoxb-1234567890-abcdefghij",
                   "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
                   "0123456789abcdef0123456789abcdef", "pa55word"]
        cmd = ("curl -H 'Authorization: Bearer %s' -u admin:%s https://x.test/?api_key=%s "
               "AWS=%s --password %s TOKEN=%s -H 'X: %s' %s postgres://bob:%s@localhost:5432/app"
               % tuple(secrets[i] for i in (4, 0, 1, 3, 0, 5, 6, 7, 8)))
        cmd += " " + "z" * 300
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "export GITHUB_TOKEN=%s; " % secrets[2] + cmd}})
        g = self.guard('#!/bin/bash\necho "BLOCKED by g: saw GITHUB_TOKEN=%s" >&2\nexit 2\n' % secrets[2])
        p = self.run_wrapper([g], payload=payload)
        self.assertEqual(p.returncode, 2)
        row = self.ledger()[-1]
        self.assertLessEqual(len(row["subject"]), 120)
        blob = json.dumps(row)
        for s in secrets:
            self.assertNotIn(s, blob, "secret %r leaked into %s" % (s, blob))
        self.assertIn("curl", row["subject"])

    def test_redaction_keeps_ordinary_commands(self):
        g = self.guard("#!/bin/bash\nexit 2\n")
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git commit --author=me -m 'fix: token parsing'"}})
        self.run_wrapper([g], payload=payload)
        self.assertEqual(self.ledger()[-1]["subject"], "git commit --author=me -m 'fix: token parsing'")

    # --- portable temp file (GNU and BSD mktemp) ------------------------------------------------
    def test_temp_file_in_tmpdir_and_removed(self):
        seen = os.path.join(self.base, "seen")
        g = self.guard('#!/bin/bash\nls -d "$TMPDIR"/guard-run.?????? > %s 2>/dev/null\necho "BLOCKED by g: x" >&2\nexit 2\n' % seen)
        p = self.run_wrapper([g])
        self.assertEqual(p.returncode, 2)
        self.assertEqual(len(lines(seen)), 1, "the temp dir should be $TMPDIR/guard-run.XXXXXX")
        self.assertEqual(os.listdir(self.tmp), [], "temp dir must be removed on exit")
        self.assertEqual(self.ledger()[-1]["reason"], "BLOCKED by g: x", "stderr must be captured")

    def test_temp_file_without_tmpdir(self):
        g = self.guard('#!/bin/bash\necho "BLOCKED by g: y" >&2\nexit 2\n')
        env = {k: v for k, v in self.env.items() if k != "TMPDIR"}
        p = self.run_wrapper([g], env=env)
        self.assertEqual((p.returncode, p.stderr), (2, "BLOCKED by g: y\n"))
        self.assertEqual(self.ledger()[-1]["reason"], "BLOCKED by g: y")

    def test_temp_file_with_bad_tmpdir(self):
        g = self.guard('#!/bin/bash\ncat\necho "BLOCKED by g: z" >&2\nexit 2\n')
        p = self.run_wrapper([g], env=dict(self.env, TMPDIR=os.path.join(self.base, "missing")))
        self.assertEqual((p.returncode, p.stdout, p.stderr), (2, PAYLOAD, "BLOCKED by g: z\n"))
        self.assertEqual(self.ledger()[-1]["reason"], "BLOCKED by g: z")

    # --- a JSON deny with exit 0 is recorded as a block -----------------------------------
    def test_json_deny_recorded_as_block(self):
        out = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": "BLOCKED by g: json deny"}})
        g = self.guard("#!/bin/bash\ncat <<'EOF'\n%s\nEOF\nexit 0\n" % out)
        p = self.run_wrapper([g])
        self.assertEqual(p.returncode, 0, "the exit code still passes through")
        self.assertEqual(p.stdout, out + "\n", "stdout still passes through")
        row = self.ledger()[-1]
        self.assertEqual((row["verdict"], row["rc"], row["reason"]), ("block", 0, "BLOCKED by g: json deny"))
        self.assertEqual(self.activity()[-1][2], "block")

    def test_legacy_decision_block_recorded(self):
        g = self.guard('#!/bin/bash\necho \'{"decision": "block", "reason": "legacy"}\'\nexit 0\n')
        self.run_wrapper([g])
        self.assertEqual((self.ledger()[-1]["verdict"], self.ledger()[-1]["reason"]), ("block", "legacy"))

    def test_json_allow_not_logged(self):
        for decision in ("allow", "ask"):
            g = self.guard('#!/bin/bash\necho \'{"hookSpecificOutput": {"permissionDecision": "%s"}}\'\nexit 0\n' % decision)
            p = self.run_wrapper([g])
            self.assertEqual(p.returncode, 0)
        self.assertEqual(self.ledger(), [])

    def test_non_json_stdout_not_logged(self):
        g = self.guard('#!/bin/bash\necho \'the word "decision" in plain text\'\nexit 0\n')
        self.assertEqual(self.run_wrapper([g]).returncode, 0)
        self.assertEqual(self.ledger(), [])


# --- one row per call: calls-YYYY-MM-DD.jsonl --------------------------------------------
CALL_KEYS = {"ts", "guard", "outcome", "rc", "event", "tool", "session_id", "tool_use_id", "cwd", "unattended",
             "version", "copy", "guard_sha", "second_look", "ms", "override"}


def ids_payload(command, n=1):
    return json.dumps({"session_id": "sess-1", "tool_use_id": "toolu-%d" % n, "hook_event_name": "PreToolUse",
                       "tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/tmp"}) + "\n"


class CallLogTest(unittest.TestCase):
    setUp, tearDown, guard, run_wrapper, ledger = (GuardRunTest.setUp, GuardRunTest.tearDown, GuardRunTest.guard,
                                                   GuardRunTest.run_wrapper, GuardRunTest.ledger)

    def calls(self, want=None, wait=15.0):
        """The call rows; with want, wait (an allowed call's row is written after the wrapper exits) until there are that many."""
        import time
        end = time.monotonic() + (wait if want else 0)
        while True:
            rows = []
            for f in sorted(glob.glob(os.path.join(self.logs, "calls-*.jsonl"))):
                rows += [json.loads(line) for line in lines(f)]
            if want is None or len(rows) >= want or time.monotonic() > end:
                return rows
            time.sleep(0.1)

    def test_every_call_has_one_row_with_its_outcome(self):
        cases = [
            ("allow", '#!/bin/bash\ncat > /dev/null\nexit 0\n', "allow", None),
            ("block", '#!/bin/bash\necho "BLOCKED by g [DELETE]: no" >&2\nexit 2\n', "block", "DELETE"),
            ("time", '#!/bin/bash\necho "BLOCKED by g [TOO_COMPLEX]: slow, so it cannot be checked" >&2\nexit 2\n',
             "refuse-time", "TOO_COMPLEX"),
            ("break", '#!/bin/bash\nexit 1\n', "break", ""),
            ("ask", '#!/bin/bash\necho \'{"hookSpecificOutput": {"permissionDecision": "ask"}}\'\nexit 0\n', "allow", None),
        ]
        for i, (name, body, outcome, cls) in enumerate(cases):
            with self.subTest(case=name):
                shutil.rmtree(self.logs, ignore_errors=True)
                g = self.guard(body, name="g%d.sh" % i)
                self.run_wrapper([g], payload=ids_payload("ls -la", i))
                rows = self.calls(want=1)
                self.assertEqual(len(rows), 1, rows)
                r = rows[0]
                self.assertTrue(CALL_KEYS <= set(r), CALL_KEYS - set(r))
                self.assertEqual((r["outcome"], r["guard"], r["session_id"], r["tool_use_id"], r["event"], r["copy"]),
                                 (outcome, "g%d.sh" % i, "sess-1", "toolu-%d" % i, "PreToolUse", "plugin"))
                self.assertEqual(r.get("class"), cls)
                self.assertIn("total", r["ms"])
                self.assertEqual(len(r["guard_sha"]), 12)
                if outcome != "allow":
                    led = self.ledger()[-1]
                    self.assertEqual((led["outcome"], led["tool_use_id"], led["verdict"]), (outcome, "toolu-%d" % i,
                                     "block" if outcome in ("block", "refuse-time") else "break"))

    def test_missing_guard_is_refuse_integrity(self):
        self.run_wrapper([os.path.join(self.base, "gone.sh")], payload=ids_payload("ls"))
        self.assertEqual([r["outcome"] for r in self.calls()], ["refuse-integrity"])

    def test_allowed_row_holds_no_command_text(self):
        g = self.guard('#!/bin/bash\ncat > /dev/null\nexit 0\n')
        secret = "unusual-word-zq81"
        self.run_wrapper([g], payload=ids_payload("grep %s notes.txt" % secret))
        rows = self.calls(want=1)
        self.assertEqual(len(rows), 1)
        text = ""
        for f in glob.glob(os.path.join(self.logs, "*")):
            with open(f, encoding="utf-8") as fh:
                text += fh.read()
        self.assertNotIn(secret, text)
        self.assertNotIn("subject", rows[0])

    def test_allowed_row_is_written_after_the_call_returns(self):
        # A python3 in front of the real one that takes 3 s whenever it writes a row: the call must not wait for it.
        import time
        real = shutil.which("python3", path="/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        bindir = os.path.join(self.base, "bin")
        os.makedirs(bindir)
        shim = os.path.join(bindir, "python3")
        with open(shim, "w") as fh:
            fh.write('#!/bin/bash\n[ "$GR_FINAL" = 1 ] && sleep 3\nexec "%s" "$@"\n' % real)
        os.chmod(shim, 0o755)
        g = self.guard('#!/bin/bash\ncat > /dev/null\nexit 0\n')
        env = dict(self.env, PATH=bindir + ":" + self.env["PATH"])
        started = time.monotonic()
        p = self.run_wrapper([g], payload=ids_payload("ls"), env=env)
        took = time.monotonic() - started
        self.assertEqual(p.returncode, 0)
        self.assertLess(took, 2.5, "the call waited %.1f s for its log row" % took)
        self.assertEqual([r["outcome"] for r in self.calls(want=1)], ["allow"])
        for _ in range(50):
            if not os.listdir(self.tmp):
                break
            time.sleep(0.1)
        self.assertEqual(os.listdir(self.tmp), [], "the writer removes the temp folder when it is done")

    def test_a_call_stopped_by_a_signal_is_recorded(self):
        # Claude Code stops a hook past its timeout with a signal. Before, nothing was written.
        import signal, time
        g = self.guard('#!/bin/bash\ncat > /dev/null\nsleep 30\nexit 0\n')
        p = subprocess.Popen([BASH, WRAPPER, g], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=self.env, cwd=self.base)
        p.stdin.write(ids_payload("ls").encode())
        p.stdin.close()
        time.sleep(1.5)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)
        p.stdout.close()
        p.stderr.close()
        self.assertEqual([r["outcome"] for r in self.calls(want=1)], ["stopped"])

    def test_without_the_row_writer_answers_hold_and_nothing_is_left(self):
        # lib/record.py gone: no rows, the same answers, and the temp folder is removed by the wrapper itself.
        root = os.path.join(self.base, "bare")
        os.makedirs(os.path.join(root, "guards"))
        bare = shutil.copy(WRAPPER, os.path.join(root, "guards", "guard-run.sh"))
        for rc in (0, 2):
            g = self.guard("#!/bin/bash\ncat > /dev/null\necho said >&2\nexit %d\n" % rc)
            p = subprocess.run([BASH, bare, g], input=ids_payload("ls"), text=True, capture_output=True, env=self.env,
                               cwd=self.base, timeout=30)
            self.assertEqual((p.returncode, p.stderr), (rc, "said\n"))
        self.assertEqual(os.listdir(self.tmp), [])
        self.assertEqual(self.calls(), [])

    def test_managed_copy_names_itself_and_its_release(self):
        root = os.path.join(self.base, "managed")
        os.makedirs(os.path.join(root, "guards"))
        shutil.copy(WRAPPER, os.path.join(root, "guards", "guard-run.sh"))
        shutil.copytree(os.path.join(os.path.dirname(HERE), "lib"), os.path.join(root, "lib"))
        with open(os.path.join(root, "managed-guard"), "w") as fh:
            fh.write("#!/bin/bash\n")
        with open(os.path.join(root, "VERSION"), "w") as fh:
            fh.write("9.9.9\n")
        g = os.path.join(root, "guards", "g.sh")
        with open(g, "w") as fh:
            fh.write('#!/bin/bash\necho "BLOCKED by g [X]: no" >&2\nexit 2\n')
        os.chmod(g, 0o755)
        subprocess.run([BASH, os.path.join(root, "guards", "guard-run.sh"), g], input=ids_payload("ls"), text=True,
                       capture_output=True, env=self.env, cwd=self.base, timeout=30)
        r = self.calls()[0]
        self.assertEqual((r["copy"], r["version"]), ("managed", "9.9.9"))
        with open(os.path.join(os.path.dirname(HERE), ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            plugin_version = json.load(fh)["version"]
        g2 = self.guard('#!/bin/bash\nexit 2\n')
        shutil.rmtree(self.logs)
        self.run_wrapper([g2], payload=ids_payload("ls"))
        self.assertEqual((self.calls()[0]["copy"], self.calls()[0]["version"]), ("plugin", plugin_version))


# --- both copies run: no copy stands down for another ---------------------------------------------------------
class NoStandDownTest(unittest.TestCase):
    def test_the_wrapper_never_looks_for_a_managed_copy(self):
        # An installed managed copy is not proof that Claude Code runs it: a policy from an organisation's server or from
        # device management takes the place of the managed settings file, and then this copy is the only one that judges.
        with open(WRAPPER, encoding="utf-8") as fh:
            text = fh.read()
        for word in ("/Library/Application Support/ClaudeCode", "managed-settings", "stood-down"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
