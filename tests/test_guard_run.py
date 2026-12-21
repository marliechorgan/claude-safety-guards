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


# --- one copy runs: the plugin copy stands down when the managed copy judges the call the same way ----------
@unittest.skipUnless(sys.platform == "darwin", "the managed copy is macOS only")
class OneCopyTest(unittest.TestCase):
    """A fake managed install in a temp folder, owned by this user, with the wrapper's three constants pointed at it.
    Every case but one changes one thing the proof rests on, and the plugin guard must then run."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="one-copy-"))
        self.home = os.path.join(self.base, "home")
        self.mh = os.path.join(self.base, "ClaudeCode")
        self.root = os.path.join(self.mh, "claude-safety")
        self.plugin = os.path.join(self.base, "plugin")
        self.logs = os.path.join(self.base, "logs")
        self.ran = os.path.join(self.base, "guard-ran")
        for d in (self.home, os.path.join(self.root, "guards"), os.path.join(self.root, "lib"),
                  os.path.join(self.plugin, "guards"), os.path.join(self.plugin, "lib")):
            os.makedirs(d)
        with open(WRAPPER, encoding="utf-8") as fh:
            wrapper = fh.read()
        for a, b in (('MANAGED_HOME="/Library/Application Support/ClaudeCode"', 'MANAGED_HOME="%s"' % self.mh),
                     ("MANAGED_OWNER=0", "MANAGED_OWNER=%d" % os.getuid()),
                     ('MANAGED_PY="/Library/Developer/CommandLineTools/usr/bin/python3"', 'MANAGED_PY="%s"' % sys.executable)):
            self.assertEqual(wrapper.count(a), 1, a)
            wrapper = wrapper.replace(a, b)
        guard = '#!/bin/bash\ncat > /dev/null\necho ran >> "%s"\nexit 0\n' % self.ran
        lib = os.path.join(os.path.dirname(HERE), "lib")
        for top in (self.plugin, self.root):
            self.write(os.path.join(top, "guards", "guard-run.sh"), wrapper, 0o755)
            self.write(os.path.join(top, "guards", "g.sh"), guard, 0o755)
            for name in ("unmask.py", "safety-config.py", "record.py", "onecopy.py"):
                shutil.copy(os.path.join(lib, name), os.path.join(top, "lib", name))
        self.write(os.path.join(self.root, "managed-guard"), '#!/bin/bash -p\nexec env -i HOME="%s" true\n' % self.home, 0o755)
        self.write(os.path.join(self.root, "config.json"), '{"egress_allowed_hosts": ["example.net"]}\n')
        os.makedirs(os.path.join(self.home, ".config", "claude-safety"))
        self.write(os.path.join(self.home, ".config", "claude-safety", "config.json"), '{"egress_allowed_hosts": ["example.net"]}\n')
        self.settings({"hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", "hooks": [
            {"type": "command", "command": os.path.join(self.root, "managed-guard"), "args": ["g.sh", "--hook-timeout", "30"]}]}]}})
        self.transcript = os.path.join(self.base, "transcript.jsonl")
        self.write(self.transcript, "")
        self.env = {"HOME": self.home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": os.confstr(65537),
                    "CLAUDE_SAFETY_LOG_DIR": self.logs}

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def write(self, path, text, mode=0o644):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(path, mode)

    def settings(self, d, name="managed-settings.json", age=3600):
        path = os.path.join(self.mh, name)
        self.write(path, json.dumps(d))
        old = os.stat(path).st_mtime - age          # changed before the session began
        os.utime(path, (old, old))
        return path

    def hooks_off(self):
        os.makedirs(os.path.join(self.mh, "managed-settings.d"))
        self.settings({"disableAllHooks": True}, name="managed-settings.d/zz.json")

    def call(self, tool="Bash", wrapper=None, env=None):
        payload = json.dumps({"session_id": "s", "tool_use_id": "t", "transcript_path": self.transcript,
                              "hook_event_name": "PreToolUse", "tool_name": tool, "cwd": self.base,
                              "tool_input": {"command": "ls"}})
        if os.path.exists(self.ran):
            os.remove(self.ran)
        p = subprocess.run([BASH, wrapper or os.path.join(self.plugin, "guards", "guard-run.sh"),
                            os.path.join(os.path.dirname(wrapper) if wrapper else os.path.join(self.plugin, "guards"), "g.sh")],
                           input=payload, capture_output=True, text=True, env=dict(self.env, **(env or {})), cwd=self.base,
                           timeout=60)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        return os.path.exists(self.ran)

    def test_stands_down_when_the_managed_copy_is_the_same(self):
        self.assertFalse(self.call(), "the plugin guard ran although the managed copy is the same")
        import time
        for _ in range(100):
            rows = []
            for f in glob.glob(os.path.join(self.logs, "calls-*.jsonl")):
                rows += [json.loads(line) for line in lines(f)]
            if rows:
                break
            time.sleep(0.1)
        self.assertEqual([r["outcome"] for r in rows], ["stood-down"])

    def test_runs_when_anything_differs(self):
        cases = {
            "managed guard differs": lambda: self.write(os.path.join(self.root, "guards", "g.sh"), "#!/bin/bash\nexit 0\n", 0o755),
            "managed wrapper differs": lambda: self.write(os.path.join(self.root, "guards", "guard-run.sh"), "#!/bin/bash\nexit 0\n", 0o755),
            "managed library differs": lambda: self.write(os.path.join(self.root, "lib", "unmask.py"), "# guard-end\n"),
            "managed library missing": lambda: os.remove(os.path.join(self.root, "lib", "unmask.py")),
            "managed guard writable by its group": lambda: os.chmod(os.path.join(self.root, "guards", "g.sh"), 0o775),
            "managed folder writable by others": lambda: os.chmod(os.path.join(self.root, "guards"), 0o777),
            "managed guard is a link": lambda: (os.remove(os.path.join(self.root, "guards", "g.sh")),
                                                os.symlink(os.path.join(self.plugin, "guards", "g.sh"), os.path.join(self.root, "guards", "g.sh"))),
            "settings wire another guard": lambda: self.settings({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": os.path.join(self.root, "managed-guard"), "args": ["other.sh"]}]}]}}),
            "settings wire another tool": lambda: self.settings({"hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [
                {"type": "command", "command": os.path.join(self.root, "managed-guard"), "args": ["g.sh"]}]}]}}),
            "settings wire another event": lambda: self.settings({"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": os.path.join(self.root, "managed-guard"), "args": ["g.sh"]}]}]}}),
            "settings wire another launcher": lambda: self.settings({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": os.path.join(self.base, "managed-guard"), "args": ["g.sh"]}]}]}}),
            "settings changed after the session began": lambda: self.settings(json.load(open(os.path.join(self.mh, "managed-settings.json"))), age=-5),
            "a managed file switches hooks off": self.hooks_off,
            "no managed settings": lambda: os.remove(os.path.join(self.mh, "managed-settings.json")),
            "plugin settings stricter": lambda: self.write(os.path.join(self.home, ".config", "claude-safety", "config.json"), "{}\n"),
            "launcher's home is another": lambda: self.write(os.path.join(self.root, "managed-guard"),
                                                             '#!/bin/bash -p\nexec env -i HOME="/Users/someone" true\n', 0o755),
        }
        for name, change in cases.items():
            with self.subTest(change=name):
                self.tearDown()
                self.setUp()
                self.assertFalse(self.call(), "precondition: the unchanged copy stands down")
                change()
                self.assertTrue(self.call(), "the plugin guard must run when: " + name)

    def test_runs_when_the_environment_differs_from_the_launchers(self):
        # a temp folder or home that is not the launcher's, or settings the managed copy does not use (an empty file)
        for env in ({"TMPDIR": self.base}, {"HOME": self.base}, {"CLAUDE_SAFETY_CONFIG": self.transcript}):
            with self.subTest(env=sorted(env)):
                self.assertTrue(self.call(env=env))

    def test_runs_for_a_payload_without_event_or_transcript(self):
        self.transcript = os.path.join(self.base, "no-such-transcript.jsonl")
        self.assertTrue(self.call())

    def test_runs_when_not_owned_by_the_managed_owner(self):
        path = os.path.join(self.plugin, "guards", "guard-run.sh")
        with open(path, encoding="utf-8") as fh:
            text = fh.read().replace("MANAGED_OWNER=%d" % os.getuid(), "MANAGED_OWNER=0")
        for top in (self.plugin, self.root):
            self.write(os.path.join(top, "guards", "guard-run.sh"), text, 0o755)
        self.assertTrue(self.call(), "files owned by the user are not proof")

    def test_the_managed_copy_itself_never_stands_down(self):
        self.assertTrue(self.call(wrapper=os.path.join(self.root, "guards", "guard-run.sh")))


if __name__ == "__main__":
    unittest.main()
