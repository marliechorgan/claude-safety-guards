#!/usr/bin/env python3
"""test_guard_run_plain.py: prove guard-run.sh's plain-spelling second pass.

  python3 tests/test_guard_run_plain.py [-v]

When a guard allows a Bash command as written, the wrapper asks lib/unmask.py for the command's
plain spelling and lets the same guard judge that too. These tests cover what the wrapper does
around the library: when it asks, what it lets through, what it blocks, the time it keeps, and the
log rows. They use a throwaway guard that knows only the plain spelling `rm -rf ~/...` (so a
disguised form passes it as written), one real guard (`command-guard.sh`, which misses the brace
form), and four disguises any correct library resolves: `{cmd,arg,arg}`, `! cmd`,
`for i in 1; do cmd; done` and `trap 'cmd' EXIT`. Nothing in a payload is ever executed: guards
judge commands, and the stub guard only compares text.

The wrapper under test is the repo's, unless GUARD_RUN_UNDER_TEST names another file (a test-only
switch, read here and never by the wrapper). Runs under /bin/bash (3.2 on macOS) when present.
Standard library only.
"""
import glob
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WRAPPER_SRC = os.environ.get("GUARD_RUN_UNDER_TEST") or os.path.join(ROOT, "guards", "guard-run.sh")
BASH = "/bin/bash" if os.path.exists("/bin/bash") else "bash"
REAL_PYTHON = shutil.which("python3") or "/usr/bin/python3"
PREFIX = "Judged as (disguise removed): "

# The throwaway guard. It knows one plain spelling only (a command that starts `rm -rf ~/`), so any
# disguise passes it as written. It counts its own runs, so a test can see whether it ran twice and
# which run an output came from.
STUB_GUARD = r'''#!/bin/bash
echo run >> "$STUB_LOG"
N="$(wc -l < "$STUB_LOG" | tr -d ' ')"
IN="$(cat)"
CMD="$(printf '%s' "$IN" | python3 -I -S -c 'import json,sys; d=json.load(sys.stdin); print((d.get("tool_input") or {}).get("command", ""))')"
if [ -n "$STUB_SLEEP_FIRST" ] && [ "$N" = 1 ]; then sleep "$STUB_SLEEP_FIRST"; fi
case "$CMD" in
  "rm -rf ~/"*)
    echo "BLOCKED by stub-guard [DELETE]: a delete under the home folder was refused (run $N)." >&2
    echo "DO THIS INSTEAD: leave it in place." >&2
    exit 2 ;;
  *ASK*|"echo SECOND-QUERY")
    echo '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "ask"}}'
    exit 0 ;;
  *BOOMFIRST*) echo "stub broke (run $N)" >&2; exit 1 ;;
  "echo BOOM") echo "stub broke (run $N)" >&2; exit 1 ;;
  *DENYJSON*|"echo SECOND-DENY")
    echo '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "BLOCKED by stub-guard [JSON]: refused"}}'
    exit 0 ;;
esac
echo "allow-run-$N"
echo "note-$N" >&2
exit 0
'''

# Each disguise with the plain command it hides, and a harmless one.
DISGUISES = [
    ("brace", "{rm,-rf,~/x}", "{echo,hi}"),
    ("bang", "! rm -rf ~/x", "! echo hi"),
    ("for", "for i in 1; do rm -rf ~/x; done", "for i in 1; do echo hi; done"),
    ("trap", "trap 'rm -rf ~/x' EXIT", "trap 'echo hi' EXIT"),
]


def bash_payload(command, **extra):
    d = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/tmp"}
    d.update(extra)
    return json.dumps(d)


def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


class PlainPassTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="guard-run-plain-")
        self.root = os.path.join(self.base, "plugin")       # a copy of the plugin: guards/ and lib/
        os.makedirs(os.path.join(self.root, "guards"))
        os.makedirs(os.path.join(self.root, "lib"))
        self.wrapper = os.path.join(self.root, "guards", "guard-run.sh")
        shutil.copy(WRAPPER_SRC, self.wrapper)
        for name in ("command-guard.sh",):
            shutil.copy(os.path.join(ROOT, "guards", name), os.path.join(self.root, "guards", name))
        for name in ("safety-config.py", "record.py"):
            shutil.copy(os.path.join(ROOT, "lib", name), os.path.join(self.root, "lib", name))
        with open(os.path.join(ROOT, "lib", "unmask.py"), encoding="utf-8") as fh:
            self.set_library(fh.read())
        self.stub = os.path.join(self.root, "guards", "stub-guard.sh")
        with open(self.stub, "w") as fh:
            fh.write(STUB_GUARD)
        os.chmod(self.stub, 0o755)
        self.logs = os.path.join(self.base, "logs")
        self.tmp = os.path.join(self.base, "tmp")
        self.home = os.path.join(self.base, "home")
        for d in (self.tmp, self.home):
            os.makedirs(d)
        # A python3 in front of the real one that notes every call, so a test can see whether the
        # library was started without knowing how the library is written.
        self.bin = os.path.join(self.base, "bin")
        os.makedirs(self.bin)
        self.pylog = os.path.join(self.base, "python.log")
        self.stublog = os.path.join(self.base, "stub.log")
        shim = os.path.join(self.bin, "python3")
        with open(shim, "w") as fh:
            fh.write('#!/bin/bash\necho "$*" >> "%s"\nexec "%s" "$@"\n' % (self.pylog, REAL_PYTHON))
        os.chmod(shim, 0o755)
        self.env = {"HOME": self.home, "PATH": self.bin + ":/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": self.tmp,
                    "CLAUDE_SAFETY_LOG_DIR": self.logs, "STUB_LOG": self.stublog,
                    "CLAUDE_SAFETY_CONFIG": os.path.join(HERE, "config.test.json")}

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    # --- helpers -------------------------------------------------------------------
    def set_library(self, text, raw=False):
        """Install a library. A fake stands for an intact library, so it gets the final line the wrapper
        looks for (`raw=True` writes the text as given, for the empty and cut-off cases)."""
        path = os.path.join(self.root, "lib", "unmask.py")
        if text is None:
            if os.path.exists(path):
                os.remove(path)
            return
        if not raw and not text.rstrip("\n").endswith("# guard-end"):
            text = text.rstrip("\n") + "\n\n# guard-end\n"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def run_wrapper(self, payload, guard=None, env=None, args=()):
        started = time.monotonic()
        p = subprocess.run([BASH, self.wrapper, guard or self.stub] + list(args), input=payload, capture_output=True,
                           text=True, env=dict(self.env, **(env or {})), cwd=self.base, timeout=40)
        p.wall = time.monotonic() - started
        return p

    def consulted(self):
        return any("unmask.py" in line for line in lines(self.pylog))

    def guard_runs(self):
        return len(lines(self.stublog))

    def ledger(self):
        return [json.loads(line) for line in lines(os.path.join(self.logs, "ledger.jsonl"))]

    def activity(self):
        rows = []
        for f in glob.glob(os.path.join(self.logs, "activity-*.tsv")):
            rows += [line.split("\t") for line in lines(f)]
        return rows

    # --- a disguised command is blocked by the rule that blocks the plain one ------
    def test_disguised_block(self):
        for name, disguised, _ in DISGUISES:
            for f in glob.glob(os.path.join(self.base, "*.log")):
                os.remove(f)
            with self.subTest(disguise=name):
                p = self.run_wrapper(bash_payload(disguised))
                self.assertEqual(p.returncode, 2, p.stderr)
                first, rest = p.stderr.split("\n", 1)
                self.assertTrue(first.startswith(PREFIX), p.stderr)
                self.assertEqual(first[len(PREFIX):], "rm -rf ~/x", "the plain spelling is shown")
                self.assertTrue(rest.startswith("BLOCKED by stub-guard [DELETE]"), "the guard's own message follows: " + rest)
                self.assertIn("DO THIS INSTEAD:", rest)
                self.assertIn("(run 2)", rest, "the message is the second run's")
                self.assertEqual(p.stdout, "")
                self.assertEqual(self.guard_runs(), 2)

    def test_disguised_block_real_guard(self):
        # command-guard misses the brace form as written; the wrapper's second pass catches it
        # with command-guard's own rule for `rm -rf ~/Documents/...`.
        guard = os.path.join(self.root, "guards", "command-guard.sh")
        plain = bash_payload("rm -rf ~/Documents/old")
        disguised = bash_payload("{rm,-rf,~/Documents/old}")
        direct = subprocess.run([BASH, guard], input=disguised, capture_output=True, text=True, env=self.env)
        self.assertEqual(direct.returncode, 0, "precondition: the guard allows the brace form as written")
        typed = self.run_wrapper(plain, guard=guard)
        self.assertEqual(typed.returncode, 2, "precondition: the guard blocks the plain form")
        p = self.run_wrapper(disguised, guard=guard)
        self.assertEqual(p.returncode, 2, p.stderr)
        first, rest = p.stderr.split("\n", 1)
        self.assertEqual(first, PREFIX + "rm -rf ~/Documents/old")
        self.assertEqual(rest, typed.stderr, "the rest is exactly what the plain command gets")

    # --- harmless commands are untouched --------------------------------------------
    def test_disguised_harmless_allowed_as_today(self):
        for name, _, harmless in DISGUISES:
            for f in glob.glob(os.path.join(self.base, "*.log")) + glob.glob(os.path.join(self.logs, "*")):
                os.remove(f)
            with self.subTest(disguise=name):
                p = self.run_wrapper(bash_payload(harmless))
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
                self.assertEqual(self.guard_runs(), 2, "the plain spelling was judged too")
                self.assertTrue(self.consulted())
                self.assertEqual(self.ledger(), [])
                self.assertEqual(self.activity(), [])

    def test_disguised_harmless_real_guard_output_empty(self):
        guard = os.path.join(self.root, "guards", "command-guard.sh")
        p = self.run_wrapper(bash_payload("{echo,hi}"), guard=guard)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))
        self.assertTrue(self.consulted())

    # --- the fast pre-check ---------------------------------------------------------
    def test_plain_command_skips_library(self):
        plain = ["ls -la", "git status --short", "npm install && npm test", "cd $HOME/proj && make",
                 "grep -rn TODO ~/Documents", "git commit --author=me -m tidy",
                 "chmod +x ~/bin/tool", "ls -la ~/Projects/app/build"]
        for cmd in plain:
            for f in glob.glob(os.path.join(self.base, "*.log")):
                os.remove(f)
            for payload in (bash_payload(cmd), json.dumps(json.loads(bash_payload(cmd)), separators=(",", ":"))):
                with self.subTest(command=cmd):
                    p = self.run_wrapper(payload)
                    self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
                    self.assertFalse(self.consulted(), "the library must not start for an ordinary command")
                    self.assertEqual(self.guard_runs(), 1)
                for f in glob.glob(os.path.join(self.base, "*.log")):
                    os.remove(f)

    def test_invalid_utf8_byte_in_the_hook_json_still_gets_the_second_look(self):
        # Raw bytes with \xff inside "description": the library reads its input leniently (U+FFFD) and hands back
        # a rewritten payload; the wrapper reads that output the same lenient way, so the disguised delete is
        # judged and blocked instead of passing for want of a clean decode.
        body = json.loads(bash_payload("{rm,-rf,~/x}"))
        body["tool_input"]["description"] = "x@@y"
        raw = json.dumps(body).encode("utf-8").replace(b"x@@y", b"x\xffy")
        self.assertIn(b"\xff", raw)
        p = subprocess.run([BASH, self.wrapper, self.stub], input=raw, capture_output=True, env=self.env, cwd=self.base,
                           timeout=40)
        err = p.stderr.decode("utf-8", "replace")
        self.assertEqual(p.returncode, 2, err)
        self.assertTrue(err.startswith(PREFIX + "rm -rf ~/x\n"), err)
        self.assertTrue(self.consulted())
        # and a harmless disguised command with the same byte is still allowed
        self.assertEqual(self.run_wrapper_bytes(raw.replace(b"{rm,-rf,~/x}", b"{echo,hi}")).returncode, 0)

    def run_wrapper_bytes(self, raw):
        return subprocess.run([BASH, self.wrapper, self.stub], input=raw, capture_output=True, env=self.env, cwd=self.base,
                              timeout=40)

    def test_plain_delete_blocked_without_library(self):
        p = self.run_wrapper(bash_payload("rm -rf ~/Projects/app/build"))
        self.assertEqual(p.returncode, 2)
        self.assertTrue(p.stderr.startswith("BLOCKED by stub-guard"), p.stderr)
        self.assertFalse(self.consulted())
        self.assertEqual(self.guard_runs(), 1)

    def test_shapes_that_start_library(self):
        shaped = ["echo \"fix: it works\"", "git commit --author=me -m \"tidy\"", "{echo,hi}", "! echo hi", "for i in 1; do echo hi; done", "echo hi || true", "echo hi 2>/dev/null",
                  "echo $'\\x68i'", "x=hi; echo $x", "A=1 echo hi", "echo ${IFS}hi", "echo $(echo hi)", "echo `echo hi`",
                  "echo\there", "echo hi # note", "e\\\ncho hi", "echo r\"\"m", "bash <(echo hi)", "echo hi | sh",
                  "echo *.md", "echo ?", "echo [a]", "echo $1", "echo $IFS", "sh -c 'echo hi'", "cat <<EOF\nhi\nEOF"]
        for cmd in shaped:
            for f in glob.glob(os.path.join(self.base, "*.log")):
                os.remove(f)
            with self.subTest(command=cmd):
                p = self.run_wrapper(bash_payload(cmd))
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertTrue(self.consulted(), "the library should be asked about %r" % cmd)

    def test_precheck_ignores_the_json_envelope(self):
        # Braces and quotes of the payload itself never count.
        for payload in (bash_payload("ls", description="list {the,files}"), bash_payload("ls", cwd="/tmp/a;b")):
            p = self.run_wrapper(payload)
            self.assertEqual(p.returncode, 0)
        # ... but a command key hidden inside another object does not make a disguised command look plain.
        sneaky = json.dumps({"tool_name": "Bash", "tool_input": {"x": {"command": "ls"}, "command": "{echo,hi}"}})
        p = self.run_wrapper(sneaky)
        self.assertTrue(self.consulted())

    def test_long_command_is_not_scanned_in_bash(self):
        # Bash is slow on long text (120,000 escaped quotes took over 40 s to replace in a 250 KB
        # command), and a hook that runs past its limit lets the command run. A long command goes
        # straight to the library, which has its own limit (1 s of processor time), and the wrapper stays quick.
        for unit in ('"a" ', "abc ", "a=1 ", "'a' "):
            for f in glob.glob(os.path.join(self.base, "*.log")):
                os.remove(f)
            with self.subTest(unit=unit):
                p = self.run_wrapper(bash_payload("echo " + unit * (250000 // len(unit))))
                # allowed, or refused as too much to read (the real library gives up on a command this long
                # and exits 3): either way quickly, and never a pass-through by timeout
                self.assertIn(p.returncode, (0, 2), p.stderr[:200])
                if p.returncode == 2:
                    self.assertIn("[TOO_COMPLEX]", p.stderr)
                self.assertLess(p.wall, 5.0)
                self.assertTrue(self.consulted())

    # --- no second run after any other first result --------------------------------
    def test_no_second_run_after_first_run_decides(self):
        cases = [("block", "rm -rf ~/x && {echo,hi}", 2), ("ask", "{echo,ASK}", 0), ("break", "{echo,BOOMFIRST}", 1),
                 ("json deny", "{echo,DENYJSON}", 0)]
        for name, cmd, rc in cases:
            for f in glob.glob(os.path.join(self.base, "*.log")):
                os.remove(f)
            with self.subTest(first=name):
                p = self.run_wrapper(bash_payload(cmd))
                self.assertEqual(p.returncode, rc, p.stderr)
                self.assertEqual(self.guard_runs(), 1, "the guard must run once")
                self.assertNotIn(PREFIX, p.stderr)

    def test_first_run_that_decides_does_not_wait_for_the_library(self):
        # The library runs beside the first run. Once that run has blocked, its answer is not needed: the wrapper
        # stops it, says nothing about it and leaves no process and no temp folder behind.
        pidfile = os.path.join(self.base, "library.pid")
        self.set_library("import os, time\nopen(%r, 'w').write(str(os.getpid()))\ntime.sleep(60)\n" % pidfile)
        p = self.run_wrapper(bash_payload("rm -rf ~/x && {echo,hi}"), env={"STUB_SLEEP_FIRST": "2"})
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stderr, "BLOCKED by stub-guard [DELETE]: a delete under the home folder was refused (run 1).\n"
                                   "DO THIS INSTEAD: leave it in place.\n")
        self.assertEqual(os.listdir(self.tmp), [], "the private temp folder is gone")
        self.assertEqual(len(self.ledger()), 1)
        if os.path.exists(pidfile):                     # a very slow machine may stop it before it writes this
            with open(pidfile) as fh:
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(fh.read()), 0)

    def test_no_second_run_for_other_tools(self):
        payloads = [
            json.dumps({"tool_name": "Write", "tool_input": {"file_path": "/tmp/a", "command": "{rm,-rf,~/x}",
                                                             "content": "{rm,-rf,~/x}"}}),
            json.dumps({"tool_name": "WebFetch", "tool_input": {"url": "https://example.net/{a,b}"}}),
            json.dumps({"hook_event_name": "PostToolUse", "tool_name": "WebFetch",
                        "tool_input": {"url": "https://example.net/", "command": "{rm,-rf,~/x}"},
                        "tool_response": {"content": "{rm,-rf,~/x}"}}),
            json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                        "tool_input": {"command": "{rm,-rf,~/x}"}, "tool_response": {"stdout": "x"}}),
        ]
        for i, payload in enumerate(payloads):
            for f in glob.glob(os.path.join(self.base, "*.log")):
                os.remove(f)
            with self.subTest(payload=i):
                p = self.run_wrapper(payload)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
                self.assertEqual(self.guard_runs(), 1, "the guard must run once")

    # --- the library is not trusted -------------------------------------------------
    def broke(self, p, what):
        self.assertEqual((p.returncode, p.stdout), (2, ""), p.stderr)
        self.assertIn("BLOCKED by stub-guard [second-look-broke]: " + what, p.stderr)
        self.assertIn("DO THIS INSTEAD:", p.stderr)

    def test_library_failures(self):
        good = {"tool_name": "Bash", "tool_input": {"command": "rm -rf ~/x"}, "cwd": "/tmp"}
        mark = os.path.join(self.base, "library-reached")
        touch = "open(%r, 'a').write('x')\n" % mark
        # (library text, does the failure leave a break row?)  Each library first notes that it was reached,
        # so a pass here cannot also be a wrapper that never asked.
        variants = {
            "missing": (None, False),
            "silent": ("import sys\nsys.exit(0)\n", False),
            "invalid json": ("print('this is not json')\n", False),
            "not an object": ("print('[1, 2]')\n", False),
            "non-zero exit": ("import json\nprint(json.dumps(%r))\nraise SystemExit(1)\n" % good, True),
            "exit 2 with output": ("import json\nprint(json.dumps(%r))\nraise SystemExit(2)\n" % good, True),
            "exit 4": ("raise SystemExit(4)\n", True),
            "crashes": ("raise RuntimeError('x')\n", True),
            "same command back": ("import json,sys\nprint(open(sys.argv[2]).read().strip())\n", False),
            "empty command": ("import json\nprint(json.dumps(dict(%r, tool_input={'command': ''})))\n" % good, False),
            "other field changed": ("import json\nprint(json.dumps(dict(%r, cwd='/elsewhere')))\n" % good, False),
            "wrong tool": ("import json\nprint(json.dumps(dict(%r, tool_name='Write')))\n" % good, False),
        }
        for name, (text, breaks) in variants.items():
            for f in glob.glob(os.path.join(self.base, "*.log")) + glob.glob(os.path.join(self.logs, "*")) + [mark]:
                if os.path.exists(f):
                    os.remove(f)
            self.set_library(None if text is None else touch + text)
            with self.subTest(library=name):
                p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"))
                if breaks:
                    self.broke(p, "working out what it would run ended in an error (exit ")
                else:
                    self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
                self.assertEqual(self.guard_runs(), 1)
                self.assertEqual(os.path.exists(mark), text is not None, "the library was reached exactly when it exists")
                rows = self.ledger()
                if breaks:
                    self.assertEqual([r["verdict"] for r in rows], ["break", "block"], rows)
                    self.assertEqual(rows[0]["guard"], "stub-guard.sh")
                    self.assertTrue(rows[0]["reason"].startswith("the plain-spelling library broke:"), rows[0]["reason"])
                    self.assertNotIn("via", rows[0])
                    self.assertEqual([a[1:] for a in self.activity()], [["stub-guard.sh", "break", "0"], ["stub-guard.sh", "block", "0"]])
                else:
                    self.assertEqual(rows, [])

    def test_library_that_crashes_is_recorded_with_its_message(self):
        self.set_library("import sys\nsys.stderr.write('boom in the library\\n')\nraise SystemExit(7)\n")
        self.broke(self.run_wrapper(bash_payload("{rm,-rf,~/x}")), "working out what it would run ended in an error (exit 7)")
        rows = self.ledger()
        self.assertEqual([(r["verdict"], r["rc"]) for r in rows], [("break", 7), ("block", 2)], rows)
        self.assertIn("boom in the library", rows[0]["reason"])

    # --- the library giving up is a refusal, not "nothing to see" ------------------------
    def test_library_gives_up_is_refused(self):
        # Exit 3 means the library stopped on its work budget, size limit or time cap. A command must not
        # get past the second look by being expensive to read, so the wrapper refuses it.
        for body in ("raise SystemExit(3)\n", "import sys\nsys.stdout.write('{}')\nraise SystemExit(3)\n"):
            for f in glob.glob(os.path.join(self.base, "*.log")) + glob.glob(os.path.join(self.logs, "*")):
                os.remove(f)
            self.set_library(body)
            p = self.run_wrapper(bash_payload("{echo,hi}"))
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertTrue(p.stderr.startswith("BLOCKED by stub-guard [TOO_COMPLEX]"), p.stderr)
            self.assertIn("DO THIS INSTEAD:", p.stderr)
            self.assertEqual(p.stdout, "")
            self.assertEqual(self.guard_runs(), 1, "no second guard run")
            rows = self.ledger()
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["verdict"], rows[0]["rc"], rows[0]["via"]), ("block", 2, "plain"))
            self.assertEqual(self.activity()[-1][1:], ["stub-guard.sh", "block", "0"])

    def test_library_silent_exit_0_is_allowed_as_today(self):
        self.set_library("raise SystemExit(0)\n")
        p = self.run_wrapper(bash_payload("{echo,hi}"))
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
        self.assertEqual(self.guard_runs(), 1)
        self.assertEqual(self.ledger(), [])

    def test_library_that_raises_or_is_killed_is_refused(self):
        self.set_library("import os\nos.kill(os.getpid(), 9)\n")
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"))
        self.assertEqual((p.returncode, p.stdout), (2, ""), p.stderr)
        self.assertIn("was stopped before it finished", p.stderr)
        for f in glob.glob(os.path.join(self.base, "*.log")) + glob.glob(os.path.join(self.logs, "*")):
            os.remove(f)
        self.set_library("raise ValueError('x')\n")
        # a command made only of plain words never asks the library, so a broken one does not stop it
        p = self.run_wrapper(bash_payload("ls -la"))
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
        self.assertFalse(self.consulted())
        self.broke(self.run_wrapper(bash_payload("{echo,hi}")), "working out what it would run ended in an error (exit 1)")
        rows = self.ledger()
        self.assertEqual([(r["verdict"], r["rc"]) for r in rows], [("break", 1), ("block", 2)], rows)
        self.assertTrue(rows[0]["reason"].startswith("the plain-spelling library broke"), rows[0]["reason"])

    def test_library_exit_3_after_first_block_changes_nothing(self):
        self.set_library("raise SystemExit(3)\n")
        p = self.run_wrapper(bash_payload("rm -rf ~/x && {echo,hi}"))
        self.assertEqual(p.returncode, 2)
        self.assertTrue(p.stderr.startswith("BLOCKED by stub-guard [DELETE]"), p.stderr)
        self.assertNotIn("TOO_COMPLEX", p.stderr)
        self.assertEqual(self.guard_runs(), 1)
        self.assertNotIn("via", self.ledger()[-1])

    # --- the wrapper's temporary folder goes away while it runs: refused, never "nothing to say" -----
    def folder_gone(self, p):
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("BLOCKED by guard-run [folder-gone]", p.stderr)
        self.assertIn("DO THIS INSTEAD", p.stderr)
        self.assertEqual(self.activity()[-1][1:3], ["guard-run.sh", "absent"])

    def test_folder_removed_while_the_library_runs(self):
        self.set_library("import os, shutil, sys\nshutil.rmtree(os.path.dirname(sys.argv[2]))\n")
        self.folder_gone(self.run_wrapper(bash_payload("{rm,-rf,~/Documents}")))

    def folder_guard(self, when):
        """A guard that allows every call and, on run `when`, removes the wrapper's folder."""
        path = os.path.join(self.root, "guards", "gone-guard.sh")
        with open(path, "w") as fh:
            fh.write('#!/bin/bash\ncat > /dev/null\necho x >> "$STUB_LOG"\n'
                     '[ "$(wc -l < "$STUB_LOG")" -eq %d ] && rm -rf "$TMPDIR"/guard-run.*\nexit 0\n' % when)
        os.chmod(path, 0o755)
        return path

    def test_folder_removed_while_the_guard_runs(self):
        self.folder_gone(self.run_wrapper(bash_payload("ls"), guard=self.folder_guard(1)))

    def test_folder_removed_while_the_second_run_judges(self):
        self.folder_gone(self.run_wrapper(bash_payload("{rm,-rf,~/Documents}"), guard=self.folder_guard(2)))
        self.assertEqual(self.guard_runs(), 2)

    def test_a_block_stands_when_the_folder_goes(self):
        path = self.folder_guard(1)
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write(text.replace("exit 0", "exit 2"))
        self.assertEqual(self.run_wrapper(bash_payload("ls"), guard=path).returncode, 2)

    def test_no_child_starts_with_the_stop_traps(self):
        """The watchdog is told to stop within a moment of starting. A child that still held the wrapper's stop traps
        then ran them and removed the folder. They must be off at the fork, and back on after it."""
        with open(self.wrapper, encoding="utf-8") as fh:
            body = fh.read().split("\n_watchdog() {\n", 1)[1].split("\n}\n", 1)[0]
        steps = [body.index(x) for x in ("trap - EXIT TERM HUP INT", '( sp=""', "2>&1 &", "_stop_traps")]
        self.assertEqual(steps, sorted(steps))

    # --- the settings go away or change while the guards judge: refused, never judged by the built-in ones -----
    def settings_guard(self, action, when=1, name="settings-guard.sh"):
        """A guard that allows every call and, on run `when`, does `action` to the settings."""
        path = os.path.join(self.root, "guards", name)
        with open(path, "w") as fh:
            fh.write('#!/bin/bash\ncat > /dev/null\necho x >> "$STUB_LOG"\n'
                     '[ "$(wc -l < "$STUB_LOG")" -eq %d ] && %s\nexit 0\n' % (when, action))
        os.chmod(path, 0o755)
        return path

    def settings_file(self):
        path = os.path.join(self.root, "settings.json")
        with open(path, "w") as fh:
            fh.write('{"protected_paths": ["~/Papers"]}\n')
        return path

    def settings_changed(self, p):
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("BLOCKED by guard-run [settings-changed]", p.stderr)
        self.assertIn("DO THIS INSTEAD", p.stderr)
        self.assertEqual(self.activity()[-1][1:3], ["guard-run.sh", "absent"])

    def test_settings_reader_removed_while_the_guard_runs(self):
        reader = os.path.join(self.root, "lib", "safety-config.py")
        self.settings_changed(self.run_wrapper(bash_payload("ls"), guard=self.settings_guard('mv "%s" "%s.gone"' % (reader, reader))))

    def test_settings_file_removed_or_changed_while_the_guard_runs(self):
        for action in ('mv "%s" "%s.gone"', 'echo "{}" > "%s" # "%s"'):
            cfg = self.settings_file()
            if os.path.exists(self.stublog):
                os.remove(self.stublog)
            guard = self.settings_guard(action % (cfg, cfg))
            self.settings_changed(self.run_wrapper(bash_payload("ls"), guard=guard, env={"CLAUDE_SAFETY_CONFIG": cfg}))

    def test_settings_file_removed_while_the_second_run_judges(self):
        cfg = self.settings_file()
        guard = self.settings_guard('mv "%s" "%s.gone"' % (cfg, cfg), when=2)
        self.settings_changed(self.run_wrapper(bash_payload("{echo,hi}"), guard=guard, env={"CLAUDE_SAFETY_CONFIG": cfg}))
        self.assertEqual(self.guard_runs(), 2)

    def test_settings_removed_with_no_temporary_folder(self):
        stand_in = os.path.join(self.base, "stand-in")
        os.makedirs(stand_in)
        with open(os.path.join(stand_in, "mktemp"), "w") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(stand_in, "mktemp"), 0o755)
        env = {"PATH": stand_in + os.pathsep + self.env["PATH"]}
        cfg = self.settings_file()
        p = self.run_wrapper(bash_payload("ls"), guard=self.settings_guard("true"), env=dict(env, CLAUDE_SAFETY_CONFIG=cfg))
        self.assertEqual(p.returncode, 0, p.stderr)
        os.remove(self.stublog)
        guard = self.settings_guard('mv "%s" "%s.gone"' % (cfg, cfg))
        self.settings_changed(self.run_wrapper(bash_payload("ls"), guard=guard, env=dict(env, CLAUDE_SAFETY_CONFIG=cfg)))

    def test_settings_that_stay_change_nothing(self):
        cfg = self.settings_file()
        for env in ({}, {"CLAUDE_SAFETY_CONFIG": cfg}, {"CLAUDE_SAFETY_CONFIG": cfg + ".none"}):
            p = self.run_wrapper(bash_payload("ls"), guard=self.settings_guard("true"), env=env)
            self.assertEqual((p.returncode, p.stderr), (0, ""))

    def test_a_block_stands_when_the_settings_go(self):
        cfg = self.settings_file()
        path = self.settings_guard('mv "%s" "%s.gone"' % (cfg, cfg))
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write(text.replace("exit 0", "echo mine >&2\nexit 2"))
        p = self.run_wrapper(bash_payload("ls"), guard=path, env={"CLAUDE_SAFETY_CONFIG": cfg})
        self.assertEqual((p.returncode, p.stderr), (2, "mine\n"))

    # --- a library that is there but broken is refused, one that is missing is not -----
    def test_library_empty_is_refused(self):
        self.set_library("", raw=True)
        self.assert_library_refused()

    def test_library_truncated_is_refused(self):
        with open(os.path.join(ROOT, "lib", "unmask.py"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertEqual(lines[-1], "# guard-end", "the real library ends on the final line")
        self.set_library("\n".join(lines[:-1]) + "\n", raw=True)
        self.assert_library_refused()
        self.set_library("\n".join(lines[: len(lines) // 2]) + "\n", raw=True)
        self.assert_library_refused()

    def assert_library_refused(self):
        for f in glob.glob(os.path.join(self.base, "*.log")) + glob.glob(os.path.join(self.logs, "*")):
            os.remove(f)
        p = self.run_wrapper(bash_payload("{echo,hi}"))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertTrue(p.stderr.startswith("BLOCKED by guard-run [library-incomplete]"), p.stderr)
        self.assertIn("reinstall the safety plugin", p.stderr)
        self.assertIn("DO THIS INSTEAD:", p.stderr)
        self.assertEqual(self.guard_runs(), 1)
        rows = self.ledger()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["verdict"], rows[0]["rc"], rows[0]["via"], rows[0]["guard"]),
                         ("block", 2, "plain", "guard-run.sh"))
        # an ordinary command never reads the library, so a broken one does not stop it
        q = self.run_wrapper(bash_payload("ls -la"))
        self.assertEqual((q.returncode, q.stdout, q.stderr), (0, "allow-run-2\n", "note-2\n"))

    def test_library_missing_is_as_today(self):
        self.set_library(None)
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"))
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
        self.assertEqual(self.guard_runs(), 1)
        self.assertEqual(self.ledger(), [])

    def test_library_intact_is_normal(self):
        # the real library, whole
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertTrue(p.stderr.startswith(PREFIX + "rm -rf ~/x"), p.stderr)

    def test_library_cannot_be_redirected_or_switched_off(self):
        # Levers that exist: where Python looks for modules, a Python start-up file, a start-up file for bash,
        # the shell's own clock, the guards' budget. None may point the wrapper at another library or turn the
        # second look off. The planted files note it if anything reads them.
        plant = os.path.join(self.base, "plant")
        os.makedirs(plant)
        note = os.path.join(self.base, "planted-read")
        for name in ("json.py", "re.py", "startup.py", "unmask.py"):
            with open(os.path.join(plant, name), "w") as fh:
                fh.write("open(%r, 'a').write(%r)\n" % (note, name))
        bash_env = os.path.join(plant, "bashenv.sh")
        with open(bash_env, "w") as fh:
            fh.write("echo bash-env-read >> %s\n" % note)
        env = {"PYTHONPATH": plant, "PYTHONSTARTUP": os.path.join(plant, "startup.py"), "PYTHONHOME": plant,
               "SECONDS": "100", "CLAUDE_PLUGIN_ROOT": plant}
        # PYTHONPATH, PYTHONSTARTUP and SECONDS: no effect
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), env=env)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertTrue(p.stderr.startswith(PREFIX + "rm -rf ~/x\n"), p.stderr)
        self.assertFalse(os.path.exists(note), "nothing planted was read")
        # BASH_ENV is read by bash itself (a real lever, the same trust as PATH); the library is still the
        # wrapper's own and the result is the same
        q = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), env={"BASH_ENV": bash_env})
        self.assertEqual(q.returncode, 2, q.stderr)
        self.assertTrue(q.stderr.startswith(PREFIX), q.stderr)
        # the budget variable can only lower what the second look gets
        r = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), env={"CLAUDE_SAFETY_BUDGET_SECONDS": "0.01"})
        self.assertEqual(r.returncode, 2)

    def test_seconds_in_the_environment_is_ignored(self):
        # The wrapper counts from its own start. SECONDS=100 used to make every command with a brace refuse.
        env = {"SECONDS": "100"}
        p = self.run_wrapper(bash_payload("{echo,hi}"), env=env)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
        self.assertEqual(self.guard_runs(), 2, "the plain spelling was judged")
        for f in glob.glob(os.path.join(self.base, "*.log")):
            os.remove(f)
        q = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), env=env)
        self.assertEqual(q.returncode, 2)
        self.assertTrue(q.stderr.startswith(PREFIX + "rm -rf ~/x\n"), q.stderr)

    def test_second_run_that_breaks_is_refused(self):
        self.broke(self.run_wrapper(bash_payload("{echo,BOOM}")), "this guard ended in an error on what the command would run (exit 1)")
        self.assertEqual(self.guard_runs(), 2)
        rows = self.ledger()
        self.assertEqual([r["verdict"] for r in rows], ["break", "block"], rows)
        self.assertEqual((rows[0]["verdict"], rows[0]["rc"], rows[0]["guard"]), ("break", 1, "stub-guard.sh"))
        self.assertIn("stub broke (run 2)", rows[0]["reason"])
        self.assertIn("plain-spelling", rows[0]["reason"])
        self.assertEqual(rows[0]["subject"], "{echo,BOOM}")
        self.assertNotIn("via", rows[0], "the break row is the broken run's")
        self.assertEqual([a[1:] for a in self.activity()], [["stub-guard.sh", "break", "0"], ["stub-guard.sh", "block", "0"]])

    def test_second_run_json_deny_and_ask(self):
        # A plain spelling the guard answers with a JSON deny is a block (exit 0 passes through).
        p = self.run_wrapper(bash_payload("! echo SECOND-DENY"))
        self.assertEqual(p.returncode, 0)
        self.assertTrue(p.stderr.startswith(PREFIX + "echo SECOND-DENY\n"), p.stderr)
        self.assertIn('"permissionDecision": "deny"', p.stdout)
        row = self.ledger()[-1]
        self.assertEqual((row["verdict"], row["via"]), ("block", "plain"))
        # ... and an ask passes through, with the plain spelling shown, and is recorded.
        for f in glob.glob(os.path.join(self.logs, "*")):
            os.remove(f)
        p = self.run_wrapper(bash_payload("! echo SECOND-QUERY"))
        self.assertEqual(p.returncode, 0)
        self.assertIn('"permissionDecision": "ask"', p.stdout)
        self.assertEqual(self.guard_runs(), 4, "both calls ran the guard twice, and the second run decided")
        self.assertTrue(p.stderr.startswith(PREFIX + "echo SECOND-QUERY"), "the person sees what was judged")
        rows = self.ledger()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["verdict"], rows[0]["via"], rows[0]["guard"]), ("ask", "plain", "stub-guard.sh"))
        self.assertEqual(self.activity()[-1][1:], ["stub-guard.sh", "ask", "0"])

    # --- time: never past 9 s -------------------------------------------------------
    def test_time_refuses_when_no_time_is_left(self):
        # The guard takes 6 s to allow (its own budget is 5 s; a stalled machine does worse). Nothing is
        # left for a second look, so a command that could be disguised is refused, and an ordinary
        # one is not.
        slow = {"STUB_SLEEP_FIRST": "6"}
        p = self.run_wrapper(bash_payload("{echo,hi}"), env=slow)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("[TOO_COMPLEX]", p.stderr)
        self.assertIn("DO THIS INSTEAD:", p.stderr)
        self.assertLess(p.wall, 9.0)
        self.assertEqual(self.guard_runs(), 1)
        row = self.ledger()[-1]
        self.assertEqual((row["verdict"], row["rc"], row["via"]), ("block", 2, "plain"))
        for f in glob.glob(os.path.join(self.base, "*.log")):
            os.remove(f)
        q = self.run_wrapper(bash_payload("ls -la"), env=slow)
        self.assertEqual((q.returncode, q.stdout, q.stderr), (0, "allow-run-1\n", "note-1\n"))
        self.assertLess(q.wall, 9.0)

    def test_time_second_run_gets_only_what_is_left(self):
        # The first run takes at least 3 s, so by the wrapper's count at least 4 of its 9 are gone, and the second
        # run may be given 3 at most, whatever this machine's speed. A slower machine leaves it less, or nothing:
        # then the wrapper refuses and the guard does not run again. What is never right is more than is left.
        given = os.path.join(self.base, "budget")
        with open(self.stub, encoding="utf-8") as fh:
            text = fh.read()
        with open(self.stub, "w", encoding="utf-8") as fh:
            fh.write(text.replace('IN="$(cat)"\n', 'IN="$(cat)"\necho "$N ${CLAUDE_SAFETY_BUDGET_SECONDS:-none}" >> "%s"\n' % given, 1))
        p = self.run_wrapper(bash_payload("{echo,hi}"), env={"STUB_SLEEP_FIRST": "3"})
        rows = [line.split() for line in lines(given)]
        self.assertEqual(rows[0], ["1", "none"], "the first run keeps the guard's own budget")
        if len(rows) == 1:
            self.assertEqual(p.returncode, 2, "no time for the second run is a refusal")
        else:
            self.assertLessEqual(int(rows[1][1]), 3)
            self.assertGreaterEqual(int(rows[1][1]), 1)
        if p.returncode != 0:
            self.assertIn("[TOO_COMPLEX]", p.stderr)

    def test_time_second_run_past_its_budget_is_refused(self):
        # The real guard, told to wait a minute before it judges, under a budget of half a second: it stops itself on
        # the first run. Under the wrapper's second look the same guard must refuse too, so the delay is added only
        # for the plain spelling, by a guard that stands in front of it.
        guard = os.path.join(self.root, "guards", "command-guard.sh")
        front = os.path.join(self.root, "guards", "front-guard.sh")
        with open(front, "w") as fh:
            fh.write('#!/bin/bash\necho run >> "$STUB_LOG"\n[ "$(wc -l < "$STUB_LOG")" -gt 1 ] && export '
                     'CLAUDE_SAFETY_TEST_DELAY_SECONDS=60 CLAUDE_SAFETY_BUDGET_SECONDS=0.5\n"%s"\nexit\n' % guard)
        os.chmod(front, 0o755)
        p = self.run_wrapper(bash_payload("{echo,hi}"), guard=front)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("[TOO_COMPLEX]", p.stderr)
        self.assertIn("DO THIS INSTEAD:", p.stderr)

    def test_time_library_that_hangs_is_refused(self):
        self.set_library("import time\ntime.sleep(60)\n")
        p = self.run_wrapper(bash_payload("{echo,hi}"))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("[TOO_COMPLEX]", p.stderr)
        self.assertLess(p.wall, 9.0)
        self.assertEqual(self.guard_runs(), 1)

    def test_time_slow_library_is_waited_for(self):
        # A library that waits 3 s for its turn, as on a busy machine, is not the command's doing: its answer is used.
        with open(os.path.join(ROOT, "lib", "unmask.py"), encoding="utf-8") as fh:
            real = fh.read()
        mark = 'if __name__ == "__main__":\n'
        self.assertEqual(real.count(mark), 1)
        self.set_library(real.replace(mark, mark + "    import time\n    time.sleep(3)\n"))
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"))
        self.assertEqual(p.returncode, 2)
        self.assertTrue(p.stderr.startswith(PREFIX + "rm -rf ~/x\n"), p.stderr)
        for f in glob.glob(os.path.join(self.base, "*.log")):
            os.remove(f)
        q = self.run_wrapper(bash_payload("{echo,hi}"))
        self.assertEqual((q.returncode, q.stdout, q.stderr), (0, "allow-run-1\n", "note-1\n"))

    def test_time_the_hook_command_says_how_long_there_is(self):
        # A library that answers after 9 s: too late for a 10 s hook (the default, and what anything but a plain number
        # means), in time for a 30 s one. Nothing in the environment changes it, and the guard never sees the option.
        with open(os.path.join(ROOT, "lib", "unmask.py"), encoding="utf-8") as fh:
            real = fh.read()
        mark = 'if __name__ == "__main__":\n'
        self.set_library(real.replace(mark, mark + "    import time\n    time.sleep(9)\n"))
        with open(self.stub, encoding="utf-8") as fh:
            text = fh.read()
        seen = os.path.join(self.base, "guard-args")
        with open(self.stub, "w", encoding="utf-8") as fh:
            fh.write(text.replace('IN="$(cat)"\n', 'IN="$(cat)"\necho "$#:$*" >> "%s"\n' % seen, 1))
        env = {"HOOK_SECONDS": "30", "LIMIT": "25"}
        for args in ((), ("--hook-timeout", "30x"), ("--hook-timeout", "-30")):
            with self.subTest(args=args):
                p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), args=args, env=env)
                self.assertEqual(p.returncode, 2)
                self.assertIn("[TOO_COMPLEX]", p.stderr)
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), args=("--hook-timeout", "30"))
        self.assertEqual(p.returncode, 2)
        self.assertTrue(p.stderr.startswith(PREFIX + "rm -rf ~/x\n"), p.stderr)
        self.assertEqual(set(lines(seen)), {"0:"}, "the option is the wrapper's, not the guard's")

    def test_library_cap_counts_work_not_waiting(self):
        # The library's own cap is 1 s of processor time. One that works without end stops itself and says it gave up
        # (exit 3); one kept waiting for longer than the cap answers as usual.
        with open(os.path.join(ROOT, "lib", "unmask.py"), encoding="utf-8") as fh:
            real = fh.read()
        mark = 'if __name__ == "__main__":\n'
        payload = os.path.join(self.base, "payload.json")
        with open(payload, "w") as fh:
            fh.write(bash_payload("{echo,hi}"))
        for body, want in (("while True: pass", 3), ("time.sleep(1.5); return real(command)", 0)):
            with self.subTest(body=body):
                self.set_library(real.replace(mark, "import time\nreal = plain_result\ndef plain_result(command):\n    "
                                              + body + "\n\n" + mark))
                r = subprocess.run([REAL_PYTHON, "-I", "-S", os.path.join(self.root, "lib", "unmask.py"), "--payload", payload],
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, want)
                self.assertEqual(r.stdout, "" if want else bash_payload("echo hi") + "\n")

    def test_time_library_that_had_finished_is_used_after_a_slow_first_run(self):
        # 8 s is gone when the first run allows. The library answered long before ("nothing to see through"), so the
        # answer counts; with a plain spelling to judge there is no time left, and that is refused.
        slow = {"STUB_SLEEP_FIRST": "8"}
        p = self.run_wrapper(bash_payload('echo "hi"'), env=slow)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "allow-run-1\n", "note-1\n"))
        for f in glob.glob(os.path.join(self.base, "*.log")):
            os.remove(f)
        q = self.run_wrapper(bash_payload("{rm,-rf,~/x}"), env=slow)
        self.assertEqual(q.returncode, 2)
        self.assertIn("[TOO_COMPLEX]", q.stderr)
        self.assertEqual(self.guard_runs(), 1)

    def test_library_ended_by_a_signal_is_refused(self):
        # Killed from outside (the system short of memory, a stray kill): it never answered, so nothing is waved through.
        for name in ("SIGKILL", "SIGTERM"):
            with self.subTest(signal=name):
                self.set_library("import os, signal\nos.kill(os.getpid(), signal.%s)\n" % name)
                p = self.run_wrapper(bash_payload("{echo,hi}"))
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("[TOO_COMPLEX]", p.stderr)
                self.assertIn("stopped before it finished", p.stderr)

    # --- the text pre-check is bounded -----------------------------------------------
    def test_time_precheck_is_bounded_on_shapes_near_the_cutoff(self):
        # `_may_hide` once took 9 s on a disguise followed by a comment of 8,000 quotes (payload just under its
        # 16 KB cut-off), because bash 3.2 replaces text in quadratic time; a hook past 10 s lets the command run.
        # Sizes: just under the 4,096-character cut-off, and well past it, where the library is asked directly.
        shapes = {"quotes in a comment": ("{rm,-rf,~/x} # ", '"'), "dollars": ("echo ", "$"), "equals": ("echo ", "="),
                  "ampersands": ("echo ", "&"), "spaces": ("echo ", " "), "letters": ("echo ", "a"),
                  "escaped quotes after a disguise": ("{echo,hi} ", '\\"'), "single quotes": ("echo ", "'"),
                  "words": ("echo ", "ab ")}
        for size in (4000, 16300):
            for name, (head, unit) in shapes.items():
                for f in glob.glob(os.path.join(self.base, "*.log")):
                    os.remove(f)
                with self.subTest(shape=name, size=size):
                    cmd = head + unit * ((size - len(head)) // len(unit))
                    payload = bash_payload(cmd)

                    took = []                       # the quickest of a few: a crowded machine is slow now and then, a slow check always
                    for _ in range(2):
                        p = self.run_wrapper(payload)
                        self.assertIn(p.returncode, (0, 2), p.stderr[:200])
                        took.append(p.wall)
                    while min(took) >= 4.0 and len(took) < 5:
                        took.append(self.run_wrapper(payload).wall)
                    self.assertLess(min(took), 4.0, "the whole wrapper must stay well inside the hook's limit")

    def test_time_precheck_alone_is_bounded(self):
        for cmd in ("{rm,-rf,~/x} # " + '"' * 8000, "echo " + "$" * 8000, "echo " + "&" * 8000,
                    "echo " + "=" * 8000, "echo " + 'a' * 8000):
            for size_cmd in (cmd[:3900], cmd):
                payload = bash_payload(size_cmd)
                started = time.monotonic()
                r = subprocess.run([BASH, "-c", self.pre_check_script(), "x", payload], capture_output=True, text=True,
                                   env=self.env, timeout=30)
                took = time.monotonic() - started
                self.assertIn(r.stdout.strip(), ("hide", "plain"), r.stderr[:200])
                self.assertLess(took, 1.5, "_may_hide took %.2f s on %d characters" % (took, len(payload)))

    def pre_check_script(self):
        with open(self.wrapper, encoding="utf-8") as fh:
            src = fh.read()
        a = src.index("_may_hide() {")
        b = src.index("\n}\n", a) + 3
        return src[a:b] + '\nif _may_hide "$1"; then echo hide; else echo plain; fi\n'

    # --- one row per call: the second run writes none of its own ---------------------
    def test_second_run_writes_no_rows_of_its_own(self):
        guard = os.path.join(self.root, "guards", "command-guard.sh")
        cmd = "CLAUDE_GUARD_OVERRIDE='cleaning up my scratch dir' rm -rf /opt/zz/{old,older}"
        p = self.run_wrapper(bash_payload(cmd), guard=guard)
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = self.ledger()
        self.assertEqual([r["verdict"] for r in rows], ["override"], rows)
        self.assertTrue(self.consulted(), "the second look did happen")

    # --- logging --------------------------------------------------------------------
    def test_logging_one_row_with_via(self):
        p = self.run_wrapper(bash_payload("{rm,-rf,~/x}"))
        self.assertEqual(p.returncode, 2)
        rows = self.ledger()
        self.assertEqual(len(rows), 1, "one row per wrapper call")
        row = rows[0]
        self.assertEqual((row["verdict"], row["rc"], row["via"], row["guard"], row["tool"]),
                         ("block", 2, "plain", "stub-guard.sh", "Bash"))
        self.assertEqual(row["subject"], "{rm,-rf,~/x}", "the subject is what was typed")
        self.assertTrue(row["reason"].startswith("BLOCKED by stub-guard [DELETE]"), row["reason"])
        act = self.activity()
        self.assertEqual(len(act), 1)
        self.assertEqual(len(act[0]), 4, "the daily file keeps its four fields")
        self.assertEqual(act[0][1:], ["stub-guard.sh", "block", "0"])

    def test_logging_without_second_run_has_no_via(self):
        p = self.run_wrapper(bash_payload("rm -rf ~/x"))
        self.assertEqual(p.returncode, 2)
        rows = self.ledger()
        self.assertEqual(len(rows), 1)
        self.assertNotIn("via", rows[0])
        self.assertTrue({"ts", "guard", "verdict", "rc", "tool", "cwd", "unattended", "subject", "reason"} <= set(rows[0]))
        self.assertTrue(set(rows[0]) <= {"ts", "guard", "verdict", "rc", "tool", "cwd", "unattended", "subject", "reason",
                                         "outcome", "class", "session_id", "tool_use_id", "event", "version", "copy",
                                         "guard_sha", "ms"}, set(rows[0]))

    def test_judged_line_is_redacted_and_short(self):
        secret = "hunter2hunter2"
        cmd = "! rm -rf ~/x --password %s " % secret + "a" * 400
        p = self.run_wrapper(bash_payload(cmd))
        self.assertEqual(p.returncode, 2)
        first, rest = p.stderr.split("\n", 1)
        self.assertTrue(first.startswith(PREFIX + "rm -rf ~/x"), first)
        self.assertNotIn(secret, first)
        self.assertLessEqual(len(first) - len(PREFIX), 300)
        self.assertTrue(rest.startswith("BLOCKED by stub-guard"))
        self.assertNotIn(secret, json.dumps(self.ledger()))


if __name__ == "__main__":
    unittest.main()
