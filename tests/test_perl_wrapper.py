#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""test_perl_wrapper.py: the perl timeout idiom and Monitor payloads, outside the guard case files.

  python3 tests/test_perl_wrapper.py

1. One grammar: the reader of `perl -e 'alarm 30; exec @ARGV' CMD ARGS` is the same text in every Bash guard
   and in lib/unmask.py, so no copy can drift from the others.
2. The grammar itself, row by row: what is read as the command perl runs, and what stays perl.
3. The wrapper's shortcut sends every perl word to the library (a perl idiom with no quote in it, too), and
   reads a Monitor payload as it reads a Bash one.
4. The library re-spells a Monitor call's command, keeps every other field, and leaves a WebSocket watch alone.
Guards and the library judge text only: nothing here is executed. Exit 0 when every check passes.
"""
import importlib.util
import json
import os
import shlex
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WRAPPER = os.path.join(ROOT, "guards", "guard-run.sh")
LIB = os.path.join(ROOT, "lib", "unmask.py")
GUARDS = ["command-guard", "config-guard", "egress-guard", "git-guard", "listen-bind-guard",
          "icloud-walk-guard", "credential-guard", "remote-data-guard"]
START = "# The perl timeout idiom."

# (command, the words it runs, or None when it is not the idiom)
GRAMMAR = [
    ("perl -e 'alarm 30; exec @ARGV' git reset --hard", ["git", "reset", "--hard"]),
    ("perl -E 'alarm 30; exec @ARGV' git status", ["git", "status"]),
    ("perl -we 'alarm 30; exec @ARGV' ls", ["ls"]),
    ("perl -w -e 'alarm 30; exec @ARGV' ls", ["ls"]),
    ("perl -le 'alarm 30; exec @ARGV' ls", ["ls"]),
    ("perl -e'alarm 30; exec @ARGV' ls", ["ls"]),
    ("perl -e 'alarm(30); exec @ARGV' ls", ["ls"]),
    ("perl -e 'alarm 30;exec @ARGV' ls", ["ls"]),
    ("perl -e 'alarm 30 ; exec ( @ARGV ) ;' ls", ["ls"]),
    ("perl -e 'alarm 30; exec(@ARGV)' ls -l", ["ls", "-l"]),
    ("perl -e 'alarm 30; exec { $ARGV[0] } @ARGV' ls", ["ls"]),
    ("perl -e 'alarm 30; exec {$ARGV[0]} @ARGV;' ls", ["ls"]),
    ("perl -e 'alarm 30; exec @ARGV;' ls", ["ls"]),
    ('perl -e "alarm 30; exec @ARGV" ls', ["ls"]),
    ("perl -e 'exec @ARGV' ls", ["ls"]),
    ("/usr/bin/perl -e 'alarm 30; exec @ARGV' ls", ["ls"]),
    ("PERL -e 'alarm 30; exec @ARGV' ls", ["ls"]),
    ("perl5.30.3 -e 'alarm 30; exec @ARGV' ls", ["ls"]),
    ("perl -e 'alarm shift; exec @ARGV' 30 rm -rf x", ["rm", "-rf", "x"]),
    ("perl -e 'alarm(shift); exec @ARGV' 30 rm -rf x", ["rm", "-rf", "x"]),
    ("perl -e 'alarm 30; exec @ARGV' -- ls", ["ls"]),
    ("perl -e 'alarm 30; exec @ARGV' -l git reset --hard", ["git", "reset", "--hard"]),
    ("perl -l -w -e 'alarm 30; exec @ARGV' -w -- ls", ["ls"]),
    ("perl -e 'alarm 30; exec @ARGV' sudo rm -rf x", ["sudo", "rm", "-rf", "x"]),
    ("perl -e 'alarm 30; exec @ARGV' 'ls'", ["ls"]),
    ("perl -e 'alarm 30; exec @ARGV' 'rm -rf ~/x'", ["sh", "-c", "rm -rf ~/x"]),
    ("perl -e 'alarm 30; exec @ARGV' 'a=b'", ["sh", "-c", "a=b"]),
    ("perl -e 'alarm 30; exec { $ARGV[0] } @ARGV' 'rm -rf ~/x'", ["rm -rf ~/x"]),
    # words that may expand to nothing after a first word with a shell character: read with it by sh -c
    ("perl -e 'alarm 30; exec @ARGV' 'rm -rf ~/x' '$EMPTY' '$(true)'", ["sh", "-c", "rm -rf ~/x $EMPTY $(true)"]),
    ("perl -e 'alarm 30; exec @ARGV' '~/bin/rm' -rf x", ["~/bin/rm", "-rf", "x"]),
    ("perl -C7 -e 'exec @ARGV' ls", ["ls"]),
    # not the idiom: judged as perl, as before
    ("perl -e 'alarm 30; unlink \"x\"; exec @ARGV' ls", None),
    ("perl -e 'alarm 30; exec @ARGV or die' ls", None),
    ("perl -e 'alarm 30; exit 0; exec @ARGV' ls", None),
    ("perl -e 'system @ARGV' ls", None),
    ("perl -e 'alarm 30; exec @ARGV, 1' ls", None),
    ("perl -e 'alarm 30; exec $ARGV[0]' ls", None),
    ("perl -e 'alarm 30; exec(\"@ARGV\")' ls", None),
    ("perl -e 'alarm 30; exec @ARGV;;' ls", None),
    ("perl -e 'alarm $x; exec @ARGV' ls", None),
    ("perl -e 'alarm30; exec @ARGV' ls", None),
    ("perl -e 'alarm ٣٠; exec @ARGV' ls", None),
    ("perl -e 'alarm 30' -e 'exec @ARGV' ls", None),
    ("perl -e 'alarm 30; exec @ARGV' -e 'unlink 1' ls", None),
    ("perl -e 'alarm 30; exec @ARGV' -n ls", None),
    ("perl -e 'alarm 30; exec @ARGV' -c ls", None),
    ("perl -e 'alarm 30; exec @ARGV' -p ls", None),
    ("perl -e 'alarm 30; exec @ARGV' - ls", None),
    ("perl -c -e 'alarm 30; exec @ARGV' ls", None),
    ("perl -i -e 'alarm 30; exec @ARGV' ls", None),
    ("perl -Mstrict -e 'alarm 30; exec @ARGV' ls", None),
    ("perl -ew 'alarm 30; exec @ARGV' ls", None),
    ("perl -el 'alarm 30; exec @ARGV' ls", None),
    ("perl - 'alarm 30; exec @ARGV' ls", None),
    ("perl -e 'alarm 30; exec @ARGV'", None),
    ("perl -e 'alarm shift; exec @ARGV' 30", None),
    ("perl -e", None),
    ("perl -CE 'exec @ARGV' ls", None),
    ("perl -wCSD -e 'exec @ARGV' ls", None),
    ("perlx -e 'exec @ARGV' ls", None),
    ("perl script.pl ls", None),
]

# Commands the shortcut must send to the library: the idiom with no quote, brace or other trigger in it.
SEND = [
    "perl -eexec@ARGV rm -rf x",
    "PERL -eexec@ARGV rm -rf x",
    "/usr/bin/perl -eexec@ARGV rm -rf x",
    "perl5.34 -eexec@ARGV rm -rf x",
    "/opt/local/bin/perl5.30.3 -eexec@ARGV rm -rf x",
]

FAILS = []


def check(name, ok, detail=""):
    print("  %-72s %s" % (name[:72], "ok" if ok else "FAIL"))
    if not ok:
        FAILS.append(name)
        if detail:
            print("      " + str(detail)[:400])


def load_library():
    spec = importlib.util.spec_from_file_location("unmask_under_test", LIB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def block_of(path):
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if src.count(START) != 1:
        return None
    a = src.index(START)
    b = src.find("\n\n\n", src.find("def perl_timeout_rest(words):", a))
    return src[a:b] if b > a else None


def may_hide(payloads):
    """The wrapper's own `_may_hide` over raw payload texts, in one bash process: True means sent."""
    with open(WRAPPER, encoding="utf-8") as fh:
        src = fh.read()
    a = src.index("_may_hide() {")
    b = src.index("\n}\n", a) + 3
    with tempfile.TemporaryDirectory(prefix="perl-wrapper-test-") as d:
        fn, pl, runner = (os.path.join(d, n) for n in ("fn.sh", "payloads", "run.sh"))
        with open(fn, "w") as fh:
            fh.write(src[a:b])
        with open(pl, "w", encoding="utf-8") as fh:
            fh.write("\n".join(payloads) + "\n")
        with open(runner, "w") as fh:
            fh.write('source "%s"\nwhile IFS= read -r line; do\n  if _may_hide "$line"; then echo H; else echo S; fi\n'
                     'done < "%s"\n' % (fn, pl))
        r = subprocess.run(["bash", runner], capture_output=True, text=True, timeout=120)
    got = r.stdout.split()
    if len(got) != len(payloads):
        raise RuntimeError("bash answered %d times for %d payloads: %s" % (len(got), len(payloads), r.stderr[:300]))
    return [g == "H" for g in got]


def library(payload):
    """(exit code, parsed output or None) of `python3 -I -S lib/unmask.py --payload FILE`."""
    with tempfile.TemporaryDirectory(prefix="perl-wrapper-test-") as d:
        p = os.path.join(d, "payload.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        r = subprocess.run([sys.executable, "-I", "-S", LIB, "--payload", p], capture_output=True, text=True,
                           timeout=30)
    out = r.stdout.strip()
    return r.returncode, (json.loads(out) if out else None)


def main():
    print("1. one grammar in every Bash guard and in lib/unmask.py")
    blocks = {}
    for g in GUARDS:
        blocks[g] = block_of(os.path.join(ROOT, "guards", g + ".sh"))
        check("%s holds the perl timeout reader" % g, blocks[g] is not None)
    blocks["unmask"] = block_of(LIB)
    check("lib/unmask.py holds the perl timeout reader", blocks["unmask"] is not None)
    ref = blocks["unmask"]
    for name, b in blocks.items():
        if b is not None and ref is not None:
            check("%s's copy is the same text as lib/unmask.py's" % name, b == ref)

    print("2. the grammar")
    lib = load_library()
    rest = getattr(lib, "perl_timeout_rest", None)
    check("lib/unmask.py has perl_timeout_rest", callable(rest))
    if callable(rest):
        for cmd, want in GRAMMAR:
            got = rest(shlex.split(cmd))
            check("%s -> %s" % (cmd, want), got == want, "got %r" % (got,))
        for cmd, want in GRAMMAR:
            plain = lib.plain_result(cmd)[0]
            if want is None:
                continue
            check("the library re-spells: %s" % cmd, plain != "" and not plain.lstrip("( ").startswith(
                ("perl", "/usr/bin/perl", "PERL")), "got %r" % plain)

    for cmd in ("PERL5OPT=-d perl -e 'alarm 30; exec @ARGV' {a,b}",
                "eval \"$(printf 'export PERL5OPT=-d')\"; perl -e 'alarm 30; exec @ARGV' {a,b}"):
        plain = lib.plain_result(cmd)[0]
        check("a PERL* variable keeps perl as written: %s" % cmd, "perl -e" in plain, "got %r" % plain)
    hexed = "eval \"$(printf '%s')\"" % "".join("\\x%02x" % ord(ch) for ch in
                                                 "PERL5OPT=-d perl -e 'alarm 5; exec @ARGV' ~/.claude/x")
    plain = lib.plain_result(hexed)[0]
    check("PERL5OPT decoded from printf hex: kept, with perl, in the plain spelling",
          plain.startswith("PERL5OPT=-d perl -e"), "got %r" % plain)

    print("3. the wrapper's shortcut")
    sends = may_hide([json.dumps({"tool_name": "Bash", "tool_input": {"command": c}}) for c in SEND])
    for c, s in zip(SEND, sends):
        check("sends to the library: %s" % c, s)
    rows = [("Monitor command with a quote", {"tool_name": "Monitor", "tool_input": {"command": "tail -f 'a b'"}}, True),
            ("Monitor perl idiom with no quote", {"tool_name": "Monitor", "tool_input": {"command": SEND[0]}}, True),
            ("Monitor plain words", {"tool_name": "Monitor", "tool_input": {"command": "tail -f log.txt"}}, False),
            ("Write with a quote in a command field",
             {"tool_name": "Write", "tool_input": {"file_path": "/tmp/a", "command": "{rm,-rf,x}"}}, False)]
    got = may_hide([json.dumps(p) for _, p, _ in rows])
    for (name, _, want), g in zip(rows, got):
        check("%s: %s" % (name, "sent" if want else "not sent"), g == want)

    print("4. the library on Monitor payloads")
    mon = {"session_id": "s1", "cwd": "/var/tmp/w", "hook_event_name": "PreToolUse", "tool_name": "Monitor",
           "tool_input": {"command": "perl -e 'alarm 30; exec @ARGV' {rm,-rf,~/x}", "description": "watch",
                          "timeout_ms": 60000}}
    rc, out = library(mon)
    want = json.loads(json.dumps(mon))
    want["tool_input"]["command"] = "rm -rf ~/x"
    check("Monitor command re-spelled, every other field kept", rc == 0 and out == want, (rc, out))
    rc, out = library({"tool_name": "Monitor", "tool_input": {"ws": {"url": "wss://example.net/feed"},
                                                             "description": "watch"}})
    check("Monitor WebSocket watch: nothing printed", rc == 0 and out is None, (rc, out))
    rc, out = library({"tool_name": "Read", "tool_input": {"command": "{rm,-rf,x}"}})
    check("another tool: nothing printed", rc == 0 and out is None, (rc, out))

    print("RESULT: %s" % ("ok" if not FAILS else "%d failed" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
