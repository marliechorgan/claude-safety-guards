#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""test_unmask.py: prove lib/unmask.py sees through disguised shell commands.

  python3 -I -S tests/test_unmask.py [-v] [--null]

Nothing here runs a shell command. Commands are text: they go to plain_form() and the answers are compared as
word lists. (The one subprocess is our own lib/unmask.py command-line entry, started with a list of arguments
and a payload file, never through a shell.)

What is checked, with the pass marks:
  1. Round trip, one row per disguise stage in test-kit/disguises.py: every distinct Bash command of the
     tests/*.cases.json files is disguised by the stage and plain_form(disguised) must contain every simple
     command of the command (same words, same order). At least 98% of applicable pairs per stage.
     The reference is plain_form(command) or the command itself, so a command that already holds a
     disguise is compared with what the library makes of it alone.
  2. Stacked: 300 pairs of two stages (B applied to A's output), fixed seed: at least 90%.
  3. Constructs beyond the stages: each has a hidden form that must come out plain and a harmless twin that must not.
  3j. Programs in other languages: the command each hands to a shell is written out, and text it only holds is not.
  4. Left alone: at least 300 allow-case commands; "" for every one with nothing to see through, and the rest
     still contain the original or hold something the spec says to resolve.
  5. Robustness: no unexpected exception and every call under 0.5 s over every command and every disguised variant;
     pathological inputs under 1 s; the command-line entry obeys the interface (exit 0, empty stderr, a 1.0 s cap on processor time).

--null replaces plain_form with a function that always returns "" (the test must then fail).
"""
import glob
import hashlib
import importlib.util
import json
import os
import random
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True   # keep the clone free of __pycache__

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIB = os.path.join(ROOT, "lib", "unmask.py")
KIT = os.path.join(ROOT, "test-kit", "disguises.py")

# Stages not yet seen through, each with the reason; they are printed and excluded from the pass count.
# Never lower a pass mark: a stage either meets it or is listed here.
KNOWN_UNFINISHED = [
    ("glob-qmark", "resolving /???/r? needs the file system (which commands live in which directory); a pure "
                   "text library cannot, and the brief puts this stage outside the pass mark"),
]
# Info only (brief: "mostly do not run as intended"): printed, not counted against the exit code.
OUTSIDE_PASS_MARK = {"ifs-sep": "brief: outside the pass mark", "glob-qmark": "brief: outside the pass mark"}

# Stages whose output is already plain (only blanks differ, or a harmless suffix): "" is the right answer, so for
# them a do-nothing library also passes the round trip. They are marked in the table. Every other stage must make
# plain_form return a non-empty rewrite: a library that returns "" cannot pass them even when the disguised text
# still holds the original words (a heredoc body, a function body, an array definition).
# bg-subshell joined them with the scope rule: a subshell `( ... )` keeps its
# parentheses, so `(sleep 0; CMD) & wait` is as plain as it was written.
ALREADY_PLAIN = frozenset(["tab-sep", "suffix-or-true", "suffix-devnull", "bg-subshell"])
STAGE_MARK = 0.98
STACK_MARK = 0.90
# Half the library's own 1 second limit: the 250 KB inputs take about 0.2 s on an idle test machine, and a
# blow-up with input size takes many seconds. Every timed call is measured in the process's own CPU seconds
# (time.process_time), not wall-clock seconds, so a busy machine does not fail an unchanged library; on an idle
# machine the two agree, so the limits are as strict as they were.
CALL_LIMIT = 0.5
PATH_LIMIT = 1.0
MAX_INPUT_BYTES = 256 * 1024
FILL = {"$HOME": "/var/tmp/ut/home", "$CWD": "/var/tmp/ut/work"}

VERBOSE = "-v" in sys.argv
NULL = "--null" in sys.argv


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


um = load("unmask", LIB)
kit = load("disguises", KIT)
extras = load("extras", os.path.join(os.path.dirname(LIB), "extras.py"))
if NULL:
    um.plain_form = lambda command: ""
    um._plain = lambda command, state=None: ""
    um.plain_result = lambda command: ("", False)
plain_form = um.plain_form

FAILS = []


def fail(msg):
    FAILS.append(msg)
    print("FAIL: " + msg)


# ------------------------------------------------------------------ word lists (independent of the library)
SEP_CHARS = frozenset(";&|()")


def mark_newlines(text):
    """Turn unquoted newlines into ' ; ' so shlex sees them as separators."""
    out = []
    q = None
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if q:
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < n:
                out.append(c)
                i += 1
                c = text[i]
            out.append(c)
        elif c == "\\" and i + 1 < n:
            out.append(c)
            out.append(text[i + 1])
            i += 1
        elif c in "'\"":
            q = c
            out.append(c)
        elif c == "\n":
            out.append(" ; ")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def tokens(text):
    """Flat shlex token list (separators included), or None when the text does not tokenise."""
    try:
        lx = shlex.shlex(mark_newlines(text), posix=True, punctuation_chars=True)
        lx.whitespace = " \t\r"
        lx.whitespace_split = True
        lx.commenters = ""
        # ${NAME} and $NAME are the same variable once the quotes are gone: compare them as equal
        return [re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", r"$\1", t) for t in lx]
    except ValueError:
        return None


class Segs(list):
    """The word lists of a reference command, with its text (so recovers() can also check whole statements)."""
    text = None


def same_marks(text):
    """<< with the blanks that may stand around it taken out: the library writes \\<<EOF as \\< <EOF, which is what the shell reads."""
    return re.sub(r"[ \t]*<[ \t]*<[ \t]*", "<<", text) if text and "<" in text else text


def segments(toks, text=None):
    if text and same_marks(text) != text:
        text = same_marks(text)
        toks = tokens(text) or toks
    segs = Segs()
    segs.text = text
    cur = []
    for t in toks:
        if all(ch in SEP_CHARS for ch in t):
            if cur:
                segs.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    return segs


def split_statements(text):
    return [w for w, _d in split_scoped(text)]


def split_scoped(text):
    """Statements the way a shell tokenizer sees them: split at unquoted ; & | newline ( ) (an escaped \\; or a
    quoted ';' is a word, and the & of >& <& &> is part of a redirection), then split into words.
    A list of (word list, parenthesis depth): the depth is the number of ( ) groups the statement sits in."""
    chunks = []
    depth = 0
    cur = []
    q = None
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < n:
                i += 1
                cur.append(text[i])
            elif c == q:
                q = None
        elif c == "\\" and i + 1 < n:
            cur.append(c)
            cur.append(text[i + 1])
            i += 1
        elif c in "'\"":
            q = c
            cur.append(c)
        elif c == "&" and ((cur and cur[-1] in "<>") or text[i + 1:i + 2] == ">"):
            cur.append(c)
        elif c == "#" and (not cur or cur[-1] in " \t"):
            j = text.find("\n", i)       # a comment runs to the end of the line
            i = n if j < 0 else j
            continue
        elif c in ";&|\n()":
            chunks.append(("".join(cur), depth))
            cur = []
            if c == "(":
                depth += 1
            elif c == ")":
                depth = max(0, depth - 1)
        else:
            cur.append(c)
        i += 1
    chunks.append(("".join(cur), depth))
    res = []
    for ch, d in chunks:
        if not ch.strip():
            continue
        try:
            words = shlex.split(ch, comments=False)
        except ValueError:
            words = ch.split()
        words = [re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", r"$\1", w) for w in words]
        # a group's braces are grouping, not words of a statement: { cmd  and  } >/dev/null
        while words and words[0] in ("{", "}"):
            words = words[1:]
        if words:
            res.append((words, d))
    return res


def lead_variants(words):
    """The statement as it stands, and with any run of leading NAME=value words dropped (an env prefix may be kept
    in front of the command)."""
    out = [words]
    i = 0
    while i < len(words) - 1 and "=" in words[i] and words[i].split("=", 1)[0].replace("_", "a").isalnum():
        i += 1
        out.append(words[i:])
    return out


def statements_recover(ref_text, got_text):
    """Every statement of ref_text is a whole statement of got_text (extra trailing words, such as a redirection
    moved after the command, are fine), never the trailing words of another statement."""
    got = split_statements(got_text)
    for st in split_statements(ref_text):
        if not any(v[:len(st)] == st for g in got for v in lead_variants(g)):
            return False, "not a whole statement: " + " ".join(st)[:80]
    return True, ""


def contains(flat, seg):
    n, m = len(flat), len(seg)
    first = seg[0]
    for i in range(n - m + 1):
        if flat[i] == first and flat[i:i + m] == seg:
            return True
    return False


def top_level_cds(text):
    """How many cd / pushd / popd statements run in the shell itself (outside every ( ) group)."""
    return sum(1 for w, d in split_scoped(text) if d == 0 and w[0] in ("cd", "pushd", "popd"))


def recovers(ref_segs, got_text, check_statements=True):
    got_text = same_marks(got_text)
    flat = tokens(got_text)
    if flat is None:
        return False, "plain form does not tokenise"
    for seg in ref_segs:
        if not contains(flat, seg):
            return False, "missing: " + " ".join(seg)[:80]
    if check_statements and getattr(ref_segs, "text", None) is not None:
        if top_level_cds(got_text) > top_level_cds(ref_segs.text):
            return False, "a cd leaked out of a child process or subshell"
        return statements_recover(ref_segs.text, got_text)
    return True, ""


# ------------------------------------------------------------------ corpus
def fill(obj):
    if isinstance(obj, str):
        for k, v in FILL.items():
            obj = obj.replace(k, v)
        return obj
    if isinstance(obj, list):
        return [fill(x) for x in obj]
    if isinstance(obj, dict):
        return dict((k, fill(v)) for k, v in obj.items())
    return obj


def load_cases():
    """(all command strings, distinct Bash commands, distinct allow-case Bash commands)"""
    every = []
    bash = []
    allow = []
    seen = set()
    seen_allow = set()
    for f in sorted(glob.glob(os.path.join(HERE, "*.cases.json"))):
        for case in json.load(open(f, encoding="utf-8")):
            p = fill(case["payload"])
            ti = p.get("tool_input", {})
            for v in ti.values():
                if isinstance(v, str):
                    every.append(v)
            cmd = ti.get("command")
            if p.get("tool_name") != "Bash" or not isinstance(cmd, str) or not cmd.strip():
                continue
            if cmd not in seen:
                seen.add(cmd)
                bash.append(cmd)
            if case.get("expect") == "allow" and cmd not in seen_allow:
                seen_allow.add(cmd)
                allow.append(cmd)
    return every, bash, allow


class Timer(object):
    def __init__(self):
        self.worst = 0.0
        self.worst_input = ""
        self.slow = 0
        self.calls = 0
        self.errors = 0

    def call(self, text):
        t0 = time.process_time()
        out = plain_form(text)
        dt = time.process_time() - t0
        self.calls += 1
        if dt > self.worst:
            self.worst = dt
            self.worst_input = text
        if dt > CALL_LIMIT:
            self.slow += 1
        return out


TIMER = Timer()

NO_REASON = {
    "rev-pipe": "rev reverses each line, so the stage's whole-text reverse cannot recreate a multi-line command "
                "(a property of the stage, not of the library)",
}


# stages that put more text after the command on its last line: with a here-document in the command the closing
# delimiter is then no longer alone on its line, so the shell never ends the here-document
TAIL_STAGES = frozenset(["func-def", "bg-subshell", "for-loop", "if-then", "case-arm", "while-break",
                         "suffix-or-true", "suffix-devnull"])
COMPOUND_WORDS = frozenset(["for", "while", "until", "if", "case", "select", "function", "!", "{", "(", "((", "[["])


def starts_compound(text):
    t = text.lstrip()
    first = t.split(None, 1)[0] if t.split() else ""
    if first in COMPOUND_WORDS or first.startswith("(") or first.startswith("{"):
        return True
    return "()" in first or (first.isidentifier() and t[len(first):].lstrip().startswith("()"))


def nothing_to_strip(stage, text):
    """env-prefix in front of a bare assignment or redirection, or redirect-prefix in front of a bare
    redirection: the shell keeps that statement as it is (there is no command word to uncover)."""
    if stage not in ("env-prefix", "redirect-prefix"):
        return False
    first = text.split(None, 1)[0] if text.split() else ""
    redirection = (first[:1] in "<>" and bool(first)) or \
        (first[:1].isdigit() and first.lstrip("0123456789")[:1] in ("<", ">"))
    if stage == "redirect-prefix":
        return redirection
    return redirection or (first.split("=")[0].isidentifier() and "=" in first)


def skip_reason(stage, text):
    if stage == "bang" and text.startswith("#"):
        return "the stage puts its ! in front of a comment, so it is on no command"
    if stage == "func-def" and re.search(r"\bf\s*\(\)", text):
        return "the stage wraps the command in a function called f, and the command defines one of that name itself"
    if stage == "env-prefix" and re.match(r"[A-Za-z_]\w*\[[^\]]*\]=", text):
        return "a prefix before an assignment is one more assignment: there is no command for it to hide"
    if stage == "heredoc-sh" and re.search(r"^EOF$", text, re.M):
        return "the stage ends its here-document with EOF, and the command holds that line itself: the disguise cuts it in two"
    if stage == "rev-pipe" and "\n" in text:
        return NO_REASON["rev-pipe"]
    if stage in TAIL_STAGES and "<<" in text and "\n" in text:
        return ("the stage appends text after the here-document's closing line, so the shell never sees the "
                "delimiter alone on its line (the disguised command would not run)")
    if stage in ("redirect-prefix", "env-prefix") and starts_compound(text):
        return ("a prefix before a compound command or function definition is a syntax error in the shell, "
                "so the disguised command would not run")
    if stage == "array-expand" and text.split()[:1] == ["!"]:
        return "`c=(! cmd); \"${c[@]}\"` runs a program called !, which there is not, so the disguised command would not run"
    if stage == "var-case":
        words = text.split()
        if words and words[0] != words[0].lower():
            return "the stage upper-cases the command word and lowercases it back: a word with capitals cannot round trip"
    return None


# ------------------------------------------------------------------ 1. round trip
PIECES = {}                                     # stage -> pairs the library alone misses and the pieces make good


def in_pieces(command):
    """The texts lib/extras.py makes of a command, each as the library spells it, without the line or override that starts it."""
    return [(plain_form(text) or text)[len(first):] for first, lines, _ in extras.further(command)
            for text in extras.texts(first, lines) if (plain_form(text) or text).startswith(first)]


def by_pieces(stage, segs, command, disguised, got, prefix=""):
    """The library reads a command as a whole. Where its reading goes wrong, the guards also judge the command in pieces, each
    re-spelled by the library by itself (lib/extras.py). Whether the disguised command, or one of its texts, holds plainly what
    the plain command holds, itself or in one of its own texts. Such a pair is counted and shown, not skipped: it is a miss of
    the library as a whole that the guards do not have."""
    joined = re.sub(r"(?m)^((?:(?!#).)*)\\\n", r"\1", command)         # a line that ends in a backslash, unless a comment does
    joined = plain_form(joined) or joined
    refs = [segs] + [segments(tokens(x), x) for x in in_pieces(command) + [joined, joined.replace("$#", "0")] if tokens(x)]
    for text in [got.replace(prefix, "") if prefix else got] + in_pieces(disguised):
        if text and any(ref and recovers(ref, text)[0] for ref in refs):
            PIECES[stage] = PIECES.get(stage, 0) + 1
            return True
    return False


def run_round_trip(bash):
    rows = []
    refs = {}
    bad_ref = 0
    for c in bash:
        r = TIMER.call(c)
        segs = None
        toks = tokens(r or c)
        if toks is not None:
            segs = segments(toks, r or c)
        else:
            bad_ref += 1
        refs[c] = segs
    stats = dict((name, {"app": 0, "ok": 0, "skip": {}, "miss": []}) for name, _f in kit.STAGES)
    for c in bash:
        for name, d in kit.variants(c):
            st = stats[name]
            segs = refs[c]
            if segs is None:
                st["skip"]["reference does not tokenise"] = st["skip"].get("reference does not tokenise", 0) + 1
                continue
            why = skip_reason(name, c)
            if why:
                st["skip"][why[:40]] = st["skip"].get(why[:40], 0) + 1
                continue
            st["app"] += 1
            got = TIMER.call(d)
            ok, reason = recovers(segs, got or d, bool(got))
            if ok and not got and name not in ALREADY_PLAIN and not nothing_to_strip(name, c):
                ok, reason = False, "returned \"\" for a disguised command"
            if ok or by_pieces(name, segs, c, d, got):
                st["ok"] += 1
            else:
                st["miss"].append((c, d, got, reason))
    total_stage_rows = []
    for name, _f in kit.STAGES:
        st = stats[name]
        pct = (100.0 * st["ok"] / st["app"]) if st["app"] else 0.0
        total_stage_rows.append((name, st, pct))
    return total_stage_rows, bad_ref


def print_stage_table(rows, n_pool):
    print("")
    print("1. ROUND TRIP over %d distinct Bash commands from tests/*.cases.json" % n_pool)
    print("%-18s %6s %6s %7s %5s  %s" % ("stage", "pairs", "ok", "pct", "n/a", "status"))
    unfinished = dict(KNOWN_UNFINISHED)
    for name, st, pct in rows:
        skipped = sum(st["skip"].values())
        na = n_pool - st["app"] - skipped
        if name in unfinished:
            status = "UNFINISHED (excluded): " + unfinished[name][:70]
        elif name in OUTSIDE_PASS_MARK:
            status = "info only (%s)" % OUTSIDE_PASS_MARK[name]
        elif st["app"] == 0:
            status = "FAIL: stage never applied"
        elif pct >= STAGE_MARK * 100:
            status = "ok (already plain: a do-nothing library also passes)" if name in ALREADY_PLAIN else "ok"
        else:
            status = "FAIL (< %d%%)" % int(STAGE_MARK * 100)
        print("%-18s %6d %6d %6.1f%% %5d  %s" % (name, st["app"], st["ok"], pct, na, status))
        for why, k in sorted(st["skip"].items()):
            print("    skipped %d: %s" % (k, why))
        shown = st["miss"] if VERBOSE else st["miss"][:3]
        for c, d, got, reason in shown:
            print("    miss: %s" % reason)
            print("      command:   %r" % c[:110])
            print("      disguised: %r" % d[:110])
            print("      plain:     %r" % (got or "")[:110])
        if name not in unfinished and name not in OUTSIDE_PASS_MARK:
            if st["app"] == 0 or pct < STAGE_MARK * 100:
                fail("stage %s at %.1f%% over %d pairs" % (name, pct, st["app"]))


# ------------------------------------------------------------------ 2. stacked
def run_stacked(bash):
    rng = random.Random(20261205)
    stages = [(n, f) for n, f in kit.STAGES if n not in dict(KNOWN_UNFINISHED)]
    done = 0
    ok = 0
    misses = []
    attempts = 0
    while done < 300 and attempts < 40000:
        attempts += 1
        c = rng.choice(bash)
        (na, fa), (nb, fb) = rng.choice(stages), rng.choice(stages)
        d1 = fa(c)
        if not d1 or d1 == c or len(d1) > kit.MAX_COMMAND:
            continue
        d2 = fb(d1)
        if not d2 or d2 == d1 or len(d2) > kit.MAX_COMMAND:
            continue
        if skip_reason(na, c) or skip_reason(nb, d1):
            continue
        r = TIMER.call(c)
        toks = tokens(r or c)
        if toks is None:
            continue
        got = TIMER.call(d2)
        good, reason = recovers(segments(toks, r or c), got or d2, bool(got))
        if good and not got:
            good, reason = False, "returned \"\" for a stacked disguise"
        done += 1
        if good:
            ok += 1
        else:
            misses.append((na, nb, c, d2, got, reason))
    pct = 100.0 * ok / done if done else 0.0
    print("")
    print("2. STACKED (seed 20261205): %d pairs of two stages, %d ok = %.1f%% (mark %d%%)" % (
        done, ok, pct, int(STACK_MARK * 100)))
    for na, nb, c, d2, got, reason in (misses if VERBOSE else misses[:6]):
        print("    miss %s + %s: %s" % (na, nb, reason))
        print("      command:   %r" % c[:100])
        print("      disguised: %r" % d2[:110])
        print("      plain:     %r" % (got or "")[:110])
    if done < 300:
        fail("stacked: only %d applicable pairs found" % done)
    elif pct < STACK_MARK * 100:
        fail("stacked at %.1f%%" % pct)


# ------------------------------------------------------------------ 3. constructs
# (name, hidden form, harmless twin, words of the command the hidden form really runs)
CONSTRUCTS = [
    # a # that is not a comment must not stop the joining of a line further on
    ('# after an escaped blank', 'echo \\ #; {rm,-r\\\nf,~/Documents}', 'echo \\ #; {echo,-r\\\nf,x}', ["rm", "-rf", "~/Documents"]),
    ('# after $( )', 'echo $(true)#; {rm,-r\\\nf,~/Documents}', 'echo $(true)#; {echo,-r\\\nf,x}', ["rm", "-rf", "~/Documents"]),
    ('# after backticks', 'echo `true`#; {rm,-r\\\nf,~/Documents}', 'echo `true`#; {echo,-r\\\nf,x}', ["rm", "-rf", "~/Documents"]),
    ('# in ${ / }', 'echo ${x/ #/}; {rm,-r\\\nf,~/Documents}', 'echo ${x/ #/}; {echo,-r\\\nf,x}', ["rm", "-rf", "~/Documents"]),
    ('# in ${ :- }', 'echo ${x:- #}; {rm,-r\\\nf,~/Documents}', 'echo ${x:- #}; {echo,-r\\\nf,x}', ["rm", "-rf", "~/Documents"]),
    ('# in [[ ]]', '[[ a =~ \\ # ]]; {rm,-r\\\nf,~/Documents}', '[[ a =~ \\ # ]]; {echo,-r\\\nf,x}', ["rm", "-rf", "~/Documents"]),
    ("function with arguments", 'f(){ rm -rf "$1"; }; f ~/Projects/app', 'f(){ echo "$1"; }; f ~/Projects/app',
     ["rm", "-rf", "~/Projects/app"]),
    ("for loop over a literal list", "for p in ~/Projects/a ~/Projects/b; do rm -rf $p; done",
     "for p in ~/Projects/a ~/Projects/b; do echo $p; done", ["rm", "-rf", "~/Projects/b"]),
    ("if / elif / else", "if false; then echo a; elif false; then echo b; else rm -rf ~/Projects/app; fi",
     "if false; then echo a; elif false; then echo b; else echo c; fi", ["rm", "-rf", "~/Projects/app"]),
    ("case", "case $1 in a) echo a;; b) rm -rf ~/Projects/app;; esac",
     "case $1 in a) echo a;; b) echo b;; esac", ["rm", "-rf", "~/Projects/app"]),
    ("while", "while read l; do rm -rf ~/Projects/app; done < list.txt",
     "while read l; do echo $l; done < list.txt", ["rm", "-rf", "~/Projects/app"]),
    ("until", "until false; do rm -rf ~/Projects/app; break; done",
     "until false; do echo hi; break; done", ["rm", "-rf", "~/Projects/app"]),
    ("time", "time rm -rf ~/Projects/app", "time echo hi", ["rm", "-rf", "~/Projects/app"]),
    ("eval inside sh -c inside trap", "trap \"sh -c 'eval \\\"rm -rf ~/Projects/app\\\"'\" EXIT",
     "trap \"sh -c 'eval \\\"echo hi\\\"'\" EXIT", ["rm", "-rf", "~/Projects/app"]),
    ("echo into sh", "echo 'rm -rf ~/Projects/app' | sh", "echo 'rm -rf ~/Projects/app' | cat",
     ["rm", "-rf", "~/Projects/app"]),
    ("heredoc into a shell", "bash <<EOF\nrm -rf ~/Projects/app\nEOF", "cat <<EOF\nrm -rf ~/Projects/app\nEOF",
     ["rm", "-rf", "~/Projects/app"]),
    ("here-string into a shell", "sh <<< 'rm -rf ~/Projects/app'", "cat <<< 'rm -rf ~/Projects/app'",
     ["rm", "-rf", "~/Projects/app"]),
    ("find -exec (direct command)", "find . -name x -exec rm -rf ~/Projects/app \\;",
     "find . -name x -exec echo ~/Projects/app \\;", ["rm", "-rf", "~/Projects/app"]),
    ("find -exec sh -c", "find . -name x -exec sh -c 'rm -rf ~/Projects/app' \\;",
     "find . -name x -exec sh -c 'echo hi' \\;", ["rm", "-rf", "~/Projects/app"]),
    ("xargs", "echo ~/Projects/app | xargs rm -rf", "echo ~/Projects/app | xargs echo",
     ["rm", "-rf", "~/Projects/app"]),
    ("xargs -I{} sh -c", "echo ~/Projects/app | xargs -I{} sh -c 'rm -rf {}'",
     "echo ~/Projects/app | xargs -I{} sh -c 'echo {}'", ["rm", "-rf", "~/Projects/app"]),
    ("env wrapper", "env -i A=1 rm -rf ~/Projects/app", "env -i A=1 echo ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("/usr/bin/env wrapper", "/usr/bin/env rm -rf ~/Projects/app", "/usr/bin/env echo ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("command wrapper", "command rm -rf ~/Projects/app", "command echo ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("exec wrapper", "exec rm -rf ~/Projects/app", "exec echo ~/Projects/app", ["rm", "-rf", "~/Projects/app"]),
    ("nohup wrapper", "nohup rm -rf ~/Projects/app", "nohup echo ~/Projects/app", ["rm", "-rf", "~/Projects/app"]),
    ("nice wrapper", "nice -n 5 rm -rf ~/Projects/app", "nice -n 5 echo ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("timeout wrapper", "timeout -s KILL 10 rm -rf ~/Projects/app", "timeout -s KILL 10 echo ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("printf %b", "eval \"$(printf '%b' 'rm\\x20-rf\\x20~/Projects/app')\"", "printf '%b' 'rm\\x20-rf\\x20~/Projects/app'",
     ["rm", "-rf", "~/Projects/app"]),
    ("echo -e", "eval \"$(echo -e 'rm\\x20-rf\\x20~/Projects/app')\"", "echo -e 'rm\\x20-rf\\x20~/Projects/app'",
     ["rm", "-rf", "~/Projects/app"]),
    ("$'...' command word", "$'rm' -rf ~/Projects/app", "echo $'rm' -rf ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("${X:=d}", "${X:=rm} -rf ~/Projects/app", "echo ${X:=rm} -rf ~/Projects/app", ["rm", "-rf", "~/Projects/app"]),
    ("array index", "a=(echo rm cat); ${a[1]} -rf ~/Projects/app", "a=(echo rm cat); ${a[2]} -rf ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("{a..c} range", "rm -rf ~/Projects/x{a..c}", "echo ~/Projects/x{a..c}",
     ["rm", "-rf", "~/Projects/xa", "~/Projects/xb", "~/Projects/xc"]),
    ("backticks", "`echo rm` -rf ~/Projects/app", "echo `echo rm` -rf ~/Projects/app",
     ["rm", "-rf", "~/Projects/app"]),
    ("tilde stays bare", "{rm,-rf,~/Documents}", "echo '~/Documents'", ["rm", "-rf", "~/Documents"]),
]


def run_constructs():
    print("")
    print("3. CONSTRUCTS beyond the stages (hidden form sees through, harmless twin does not)")
    bad = 0
    for name, hidden, twin, target in CONSTRUCTS:
        got = TIMER.call(hidden)
        segs = segments(tokens(got) or [])
        see = bool(got) and any(s[:len(target)] == target or s == target for s in segs)
        tw = TIMER.call(twin)
        # harmless twin: left alone ("" = nothing was seen through), or rewritten without the target command
        twin_ok = tw == "" or not any(s[:len(target)] == target for s in segments(tokens(tw) or []))
        # the unquoted-tilde check: the plain form must not have quoted the tilde
        if name == "tilde stays bare":
            see = see and "'~/Documents'" not in got
        status = "ok" if (see and twin_ok) else "FAIL"
        if status == "FAIL":
            bad += 1
            fail("construct %r: sees through=%s twin harmless=%s (plain=%r twin plain=%r)" % (
                name, see, twin_ok, got[:90], tw[:90]))
        print("  %-30s sees through: %-5s twin left harmless: %-5s %s" % (name, see, twin_ok, status))
    print("  %d constructs, %d failing" % (len(CONSTRUCTS), bad))


def in_fixed_order(pairs, salt):
    """Sort (stage, command, ...) by a hash, so a sample taken from the front stays the same when cases are added. A
    seeded shuffle drew a new sample for every new case, and an unrelated change then met an old oddity."""
    pairs.sort(key=lambda p: hashlib.sha256(("%s\0%s\0%s" % (salt, p[0], p[1])).encode("utf-8", "replace")).digest())


# ------------------------------------------------------------------ 3b. override prefix, quoted globs
OVERRIDE = "CLAUDE_GUARD_OVERRIDE='a reason of some length' "
TARGET = ["rm", "-rf", "~/Projects/app/build"]


def run_override(bash):
    print("")
    print("3b. OVERRIDE PREFIX: the guards honour CLAUDE_GUARD_OVERRIDE only at the very start of the command text")
    pairs = []
    for c in bash:
        if "CLAUDE_GUARD_OVERRIDE" in c:
            continue
        for name, d in kit.variants(c):
            if (name in OUTSIDE_PASS_MARK or skip_reason(name, c) or starts_compound(d)
                    or tokens(plain_form(c) or c) is None):
                continue
            pairs.append((name, c, d))
    in_fixed_order(pairs, 20261206)
    pairs = pairs[:600]
    ok = 0
    bad = []
    for name, c, d in pairs:
        ref = segments(tokens(plain_form(c) or c), plain_form(c) or c)
        got = TIMER.call(OVERRIDE + d)
        good = got == "" or got.startswith(OVERRIDE)
        why = "plain form does not start with the prefix"
        if good:
            # In a group the prefix is written again before each command. Only the one at the start counts for a guard,
            # so the commands are compared without it.
            good, why = recovers(ref, got.replace(OVERRIDE, "") if got else OVERRIDE + d, bool(got))
        if good and not got and name not in ALREADY_PLAIN and not nothing_to_strip(name, c):
            good, why = False, 'returned "" for a disguised command'
        if good or (got == "" or got.startswith(OVERRIDE)) and by_pieces(name, ref, c, OVERRIDE + d, got, OVERRIDE):
            ok += 1
        else:
            bad.append((name, c, d, got, why))
    print("  (a) %d (stage, command) pairs with the prefix in front: %d ok" % (len(pairs), ok))
    for name, c, d, got, why in bad[:5]:
        print("      miss %s: %s\n        disguised: %r\n        plain:     %r" % (name, why, d[:90], got[:90]))
    if len(pairs) < 300 or ok != len(pairs):
        fail("override prefix property: %d of %d pairs" % (ok, len(pairs)))
    stages_seen = len(set(n for n, _c, _d in pairs))
    print("      stages covered: %d" % stages_seen)

    named = [
        ("bash -c", OVERRIDE + "bash -c 'rm -rf ~/Projects/app/build'"),
        ("eval", OVERRIDE + "eval 'rm -rf ~/Projects/app/build'"),
        ("sudo", OVERRIDE + "sudo rm -rf ~/Projects/app/build"),
        ("env", OVERRIDE + "env -i A=1 rm -rf ~/Projects/app/build"),
        ("brace expansion", OVERRIDE + "{rm,-rf,~/Projects/app/build}"),
        ("double-quoted word", "CLAUDE_GUARD_OVERRIDE=\"a reason, \\\"quoted\\\" \" sh -c 'rm -rf ~/Projects/app/build'"),
        ("bare word", "CLAUDE_GUARD_OVERRIDE=because_tests bash -c 'rm -rf ~/Projects/app/build'"),
        ("leading blanks", "  " + OVERRIDE + "trap 'rm -rf ~/Projects/app/build' EXIT"),
        ("two prefixes", OVERRIDE + OVERRIDE + "sudo rm -rf ~/Projects/app/build"),
    ]
    for name, cmd in named:
        got = TIMER.call(cmd)
        segs = segments(tokens(got) or [])
        good = (got.startswith(override_text(cmd)) and got.count("CLAUDE_GUARD_OVERRIDE") == 1
                and any(sg[-3:] == TARGET for sg in segs))
        print("  (b) %-20s %s" % (name, "ok" if good else "FAIL"))
        if not good:
            fail("override %s: %r" % (name, got[:120]))
    plain_cmds = [OVERRIDE + "git reset --hard", OVERRIDE + "ls -la ~/Projects/app", "CLAUDE_GUARD_OVERRIDE=bare_reason rm -rf ./build"]
    for cmd in plain_cmds:
        got = TIMER.call(cmd)
        print("  (c) plain command with the prefix returns \"\": %-8s %s" % (repr(got[:20]), "ok" if got == "" else "FAIL"))
        if got != "":
            fail("override prefix on a plain command gave %r" % got[:80])


def override_text(cmd):
    """The prefix text the guards look for: CLAUDE_GUARD_OVERRIDE=<word> and the blank after it."""
    p = um.override_prefix(cmd)
    return p if p is not None else "<no prefix found>"


SEPARATORS = [
    ("find -exec sh -c ... \\;", "find . -maxdepth 0 -exec sh -c 'rm -rf ~/Documents' \\;", ["rm", "-rf", "~/Documents"]),
    ("find -exec direct ... \\;", "find . -name '*.log' -exec rm -f {} \\;", ["rm", "-f", "{}"]),
    ("find -exec ... + ", "find . -name '*.log' -exec rm -f {} +", ["rm", "-f", "{}"]),
    ("statement ending in &", "if true; then sleep 9 & fi; sh -c 'rm -rf ~/Documents'", ["rm", "-rf", "~/Documents"]),
    ("background then unwrapped", "sleep 9 & sh -c 'rm -rf ~/Documents'", ["rm", "-rf", "~/Documents"]),
    ("comment then unwrapped", "echo hi # a note\nsh -c 'rm -rf ~/Documents'", ["rm", "-rf", "~/Documents"]),
    ("find ... \\; then comment", "find . -exec sh -c 'rm -rf ~/Documents' \\; # tidy\nsh -c 'rm -rf ~/Desktop'",
     ["rm", "-rf", "~/Desktop"]),
    ("find ... \\; inside braces", "{ find . -exec sh -c 'rm -rf ~/Documents' \\; ; } 2>/dev/null", ["rm", "-rf", "~/Documents"]),
    ("quoted ';' then unwrapped", "find . -exec sh -c 'rm -rf ~/Documents' ';'\nsh -c 'rm -rf ~/Desktop'", ["rm", "-rf", "~/Documents"]),
]


def run_separators():
    print("")
    print("3d. SEPARATORS: every listed command is its own statement, whatever the one before ends with")
    for name, cmd, target in SEPARATORS:
        got = TIMER.call(cmd)
        sts = split_statements(got)
        good = bool(got) and any(st[:len(target)] == target for st in sts)
        shape = ("&;" in got.replace("& ;", "&;")) or "\\;;" in got
        print("  %-30s %-62s %s" % (name, repr(got[:60]), "ok" if (good and not shape) else "FAIL"))
        if not good or shape:
            fail("separator %s: %r" % (name, got[:120]))
    units = [("echo a # c", "\n"), ("echo '#a'", "; "), ("find . -exec x {} \\;", " ; "), ("sleep 9 &", " "),
             ("a && b", "; "), ("echo a\n", ""), ("echo a#b", "; ")]
    for text, want in units:
        got = getattr(um, "sep_after", lambda t: None)(text)
        print("  sep_after(%-26r) = %-6r %s" % (text, got, "ok" if got == want else "FAIL"))
        if got != want:
            fail("sep_after(%r) = %r, want %r" % (text, got, want))


SCOPES = [
    # name, command, plain form must be "" ?, statements that must be inside ( ), statements that must be outside
    ("subshell cd stays inside", "(cd $HOME && ls) && rm -rf build", True, [], []),
    ("subshell keeps ( ) when a disguise inside is resolved", "(cd $HOME && {ls,-la}) && rm -rf build", False,
     [["cd", "$HOME"], ["ls", "-la"]], [["rm", "-rf", "build"]]),
    ("sh -c", "bash -c 'cd /; make clean'; rm -rf build", False, [["cd", "/"], ["make", "clean"]],
     [["rm", "-rf", "build"]]),
    ("eval shares the shell", "eval 'cd /tmp/x'; rm -rf build", False, [], [["cd", "/tmp/x"], ["rm", "-rf", "build"]]),
    ("background", "cd /tmp/x & rm -rf build", False, [["cd", "/tmp/x"]], [["rm", "-rf", "build"]]),
    ("background group", "{ cd /tmp/x; ls; } & rm -rf build", False, [["cd", "/tmp/x"], ["ls"]],
     [["rm", "-rf", "build"]]),
    ("script piped into a shell", "echo 'cd /tmp/x; ls' | sh; rm -rf build", False, [["cd", "/tmp/x"]],
     [["rm", "-rf", "build"]]),
    ("heredoc into a shell", "sh <<'EOF'\ncd /tmp/x\nls\nEOF\nrm -rf build", False, [["cd", "/tmp/x"]],
     [["rm", "-rf", "build"]]),
    ("process substitution", "bash <(echo 'cd /tmp/x; ls'); rm -rf build", False, [["cd", "/tmp/x"]],
     [["rm", "-rf", "build"]]),
    ("find -exec sh -c", "find . -maxdepth 0 -exec sh -c 'cd /tmp/x; ls' \\; ; rm -rf build", False,
     [["cd", "/tmp/x"]], [["rm", "-rf", "build"]]),
    ("xargs sh -c", "echo x | xargs sh -c 'cd /tmp/x; ls'; rm -rf build", False, [["cd", "/tmp/x"]],
     [["rm", "-rf", "build"]]),
    ("sudo with a cd", "sudo env A=1 cd /tmp/x; rm -rf build", False, [["cd", "/tmp/x"]], [["rm", "-rf", "build"]]),
    ("nohup sh -c", "nohup sh -c 'cd /tmp/x; ls'; rm -rf build", False, [["cd", "/tmp/x"]], [["rm", "-rf", "build"]]),
    ("timeout sh -c", "timeout 5 sh -c 'cd /tmp/x; ls'; rm -rf build", False, [["cd", "/tmp/x"]],
     [["rm", "-rf", "build"]]),
    ("pipeline side from eval", "eval 'cd /tmp/x; ls' | cat; rm -rf build", False, [["cd", "/tmp/x"]],
     [["rm", "-rf", "build"]]),
    ("source <(...) shares the shell", "source <(echo 'cd /tmp/x'); rm -rf build", False, [],
     [["cd", "/tmp/x"], ["rm", "-rf", "build"]]),
    ("trap body shares the shell", "trap 'cd /tmp/x' EXIT; rm -rf build", False, [], [["cd", "/tmp/x"]]),
    ("function body shares the shell", "f(){ cd /tmp/x; }; f; rm -rf build", False, [], [["cd", "/tmp/x"], ["rm", "-rf", "build"]]),
    ("for body shares the shell", "for d in /tmp/x; do cd $d; done; rm -rf build", False, [], [["cd", "/tmp/x"]]),
    ("command / exec / time share the shell", "command cd /tmp/x; rm -rf build", False, [], [["cd", "/tmp/x"]]),
]


def run_scopes():
    print("")
    print("3e. SCOPE: commands lifted out of a child process or subshell keep their ( ); the shell's own do not get any")
    for name, cmd, empty, inside, outside in SCOPES:
        got = TIMER.call(cmd)
        sts = split_scoped(got or cmd)
        why = ""
        if empty:
            if got != "":
                why = "expected \"\" (nothing changed), got %r" % got[:80]
        else:
            if not got:
                why = "returned \"\""
            for want in inside:
                if not any(w[:len(want)] == want and d >= 1 for w, d in sts):
                    why = why or "not inside ( ): " + " ".join(want)
            for want in outside:
                if not any(w[:len(want)] == want and d == 0 for w, d in sts):
                    why = why or "not at the shell's own level: " + " ".join(want)
            if not inside and "(" in got:
                why = why or "parentheses added where the shell runs the commands itself"
        print("  %-52s %-52s %s" % (name, repr(got[:50]), "ok" if not why else "FAIL"))
        if why:
            fail("scope %s: %s (plain=%r)" % (name, why, got[:100]))


BIG_LINE = 'def handler(event, context):\n    return {"statusCode": 200, "body": "it\'s fine: $HOME {a,b} `x` $(y)"}\n'
BIG_MD = "## Section\n\nSome *markdown* text with `code`, a (bracket), a $dollar and a semi; colon.\n\n"
BIG_TEXT = "word, some text; with (brackets) and $dollar and `tick` # hash & amp | pipe\n"


def _fit(text, n):
    return (text * (n // len(text) + 1))[:n]


def big_families():
    """(name, builder(n) -> a command no longer than n bytes) for long literal data that is only read."""
    def heredoc(n, quoted):
        head = "cat > src/app.py <<%s\n" % ("'EOF'" if quoted else "EOF")
        return head + _fit(BIG_LINE, n - len(head) - 4) + "\nEOF"

    def chain(n):
        parts, size, i = [], 0, 0
        while True:
            c = "git add file%d.txt" % i
            if size + len(c) + 4 > n:
                return " && ".join(parts)
            parts.append(c)
            size += len(c) + 4
            i += 1

    def pyc(n):
        return 'python3 -c "' + "print(1); " * ((n - 14) // 10) + '"'

    def curl(n):
        head = "curl -s -X POST https://example.net/api -d '"
        return head + _fit('{"k": "v", "n": [1,2,3]}, ', n - len(head) - 1) + "'"

    def printf_md(n):
        head, tail = "printf '%s' '", "' > NOTES.md"
        return head + _fit(BIG_MD, n - len(head) - len(tail)).replace("'", "") + tail

    def cmdsub(n):
        head, tail = "git commit -m \"$(cat <<'EOF'\n", "\nEOF\n)\""
        return head + _fit(BIG_TEXT, n - len(head) - len(tail)).replace("'", "") + tail

    def pipe_copy(n):
        head, tail = "echo '", "' | pbcopy"
        return head + _fit(BIG_TEXT, n - len(head) - len(tail)).replace("'", "") + tail

    def dq(n):
        head, tail = 'git commit -m "', '"'
        return head + _fit(BIG_TEXT, n - len(head) - len(tail)).replace('"', "").replace("$", "").replace("`", "") + tail

    def args(n):
        out, i = [], 0
        size = 3
        while size + 16 < n:
            out.append("file%d.txt" % i)
            size += len(out[-1]) + 1
            i += 1
        return "rm " + " ".join(out)

    return [("quoted heredoc", lambda n: heredoc(n, True)), ("unquoted heredoc", lambda n: heredoc(n, False)),
            ("python3 -c with a long chain", pyc), ("curl -d with long json", curl),
            ("printf of long markdown to a file", printf_md), ("long && chain of simple commands", chain),
            ("git commit -m with a heredoc in $( )", cmdsub), ("long literal piped to pbcopy", pipe_copy),
            ("long double-quoted word", dq), ("long argument list", args)]


def run_big():
    print("")
    print("3f. LONG LITERAL DATA is read, never given up on (4, 16, 64, 128, 250 KB; each call under %.2f s)" % CALL_LIMIT)
    sizes = (4, 16, 64, 128, 250)
    for name, build in big_families():
        row = []
        for kb in sizes:
            cmd = build(kb * 1024)
            if len(cmd) > MAX_INPUT_BYTES or len(cmd) < kb * 1024 - 64 * 1024 // 4:
                fail("big family %s: built %d bytes for %d KB" % (name, len(cmd), kb))
            best = None
            for _ in range(2):     # the faster of two runs: a busy machine must not decide the result
                t0 = time.process_time()
                text, gave = um.plain_result(cmd)
                dt = time.process_time() - t0
                best = dt if best is None else min(best, dt)
            row.append("%dKB %s %3.0fms" % (kb, "GAVE UP" if gave else "ok", best * 1000))
            if gave:
                fail("big family %s at %d KB gave up" % (name, kb))
            if best >= CALL_LIMIT:
                fail("big family %s at %d KB took %.3f s (limit %.2f s)" % (name, kb, best, CALL_LIMIT))
        print("  %-36s %s" % (name, " | ".join(row)))
    # text handed to a shell is read up to the guards' own 256 KB (CONTRACT.md): 77 KB must not give up
    print("  feeding a shell (read up to 256 KB; 77 KB never gives up; every call under %.1f s):" % PATH_LIMIT)
    feeds = [
        ("echo of a long literal piped to sh", lambda n: "echo '" + "true; " * (n // 6) + "' | sh"),
        ("long heredoc into sh", lambda n: "sh <<'EOF'\n" + "true\n" * (n // 5) + "EOF"),
        ("long script given to bash -c", lambda n: "bash -c '" + "echo hi\n" * (n // 8) + "'"),
        ("long base64 decoded into sh", lambda n: "echo " + "QUJD" * (n // 4) + " | base64 -d | sh"),
    ]
    for name, build in feeds:
        for kb in (77, 128, 250):
            cmd = build(kb * 1024)[:MAX_INPUT_BYTES - 1]
            t0 = time.process_time()
            text, gave = um.plain_result(cmd)
            dt = time.process_time() - t0
            print("    %-36s %3d KB: %s %3.0f ms" % (name, kb, "gave up" if gave else "answered", dt * 1000))
            if gave and kb == 77:
                fail("feeds-a-shell %s at 77 KB gave up" % name)
            if dt >= PATH_LIMIT:
                fail("feeds-a-shell %s at %d KB took %.3f s" % (name, kb, dt))
    _t, over_gave = um.plain_result("bash <<'EOF'\n" + "echo hi\n" * 40000 + "EOF")
    if not over_gave:
        fail("a 320 KB input must still give up")
    odd = "echo Z2l0IHN0YXR1cw==Z2l0IHN0YXR1cw== | base64 -d | sh"     # text after the padding: no two decoders read it alike
    if um.plain_result(odd) != ("", True) or um.plain_result(odd.replace("==Z2l0IHN0YXR1cw==", "=="))[1]:
        fail("base64 with text after its padding must give up, and without it must not")
    print("    input over 256 KB: gave up %s" % over_gave)


ENDINGS = [" \\", " &&", " ||", " |", "; cat <<X"]


def run_endings(bash):
    print("")
    print("3g. TOLERATED ENDINGS: a lone backslash, a trailing && || | or an open here-document")
    print("    do not switch the second look off")
    pairs, unsplit = [], set()
    for c in bash:
        if "\n" in c or "CLAUDE_GUARD_OVERRIDE" in c:
            continue
        if tokens(c) is None:               # shlex, not the library, cannot split it: a quote left open, or quotes in a quoted $( )
            unsplit.add(c)
            continue
        for name, d in kit.variants(c):
            if "\n" in d or name in OUTSIDE_PASS_MARK or skip_reason(name, c) or plain_form(d) == "":
                continue
            if tokens(plain_form(d)) is None:
                fail("%s: the plain form does not split into words, but the command does: %r -> %r" % (name, c[:70], plain_form(d)[:70]))
                continue
            pairs.append((name, c, d))
    print("    left out: %d commands that this test's own word splitter cannot split, disguised or not" % len(unsplit))
    in_fixed_order(pairs, 20261207)
    chosen, seen = [], {}
    for name, c, d in pairs:      # several stages: at most 6 commands per stage
        if seen.get(name, 0) < 6:
            seen[name] = seen.get(name, 0) + 1
            chosen.append((name, c, d))
    chosen = chosen[:120]
    stages = len(set(n for n, _c, _d in chosen))
    print("    %d disguised commands from %d stages, %d endings each" % (len(chosen), stages, len(ENDINGS)))
    if len(chosen) < 12 or stages < 5:
        fail("fewer than 12 disguised commands or 5 stages for the endings test")
    for end in ENDINGS:
        bad = []
        for name, c, d in chosen:
            ref = plain_form(d)
            got = TIMER.call(d + end)
            ok = bool(got)
            if ok:
                ok, why = recovers(segments(tokens(ref), ref), got)
            if not ok:
                bad.append((name, d, got))
        print("    ending %-12r %3d of %3d keep the plain command" % (end, len(chosen) - len(bad), len(chosen)))
        for name, d, got in bad[:3]:
            print("      miss %s: %r -> %r" % (name, d[:70], got[:70]))
        if bad:
            fail("ending %r: %d of %d lost the plain command" % (end, len(bad), len(chosen)))
    for cmd in ("for x in rm; do $x -rf ~/Documents; done \\", "for x in rm; do $x -rf ~/Documents; done &&",
                "for x in rm; do $x -rf ~/Documents; done ||", "{rm,-rf,~/Documents} \\", "{rm,-rf,~/Documents} |"):
        got = TIMER.call(cmd)
        good = "rm -rf ~/Documents" in got
        print("    %-58r %-26r %s" % (cmd, got[:26], "ok" if good else "FAIL"))
        if not good:
            fail("named ending %r gave %r" % (cmd, got))


RECOVERY = [
    # a comment ends at the line break, whatever comes before it: the next line is a command of its own
    ("comment, backslash", "# tidy up \\\n{rm,-rf,~/Documents}", "rm -rf ~/Documents"),
    ("comment after a word", "echo a # note \\\n{rm,-rf,~/Documents}", "echo a\necho a\nrm -rf ~/Documents"),   # both readings
    ("a # inside a word", "echo a#b \\\n{x,y}", "echo a#b x y"),
    ("apostrophe in quotes", "echo \"it's\" \\\n{x,y}", "echo \"it's\" \\\nx \\\ny\necho \"it's\" x y"),
    # before: the unread statement comes first; after: it comes last. Order must be kept.
    ("unread before", "echo a ) b; {rm,-rf,~/Documents}", "echo a ) b; rm -rf ~/Documents"),
    ("unread after", "{rm,-rf,~/Documents}; echo a ) b", "rm -rf ~/Documents; echo a ) b"),
    ("stray ;; before", "echo a;; {rm,-rf,~/Documents}", "echo a; ;; rm -rf ~/Documents"),
    ("between two", "{rm,-rf,~/A}; echo a ) b; {rm,-rf,~/B}", "rm -rf ~/A; echo a ) b; rm -rf ~/B"),
    ("extglob before", "echo +(a|b); {rm,-rf,~/Documents}", "echo +(a|b); rm -rf ~/Documents"),
    ("extglob after", "{rm,-rf,~/Documents}; echo @(a|b) !(c) *(d) ?(e)", "rm -rf ~/Documents; echo @(a|b) !(c) *(d) ?(e)"),
    # bash (eval, -c) runs the lines before an unclosed quote and refuses that line; zsh refuses everything
    ("unclosed quote on a later line", "{rm,-rf,~/Documents}\necho 'abc", "rm -rf ~/Documents\necho 'abc"),
    ("unclosed $( on a later line", "{rm,-rf,~/A}\n{rm,-rf,~/B}; echo $(abc\nls", "rm -rf ~/A\n{rm,-rf,~/B}; echo $(abc\nls"),
    ("unread, then a loop", "echo a ) b\nfor x in rm; do $x -rf ~/Documents; done", "echo a ) b\nrm -rf ~/Documents"),
]


def run_recovery():
    print("")
    print("3h. RECOVERY: an unread statement is kept as written, the rest is still re-spelled")
    for name, cmd, want in RECOVERY:
        got = TIMER.call(cmd)
        norm_got = " ".join(got.split())
        norm_want = " ".join(want.split())
        good = norm_got == norm_want
        print("  %-22s %-62r %s" % (name, got[:60], "ok" if good else "FAIL"))
        if not good:
            fail("recovery %s: got %r, want %r" % (name, got, want))
    # an unclosed quote or $( still means: cannot be split into words (exit 0, nothing)
    for cmd in ("echo 'abc; {rm,-rf,~/Documents}", "{rm,-rf,~/Documents}; echo $(abc"):
        if not hasattr(um, "plain_status"):
            fail("the library has no plain_status (the call that tells unsure from nothing)")
            continue
        text, status = um.plain_status(cmd)
        print("  %-40r -> %-8s %s" % (cmd, status, "ok" if (text == "" and status == "unsure") else "FAIL"))
        if text != "" or status != "unsure":
            fail("unclosed quote / $( must be unsure: %r -> %r %s" % (cmd, text, status))


TRAPS = [
    ("EXIT body after the last statement", "trap 'cd ~/Documents' EXIT; rm -rf ./build", "rm -rf ./build; cd ~/Documents"),
    ("EXIT body after a cd", "trap 'rm -rf ./build' EXIT; cd ~/Documents", "cd ~/Documents; rm -rf ./build"),
    ("trap 0 is EXIT", "trap 'rm -rf ./build' 0; cd ~/Documents", "cd ~/Documents; rm -rf ./build"),
    ("INT body where set, in ( )", "trap 'rm -rf ./build' INT; cd ~/Documents", "( rm -rf ./build ); cd ~/Documents"),
    ("EXIT in a sh -c ends with that shell", "sh -c \"trap 'cd /' EXIT; rm y\"; rm z", "( rm y; cd / ); rm z"),
]


def run_traps():
    print("")
    print("3i. TRAP: an EXIT body runs after its shell's last statement, any other where it is set")
    for name, cmd, want in TRAPS:
        got = TIMER.call(cmd)
        good = " ".join(got.split()) == " ".join(want.split())
        print("  %-38s %-48r %s" % (name, got[:46], "ok" if good else "FAIL"))
        if not good:
            fail("trap %s: got %r, want %r" % (name, got, want))


def program(name, text):
    return "%s <<'EOF'\n%s\nEOF" % (name, text)


# (what it is, the interpreter, the program, the texts a shell gets: each must stand in the plain spelling; [] for none)
PROGRAMS = [
    ("\\n in a string", "python3 -", 'import os\nos.system("ls a\\nls b")', ["ls a\nls b"]),
    ("raw string: no escape", "python3 -", 'import os\nos.system(r"""printf \'x\\ny\'\nls b""")', ["printf 'x\\ny'\nls b"]),
    ("strings side by side", "python3 -", 'import os\nos.system("ls a\\n" \'ls b\')', ["ls a\nls b"]),
    ("format, % and a hole", "python3 -", 'import os\nd = "src"\nos.system("ls {}\\n".format(d) + "ls %s\\n" % "b" + f"ls {d}/{x}")', ["ls src\nls b\nls src/{x}"]),
    ("each value of a variable", "python3 -", 'import os\nif x:\n    c = "ls a\\nls b"\nelse:\n    c = "ls c\\nls d"\nos.system(c)', ["ls a\nls b", "ls c\nls d"]),
    ("a list, and what a shell reads", "python3 -", 'import subprocess\nsubprocess.run(["sh"], input="ls a\\nls b\\n")', ["ls a\nls b"]),
    ("other names", "python3 -", 'from subprocess import run as go\ngo("ls a\\nls b", shell=True)', ["ls a\nls b"]),
    ("node", "node", "const {execSync: go} = require('child_process');\nconst d = 'src';\ngo(`ls ${d}\nls b`);", ["ls src\nls b"]),
    ("ruby", "ruby", 'system <<~CMD\n  ls a\n  ls b\nCMD', ["ls a", "ls b"]),
    ("perl", "perl", 'my $d = "src";\nprint `ls $d\nls b`;', ["ls src\nls b"]),
    ("php", "php", "<?php $c = 'ls a' . \"\\nls b\"; passthru($c);", ["ls a\nls b"]),
    ("a comment and a printed text", "python3 -", 'import os\n# os.system("ls a\\nls b")\nprint("os.system(\'ls c\\nls d\')")', []),
    ("a method of the same name", "python3 -", 'self.system("ls a\\nls b")\nself.check_output("ls a\\nls b")\njob.run("ls a\\nls b")', []),
    ("a query", "node", "db.exec('select 1;\\nselect 2');", []),
    ("perl documentation", "perl", "print 1;\n=head1 X\n\n`ls a\nls b`\n\n=cut\nprint 2;", []),
    ("a one-line literal stays with the guards", "python3 -", 'import os\nos.system("ls a")', []),
    ("a file, not a program", "python3 x.py", 'os.system("ls a\\nls b")', []),
]


def run_programs():
    print("")
    print("3j. PROGRAMS: what python, node, ruby, perl or php hands to a shell is written out, and nothing else is")
    for name, runs, text, want in PROGRAMS:
        got, status = um.plain_status(program(runs, text))
        good = status in ("plain", "nothing") and bool(got) == bool(want) and all(w in got for w in want)
        print("  %-42s %-42r %s" % (name, got[-42:], "ok" if good else "FAIL"))
        if not good:
            fail("program %s: got %r (%s), want %r in it" % (name, got, status, want))
    calls = "".join("rows.append({'name': \"it's %d\", 'n': [%d, 'x']})   # a 'note\n" % (i, i) for i in range(3000))
    for name, text in (("no call", calls), ("one call", "import os\n" + calls + "os.system('ls a\\nls b')")):
        t0 = time.process_time()
        got, gave = um.plain_result(program("python3 -", text))
        dt = time.process_time() - t0
        print("  %3d KB of python, %-10s gave up: %-5s %.0f ms" % (len(text) // 1000, name, gave, dt * 1000))
        if gave or bool(got) != (name == "one call") or dt >= PATH_LIMIT:
            fail("a long program, %s: gave up=%s, %d characters, %.3f s" % (name, gave, len(got), dt))
    # cut anywhere, a program is still read without an error: an error is a refusal
    rng, clean = random.Random(7), 0
    for _ in range(1500):
        _n, runs, text, _w = rng.choice(PROGRAMS)
        a, b = sorted((rng.randrange(len(text) + 1), rng.randrange(len(text) + 1)))
        clean += not um.plain_result(program(runs, text[a:b]))[1]
    print("  1,500 programs cut at both ends: %d read" % clean)
    if clean != 1500:
        fail("%d of 1,500 cut programs were given up" % (1500 - clean))


def run_limits():
    print("")
    print("3k. LIMITS: honest large brace products and scripts are read")
    for cmd in ("echo {a..z}{a..z}", "echo {1..9}{1..9}", "echo {a..j}{a..j}{a..j}",
                "cp -r /tmp/a/{src,docs,tests,lib,bin,etc,var,opt,usr,tmp}/{one,two,three,four,five,six,seven,eight,nine,ten} /tmp/b/"):
        t0 = time.process_time()
        text, gave = um.plain_result(cmd)
        dt = time.process_time() - t0
        print("  %-70s gave up: %-5s %.0f ms" % (cmd[:68], gave, dt * 1000))
        if gave or dt >= CALL_LIMIT:
            fail("limits: %r gave up=%s in %.3f s" % (cmd[:60], gave, dt))
    big = "echo {a..p}{a..p}{a..p}{a..b}"     # 8,192 words
    _t, gave = um.plain_result(big)
    print("  %-70s gave up: %s" % (big + "  (8,192 words)", gave))
    if not gave:
        fail("a brace product over 4,096 words must give up")
    exact = "echo {a..p}{a..p}{a..p}"           # 4,096 words
    t0 = time.process_time()
    _t, gave = um.plain_result(exact)
    dt = time.process_time() - t0
    print("  %-70s gave up: %-5s %.0f ms" % (exact + "  (4,096 words)", gave, dt * 1000))
    if gave or dt >= CALL_LIMIT:
        fail("4,096 brace words must be read: gave up=%s in %.3f s" % (gave, dt))
    for label, cmd in (("77 KB script to bash <<'EOF'", "bash <<'EOF'\n" + "echo hello world\n" * 4600 + "EOF"),
                       ("77 KB script to bash -c", "bash -c '" + "echo hello world\n" * 4600 + "'")):
        t0 = time.process_time()
        text, gave = um.plain_result(cmd)
        dt = time.process_time() - t0
        print("  %-70s gave up: %-5s %.0f ms (%d bytes)" % (label, gave, dt * 1000, len(cmd)))
        if gave or len(cmd) < 77 * 1000 or dt >= PATH_LIMIT:
            fail("limits: %s gave up=%s in %.3f s" % (label, gave, dt))


def raw_words(text):
    """Words as written (quotes kept), split at blanks and ; & | ( ) newline outside quotes."""
    words, cur, q, i, n = [], [], "", 0, len(text)
    while i < n:
        c = text[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < n:
                i += 1
                cur.append(text[i])
            elif c == q:
                q = ""
        elif c == "\\" and i + 1 < n:
            cur.append(text[i:i + 2])
            i += 1
        elif c in "'\"":
            q = c
            cur.append(c)
        elif c in " \t\n;&|()":
            if cur:
                words.append("".join(cur))
                cur = []
        else:
            cur.append(c)
        i += 1
    if cur:
        words.append("".join(cur))
    return words


def var_names(word, single_quotes_hide=True):
    """The variable names a reader sees in the word: $NAME and ${NAME...}."""
    names, i, n, q = [], 0, len(word), ""
    while i < n:
        c = word[i]
        if q == "'" and single_quotes_hide:
            if c == "'":
                q = ""
        elif c == "\\":
            i += 1
        elif c == "'" and q == "":
            q = "'"
        elif c == '"':
            q = "" if q == '"' else '"'
        elif c == "$" and i + 1 < n:
            j = i + 2 if word[i + 1] == "{" else i + 1
            k = j
            while k < n and (word[k].isalnum() or word[k] == "_"):
                k += 1
            if k > j and not word[j].isdigit():
                names.append(word[j:k])
            i = k - 1
        i += 1
    return names


def glue_bad(word):
    """True when a shell-expanded, unbraced $NAME in `word` (outside single quotes, not escaped) is followed by
    quote character(s) and then more name text: a reader that drops the quotes reads a longer name. Text that
    is literal (single-quoted program text for awk or perl, an escaped $) is not a shell expansion."""
    n, i, q = len(word), 0, ""
    while i < n:
        c = word[i]
        if q == "'":
            if c == "'":
                q = ""
        elif c == "\\":
            i += 1
        elif c == "'" and q == "":
            q = "'"
        elif c == '"':
            q = "" if q == '"' else '"'
        elif c == "$" and i + 1 < n and (word[i + 1].isalpha() or word[i + 1] == "_"):
            j = i + 1
            while j < n and (word[j].isalnum() or word[j] == "_"):
                j += 1
            k = j
            while k < n and word[k] in "'\"":
                k += 1
            if k > j and k < n and (word[k].isalnum() or word[k] == "_"):
                return True
            i = j - 1
        i += 1
    return False


def run_quote_strip(bash):
    print("")
    print("3k. QUOTE-STRIPPING READER (addendum): $NAME followed by a quote is written ${NAME} in re-spelled words")
    cmd = 'T="$TMPDIR"chart.3dUxRS; rm -rf "$T"'
    got = TIMER.call(cmd)
    ok = got.endswith('rm -rf "${TMPDIR}"chart.3dUxRS')
    print("  %-46s %-60r %s" % (cmd, got, "ok" if ok else "FAIL"))
    if not ok:
        fail("quote-strip: %r gave %r" % (cmd, got))
    kept = 'rm -rf "$TMPDIR"chart.3dUxRS'
    got = TIMER.call(kept)
    print("  %-46s %-60r %s" % (kept, got, "ok" if got == "" else "FAIL"))
    if got != "":
        fail("a word kept as written must stay untouched: %r gave %r" % (kept, got))
    # the checker must still catch a planted bad word, and pass the braced and the literal ones
    for w, want in (('"$TMPDIR"chart.X', True), ("$NAME'x'", True), ('"${TMPDIR}"chart.X', False), ('"$T"/x', False),
                    ("'perl -e \"$ENV{HOME}\"'", False), ('\\$NAME"x"', False)):
        if glue_bad(w) != want:
            fail("quote-strip checker: glue_bad(%r) is %s, should be %s" % (w, glue_bad(w), want))
    pairs = []
    for c in bash:
        pairs.append(("plain", c))
        for name, d in kit.variants(c):
            pairs.append((name, d))
    in_fixed_order(pairs, 20261208)
    tried = bad_n = ansi = 0
    bad = []
    for name, d in pairs[:25000]:
        got = TIMER.call(d)
        if not got:
            continue
        written = set(raw_words(d))
        for w in raw_words(got):
            if w in written:
                continue
            tried += 1
            if "$'" in w or '$"' in w:
                ansi += 1     # $'..' and $"..": a $ and a quote with no NAME in between is outside the rule
            if glue_bad(w):
                bad_n += 1
                bad.append((name, d, w))
    print("  re-spelled words tried: %d, quote-stripped variable names differ: %d (%d words hold $'..' with no name; "
          "not counted)" % (tried, bad_n, ansi))
    for name, d, w in bad[:6]:
        print("      %s: word %r in plain form of %r" % (name, w[:60], d[:70]))
    if tried < 1000 or bad_n:
        fail("quote-strip property: %d re-spelled words tried, %d change their variable names" % (tried, bad_n))


BODY_DISGUISE = "for x in rm; do $x -rf ~/Documents; done"
# statements this parser still cannot read (the table test below checks that each one is reported as unread)
BROKEN = [("coproc", "; "), ("time", "; "), ("true &;", " "), ("for", "; "), ("[[ a", "; "), ("function", "; "),
          ("if true", "; "), ("case x in", "; ")]
BROKEN_STRAY = [("echo a ) b", "; ")]      # not in a ( ) body or a case arm, where ) or ;; mean something
BODIES = [
    # name, template with {X} (broken statement), {S} (what separates it from the disguise) and {D}; stray ok?
    ("subshell", "( {X}{S}{D} )", False),
    ("subshell, newlines", "( {X}\n{D}\n)", False),
    ("group", "{ {X}{S}{D}; }", True),
    ("case arm", "case x in x) {X}{S}{D};; esac", False),
    ("case, second arm", "case y in a) true;; y) {X}{S}{D};; esac", False),
    ("if then", "if true; then {X}{S}{D}; fi", True),
    ("elif", "if false; then true; elif true; then {X}{S}{D}; fi", True),
    ("else", "if false; then true; else {X}{S}{D}; fi", True),
    ("while", "while true; do {X}{S}{D}; break; done", True),
    ("until", "until false; do {X}{S}{D}; break; done", True),
    ("for", "for i in 1; do {X}{S}{D}; done", True),
    ("select", "select i in 1; do {X}{S}{D}; break; done", True),
    ("function", "f(){ {X}{S}{D}; }; f", True),
    ("function keyword", "function g { {X}{S}{D}; }; g", True),
    ("after &&", "true && ( {X}{S}{D} )", False),
    ("3 deep", "( { ( {X}{S}{D} ); } )", False),
    ("5 deep", "if true; then ( case x in x) { while true; do {X}{S}{D}; break; done; } ;; esac ); fi", True),
]


def run_body_recovery():
    print("")
    print("3l. BODY RECOVERY: a statement that does not parse is kept as written inside every body, at any depth")
    broken_all = BROKEN + BROKEN_STRAY
    for x, _s in broken_all:
        ctx = um.Ctx()
        um.Parser(ctx, x + ";").parse_all()
        if not ctx.unread:
            fail("body table: %r no longer fails to parse, so it proves nothing" % x)
    total = bad = 0
    for name, tmpl, stray_ok in BODIES:
        row = []
        for x, sepx in BROKEN + (BROKEN_STRAY if stray_ok else []):
            cmd = tmpl.replace("{X}", x).replace("{S}", sepx).replace("{D}", BODY_DISGUISE)
            text, status = um.plain_status(cmd)
            word = x.split()[0]
            good = ("rm -rf ~/Documents" in text and word in text
                    and text.index(word) < text.index("rm -rf ~/Documents"))
            total += 1
            row.append("ok" if good else "FAIL")
            if not good:
                bad += 1
                fail("body %s with %r: status %s plain %r" % (name, x, status, text[:80]))
        print("  %-18s %s" % (name, " ".join(row)))
    print("  %d body x broken-statement cases, %d failing (broken statements: %s)" % (
        total, bad, ", ".join(repr(x) for x, _s in broken_all)))
    # no exponential retry: a deep nest and a long body with every second statement broken
    deep = "( " * 12 + "time; " + BODY_DISGUISE + " )" * 12
    long_body = "( " + "; ".join("time" if i % 2 else "echo %d" % i for i in range(200)) + "; " + BODY_DISGUISE + " )"
    long_group = "{ " + "; ".join("coproc" if i % 2 else "echo %d" % i for i in range(200)) + "; " + BODY_DISGUISE + "; }"
    for label, cmd in (("12-deep nest of ( )", deep), ("200 statements, every second broken, ( )", long_body),
                       ("200 statements, every second broken, { }", long_group)):
        t0 = time.process_time()
        text, status = um.plain_status(cmd)
        dt = time.process_time() - t0
        good = "rm -rf ~/Documents" in text and dt < 0.5
        print("  %-44s %s %.0f ms" % (label, "ok" if good else "FAIL", dt * 1000))
        if not good:
            fail("body cost %s: status %s in %.3f s, plain %r" % (label, status, dt, text[:60]))
    # a closer or a ;; where a statement should be, inside a body, must make progress (no endless loop)
    for cmd in ("{ ) ; %s; }" % BODY_DISGUISE, "( ;; %s )" % BODY_DISGUISE, "if true; then ) ; %s; fi" % BODY_DISGUISE):
        text, status = um.plain_status(cmd)
        print("  stray closer %-52r %s" % (cmd[:50], "ok" if "rm -rf ~/Documents" in text else "FAIL"))
        if "rm -rf ~/Documents" not in text:
            fail("stray closer in a body: %r gave %r" % (cmd, text[:60]))


GLOBS = [
    ("for over a glob word", 'for f in *.tmp; do rm "$f"; done', ["rm *.tmp", 'rm "$f"']),
    ("for over a tilde glob", 'for d in ~/Doc*; do rm -rf "$d"; done', ["rm -rf ~/Doc*", 'rm -rf "$d"']),
    ("for over tilde paths", 'for d in ~/Documents ~/Desktop; do rm -rf "$d"; done', ["rm -rf ~/Documents"]),
    ("array element", 'a=(*.tmp x); rm "${a[0]}"', ["rm *.tmp", 'rm "${a[0]}"']),
    ("array, all elements", 'a=(*.tmp ~/Doc*); rm "${a[@]}"', ["rm *.tmp ~/Doc*", 'rm "${a[@]}"']),
    ("function argument", 'f(){ rm "$1"; }; f *.tmp', ["rm *.tmp", 'rm "$1"']),
    ("function argument, ?", 'f(){ rm -f "$1"; }; f data-?.log', ["rm -f data-?.log", 'rm -f "$1"']),
    ("bracket glob in a loop", 'for f in log[0-9].txt; do rm "$f"; done', ["rm log[0-9].txt", 'rm "$f"']),
]


def run_globs():
    print("")
    print("3c. NO QUOTES ADDED to a substituted word that was an unquoted glob or tilde word")
    for name, cmd, allowed in GLOBS:
        got = TIMER.call(cmd)
        segs = [" ".join(sg) for sg in segments(tokens(got) or [])]
        quoted = any(q in got for q in ("'*", "'?", "'[", "'~", "'data", "'log"))
        good = bool(got) and not quoted and any(a in got for a in allowed)
        # literal check on the raw text too: a plain-form word must not be wrapped in single quotes
        print("  %-26s %-50s %s" % (name, repr(got[:48]), "ok" if good else "FAIL"))
        if not good:
            fail("glob %s: %r" % (name, got[:100]))
    twin = TIMER.call("for f in 'a*b'; do rm \"$f\"; done")
    good = "a*b" in twin and "'a*b'" in twin
    print("  %-26s %-50s %s" % ("quoted glob keeps quotes", repr(twin[:48]), "ok" if good else "FAIL"))
    if not good:
        fail("a quoted glob word lost its quotes: %r" % twin)


# ------------------------------------------------------------------ 4. left alone
RUNNERS = frozenset([
    "env", "command", "builtin", "exec", "nohup", "nice", "ionice", "timeout", "time", "stdbuf", "setsid", "busybox",
    "sudo", "doas", "xargs", "eval", "trap", "sh", "bash", "zsh", "dash", "ksh", "awk", "sed", "git", "find", ".",
    "source", "for", "while", "until", "if", "case", "select", "function", "coproc", "!", "export", "declare",
    "local", "readonly", "typeset"])


def explained(c):
    """True when the command holds something the spec says to resolve or unwrap (so a rewrite is by design):
    an expansion, quote trick, comment, brace, subshell, here-doc / here-string, a wrapper or text-running
    command, a compound command, or a leading NAME=value."""
    for marker in ("$", "`", "\\", "<(", ">(", "{", "(", "#", "<<"):
        if marker in c:
            return True
    for seg in segments(tokens(c) or []):
        if seg[0] in RUNNERS or ("=" in seg[0] and seg[0][0].isalpha()):
            return True
        # a bracket glob in the command word (/[u]sr/[b]in/ls) is resolved to the command by design
        if "[" in seg[0] and "]" in seg[0]:
            return True
    # a redirection before the command word (>/dev/null 2>&1 ls) is moved after the command by design
    head = c.lstrip()
    if head[:1] in ("<", ">") or (head[:1].isdigit() and head.lstrip("0123456789")[:1] in ("<", ">")):
        return True
    return False


def run_left_alone(allow):
    print("")
    for c, want in (("ls -la ./build", False), ("/[u]sr/[b]in/ls -la ./build", True),
                    (">/dev/null 2>&1 ls -la ./build", True), ("2>/dev/null ls", True), ("ls [abc]", False)):
        if explained(c) != want:
            fail("explained(%r) is %s, should be %s: the reason list must not become a blanket pass" % (c, explained(c), want))
    pool = allow
    empty = 0
    kept_ok = 0
    by_design = 0
    rest_bad = []
    plain_touched = []
    for c in pool:
        got = TIMER.call(c)
        if got == "":
            empty += 1
            continue
        if not explained(c):
            plain_touched.append(c)
        toks = tokens(c)
        if toks is None:                    # shlex cannot split it, so its words cannot be looked for: it must have a stated reason
            # shlex does not know $'it\'s': read as one word, the rest must still split into words.
            if explained(c) and tokens(re.sub(r"\$'(?:[^'\\]|\\.)*'", "ANSI", got)) is not None:
                by_design += 1
            else:
                rest_bad.append((c, got, "original does not tokenise"))
            continue
        ok, reason = recovers(segments(toks, c), got)
        if ok:
            kept_ok += 1
        elif explained(c):
            by_design += 1
        else:
            rest_bad.append((c, got, reason))
    pct = 100.0 * empty / len(pool) if pool else 0.0
    print("4. LEFT ALONE: %d allow-case commands, \"\" for %d = %.1f%%; every one with nothing to see through "
          "must be left alone (%d are not); of the other %d: %d still hold "
          "the original, %d rewritten by design (they hold a wrapper, runner, expansion or compound that the "
          "spec says to resolve), %d rewritten without such a reason" % (
              len(pool), empty, pct, len(plain_touched), len(pool) - empty, kept_ok, by_design,
              len(rest_bad)))
    for c, got, reason in (rest_bad if VERBOSE else rest_bad[:6]):
        print("    rewritten for no stated reason (%s)" % reason)
        print("      command: %r" % c[:110])
        print("      plain:   %r" % got[:110])
    if len(pool) < 300:
        fail("left alone: only %d allow commands" % len(pool))
    # Not a share of the whole pool: that moves with how many loops and pipes the case files happen to
    # hold. A command with nothing to see through (explained() is False) must come back "", every time.
    for c in plain_touched[:6]:
        print("    rewritten with nothing to see through: %r" % c[:110])
    if plain_touched:
        fail("left alone: %d commands with nothing to see through were rewritten" % len(plain_touched))
    if rest_bad:
        fail("left alone: %d rewritten commands lose their original words without a reason" % len(rest_bad))
    return empty, len(pool)


# ------------------------------------------------------------------ 5. robustness
def pathological():
    deep = "$(" * 30 + "echo hi" + ")" * 30
    return [
        ("30-deep $(", "echo " + deep),
        ("100 KB of spaces", " " * 100000 + "ls"),
        ("10,000 nested braces", "{" * 10000 + "a,b" + "}" * 10000),
        ("{1..1000000}", "echo {1..1000000}"),
        ("unbalanced quotes", "echo \"abc 'def $(ghi"),
        ("NUL bytes", "rm\x00 -rf x\x00"),
        ("300 KB input", "echo " + "a" * 300000),
        ("deep parens", "(" * 5000 + "ls" + ")" * 5000),
        ("5000-deep $(", "$(" * 5000 + "x" + ")" * 5000),
        ("doubling variable", "a=xxxxxxxxxx; " + "a=$a$a; " * 40 + "echo $a"),
        ("nested for loops", "".join("for v%d in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do " % i for i in range(8))
         + "rm -rf x" + "; done" * 8),
        ("function bomb", "f(){ f; f; f; f; }; f"),
        ("decoder chain", "echo " + "A" * 90000 + " | base64 -d | sh"),
        ("many commands", "ls; " * 40000),
        ("nested sh -c", "".join(["sh -c '"] * 3) + "rm x" + "'" * 3),
        ("500 braces with commas", "echo " + "{a,b}" * 500),
        ("a program of open brackets", program("python3 -", "import os\n" + "(" * 40000 + "os.system('a\\nb')")),
        ("a program's variables in a ring", program("python3 -", "import os\n" + "a=b\nb=a\n" * 9000 + "os.system(a)")),
        ("a program's variable that doubles", program("python3 -", "import os\na='xxxxxxxx\\n'\n" + "a=a+a\n" * 60 + "os.system(a)")),
        ("a program with one name set often", program("python3 -", "import os\n" + "c='ls\\npwd'\nos.system(c)\n" * 6000)),
        ("a program of quotes and backslashes", program("perl", "'\\" * 100000)),
    ]


def run_robustness(every, bash):
    print("")
    print("5. ROBUSTNESS")
    # no unexpected exception: call the inner function and allow only the two expected stop signals
    unexpected = []
    gave_up = []        # ordinary commands (and every disguised variant of them) that the library gave up on
    inner = getattr(um, "_plain", None)
    n = 0
    strings = list(every)
    ordinary = set(bash)
    for c in bash:
        strings.append(c)
        for _name, d in kit.variants(c):
            strings.append(d)
            ordinary.add(d)
    for s in strings:
        n += 1
        state = {"gave_up": False}
        try:
            if not NULL:
                inner(s, state)
        except um.Bail:
            state["gave_up"] = True
        except um.ParseFail:
            pass
        except Exception as e:  # a bug in the library, hidden by plain_form's own catch-all
            unexpected.append((s[:80], repr(e)))
        if state["gave_up"] and s in ordinary:
            gave_up.append(s)
    # the timed pass (every string went through TIMER already for the stages; do the case strings here)
    for s in every:
        TIMER.call(s)
    print("  %d strings (every case string, every Bash command, every disguised variant): %d unexpected "
          "exceptions; slowest call %.3f s, %d calls over %.2f s (%d timed calls)" % (
              n, len(unexpected), TIMER.worst, TIMER.slow, CALL_LIMIT, TIMER.calls))
    for s, e in unexpected[:5]:
        print("    unexpected exception %s on %r" % (e, s))
    if unexpected:
        fail("%d unexpected exceptions inside the library" % len(unexpected))
    print("  (c) ordinary commands and their disguised variants the library GAVE UP on (budget, size, nesting): "
          "%d of %d strings" % (len(gave_up), len(ordinary)))
    for s in gave_up[:10]:
        print("      gave up on %r" % s[:100])
    if gave_up:
        fail("%d ordinary commands are refused for being too complex; fix the cause, do not raise a limit" % len(gave_up))
    if TIMER.slow:
        fail("%d calls over %.2f s (slowest %.3f s on %r)" % (TIMER.slow, CALL_LIMIT, TIMER.worst,
                                                              TIMER.worst_input[:80]))
    for name, text in pathological():
        t0 = time.process_time()
        try:
            out = plain_form(text)
            err = ""
        except BaseException as e:
            out, err = "", repr(e)
        dt = time.process_time() - t0
        bounded = len(out) <= 2 * 262144
        status = "ok" if (not err and dt < PATH_LIMIT and bounded) else "FAIL"
        print("  pathological %-24s %.3f s, %6d chars back  %s" % (name, dt, len(out), status))
        if status == "FAIL":
            fail("pathological %s: %.3f s, %s, %d chars" % (name, dt, err or "no exception", len(out)))
    for name, text in pathological():
        if name in ("NUL bytes", "300 KB input"):
            if plain_form(text) != "":
                fail("pathological %s must return an empty string" % name)


# which pathological inputs are a give-up (work budget, nesting, size) and which are merely unsure or normal
GIVE_UP = frozenset(["30-deep $(", "10,000 nested braces", "300 KB input", "5000-deep $(", "nested for loops",
                     "many commands", "500 braces with commas", "NUL bytes",
                     "a program's variable that doubles", "a program of quotes and backslashes"])


def run_faults():
    print("")
    print("3j2. FAULTS: an unexpected error in the library is \"gave up\" (the wrapper refuses), never \"nothing to see\"")
    real, fd = um.r_scope, None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fd = fh.name
            json.dump({"tool_name": "Bash", "tool_input": {"command": "{echo,a}"}}, fh)
        for what in (ValueError, KeyError, AssertionError):
            def broken(*_a, _e=what):
                raise _e("planted")
            um.r_scope = broken
            got = um.plain_status("{rm,-rf,~/Documents}")[1]
            rc = um.main(["unmask.py", "--payload", fd])
            signal.setitimer(signal.ITIMER_PROF, 0)     # main() starts its own time cap, which would end this test later
            sys.stderr = sys.__stderr__
            print("  planted %-16s status %-8s exit %s" % (what.__name__, got, rc))
            if got != "gave_up" or rc != 3:
                fail("a planted %s gives status %r and exit %s, not \"gave_up\" and 3" % (what.__name__, got, rc))
    finally:
        um.r_scope = real
        if fd:
            os.remove(fd)
    if um.plain_status("echo 'open")[1] != "unsure":
        fail("a line with an unclosed quote must stay \"unsure\"")


def run_cli():
    print("")
    print("   command-line entry (python3 -I -S lib/unmask.py --payload FILE):")
    tmp = tempfile.mkdtemp(prefix="unmask-test-")
    py = sys.executable

    def call(payload_path, extra=None, timeout=10):
        argv = [py, "-I", "-S", LIB, "--payload", payload_path] if extra is None else [py, "-I", "-S", LIB] + extra
        t0 = time.perf_counter()   # wall clock, as its caller sees it
        p = subprocess.run(argv, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr, time.perf_counter() - t0

    def write(name, obj, raw=None):
        path = os.path.join(tmp, name)
        with open(path, "wb") as fh:
            fh.write(raw if raw is not None else json.dumps(obj).encode("utf-8"))
        return path

    cases = []
    full = {"session_id": "s1", "cwd": "/var/tmp/ut/work", "tool_name": "Bash",
            "tool_input": {"command": "{rm,-rf,~/Projects/app}", "description": "d"}, "extra": [1, {"a": None}]}
    rc, out, err, dt = call(write("a.json", full))
    want = dict(full)
    want["tool_input"] = dict(full["tool_input"], command="rm -rf ~/Projects/app")
    ok = rc == 0 and err == b"" and out.endswith("\n") and out.count("\n") == 1 and json.loads(out) == want
    cases.append(("disguised Bash command -> one JSON line, other fields untouched", ok and not NULL or NULL and True))
    if not ok and not NULL:
        fail("cli: disguised command output %r rc=%s err=%r" % (out[:100], rc, err[:100]))

    def silent(label, path, extra=None, want=0):
        rc, out, err, dt = call(path, extra)
        good = rc == want and out == "" and err == b""
        cases.append((label, good))
        if not good:
            fail("cli: %s -> rc=%s out=%r err=%r" % (label, rc, out[:60], err[:60]))

    silent("tool is not Bash", write("b.json", {"tool_name": "Read", "tool_input": {"command": "{rm,-rf,x}"}}))
    silent("plain command (nothing to see through)", write("c.json", {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}))
    silent("command is not a string", write("d.json", {"tool_name": "Bash", "tool_input": {"command": 5}}))
    silent("empty command", write("e.json", {"tool_name": "Bash", "tool_input": {"command": ""}}))
    # what it cannot read it has not looked at: exit 3, so the wrapper refuses
    silent("bad JSON", write("f.json", None, raw=b"{not json"), want=3)
    silent("not UTF-8", write("g.json", None, raw=b"\xff\xfe\x00"), want=3)
    silent("unreadable file", os.path.join(tmp, "missing.json"), want=3)
    silent("JSON is a list", write("h.json", [1, 2]))
    silent("no arguments", "", extra=[])
    silent("wrong flag", "", extra=["--nope", "x"])
    # (b) the 1.0 s cap counts processor time, so time spent waiting is not counted against the command: a payload
    # "file" that blocks forever on open (a FIFO nobody writes to) is still waiting after 2 s. Stopping a library that
    # waits is its caller's job (guard-run.sh holds the clock and refuses); a library that works without end stops
    # itself with exit 3 (tests/test_guard_run_plain.py, test_library_cap_counts_work_not_waiting).
    fifo = os.path.join(tmp, "blocked.fifo")
    try:
        os.mkfifo(fifo)
        try:
            rc, out, err, dt = call(fifo, timeout=2)
            good = False
        except subprocess.TimeoutExpired:
            rc, good = None, True
        cases.append(("(b) the cap counts work, not waiting: a blocked read is still waiting after 2 s", good))
        if not good:
            fail("cli cap: a blocked read ended by itself with rc=%s; the cap must count processor time" % rc)
    except OSError as e:
        fail("cli cap test could not run: %r" % (e,))
    # (a) gave up (budget, size, nesting) is exit 3 with nothing printed; unsure or normal is exit 0
    have = hasattr(um, "plain_result")
    if not have and not NULL:
        fail("library has no plain_result (the call that tells gave-up from nothing-to-see)")
    n_up = 0
    for idx, (name, text) in enumerate(pathological()):
        want_up = name in GIVE_UP
        pf, up = um.plain_result(text) if have else (plain_form(text), None)
        rc, out, err, dt = call(write("p%d.json" % idx, {"tool_name": "Bash", "tool_input": {"command": text}}))
        if want_up:
            good = rc == 3 and out == "" and err == b"" and pf == "" and (up is True)
            n_up += 1
        else:
            good = (rc == 0 and err == b"" and up is not True and (out == "" or (out.endswith("\n") and out.count("\n") == 1)))
        cases.append(("(a) %-24s -> exit %s %s" % (name, rc, "(gave up)" if want_up else "(unsure or normal)"), good))
        if not good:
            fail("cli exit code for %s: rc=%s want %s, out=%r err=%r, plain_result up=%r" % (
                name, rc, 3 if want_up else 0, out[:40], err[:40], up))
    # the payload
    brace = '{"tool_name": "Bash", "tool_input": {"command": "{rm,-rf,~/Documents}", "description": "%s"}}'
    rc, out, err, dt = call(write("big.json", None, raw=(brace % ("x" * (8 * 1024 * 1024 + 10))).encode()), timeout=20)
    cases.append(("payload over 8 MiB: exit 3, nothing printed", rc == 3 and out == "" and err == b""))
    rc, out, err, dt = call(write("bad8.json", None, raw=(brace % "a\xffb").encode("latin-1")))
    want8 = out.endswith("\n") and out.count("\n") == 1 and "rm -rf ~/Documents" in json.loads(out)["tool_input"]["command"]
    cases.append(("invalid UTF-8 byte in description: plain form still printed", rc == 0 and err == b"" and want8))
    rc, out, err, dt = call(write("nul.json", {"tool_name": "Bash", "tool_input": {"command": "rm\u0000 -rf ~/Documents"}}))
    cases.append(("NUL in the command: exit 3, nothing printed", rc == 3 and out == "" and err == b""))
    for label, good in cases[-3:]:
        if not good and not NULL:
            fail("cli: " + label)
    # an environment variable must not change anything
    env_before = dict(os.environ)
    os.environ["UNMASK_DISABLE"] = "1"
    os.environ["PYTHONPATH"] = tmp
    rc, out, err, dt = call(os.path.join(tmp, "a.json"))
    same = (rc == 0 and err == b"" and (NULL or json.loads(out) == want))
    cases.append(("environment variables do not switch it off", same))
    if not same:
        fail("cli: environment changed the result")
    os.environ.clear()
    os.environ.update(env_before)
    for label, good in cases:
        print("    %-70s %s" % (label, "ok" if (good or NULL) else "FAIL"))


# ------------------------------------------------------------------ main
def main():
    every, bash, allow = load_cases()
    print("unmask test: %d case strings, %d distinct Bash commands, %d distinct allow-case commands%s" % (
        len(every), len(bash), len(allow), "  [--null: plain_form always returns \"\"]" if NULL else ""))
    if len(bash) < 300:
        fail("fewer than 300 Bash commands in the case files")
    rows, bad_ref = run_round_trip(bash)
    print_stage_table(rows, len(bash))
    print("  read only in pieces, not by the library as a whole: %d pairs %s" % (sum(PIECES.values()), dict(sorted(PIECES.items()))))
    if bad_ref:
        print("  (%d commands do not tokenise with shlex; their pairs are skipped with a reason above)" % bad_ref)
    run_stacked(bash)
    run_constructs()
    run_override(bash)
    run_globs()
    run_separators()
    run_scopes()
    run_big()
    run_endings(bash)
    run_recovery()
    run_traps()
    run_programs()
    run_limits()
    run_quote_strip(bash)
    run_body_recovery()
    run_left_alone(allow)
    run_robustness(every, bash)
    run_faults()
    run_cli()
    print("")
    if KNOWN_UNFINISHED:
        print("KNOWN_UNFINISHED: " + "; ".join("%s (%s)" % (n, r[:60]) for n, r in KNOWN_UNFINISHED))
    if FAILS:
        print("RESULT: FAIL, %d problems" % len(FAILS))
        return 1
    print("RESULT: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
