#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""unmask.py: re-spell a shell command plainly, so a disguised command shows what it really runs.

  from unmask import plain_form          plain_form(command: str) -> str
  python3 -I -S unmask.py --payload FILE  (see CONTRACT.md, "Plain-spelling second pass")

It reads text and returns text. It never runs, imports, evals or opens anything it is given: no
subprocess, no file, no network, no environment, no clock. The same input gives the same output.

plain_form returns "" when there is nothing to see through, the input is over 256 KB, the parse is
unsure, the work budget is used up, or anything at all goes wrong. A word it cannot resolve stays
exactly as written (`~/Documents` is never re-quoted).

How it works: the text is lexed into words and operators (quotes, $'..', $(..), ${..}, backticks,
heredocs), parsed into a small tree (lists, and-or, pipelines, simple commands, compound commands,
functions), and rendered from the tree while a tiny partial evaluator tracks variables assigned a
literal earlier in the same command. Commands that run text (eval, sh -c, trap, ...) and decoders
with literal input (printf, echo -e, base64 -d, xxd -r -p, rev, tr, gunzip) are replaced by the
commands they really run, to a depth of 6. After a program for python, perl, ruby, node or php come the
commands it hands to a shell. Every loop is paid for from one work budget (reading such programs has one of
its own), and no regular expression is used on shell text.
"""
import base64
import binascii
import json
import os
import sys
import zlib

MAX_INPUT = 256 * 1024       # larger input: "" (see CONTRACT.md)
MAX_PAYLOAD = 8 * 1024 * 1024  # a hook payload larger than this is a give-up (exit 3)
MAX_DECODED = MAX_INPUT      # decoded text (base64, gunzip, printf, text handed to a shell): the guards' own 256 KB
BUDGET = 400000              # work steps per call; about 0.1 s on a 2020s laptop, checked in the tests
MAX_TEXT_DEPTH = 6           # eval / sh -c / decoded text nesting
MAX_NEST = 24                # structural nesting ($( inside $( ...), compound inside compound)
MAX_WORDS = 4096             # brace expansion (paid from the work budget)
MAX_UNROLL = 16              # for-loop items
MAX_VAR = 8192               # size of one variable value kept; larger is treated as unknown

SHELLS = frozenset(["sh", "bash", "zsh", "dash", "ksh"])
SAFE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-")
SAFE_DEL = dict([(ord(ch), None) for ch in SAFE])
SAFE_U = SAFE | frozenset("*?[]")
NAME_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
NAME_CHARS = NAME_START | frozenset("0123456789")
DIGITS = frozenset("0123456789")
SPECIAL = frozenset("@*#?$!-")
LIKELY_SET = frozenset([
    "HOME", "PATH", "PWD", "OLDPWD", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL",
    "TERM", "EDITOR", "VISUAL", "PAGER", "HOSTNAME", "UID", "EUID", "PPID", "RANDOM", "SECONDS", "LINENO",
    "OSTYPE", "DISPLAY", "SUDO_USER", "SHLVL", "BASH_SOURCE", "CWD", "REPLY", "OPTIND", "OPTARG"])
LIKELY_PREFIX = ("CLAUDE_", "XDG_", "SSH_", "LC_", "GIT_", "AWS_", "npm_")
SYS_BIN = ("/usr/bin/", "/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/", "/opt/homebrew/bin/")


class Bail(Exception):
    """Budget used up or nesting too deep: the whole answer is ""."""


class ParseFail(Exception):
    """The text is not a command list this parser is sure about."""


class Ctx(object):
    def __init__(self):
        self.ticks = 0
        self.funcs = {}
        self.depth = 0          # eval / sh -c nesting
        self.nest = 0           # structural nesting
        self.pending = []       # heredoc bodies waiting for the end of the line
        self.pos = None         # positional parameters: list of words, or None when unknown
        self.arg0 = None
        self.fdepth = 0
        self.consumed = False   # a shell consumed the literal stdin of a pipeline
        self.gave_up = False    # a size or nesting limit left some text unread
        self.unread = False     # a statement the parser could not read was kept as written
        self.exit_traps = [[]]  # bodies of EXIT traps per shell, rendered after that shell's last statement
        self.programs = {}      # the commands that a program in another language starts, by its text
        self.reader = None      # counts the work of reading those programs
        self.code = False       # there are such commands
        self.show_code = ""     # how they are shown: "" not at all, "beside" the program, or "instead" of it (_plain)
        self.shown = []         # what was shown, wherever it stands
        self.big_stream = False  # a literal stream over MAX_DECODED was left undecoded (gave up only if a shell, a
                                 # command word or an eval reads it)

    def tick(self, n=1):
        self.ticks += n
        if self.ticks > BUDGET:
            raise Bail()

    def scan(self, n):
        """Plain reading of literal text costs a sixteenth of a step per character: reading never grows faster
        than the input (the 256 KB cap bounds it); the work that can blow up (expansion, unrolling, decoding,
        nesting) is charged in full."""
        self.tick(((n * (1 + self.nest + self.depth)) >> 4) + 1)


# ---------------------------------------------------------------- scanning helpers
def skip_squote(ctx, s, i):
    j = s.find("'", i)
    if j < 0:
        raise ParseFail("unterminated '")
    ctx.scan(j - i + 1)
    return j + 1


def skip_dq(ctx, s, i):
    """i is just after an opening double quote; returns the index after the closing one."""
    n = len(s)
    start = i
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == '"':
            ctx.scan(i - start + 1)
            return i + 1
        elif c == "$" and i + 1 < n and s[i + 1] == "(":
            if s.startswith("$((", i):
                i = find_arith_end(ctx, s, i + 3) + 1
            else:
                i = find_close_paren(ctx, s, i + 2) + 1
        elif c == "$" and i + 1 < n and s[i + 1] == "{":
            i = find_close_brace(ctx, s, i + 2) + 1
        elif c == "`":
            i = skip_backtick(ctx, s, i + 1)
        else:
            i += 1
    raise ParseFail("unterminated quote")


def skip_ansi(ctx, s, i):
    n = len(s)
    start = i
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == "'":
            ctx.scan(i - start + 1)
            return i + 1
        else:
            i += 1
    raise ParseFail("unterminated $'")


def skip_backtick(ctx, s, i):
    n = len(s)
    start = i
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == "`":
            ctx.scan(i - start + 1)
            return i + 1
        else:
            i += 1
    raise ParseFail("unterminated `")


def find_close_paren(ctx, s, i):
    """i is just after '('; returns the index of the matching ')'."""
    n = len(s)
    depth = 1
    start = i
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            i = skip_squote(ctx, s, i + 1)
            continue
        if c == '"':
            i = skip_dq(ctx, s, i + 1)
            continue
        if c == "`":
            i = skip_backtick(ctx, s, i + 1)
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "'":
            i = skip_ansi(ctx, s, i + 2)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                ctx.scan(i - start + 1)
                return i
        i += 1
    raise ParseFail("unbalanced (")


def find_arith_end(ctx, s, i):
    """i is just after '$(('; returns the index of the second ')' of the closing '))'."""
    j = find_close_paren(ctx, s, i)
    if s[j - 1:j + 1] == "))" or (j + 1 < len(s) and s[j + 1] == ")"):
        return j + 1 if s[j + 1:j + 2] == ")" else j
    raise ParseFail("bad $((")


def find_close_brace(ctx, s, i):
    """i is just after '${'; returns the index of the matching '}'."""
    n = len(s)
    depth = 1
    start = i
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            i = skip_squote(ctx, s, i + 1)
            continue
        if c == '"':
            i = skip_dq(ctx, s, i + 1)
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "{":
            depth += 1
            i += 2
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            i = find_close_paren(ctx, s, i + 2) + 1
            continue
        if c == "}":
            depth -= 1
            if depth == 0:
                ctx.scan(i - start + 1)
                return i
        i += 1
    raise ParseFail("unbalanced ${")


def scan_word_end(ctx, s, i):
    """End index of the shell word starting at i (stops at an unquoted blank or operator)."""
    n = len(s)
    start = i
    while i < n:
        c = s[i]
        if c in " \t\n;&|)":
            break
        if c == "(":
            # only NAME=( ... ) array assignments keep a '(' inside the word
            if i > start and s[i - 1] == "=" and is_assign_prefix(s[start:i]):
                i = find_close_paren(ctx, s, i + 1) + 1
                continue
            if i > start and s[i - 1] in "+@?*!":
                i = find_close_paren(ctx, s, i + 1) + 1     # extended glob +(a|b) @(..) ?(..) *(..) !(..): one word
                continue
            break
        if c in "<>":
            if i + 1 < n and s[i + 1] == "(":
                i = find_close_paren(ctx, s, i + 2) + 1
                continue
            break
        if c == "\\":
            i += 2
        elif c == "'":
            i = skip_squote(ctx, s, i + 1)
        elif c == '"':
            i = skip_dq(ctx, s, i + 1)
        elif c == "`":
            i = skip_backtick(ctx, s, i + 1)
        elif c == "$":
            nx = s[i + 1:i + 2]
            if nx == "(":
                if s.startswith("$((", i):
                    i = find_arith_end(ctx, s, i + 3) + 1
                else:
                    i = find_close_paren(ctx, s, i + 2) + 1
            elif nx == "{":
                i = find_close_brace(ctx, s, i + 2) + 1
            elif nx == "'":
                i = skip_ansi(ctx, s, i + 2)
            elif nx == '"':
                i = skip_dq(ctx, s, i + 2)
            else:
                i += 1
        else:
            i += 1
    ctx.scan(i - start + 1)
    if i > n:
        raise ParseFail("trailing backslash")
    return i


def is_assign_prefix(w):
    """w is NAME= or NAME+= (optionally with [sub])."""
    if w.endswith("="):
        w = w[:-1]
    if w.endswith("+"):
        w = w[:-1]
    if w.endswith("]"):
        k = w.find("[")
        if k <= 0:
            return False
        w = w[:k]
    return bool(w) and w[0] in NAME_START and all(ch in NAME_CHARS for ch in w)


def split_assign(w):
    """'NAME[sub]+=value' -> (name, sub, plus, value) or None when w is not an assignment."""
    n = len(w)
    if not n or w[0] not in NAME_START:
        return None
    i = 1
    while i < n and w[i] in NAME_CHARS:
        i += 1
    name = w[:i]
    sub = None
    if i < n and w[i] == "[":
        j = w.find("]", i)
        if j < 0:
            return None
        sub = w[i + 1:j]
        i = j + 1
    plus = False
    if i < n and w[i] == "+":
        plus = True
        i += 1
    if i < n and w[i] == "=":
        return name, sub, plus, w[i + 1:]
    return None


def drop_trailing_backslash(s):
    """A lone backslash as the last character is a line continuation with nothing after it: both shells run what
    came before it. An even number of trailing backslashes is already complete."""
    n = len(s) - len(s.rstrip("\\"))
    return s[:-1] if n % 2 == 1 else s


def _join_all(ctx, s):
    """Remove backslash-newline outside single quotes, whether or not a # comes before it."""
    if "\\\n" not in s:
        return s
    out = []
    i = 0
    n = len(s)
    inq = False
    last = 0
    while i < n:
        c = s[i]
        if inq:
            if c == "'":
                inq = False
            i += 1
        elif c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                out.append(s[last:i])
                i += 2
                last = i
            else:
                i += 2
        elif c == "'":
            inq = True
            i += 1
        else:
            i += 1
    out.append(s[last:])
    ctx.tick(n)
    return "".join(out)


def _join_but_comments(ctx, s):
    """Remove backslash-newline where the shell does if every # after a blank or an operator starts a comment, which ends
    at the line break whatever comes before it, so the next line is a command of its own."""
    if "\\\n" not in s:
        return s
    out = []
    i = 0
    n = len(s)
    inq = indq = False
    last = 0
    while i < n:
        c = s[i]
        if inq:
            if c == "'":
                inq = False
            i += 1
        elif c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                out.append(s[last:i])
                i += 2
                last = i
            else:
                i += 2
        elif c == '"':
            indq = not indq
            i += 1
        elif c == "'" and not indq:
            inq = True
            i += 1
        elif c == "#" and not indq and (i == 0 or s[i - 1] in " \t\n;&|()"):
            end = s.find("\n", i)
            i = n if end < 0 else end
        else:
            i += 1
    out.append(s[last:])
    ctx.tick(n)
    return "".join(out)


# A line that ends in a backslash is joined to the next one, unless it is a comment. Whether a # starts a comment depends on
# what comes before it (`a\ #` and `${x/ #/}` do not), and a wrong guess hides a command either way. So a command is read both
# ways when it makes a difference, and both plain forms are judged. READING[0]: comments count. DIFFERS[0]: it mattered.
READING = [False]
DIFFERS = [False]


def strip_continuations(ctx, s):
    if "\\\n" not in s:
        return s
    joined = _join_all(ctx, s)
    other = _join_but_comments(ctx, s)
    if other != joined:
        DIFFERS[0] = True
    return other if READING[0] else joined


# ---------------------------------------------------------------- escapes and decoders
_SIMPLE_ESC = {"a": 7, "b": 8, "e": 27, "E": 27, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92}


def esc_at(s, i, mode):
    """Decode the escape at s[i] == backslash. mode: 'ansi', 'echo' (also %b) or 'fmt' (printf format).
    Returns (bytes, next index, stop)."""
    n = len(s)
    if i + 1 >= n:
        return b"\\", i + 1, False
    c = s[i + 1]
    j = i + 2
    if c in _SIMPLE_ESC:
        return bytes(bytearray([_SIMPLE_ESC[c]])), j, False
    if c == "x":
        k = j
        while k < n and k < j + 2 and s[k] in "0123456789abcdefABCDEF":
            k += 1
        if k == j:
            return b"\\x", j, False
        return bytes(bytearray([int(s[j:k], 16)])), k, False
    if c in "01234567":
        if c == "0" and mode == "echo":
            k = j
            while k < n and k < j + 3 and s[k] in "01234567":
                k += 1
            return bytes(bytearray([int(s[j:k] or "0", 8) & 255])), k, False
        k = i + 1
        while k < n and k < i + 4 and s[k] in "01234567":
            k += 1
        return bytes(bytearray([int(s[i + 1:k], 8) & 255])), k, False
    if c in "uU":
        width = 4 if c == "u" else 8
        k = j
        while k < n and k < j + width and s[k] in "0123456789abcdefABCDEF":
            k += 1
        if k == j:
            return b"\\" + c.encode(), j, False
        try:
            return chr(int(s[j:k], 16)).encode("utf-8", "replace"), k, False
        except (ValueError, OverflowError):
            return b"", k, False
    if c == "c":
        if mode == "ansi" and j < n:
            return bytes(bytearray([ord(s[j]) & 31])), j + 1, False
        return b"", j, True
    if c == "'" and mode == "ansi":
        return b"'", j, False
    if c == '"' and mode == "ansi":
        return b'"', j, False
    if c == "?" and mode == "ansi":
        return b"?", j, False
    return ("\\" + c).encode("utf-8", "replace"), j, False


def esc_decode(s, mode):
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            b, i, stop = esc_at(s, i, mode)
            out += b
            if stop:
                break
        else:
            j = s.find("\\", i)
            if j < 0:
                j = n
            out += s[i:j].encode("utf-8", "surrogateescape")
            i = j
    return bytes(out)


def to_text(b):
    return b.decode("utf-8", "replace")


def printf_run(ctx, args):
    """Literal output of `printf ARGS` as bytes, or None when unsure."""
    if not args:
        return None
    fmt = args[0]
    rest = args[1:]
    out = bytearray()
    ai = 0
    guard = 0
    while True:
        guard += 1
        ctx.tick(len(fmt) + 1)
        used = 0
        i = 0
        n = len(fmt)
        stop = False
        while i < n and not stop:
            c = fmt[i]
            if c == "\\":
                b, i, stop = esc_at(fmt, i, "fmt")
                out += b
            elif c == "%":
                j = i + 1
                if j < n and fmt[j] == "%":
                    out += b"%"
                    i = j + 1
                    continue
                k = j
                while k < n and fmt[k] in "-+ #0123456789.":
                    k += 1
                if k >= n:
                    return None
                spec = fmt[j:k]
                conv = fmt[k]
                arg = rest[ai] if ai < len(rest) else None
                ai += 1
                used += 1
                if conv == "s":
                    val = (arg or "").encode("utf-8", "surrogateescape")
                    out += _fmt_bytes(spec, val)
                elif conv == "b":
                    val = esc_decode(arg or "", "echo")
                    out += _fmt_bytes(spec, val)
                elif conv == "c":
                    out += (arg or "")[:1].encode("utf-8", "surrogateescape")
                elif conv in "diuxXo":
                    try:
                        num = int(arg, 0) if arg else 0
                    except ValueError:
                        return None
                    try:
                        out += (("%" + spec + ("d" if conv in "iu" else conv)) % num).encode()
                    except (ValueError, TypeError):
                        return None
                else:
                    return None
                i = k + 1
            else:
                j = i
                while j < n and fmt[j] not in "\\%":
                    j += 1
                out += fmt[i:j].encode("utf-8", "surrogateescape")
                i = j
            if len(out) > MAX_DECODED:
                return None
        if stop or ai >= len(rest) or used == 0 or guard > 4096:
            break
    return bytes(out)


def _fmt_bytes(spec, val):
    if not spec:
        return val
    try:
        width_s = spec.replace("-", "").split(".")[0]
        width = int(width_s) if width_s.isdigit() else 0
        if "." in spec:
            p = spec.split(".", 1)[1]
            if p.isdigit():
                val = val[:int(p)]
        if len(val) < width:
            pad = b" " * (width - len(val))
            return val + pad if "-" in spec else pad + val
    except ValueError:
        return val
    return val


def echo_run(args):
    """Literal output of `echo ARGS` as bytes, or None when the flags are not plain."""
    nl = True
    interp = False
    i = 0
    while i < len(args):
        a = args[i]
        if len(a) > 1 and a[0] == "-" and all(ch in "neE" for ch in a[1:]):
            for ch in a[1:]:
                if ch == "n":
                    nl = False
                elif ch == "e":
                    interp = True
                elif ch == "E":
                    interp = False
            i += 1
        else:
            break
    text = " ".join(args[i:])
    if interp:
        b = esc_decode(text, "echo")
    else:
        b = text.encode("utf-8", "surrogateescape")
    if nl:
        b += b"\n"
    return b


def tr_set(s):
    """Expand a tr character set (ranges, escapes, a few classes) to a string, or None."""
    out = []
    i = 0
    n = len(s)
    chars = []
    while i < n:
        c = s[i]
        if c == "[" and s.startswith("[:", i):
            j = s.find(":]", i + 2)
            if j < 0:
                return None
            cls = s[i + 2:j]
            table = {"lower": "abcdefghijklmnopqrstuvwxyz", "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                     "digit": "0123456789", "alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                     "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "space": " \t\n\r\f\v"}
            if cls not in table:
                return None
            chars.extend((ch, False) for ch in table[cls])
            i = j + 2
            continue
        if c == "\\":
            b, i2, _stop = esc_at(s, i, "echo")
            t = to_text(b)
            chars.extend((ch, False) for ch in t)
            i = i2
            continue
        chars.append((c, True))
        i += 1
    k = 0
    while k < len(chars):
        ch, rangeable = chars[k]
        if rangeable and k + 2 < len(chars) and chars[k + 1] == ("-", True):
            lo, hi = ord(ch), ord(chars[k + 2][0])
            if hi < lo or hi - lo > 4096:
                return None
            out.extend(chr(x) for x in range(lo, hi + 1))
            k += 3
        else:
            out.append(ch)
            k += 1
    return "".join(out)


def tr_run(ctx, args, data):
    delete = False
    sets = []
    for a in args:
        if a == "-d":
            delete = True
        elif a.startswith("-") and len(a) > 1:
            return None
        else:
            sets.append(a)
    if not sets or len(sets) > 2 or (delete and len(sets) != 1) or (not delete and len(sets) != 2):
        return None
    s1 = tr_set(sets[0])
    if s1 is None:
        return None
    text = to_text(data)
    ctx.tick(len(text))
    if delete:
        drop = set(s1)
        return "".join(ch for ch in text if ch not in drop).encode("utf-8", "replace")
    s2 = tr_set(sets[1])
    if s2 is None or not s2:
        return None
    mapping = {}
    for idx, ch in enumerate(s1):
        if ch not in mapping:
            mapping[ch] = s2[idx] if idx < len(s2) else s2[-1]
    return "".join(mapping.get(ch, ch) for ch in text).encode("utf-8", "replace")


def decode_filter(ctx, name, args, data):
    """One stdin-to-stdout filter over literal bytes. Returns bytes or None."""
    if len(data) > MAX_DECODED:
        ctx.big_stream = True
        return None
    ctx.tick(len(data) // 8 + 1)
    if name == "cat" and not args:
        return data
    if name == "base64":
        if not any(a in ("-d", "-D", "--decode", "-di", "-id") for a in args):
            return None
        rest = [a for a in args if a not in ("-d", "-D", "--decode", "-di", "-id", "-i", "--ignore-garbage")]
        if rest:
            return None
        try:
            clean = b"".join(data.split())
            if clean.rstrip(b"=").find(b"=") >= 0:
                ctx.gave_up = True      # text after the padding: each decoder reads that in its own way
                return None
            return base64.b64decode(clean + b"=" * (-len(clean) % 4)) if clean else b""
        except (binascii.Error, ValueError):
            return None
    if name == "xxd":
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if sorted(flags) != ["p", "r"] or any(not a.startswith("-") for a in args):
            return None
        try:
            return binascii.unhexlify(b"".join(data.split()))
        except (binascii.Error, ValueError):
            return None
    if name == "rev" and not args:
        text = to_text(data)
        return "\n".join(line[::-1] for line in text.split("\n")).encode("utf-8", "replace")
    if name == "tr":
        return tr_run(ctx, args, data)
    if name in ("gunzip", "zcat") or (name == "gzip" and any(a in ("-d", "-dc", "-cd", "--decompress") for a in args)):
        rest = [a for a in args if a not in ("-d", "-dc", "-cd", "-c", "--decompress", "--stdout", "-f")]
        if rest:
            return None
        try:
            d = zlib.decompressobj(31)
            out = d.decompress(data, MAX_DECODED + 1)
            if len(out) > MAX_DECODED:
                ctx.gave_up = True
                return None
            return out
        except zlib.error:
            return None
    return None


# ---------------------------------------------------------------- values
# A word is a list of segments (kind, spelling, value text):
#   'r'  literal value, spelled exactly as written (spelling kept byte for byte)
#   'q'  literal value; spelled with the least quoting that keeps it literal
#   'u'  literal value from an unquoted expansion (glob characters stay bare)
#   'x'  not resolved: spelled as written; value text is the best reading of it
BRK = None   # word break marker inside an item list


def quote_min(t, glob=False):
    if t == "":
        return "''"
    ok = SAFE_U if glob else SAFE
    for ch in t:
        if ch not in ok:
            return "'" + t.replace("'", "'\\''") + "'"
    return t


def spell_seg(g):
    k = g[0]
    if k == "q":
        return quote_min(g[1])
    if k == "u":
        return quote_min(g[1], True)
    return g[1]


def spell(word):
    if len(word) < 2:
        return "".join([spell_seg(g) for g in word])
    parts = [spell_seg(g) for g in word]
    for i in range(len(parts) - 1):
        # re-spelling must not glue a bare $NAME to the text after it ($TMPDIR then x is not $TMPDIRx)
        if word[i][0] in ("x", "r") and "$" in parts[i] and parts[i][-1:] not in ("'", '"') and glues(parts[i + 1]):
            parts[i] = brace_tail(parts[i])
    return "".join(parts)


def vtext(word):
    return "".join([g[2] for g in word])


def known(word):
    for g in word:
        if g[0] == "x":
            return False
    return True


def word_size(word):
    n = 0
    for g in word:
        n += len(g[1]) + len(g[2]) + 1
    return n


def tidy_cmdword(word):
    """Command word re-spelled plainly: quoting that only hides the name ($'rm', r"m") is dropped."""
    out = []
    for g in word:
        if g[0] == "r" and g[1] != g[2] and not g[2][:1] == "~" and not any([ch in g[2] for ch in "*?[`$"]):
            out.append(("q", g[2], g[2]))
        else:
            out.append(g)
    return out


def brace_vars(sp):
    """$NAME directly followed by a quote character is written ${NAME}, so a reader that drops the quotes does
    not read the name as running on into the text after the quote. Single-quoted text is left alone."""
    if "$" not in sp:
        return sp
    out = []
    i = 0
    n = len(sp)
    q = ""
    while i < n:
        c = sp[i]
        if q == "'":
            out.append(c)
            if c == "'":
                q = ""
            i += 1
        elif c == "\\":
            out.append(sp[i:i + 2])
            i += 2
        elif c == "'" and q == "":
            q = "'"
            out.append(c)
            i += 1
        elif c == '"':
            q = "" if q == '"' else '"'
            out.append(c)
            i += 1
        elif c == "$" and i + 1 < n and sp[i + 1] in NAME_START:
            j = i + 1
            while j < n and sp[j] in NAME_CHARS:
                j += 1
            k = j
            while k < n and sp[k] in "'\"":
                k += 1
            if k > j and k < n and sp[k] in NAME_CHARS:     # $NAME, quote(s), then more name: the quotes glue them
                out.append("${" + sp[i + 1:j] + "}")
            else:
                out.append(sp[i:j])
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def brace_text(text):
    """brace_vars over the lines of lifted text, leaving here-document bodies alone."""
    if "$" not in text:
        return text
    out = []
    hd = None
    for line in text.split("\n"):
        if hd is not None:
            if line.strip("\t") == hd:
                hd = None
            out.append(line)
            continue
        out.append(brace_vars(line))
        k = line.find("<<")
        if k >= 0 and line[k:k + 3] != "<<<":
            j = k + 2
            if line[j:j + 1] == "-":
                j += 1
            while j < len(line) and line[j] in " \t":
                j += 1
            e = j
            while e < len(line) and line[e] not in " \t;&|)<>":
                e += 1
            word = line[j:e].replace("'", "").replace('"', "").replace("\\", "")
            if word:
                hd = word
    return "\n".join(out)


def glues(text):
    """True when text, written straight after a bare $NAME, would run on into the name once quotes are dropped."""
    return text.lstrip("'\"")[:1] in NAME_CHARS and text.lstrip("'\"") != ""


def brace_tail(sp):
    """sp ending in a bare $NAME (and perhaps closing quotes) becomes ... ${NAME}: the text after it must not
    run on into the name once the quotes are dropped."""
    core = sp.rstrip("'\"")
    tail = sp[len(core):]
    j = len(core)
    while j > 0 and core[j - 1] in NAME_CHARS:
        j -= 1
    if j > 0 and j < len(core) and core[j - 1] == "$" and core[j] in NAME_START and not core[:j - 1].endswith("\\"):
        return core[:j - 1] + "${" + core[j:] + "}" + tail
    return sp


def to_data(word):
    """Data form of a value kept in a variable: no quoting history, tilde kept bare."""
    out = []
    for g in word:
        if g[0] in ("q", "u"):
            piece = ("q", g[1], g[1])
        elif g[0] == "r":
            # an unquoted word with a glob character or a tilde keeps its spelling, so no quotes are added
            # to it later (quotes would change what it matches); anything else becomes plain data
            keep = g[1] == g[2] and (g[1][:1] == "~" or any([ch in g[1] for ch in "*?[`$"]))
            piece = ("r", brace_vars(g[1]), g[2]) if keep else ("q", g[2], g[2])
        elif g[0] == "x":
            piece = ("x", brace_vars(g[1]), g[2])
        else:
            piece = g
        if out and piece[0] == "q" and out[-1][0] == "q":
            out[-1] = ("q", out[-1][1] + piece[1], out[-1][2] + piece[2])
        else:
            if out and out[-1][0] in ("x", "r") and "$" in out[-1][1]:
                if glues(spell_seg(piece)):
                    out[-1] = (out[-1][0], brace_tail(out[-1][1]), out[-1][2])
            out.append(piece)
    return out


def assemble(items):
    words = []
    cur = []
    for it in items:
        if it is BRK:
            if cur:
                words.append(cur)
                cur = []
        else:
            cur.append(it)
    if cur:
        words.append(cur)
    return words


def split_unq(ctx, text, ifs, items):
    """Field-split an unquoted expansion into items."""
    if not text:
        return
    ctx.tick(len(text) // 4 + 1)
    cur = []
    for ch in text:
        if ch in ifs:
            if cur:
                items.append(("u", "".join(cur), "".join(cur)))
                cur = []
            items.append(BRK)
        else:
            cur.append(ch)
    if cur:
        items.append(("u", "".join(cur), "".join(cur)))


def text_items(ctx, env, text, quoted, nosplit):
    if quoted or nosplit:
        return [("q", text, text)]
    items = []
    split_unq(ctx, text, ifs_of(env), items)
    return items


def ifs_of(env):
    v = env.get("IFS", ("default",))
    if v is None or v[0] != "s":
        return " \t\n"
    w = v[1]
    if not known(w):
        return " \t\n"
    return vtext(w) or " \t\n"


# ---------------------------------------------------------------- word parts
def parse_parts(ctx, s, dq=False):
    """Split the raw text of one word into parts: ('lit'|'esc'|'sq'|'dq'|'ansi'|'par'|'cmd'|'arith'|'proc',
    raw, extra)."""
    ctx.scan(len(s) + 1)
    parts = []
    i = 0
    n = len(s)
    ls = 0

    def flush(j):
        if j > ls:
            t = s[ls:j]
            parts.append(("lit", t, t))

    while i < n:
        c = s[i]
        if c == "\\":
            flush(i)
            if dq and (i + 1 >= n or s[i + 1] not in '$`"\\\n'):
                parts.append(("lit", "\\", "\\"))
                i += 1
            else:
                nxt = s[i + 1:i + 2]
                parts.append(("esc", s[i:i + 2], nxt))
                i += 2
            ls = i
        elif c == "'" and not dq:
            flush(i)
            j = skip_squote(ctx, s, i + 1)
            parts.append(("sq", s[i:j], s[i + 1:j - 1]))
            i = ls = j
        elif c == '"' and not dq:
            flush(i)
            j = skip_dq(ctx, s, i + 1)
            parts.append(("dq", s[i:j], parse_parts(ctx, s[i + 1:j - 1], True)))
            i = ls = j
        elif c == "`":
            flush(i)
            j = skip_backtick(ctx, s, i + 1)
            inner = s[i + 1:j - 1]
            if "\\" in inner:
                inner = inner.replace("\\`", "`").replace("\\$", "$").replace("\\\\", "\\")
            parts.append(("cmd", s[i:j], inner))
            i = ls = j
        elif c == "$":
            nx = s[i + 1:i + 2]
            if nx == "(":
                flush(i)
                if s.startswith("$((", i):
                    j = find_arith_end(ctx, s, i + 3) + 1
                    parts.append(("arith", s[i:j], None))
                else:
                    j = find_close_paren(ctx, s, i + 2) + 1
                    parts.append(("cmd", s[i:j], s[i + 2:j - 1]))
                i = ls = j
            elif nx == "{":
                flush(i)
                j = find_close_brace(ctx, s, i + 2) + 1
                parts.append(("par", s[i:j], s[i + 2:j - 1]))
                i = ls = j
            elif nx == "'" and not dq:
                flush(i)
                j = skip_ansi(ctx, s, i + 2)
                parts.append(("ansi", s[i:j], to_text(esc_decode(s[i + 2:j - 1], "ansi"))))
                i = ls = j
            elif nx == '"' and not dq:
                flush(i)
                j = skip_dq(ctx, s, i + 2)
                parts.append(("dq", s[i:j], parse_parts(ctx, s[i + 2:j - 1], True)))
                i = ls = j
            elif nx and nx in NAME_START:
                flush(i)
                j = i + 2
                while j < n and s[j] in NAME_CHARS:
                    j += 1
                parts.append(("par", s[i:j], s[i + 1:j]))
                i = ls = j
            elif nx and (nx in DIGITS or nx in SPECIAL):
                flush(i)
                parts.append(("par", s[i:i + 2], nx))
                i = ls = i + 2
            else:
                i += 1
        elif c in "<>" and not dq and s[i + 1:i + 2] == "(":
            flush(i)
            j = find_close_paren(ctx, s, i + 2) + 1
            parts.append(("proc", s[i:j], s[i + 2:j - 1]))
            i = ls = j
        else:
            i += 1
    flush(n)
    return parts


# ---------------------------------------------------------------- brace expansion
def _match_brace(ctx, s, i):
    """Index of the '}' matching the '{' at s[i], or -1. Skips quotes and expansions."""
    n = len(s)
    depth = 0
    j = i
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = s.find("'", j + 1)
            if k < 0:
                return -1
            j = k + 1
            continue
        if c == '"':
            try:
                j = skip_dq(ctx, s, j + 1)
            except ParseFail:
                return -1
            continue
        if c == "$" and j + 1 < n and s[j + 1] in "{(":
            try:
                if s[j + 1] == "{":
                    j = find_close_brace(ctx, s, j + 2) + 1
                else:
                    j = find_close_paren(ctx, s, j + 2) + 1
            except ParseFail:
                return -1
            continue
        if c == "`":
            try:
                j = skip_backtick(ctx, s, j + 1)
            except ParseFail:
                return -1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                ctx.scan(j - i + 1)
                return j
        j += 1
    ctx.scan(n - i + 1)
    return -1


def _split_commas(ctx, s):
    parts = []
    depth = 0
    last = 0
    j = 0
    n = len(s)
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = s.find("'", j + 1)
            if k < 0:
                return None
            j = k + 1
            continue
        if c == '"':
            try:
                j = skip_dq(ctx, s, j + 1)
            except ParseFail:
                return None
            continue
        if c == "$" and j + 1 < n and s[j + 1] in "{(":
            try:
                if s[j + 1] == "{":
                    j = find_close_brace(ctx, s, j + 2) + 1
                else:
                    j = find_close_paren(ctx, s, j + 2) + 1
            except ParseFail:
                return None
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(s[last:j])
            last = j + 1
        j += 1
    parts.append(s[last:])
    ctx.tick(n // 2 + 1)
    return parts


def _range_words(inner):
    """Words for 'a..e', '1..5', '01..10', 'a..z..2'; None when it is not a range or is too big."""
    bits = inner.split("..")
    if len(bits) not in (2, 3):
        return None
    a, b = bits[0], bits[1]
    step = 1
    if len(bits) == 3:
        if not bits[2].lstrip("-").isdigit():
            return None
        step = abs(int(bits[2])) or 1

    def isint(t):
        return t.lstrip("-+").isdigit() and len(t) < 12

    if isint(a) and isint(b):
        lo, hi = int(a), int(b)
        width = 0
        if (len(a.lstrip("-+")) > 1 and a.lstrip("-+")[0] == "0") or (len(b.lstrip("-+")) > 1 and b.lstrip("-+")[0] == "0"):
            width = max(len(a), len(b))
        if abs(hi - lo) // step + 1 > MAX_WORDS:
            return None
        rng = range(lo, hi + 1, step) if hi >= lo else range(lo, hi - 1, -step)
        return [("%0*d" % (width, v)) if width else str(v) for v in rng]
    if len(a) == 1 and len(b) == 1 and a.isalpha() and b.isalpha():
        lo, hi = ord(a), ord(b)
        if abs(hi - lo) // step + 1 > MAX_WORDS:
            return None
        rng = range(lo, hi + 1, step) if hi >= lo else range(lo, hi - 1, -step)
        return [chr(v) for v in rng]
    return None


def brace_words(ctx, s, depth=0):
    """Brace-expand the raw word s into at most MAX_WORDS raw words; [s] when nothing to expand."""
    if "{" not in s:
        return [s]
    if depth > 20:
        return [s]
    n = len(s)
    i = 0
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            k = s.find("'", i + 1)
            if k < 0:
                return [s]
            i = k + 1
            continue
        if c == '"':
            try:
                i = skip_dq(ctx, s, i + 1)
            except ParseFail:
                return [s]
            continue
        if c == "$" and i + 1 < n and s[i + 1] in "{(":
            try:
                if s[i + 1] == "{":
                    i = find_close_brace(ctx, s, i + 2) + 1
                else:
                    i = find_close_paren(ctx, s, i + 2) + 1
            except ParseFail:
                return [s]
            continue
        if c == "`":
            try:
                i = skip_backtick(ctx, s, i + 1)
            except ParseFail:
                return [s]
            continue
        if c == "{":
            j = _match_brace(ctx, s, i)
            if j > i:
                inner = s[i + 1:j]
                alts = _split_commas(ctx, inner)
                pre, post = s[:i], s[j + 1:]
                if alts is not None and len(alts) > 1:
                    flat = []
                    for a in alts:
                        flat.extend(brace_words(ctx, a, depth + 1))
                        if len(flat) > MAX_WORDS:
                            ctx.gave_up = True      # a comma list can spell a command: too big to read
                            return [s]
                    posts = brace_words(ctx, post, depth + 1)
                    if len(flat) * len(posts) > MAX_WORDS:
                        ctx.gave_up = True
                        return [s]
                    ctx.tick(len(flat) * len(posts))
                    return [pre + a + b for a in flat for b in posts]
                if alts is not None:
                    rw = _range_words(inner)
                    if rw is not None:
                        posts = brace_words(ctx, post, depth + 1)
                        if len(rw) * len(posts) > MAX_WORDS:
                            if len(posts) > 1:      # a lone big numeric range spells nothing
                                ctx.gave_up = True
                            return [s]
                        ctx.tick(len(rw) * len(posts))
                        return [pre + a + b for a in rw for b in posts]
        i += 1
    return [s]


# ---------------------------------------------------------------- parameter expansion
def parse_param(inner):
    """-> (kind, name, sub, op, arg) or None. kind is 'var' or 'len'."""
    s = inner
    if not s:
        return None
    kind = "var"
    if s[0] == "#" and len(s) > 1:
        kind = "len"
        s = s[1:]
    if s[0] == "!":
        return None
    if s[0] in NAME_START:
        j = 1
        while j < len(s) and s[j] in NAME_CHARS:
            j += 1
    elif s[0] in DIGITS:
        j = 1
        while j < len(s) and s[j] in DIGITS:
            j += 1
    elif s[0] in SPECIAL:
        j = 1
    else:
        return None
    name = s[:j]
    rest = s[j:]
    sub = None
    if rest[:1] == "[":
        k = rest.find("]")
        if k < 0:
            return None
        sub = rest[1:k]
        rest = rest[k + 1:]
    if kind == "len":
        return (kind, name, sub, None, "") if rest == "" else None
    if rest == "":
        return kind, name, sub, None, ""
    if rest[0] == ":":
        if len(rest) > 1 and rest[1] in "-=+?":
            return kind, name, sub, rest[:2], rest[2:]
        return kind, name, sub, ":", rest[1:]
    if rest[0] in "-=+?":
        return kind, name, sub, rest[0], rest[1:]
    if rest[:2] in ("##", "%%", "//", "^^", ",,"):
        return kind, name, sub, rest[:2], rest[2:]
    if rest[:2] in ("/#", "/%"):
        return kind, name, sub, rest[:2], rest[2:]
    if rest[0] in "#%/^,":
        return kind, name, sub, rest[0], rest[1:]
    return None


UNKNOWN = ("unknown",)
UNSET = ("unset",)


def lookup(ctx, env, name, sub):
    if name in DIGITS or name.isdigit() or name in ("@", "*", "#"):
        if ctx.pos is None:
            return UNKNOWN
        if name == "0":
            return ("s", ctx.arg0) if ctx.arg0 is not None else UNKNOWN
        if name == "#":
            return ("s", [("q", str(len(ctx.pos)), str(len(ctx.pos)))])
        if name in ("@", "*"):
            return ("a", list(ctx.pos))
        k = int(name)
        return ("s", ctx.pos[k - 1]) if 0 < k <= len(ctx.pos) else UNSET
    if name in SPECIAL:
        return UNKNOWN
    if name not in env:
        if name == "IFS":
            return ("s", [("q", " \t\n", " \t\n")])
        if name in LIKELY_SET or name.startswith(LIKELY_PREFIX):
            return UNKNOWN
        return UNSET
    v = env[name]
    if v is None:
        return UNKNOWN
    if v[0] == "a":
        if sub in ("@", "*"):
            return ("a", list(v[1]))
        if sub is None:
            return ("s", v[1][0]) if v[1] else UNSET
        if sub.isdigit():
            k = int(sub)
            return ("s", v[1][k]) if k < len(v[1]) else UNSET
        return UNKNOWN
    # scalar
    if sub is None or sub == "0":
        return ("s", v[1])
    if sub in ("@", "*"):
        return ("a", [v[1]])
    return UNKNOWN


def glob_match(pat, s):
    """fnmatch-like for * and ? only (no brackets); linear backtracking over the last star."""
    p = i = 0
    star = -1
    mark = 0
    while i < len(s):
        if p < len(pat) and (pat[p] == "?" or pat[p] == s[i]) and pat[p] != "*":
            p += 1
            i += 1
        elif p < len(pat) and pat[p] == "*":
            star = p
            mark = i
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            i = mark
        else:
            return False
    while p < len(pat) and pat[p] == "*":
        p += 1
    return p == len(pat)


def literal_pattern(ctx, env, arg):
    """Evaluate a pattern word; returns its text or None when it is not a plain literal."""
    items = eval_parts(ctx, env, parse_parts(ctx, arg), False, False)
    w = assemble(items)
    if len(w) != 1 or not known(w[0]):
        return None
    return vtext(w[0])


def resolve_param(ctx, env, inner, quoted, nosplit):
    """Items for a parameter expansion, or None when it is left as written."""
    pp = parse_param(inner)
    if pp is None:
        return None
    kind, name, sub, op, arg = pp
    look = lookup(ctx, env, name, sub)
    if kind == "len":
        if look[0] == "a":
            return [("q", str(len(look[1])), str(len(look[1])))]
        if look[0] == "s" and known(look[1]):
            t = str(len(vtext(look[1])))
            return [("q", t, t)]
        return None
    if op in (":-", "-", ":=", "="):
        if look[0] == "unknown":
            return None
        isset = look[0] in ("s", "a")
        null = False
        if look[0] == "s":
            if not known(look[1]):
                return None
            null = vtext(look[1]) == ""
        elif look[0] == "a":
            null = len(look[1]) == 0
        if isset and not (null and op[0] == ":"):
            return emit_value(ctx, env, look, name, sub, quoted, nosplit)
        wparts = parse_parts(ctx, arg, quoted)
        if op in (":=", "="):
            if name in DIGITS or name in SPECIAL or sub is not None:
                return None
            vals = assemble(eval_parts(ctx, env, wparts, False, False))
            val = vals[0] if vals else []
            if not known(val) and not _simple_refs(val):
                return None
            env[name] = ("s", to_data(val))
            return emit_value(ctx, env, ("s", to_data(val)), name, None, quoted, nosplit)
        return eval_parts(ctx, env, wparts, False, not (quoted or nosplit), quoted)
    if op in (":+", "+"):
        if look[0] in ("unknown", "unset"):
            return None
        null = look[0] == "a" and not look[1] or (look[0] == "s" and known(look[1]) and vtext(look[1]) == "")
        if look[0] == "s" and not known(look[1]):
            return None
        if null and op == ":+":
            return []
        return eval_parts(ctx, env, parse_parts(ctx, arg, quoted), False, not (quoted or nosplit), quoted)
    if op is None:
        if look[0] in ("unknown", "unset"):
            return None
        return emit_value(ctx, env, look, name, sub, quoted, nosplit)
    if look[0] != "s" or not known(look[1]):
        return None
    t = vtext(look[1])
    if op == ":":
        bits = arg.split(":")
        if len(bits) > 2:
            return None
        try:
            off = int(bits[0].strip() or "0")
            ln = int(bits[1].strip()) if len(bits) == 2 else None
        except ValueError:
            return None
        if off < 0:
            off = max(len(t) + off, 0)
        if ln is None:
            res = t[off:]
        elif ln < 0:
            res = t[off:len(t) + ln]
        else:
            res = t[off:off + ln]
        return text_items(ctx, env, res, quoted, nosplit)
    if op in ("^^", "^", ",,", ","):
        if arg:
            return None
        if op == "^^":
            res = t.upper()
        elif op == ",,":
            res = t.lower()
        elif op == "^":
            res = t[:1].upper() + t[1:]
        else:
            res = t[:1].lower() + t[1:]
        return text_items(ctx, env, res, quoted, nosplit)
    if op in ("#", "##", "%", "%%"):
        pat = literal_pattern(ctx, env, arg)
        if pat is None or len(t) > 2000:
            return None
        ctx.tick(len(t) * 2 + 1)
        res = t
        if op in ("#", "##"):
            rng = range(0, len(t) + 1) if op == "#" else range(len(t), -1, -1)
            for k in rng:
                if glob_match(pat, t[:k]):
                    res = t[k:]
                    break
        else:
            rng = range(len(t), -1, -1) if op == "%" else range(0, len(t) + 1)
            for k in rng:
                if glob_match(pat, t[k:]):
                    res = t[:k]
                    break
        return text_items(ctx, env, res, quoted, nosplit)
    if op in ("/", "//", "/#", "/%"):
        bit = arg.split("/", 1)
        pat = literal_pattern(ctx, env, bit[0])
        rep = literal_pattern(ctx, env, bit[1]) if len(bit) == 2 else ""
        if pat is None or rep is None or pat == "" or any(ch in pat for ch in "*?["):
            return None
        if op == "/":
            res = t.replace(pat, rep, 1)
        elif op == "//":
            res = t.replace(pat, rep)
        elif op == "/#":
            res = rep + t[len(pat):] if t.startswith(pat) else t
        else:
            res = t[:len(t) - len(pat)] + rep if t.endswith(pat) else t
        return text_items(ctx, env, res, quoted, nosplit)
    return None


def _simple_refs(word):
    """True when every unresolved segment is a plain $NAME / ${NAME} reference (no side effects)."""
    for g in word:
        if g[0] == "x":
            t = g[2]
            if not t.startswith("$") or t.startswith("$(") or t.startswith("$(("):
                return False
    return True


def emit_value(ctx, env, look, name, sub, quoted, nosplit):
    items = []
    ifs = ifs_of(env)
    if look[0] == "s":
        _emit_word(ctx, to_data(look[1]), ifs, quoted, nosplit, items)
        return items
    elems = look[1]
    star = (sub == "*") or name == "*"
    if (quoted or nosplit) and star:
        sep = ifs[:1] if ifs else ""
        first = True
        for e in elems:
            if not first and sep:
                items.append(("q", sep, sep))
            first = False
            _emit_word(ctx, to_data(e), ifs, True, True, items)
        return items
    if nosplit:
        first = True
        for e in elems:
            if not first:
                items.append(("q", " ", " "))
            first = False
            _emit_word(ctx, to_data(e), ifs, True, True, items)
        return items
    first = True
    for e in elems:
        if not first:
            items.append(BRK)
        first = False
        _emit_word(ctx, to_data(e), ifs, quoted, False, items)
    return items


def _emit_word(ctx, data, ifs, quoted, nosplit, items):
    if not data and quoted:
        items.append(("q", "", ""))
        return
    for g in data:
        if g[0] == "q":
            if quoted or nosplit:
                items.append(g)
            else:
                split_unq(ctx, g[1], ifs, items)
        else:
            items.append(g)


# ---------------------------------------------------------------- word evaluation
def eval_dq(ctx, env, part):
    inner = part[2]
    items = []
    changed = False
    for p in inner:
        k = p[0]
        if k == "lit":
            items.append(("q", p[1], p[1]))
        elif k == "esc":
            items.append(("q", p[2], p[2]))
        elif k == "par":
            r = resolve_param(ctx, env, p[2], True, False)
            if r is None:
                items.append(("x", '"' + p[1] + '"', p[1]))
            else:
                items.extend(r)
                changed = True
        elif k == "cmd":
            lit = cmdsub_literal(ctx, env, p[2])
            if lit is not None:
                items.append(("q", lit, lit))
                changed = True
            else:
                new = render_inner(ctx, env, p[2])
                if new is not None and new != p[2]:
                    changed = True
                    items.append(("x", '"' + _rewrap(p[1], new) + '"', p[1]))
                else:
                    items.append(("x", '"' + p[1] + '"', p[1]))
        else:
            items.append(("x", '"' + p[1] + '"', p[1]))
    if not changed:
        vt = "".join([g[2] for g in items if g is not BRK])
        plain = True
        for p in inner:
            if p[0] not in ("lit", "esc"):
                plain = False
        return [("r" if plain else "x", part[1], vt)], False
    return items, True


def _rewrap(raw, new):
    if raw.startswith("`"):
        return "`" + new + "`"
    return "$(" + new + ")"


def eval_parts(ctx, env, parts, tidy, split=True, quoted=False):
    """Items (segments and BRK) for the parts of one word."""
    items = []
    nparts = len(parts)
    for p in parts:
        k = p[0]
        if k == "lit":
            items.append(("r", p[1], p[2]))
        elif k == "esc":
            c = p[2]
            if tidy and c and (c.isalnum() or c == "_") and c.isascii():
                items.append(("r", c, c))
            else:
                items.append(("r", p[1], c))
        elif k == "sq":
            v = p[2]
            if tidy and (nparts > 1 or True) and v != "" and _all_safe(v):
                items.append(("r", v, v))
            elif tidy and v == "" and nparts > 1:
                pass
            else:
                items.append(("r", p[1], v))
        elif k == "ansi":
            if tidy:
                items.append(("q", p[2], p[2]))
            else:
                items.append(("r", p[1], p[2]))
        elif k == "dq":
            its, changed = eval_dq(ctx, env, p)
            if (not changed and tidy and all(q[0] in ("lit",) for q in p[2])
                    and its and _all_safe(its[0][2]) and its[0][2] != ""):
                its = [("r", its[0][2], its[0][2])]
            elif (not changed and tidy and nparts > 1 and all(q[0] in ("lit",) for q in p[2])
                    and its and its[0][2] == ""):
                its = []
            items.extend(its)
        elif k == "par":
            r = resolve_param(ctx, env, p[2], quoted, not split)
            if r is None:
                items.append(("x", p[1], p[1]))
            else:
                items.extend(r)
        elif k == "cmd":
            lit = cmdsub_literal(ctx, env, p[2])
            if lit is not None:
                items.extend(text_items(ctx, env, lit, quoted, not split))
            else:
                new = render_inner(ctx, env, p[2])
                if new is not None and new != p[2]:
                    items.append(("x", _rewrap(p[1], new), p[1]))
                else:
                    items.append(("x", p[1], p[1]))
        elif k == "proc":
            new = render_inner(ctx, env, p[2])
            if new is not None and new != p[2]:
                items.append(("x", p[1][:2] + new + ")", p[1]))
            else:
                items.append(("x", p[1], p[1]))
        else:  # arith
            items.append(("x", p[1], p[1]))
    return items


def _all_safe(v):
    for ch in v:
        if ch not in SAFE:
            return False
    return True


def expand_word(ctx, env, raw, cmdword=False, split=True):
    ctx.scan(len(raw) + 1)
    raws = brace_words(ctx, raw) if (split and "{" in raw) else [raw]
    out = []
    for r in raws:
        if r and not r.translate(SAFE_DEL):
            parts = [("lit", r, r)]     # only plain characters: nothing to parse
        else:
            parts = parse_parts(ctx, r)
        tidy = cmdword or len(parts) > 1
        items = eval_parts(ctx, env, parts, tidy, split)
        out.extend(assemble(items))
    return out


def single_word(ctx, env, raw):
    """The one word a non-splitting context (redirect target, assignment value) gives, or None."""
    items = eval_parts(ctx, env, parse_parts(ctx, raw), False, False)
    w = assemble(items)
    if len(w) == 1:
        return w[0]
    if not w:
        return []
    return None


# ---------------------------------------------------------------- command substitution
def _decodes(text):
    """True when the first line of a $( ) body echoes, prints or decodes (a here-document's body after it is
    only data for cat and is never a reason to give up)."""
    head = text.split("\n", 1)[0]
    return any([w in head for w in ("echo", "printf", "base64", "xxd", "gunzip", "zcat", "rev", "tr ", "openssl")])


def cmdsub_literal(ctx, env, text):
    """The literal output of $(text) as str when it is only echo/printf and decoders, else None."""
    if ctx.nest > MAX_NEST:
        ctx.gave_up = True
        return None
    if len(text) > MAX_DECODED:
        # long literal data (a heredoc message) is only read; a long line that echoes, prints or decodes is
        # work that a command word, eval or shell might be fed with
        if _decodes(text):
            ctx.gave_up = True
        return None
    if "echo" not in text and "printf" not in text and "cat" not in text:
        return None
    try:
        ctx.nest += 1
        p = Parser(ctx, text)
        lst = p.parse_all()
    except ParseFail:
        return None
    finally:
        ctx.nest -= 1
    if len(lst) != 1 or lst[0][1] == "&":
        return None
    ao = lst[0][0]
    if len(ao.rest) or ao.first.neg or ao.first.timed or any(c.kind != "simple" for c in ao.first.cmds):
        return None
    ctx.big_stream = False
    data = stream_of(ctx, dict(env), ao.first.cmds)
    if data is None:
        if ctx.big_stream and _decodes(text):
            ctx.gave_up = True      # the output is too big to decode and could be a command word or eval text
        return None
    t = to_text(data)
    return t.rstrip("\n")


def stream_of(ctx, env, cmds, tilde=False):
    """Literal stdout (bytes) of a pipeline of simple commands that only produce and decode text.
    A word starting with an unexpanded ~ makes the answer unknown unless tilde is True (the caller keeps it bare)."""
    first = cmds[0]
    if first.assigns and not first.words:
        return None
    argv = []
    for idx, raw in enumerate(first.words):
        argv.extend(expand_word(ctx, env, raw, cmdword=(idx == 0)))
    if not argv or not all(known(w) for w in argv):
        return None
    if not tilde:
        for w in argv:
            for g in w:
                if g[0] == "r" and g[1][:1] == "~":
                    return None
    vals = [vtext(w) for w in argv]
    name = vals[0]
    if name == "echo":
        data = echo_run(vals[1:])      # redirections are ignored: this answers "what text would flow", for judging
    elif name == "printf":
        data = printf_run(ctx, vals[1:])
    elif name == "cat" and len(vals) == 1 and any(r.op in ("<<", "<<-", "<<<") for r in first.redirs):
        data = None
        for r in first.redirs:
            if r.op in ("<<", "<<-", "<<<"):
                data = redir_stdin(ctx, env, r)
        if data is not None:
            data = data.encode("utf-8", "surrogateescape")
    else:
        return None
    if data is not None and len(data) > MAX_DECODED:
        ctx.big_stream = True
    if data is None or len(data) > MAX_DECODED:
        return None
    for c in cmds[1:]:
        if c.redirs or c.assigns:
            return None
        av = []
        for idx, raw in enumerate(c.words):
            av.extend(expand_word(ctx, env, raw, cmdword=(idx == 0)))
        if not av or not all(known(w) for w in av):
            return None
        vs = [vtext(w) for w in av]
        data = decode_filter(ctx, vs[0], vs[1:], data)
        if data is None:
            return None
    return data


def render_inner(ctx, env, text):
    """Render the commands inside an unresolved $( ) / backticks / <( ); None when they do not parse."""
    if ctx.nest > MAX_NEST:
        ctx.gave_up = True
        return None
    ctx.nest += 1
    try:
        saved = ctx.pending
        ctx.pending = []
        try:
            p = Parser(ctx, text)
            lst = p.parse_all()
            out = r_list(ctx, dict(env), lst)
        finally:
            ctx.pending = saved
        return out
    except ParseFail:
        return None
    finally:
        ctx.nest -= 1


# ---------------------------------------------------------------- lexer and parser
class Tok(object):
    __slots__ = ("kind", "text", "start", "end", "heredoc")

    def __init__(self, kind, text, start, end):
        self.kind = kind
        self.text = text
        self.start = start
        self.end = end
        self.heredoc = None


class Heredoc(object):
    def __init__(self, raw, strip):
        self.raw = raw
        self.strip = strip
        d = raw
        self.quoted = any(ch in d for ch in "'\"\\")
        self.delim = d.replace("'", "").replace('"', "").replace("\\", "")
        self.lines = []     # body lines as written
        self.closing = ""   # the closing delimiter line as written
        self.closed = False

    def body(self):
        ls = self.lines
        if self.strip:
            ls = [x.lstrip("\t") for x in ls]
        return "".join([x + "\n" for x in ls])

    def written(self):
        return "".join([x + "\n" for x in self.lines]) + ((self.closing + "\n") if self.closed else "")


class Lexer(object):
    def __init__(self, ctx, s):
        self.ctx = ctx
        self.s = s
        self.i = 0
        self.buf = []
        self.pending = []
        self.want = None   # heredoc strip flag while waiting for its delimiter word

    def peek(self, k=0):
        buf = self.buf
        while len(buf) <= k:
            buf.append(self._lex())
        return buf[k]

    def next(self):
        t = self.peek()
        self.buf.pop(0)
        return t

    def _read_bodies(self):
        s = self.s
        n = len(s)
        for h in self.pending:
            while self.i < n:
                j = s.find("\n", self.i)
                if j < 0:
                    j = n
                line = s[self.i:j]
                self.i = j + 1
                self.ctx.scan(len(line) + 1)
                cmp = line.lstrip("\t") if h.strip else line
                if cmp == h.delim:
                    h.closing = line
                    h.closed = True
                    break
                h.lines.append(line)
        self.pending = []

    def _lex(self):
        s = self.s
        n = len(s)
        ctx = self.ctx
        ctx.tick(1)
        while self.i < n and s[self.i] in " \t":
            self.i += 1
        i = self.i
        if i >= n:
            return Tok("EOF", "", n, n)
        c = s[i]
        if c == "#":
            j = s.find("\n", i)
            self.i = n if j < 0 else j
            return self._lex()
        if c == "\n":
            self.i = i + 1
            if self.pending:
                self._read_bodies()
            return Tok("NL", "\n", i, i + 1)
        if c in ";&|()":
            for op in (";;&", "&>>", "||", "&&", ";;", ";&", "|&", "&>"):
                if s.startswith(op, i):
                    break
            else:
                op = c
            self.i = i + len(op)
            if op in ("&>>", "&>"):
                return Tok("R", op, i, self.i)
            return Tok("OP", op, i, self.i)
        # redirections (with an optional fd number in front)
        j = i
        while j < n and s[j] in DIGITS:
            j += 1
        if j < n and s[j] in "<>" and s[j + 1:j + 2] != "(" or (j == i and c in "<>" and s[i + 1:i + 2] != "("):
            if j < n and s[j] in "<>" and s[j + 1:j + 2] == "(" and j > i:
                pass
            else:
                for op in ("<<<", "<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">"):
                    if s.startswith(op, j):
                        break
                self.i = j + len(op)
                if op in ("<<", "<<-"):
                    self.want = op == "<<-"
                return Tok("R", s[i:self.i], i, self.i)
        e = scan_word_end(ctx, s, i)
        if e == i:
            raise ParseFail("stuck")
        self.i = e
        t = Tok("W", s[i:e], i, e)
        if self.want is not None:
            h = Heredoc(t.text, self.want)
            self.want = None
            t.heredoc = h
            self.pending.append(h)
        return t


RESERVED_START = frozenset(["if", "for", "select", "while", "until", "case", "{", "function", "coproc", "[[", "time", "!"])


class Redir(object):
    __slots__ = ("op", "gap", "target", "heredoc", "lead")

    def __init__(self, op, gap, target, heredoc):
        self.op = op
        self.gap = gap
        self.target = target
        self.heredoc = heredoc
        self.lead = False


class Node(object):
    def __init__(self, kind, **kw):
        self.kind = kind
        self.__dict__.update(kw)


class Pipeline(object):
    def __init__(self, cmds, ops, neg, timed):
        self.cmds = cmds
        self.ops = ops
        self.neg = neg
        self.timed = timed


class AndOr(object):
    def __init__(self, first, rest):
        self.first = first
        self.rest = rest   # [(op, Pipeline)]


class Parser(object):
    def __init__(self, ctx, text):
        self.ctx = ctx
        text = strip_continuations(ctx, drop_trailing_backslash(text))
        self.s = text
        self.lex = Lexer(ctx, text)
        self.lvl = 0

    def parse_all(self):
        lst = self.parse_list(frozenset())
        t = self.lex.peek()
        if t.kind != "EOF":
            raise ParseFail("unexpected " + t.text)
        return lst

    def _is_stop(self, t, stops):
        if t.kind == "OP" and t.text in stops:
            return True
        if t.kind == "W" and t.text in stops:
            return True
        return False

    def parse_list(self, stops):
        self.ctx.nest += 1
        if self.ctx.nest > MAX_NEST + 8:
            raise Bail()
        out = []
        lx = self.lex
        top = (not stops) and self.lvl == 0     # the outermost list; every other body is "bounded" by its closer
        starts = []
        self.lvl += 1
        try:
            while True:
                start = lx.buf[0].start if lx.buf else lx.i
                try:
                    t = lx.peek()
                    while t.kind == "NL":
                        lx.next()
                        t = lx.peek()
                    if t.kind == "EOF" or self._is_stop(t, stops):
                        break
                    start = t.start
                    if t.kind == "OP" and t.text in (")", ";;", ";&", ";;&", ";", "&", "|", "&&", "||", "|&"):
                        raise ParseFail("unexpected " + t.text)
                    ao = self.parse_andor(stops)
                    t = lx.peek()
                    sep = ""
                    if t.kind == "OP" and t.text in (";", "&"):
                        sep = t.text
                        lx.next()
                    elif t.kind == "NL":
                        sep = "\n"
                        lx.next()
                    elif not (t.kind == "EOF" or self._is_stop(t, stops)):
                        raise ParseFail("unexpected " + t.text)
                except ParseFail:
                    # a statement this parser cannot read is kept as written; reading goes on after it, in
                    # every body (subshell, group, case arm, if, loop, function) at any depth
                    try:
                        text, sep = self._skip_statement(start, not top)
                    except ParseFail:
                        if not top:
                            raise       # an unclosed quote or $( : the enclosing statement cannot be split
                        # an unclosed quote or $( : bash (eval, -c) runs the lines before the one holding it
                        # and refuses that line and the rest; zsh refuses everything. Keep the earlier lines
                        # read, the rest as written.
                        ls = self.s.rfind("\n", 0, start) + 1
                        while out and starts[-1] >= ls:
                            out.pop()
                            starts.pop()
                        lx.buf = []
                        lx.pending = []
                        lx.want = None
                        lx.i = len(self.s)
                        self.ctx.unread = True
                        ao = AndOr(Pipeline([Node("raw", text=self.s[ls:].strip(), redirs=[])], [], False, False), [])
                        out.append((ao, ""))
                        break
                    if text == "" or (not top and not text.strip(";& \t\n")):
                        continue        # nothing but separators: no command in it
                    node = Node("raw", text=text, redirs=[])
                    ao = AndOr(Pipeline([node], [], False, False), [])
                    self.ctx.unread = True
                out.append((ao, sep))
                starts.append(start)
        finally:
            self.ctx.nest -= 1
            self.lvl -= 1
        return out

    def _skip_statement(self, start, bounded=False):
        """Text of the statement that begins at `start`, up to the next ; & or newline outside quotes and
        parentheses, and that separator. Moves the lexer to just after it. Raises ParseFail on an unclosed quote."""
        s = self.s
        ctx = self.ctx
        n = len(s)
        lx = self.lex
        lx.buf = []
        lx.pending = []
        lx.want = None
        i = start
        depth = 0
        end = None
        sep = ""
        keep = False
        while i < n:
            ctx.tick(1)
            c = s[i]
            if c == "\\":
                i += 2
            elif c == "'":
                i = skip_squote(ctx, s, i + 1)
            elif c == '"':
                i = skip_dq(ctx, s, i + 1)
            elif c == "`":
                i = skip_backtick(ctx, s, i + 1)
            elif c == "$" and s[i + 1:i + 2] == "(":
                if s.startswith("$((", i):
                    i = find_arith_end(ctx, s, i + 3) + 1
                else:
                    i = find_close_paren(ctx, s, i + 2) + 1
            elif c == "$" and s[i + 1:i + 2] == "{":
                i = find_close_brace(ctx, s, i + 2) + 1
            elif c == "#" and (i == start or s[i - 1] in " \t\n;&|()"):
                j = s.find("\n", i)
                i = n if j < 0 else j
            elif c == "(":
                depth += 1
                i += 1
            elif c == ")":
                if bounded and depth == 0:
                    end, sep, keep = i, "", True      # the closer of the enclosing ( ): left for its parser
                    break
                depth = max(0, depth - 1)
                i += 1
            elif depth == 0 and c == ";" and bounded and s[i + 1:i + 2] in (";", "&"):
                end, sep, keep = i, "", True          # ;; or ;& ends a case arm: left for the case parser
                break
            elif depth == 0 and c in ";\n":
                end, sep = i, (";" if c == ";" else "\n")
                break
            elif depth == 0 and c == "&" and s[i + 1:i + 2] != "&" and s[i - 1:i] not in ("&", ">", "<") \
                    and s[i + 1:i + 2] != ">":
                end, sep = i, "&"
                break
            else:
                i += 1
        if end is None:
            end = min(i, n)
            lx.i = n
            return s[start:end].strip(), ""
        if end == start:
            # a separator where a statement should begin (;; or a stray ; or ) ): keep the run as written
            j = end
            while j < n and s[j] in ";&)\n":
                j += 1
            lx.i = max(j, end + 1)
            return s[start:lx.i].strip(), ""
        lx.i = end if keep else end + 1
        return s[start:end].strip(), sep

    def skip_nl(self):
        while self.lex.peek().kind == "NL":
            self.lex.next()

    def parse_andor(self, stops):
        first = self.parse_pipeline(stops)
        rest = []
        while True:
            t = self.lex.peek()
            if t.kind == "OP" and t.text in ("&&", "||"):
                self.lex.next()
                self.skip_nl()
                if self.lex.peek().kind == "EOF":
                    break       # a trailing && or ||: zsh runs what came before it
                rest.append((t.text, self.parse_pipeline(stops)))
            else:
                break
        return AndOr(first, rest)

    def parse_pipeline(self, stops):
        neg = False
        timed = False
        t = self.lex.peek()
        while t.kind == "W" and t.text in ("time", "!"):
            self.lex.next()
            if t.text == "!":
                neg = True
            else:
                timed = True
                while self.lex.peek().kind == "W" and self.lex.peek().text in ("-p", "--"):
                    self.lex.next()
            t = self.lex.peek()
        cmds = [self.parse_command(stops)]
        ops = []
        while True:
            t = self.lex.peek()
            if t.kind == "OP" and t.text in ("|", "|&"):
                self.lex.next()
                self.skip_nl()
                if self.lex.peek().kind == "EOF":
                    break       # a trailing |
                ops.append(t.text)
                cmds.append(self.parse_command(stops))
            else:
                break
        return Pipeline(cmds, ops, neg, timed)

    def redirs_after(self, node):
        """Collect trailing redirections of a compound command."""
        rs = []
        while self.lex.peek().kind == "R":
            rs.append(self.parse_redir())
        node.redirs = rs
        return node

    def parse_redir(self):
        t = self.lex.next()
        gap_t = self.lex.peek()
        if gap_t.kind != "W":
            raise ParseFail("redirect without target")
        self.lex.next()
        gap = self.s[t.end:gap_t.start]
        return Redir(t.text, gap, gap_t.text, gap_t.heredoc)

    def parse_command(self, stops):
        lx = self.lex
        t = lx.peek()
        if t.kind == "OP" and t.text == "(":
            return self.parse_paren()
        if t.kind == "W":
            w = t.text
            if w == "{":
                lx.next()
                body = self.parse_list(frozenset(["}"]))
                self.expect_word("}")
                return self.redirs_after(Node("group", body=body))
            if w == "if":
                return self.parse_if()
            if w in ("for", "select"):
                return self.parse_for()
            if w in ("while", "until"):
                lx.next()
                cond = self.parse_list(frozenset(["do"]))
                self.expect_word("do")
                body = self.parse_list(frozenset(["done"]))
                self.expect_word("done")
                return self.redirs_after(Node("loop", cond=cond, body=body))
            if w == "case":
                return self.parse_case()
            if w == "function":
                return self.parse_function()
            if w == "coproc":
                lx.next()
                t2 = lx.peek()
                if t2.kind == "W" and t2.text not in RESERVED_START and lx.peek(1).kind in ("W", "OP") and \
                        (lx.peek(1).text in ("{", "(")):
                    lx.next()
                inner = self.parse_command(stops)
                return Node("coproc", inner=inner, redirs=[])
            if w == "[[":
                return self.parse_dbracket()
            nx = lx.peek(1)
            if (nx.kind == "OP" and nx.text == "(" and nx.start == t.end and is_funcname(w)
                    and lx.peek(2).kind == "OP" and lx.peek(2).text == ")"):
                lx.next()
                lx.next()
                lx.next()
                self.skip_nl()
                body = self.parse_command(stops)
                return Node("funcdef", name=w, body=body, redirs=[], start=t.start, end=lx.peek().start, src=self.s)
        return self.parse_simple()

    def expect_word(self, w):
        t = self.lex.next()
        if t.kind != "W" or t.text != w:
            raise ParseFail("expected " + w)

    def parse_paren(self):
        lx = self.lex
        t = lx.next()
        nx = lx.peek()
        if nx.kind == "OP" and nx.text == "(" and nx.start == t.end:
            # (( arithmetic )): take the raw text up to the matching '))'
            start = t.start
            j = find_close_paren(self.ctx, self.s, t.end + 1)
            if self.s[j + 1:j + 2] != ")":
                raise ParseFail("bad ((")
            lx.buf = []
            lx.i = j + 2
            return Node("raw", text=self.s[start:j + 2], redirs=[])
        body = self.parse_list(frozenset([")"]))
        t2 = lx.next()
        if t2.kind != "OP" or t2.text != ")":
            raise ParseFail("expected )")
        return self.redirs_after(Node("subshell", body=body))

    def parse_dbracket(self):
        lx = self.lex
        first = lx.next()
        last = first
        while True:
            t = lx.next()
            if t.kind in ("EOF", "NL"):
                raise ParseFail("unterminated [[")
            last = t
            if t.kind == "W" and t.text == "]]":
                break
        return Node("raw", text=self.s[first.start:last.end], redirs=[])

    def parse_if(self):
        lx = self.lex
        lx.next()
        arms = []
        cond = self.parse_list(frozenset(["then"]))
        self.expect_word("then")
        body = self.parse_list(frozenset(["elif", "else", "fi"]))
        arms.append((cond, body))
        els = []
        while True:
            t = lx.next()
            if t.kind == "W" and t.text == "elif":
                cond = self.parse_list(frozenset(["then"]))
                self.expect_word("then")
                body = self.parse_list(frozenset(["elif", "else", "fi"]))
                arms.append((cond, body))
            elif t.kind == "W" and t.text == "else":
                els = self.parse_list(frozenset(["fi"]))
                self.expect_word("fi")
                break
            elif t.kind == "W" and t.text == "fi":
                break
            else:
                raise ParseFail("bad if")
        return self.redirs_after(Node("if", arms=arms, els=els))

    def parse_for(self):
        lx = self.lex
        kw = lx.next()
        t = lx.peek()
        if t.kind == "OP" and t.text == "(":
            # for (( ... )); do
            lx.next()
            j = find_close_paren(self.ctx, self.s, t.end + 1)
            lx.buf = []
            lx.i = j + 2
            self.skip_seps()
            self.expect_word("do")
            body = self.parse_list(frozenset(["done"]))
            self.expect_word("done")
            return self.redirs_after(Node("for", var=None, items=None, body=body))
        if t.kind != "W":
            raise ParseFail("bad for")
        lx.next()
        var = t.text
        items = None
        t = lx.peek()
        self.skip_nl()
        t = lx.peek()
        if t.kind == "W" and t.text == "in":
            lx.next()
            items = []
            while True:
                t = lx.peek()
                if t.kind == "W":
                    items.append(t.text)
                    lx.next()
                else:
                    break
        self.skip_seps()
        self.expect_word("do")
        body = self.parse_list(frozenset(["done"]))
        self.expect_word("done")
        return self.redirs_after(Node("for", var=var, items=items, body=body))

    def skip_seps(self):
        while True:
            t = self.lex.peek()
            if t.kind == "NL" or (t.kind == "OP" and t.text == ";"):
                self.lex.next()
            else:
                break

    def parse_case(self):
        lx = self.lex
        lx.next()
        w = lx.next()
        if w.kind != "W":
            raise ParseFail("bad case")
        self.skip_nl()
        self.expect_word("in")
        arms = []
        while True:
            self.skip_seps()
            t = lx.peek()
            if t.kind == "W" and t.text == "esac":
                lx.next()
                break
            if t.kind == "OP" and t.text == "(":
                lx.next()
            pats = []
            while True:
                t = lx.next()
                if t.kind != "W":
                    raise ParseFail("bad case pattern")
                pats.append(t.text)
                t = lx.next()
                if t.kind == "OP" and t.text == "|":
                    continue
                if t.kind == "OP" and t.text == ")":
                    break
                raise ParseFail("bad case pattern")
            body = self.parse_list(frozenset([";;", ";&", ";;&", "esac"]))
            arms.append((pats, body))
            t = lx.peek()
            if t.kind == "OP" and t.text in (";;", ";&", ";;&"):
                lx.next()
            elif t.kind == "W" and t.text == "esac":
                continue
            else:
                raise ParseFail("bad case arm")
        return self.redirs_after(Node("case", word=w.text, arms=arms))

    def parse_function(self):
        lx = self.lex
        kw = lx.next()
        t = lx.next()
        if t.kind != "W":
            raise ParseFail("bad function")
        name = t.text
        if lx.peek().kind == "OP" and lx.peek().text == "(":
            lx.next()
            c = lx.next()
            if c.kind != "OP" or c.text != ")":
                raise ParseFail("bad function")
        self.skip_nl()
        body = self.parse_command(frozenset())
        return Node("funcdef", name=name, body=body, redirs=[], start=kw.start, end=lx.peek().start, src=self.s)

    def parse_simple(self):
        lx = self.lex
        assigns = []
        words = []
        redirs = []
        while True:
            t = lx.peek()
            if t.kind == "W":
                lx.next()
                if not words and split_assign(t.text) is not None and t.text[0] in NAME_START:
                    assigns.append(t.text)
                else:
                    words.append(t.text)
            elif t.kind == "R":
                r = self.parse_redir()
                r.lead = not words
                redirs.append(r)
            else:
                break
        if not assigns and not words and not redirs:
            raise ParseFail("empty command")
        return Node("simple", assigns=assigns, words=words, redirs=redirs)


def is_funcname(w):
    if not w or w[0] in DIGITS:
        return False
    for ch in w:
        if ch in "'\"$`\\{}<>|&;()= \t":
            return False
    return True


# ---------------------------------------------------------------- rendering
def r_list(ctx, env, lst):
    """Render a parsed list: simple commands in order, compounds opened, separators kept."""
    out = []
    n = len(lst)
    for idx, (ao, sep) in enumerate(lst):
        ctx.tick(2)
        text = r_andor(ctx, env, ao)
        if text == "":
            continue
        if sep == "&":
            text = iso(text)        # a background command runs in a child: its cd goes nowhere
        out.append(text)
        if ctx.pending:
            out.append("\n" + "".join(ctx.pending))
            ctx.pending = []
        elif idx < n - 1:
            if sep == "\n":
                out.append("\n")
            elif sep == "&":
                out.append(" & ")
            else:
                out.append(sep_after(text))
        elif sep == "&":
            out.append(" &")
    text = "".join(out)
    return rstrip_sep(text) if not text.endswith("\n") else text


def r_scope(ctx, env, lst):
    """r_list for one shell (the top of the command, a subshell, the text of sh -c): the body of an EXIT trap set
    in it runs when that shell ends, so it is rendered after the shell's last statement."""
    ctx.exit_traps.append([])
    try:
        out = r_list(ctx, env, lst)
        traps = ctx.exit_traps[-1]
    finally:
        ctx.exit_traps.pop()
    if traps:
        out = _join([out] + traps)
    return out


def r_andor(ctx, env, ao):
    first = r_pipeline(ctx, env, ao.first)
    if not ao.rest:
        return first
    parts = [first]
    for op, p in ao.rest:
        e2 = dict(env)
        t = r_pipeline(ctx, e2, p)
        invalidate(env, e2)
        if t:
            parts.append(op)
            parts.append(t)
    return " ".join([x for x in parts if x != ""])


def invalidate(env, e2):
    for k, v in e2.items():
        if k not in env or env[k] is not v:
            env[k] = None


def r_pipeline(ctx, env, pl):
    cmds = pl.cmds
    if len(cmds) == 1:
        return r_command(ctx, env, cmds[0], None)
    texts = []
    npend = len(ctx.pending)
    for i, c in enumerate(cmds):
        e2 = dict(env)
        stdin = None
        if i > 0 and c.kind == "simple":
            stdin = _lazy_stdin(ctx, env, cmds, i)
        ctx.consumed = False
        t = r_command(ctx, e2, c, stdin)
        if i == len(cmds) - 1 and ctx.consumed:
            ctx.consumed = False
            del ctx.pending[npend:]
            return t
        ctx.consumed = False
        if t and scan_cmd(t)[0] == "multi":
            t = paren(t)            # each side of a pipeline is a child of its own
        texts.append(t)
    out = texts[0]
    for i in range(1, len(texts)):
        if texts[i] == "":
            continue
        out = out + " " + pl.ops[i - 1] + " " + texts[i]
    return out


def _lazy_stdin(ctx, env, cmds, i):
    cache = []

    def get():
        if not cache:
            prev = cmds[:i]
            if any(c.kind != "simple" for c in prev):
                cache.append(None)
            else:
                ctx.big_stream = False
                cache.append(stream_of(ctx, dict(env), prev, tilde=True))
                get.big = cache[0] is None and ctx.big_stream
        return cache[0]
    get.big = False
    return get


def r_command(ctx, env, c, stdin):
    k = c.kind
    if k == "simple":
        return r_simple(ctx, env, c, stdin)
    if k == "raw":
        return c.text + _redir_plain(ctx, env, c.redirs)
    if k == "group":
        inner = r_list(ctx, env, c.body)
        return _wrap(ctx, env, "{ ", inner, "}", c.redirs)
    if k == "subshell":
        inner = r_scope(ctx, dict(env), c.body)
        if inner == "":
            return ""
        return paren(rstrip_sep(inner) if not inner.endswith("\n") else inner) + _redir_plain(ctx, env, c.redirs)
    if k == "if":
        parts = []
        for cond, body in c.arms:
            parts.append(r_list(ctx, env, cond))
            e2 = dict(env)
            parts.append(r_list(ctx, e2, body))
            invalidate(env, e2)
        if c.els:
            e2 = dict(env)
            parts.append(r_list(ctx, e2, c.els))
            invalidate(env, e2)
        return _wrap(ctx, env, "", _join(parts), "", c.redirs)
    if k == "loop":
        e2 = dict(env)
        t = _join([r_list(ctx, e2, c.cond), r_list(ctx, e2, c.body)])
        invalidate(env, e2)
        return _wrap(ctx, env, "", t, "", c.redirs)
    if k == "case":
        parts = []
        for pats, body in c.arms:
            e2 = dict(env)
            parts.append(r_list(ctx, e2, body))
            invalidate(env, e2)
        return _wrap(ctx, env, "", _join(parts), "", c.redirs)
    if k == "for":
        return _wrap(ctx, env, "", r_for(ctx, env, c), "", c.redirs)
    if k == "coproc":
        return r_command(ctx, env, c.inner, None)
    if k == "funcdef":
        return r_funcdef(ctx, env, c)
    raise ParseFail("unknown node")


def rstrip_sep(t):
    """Drop trailing blanks and separators, but keep an escaped \\; (as in find -exec ... \\;)."""
    while t:
        if t[-1] == " ":
            t = t[:-1]
        elif t[-1] == ";" and not t.endswith("\\;"):
            t = t[:-1]
        else:
            break
    return t


def has_comment(line):
    """True when the text has a # that starts a comment (outside quotes, at a word start)."""
    if "#" not in line:
        return False
    q = ""
    prev = " "
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if q == "'":
            if ch == "'":
                q = ""
        elif q == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                q = ""
        elif ch == "\\":
            i += 1
        elif ch == "'" or ch == '"':
            q = ch
        elif ch == "#" and prev in " \t;&|()":
            return True
        prev = line[i] if i < n else " "
        i += 1
    return False


def sep_after(text):
    """What must follow `text` so that the next command is a statement of its own."""
    if text == "" or text.endswith("\n"):
        return ""
    if has_comment(text.rsplit("\n", 1)[-1]):
        return "\n"
    if text.endswith("\\;"):
        return " ; "
    if text.endswith("&") and not text.endswith("&&"):
        return " "
    return "; "


STATE_WORDS = frozenset([
    "cd", "pushd", "popd", "export", "set", "shopt", "unset", "declare", "typeset", "local", "readonly", "alias",
    "unalias", "umask", "ulimit", "trap", "source", ".", "eval", "exec", "read", "wait", "builtin", "command",
    "shift", "hash", "enable", "return", "exit", "break", "continue", ":", "let", "mapfile", "readarray",
    "getopts", "dirs", "fg", "bg", "disown", "enable", "history", "fc", "bind", "complete", "compgen", "coproc",
    "{", "}", "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "select",
    "function", "!", "time", "[[", "(("])


def _skip_balanced(text, i):
    """text[i] is the ( after $ < or >; the index after the matching ), quote-aware (or len(text))."""
    n = len(text)
    depth = 0
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def scan_cmd(text):
    """What one piece of plain-form text is: ('simple', words), ('group', []) for one ( ... ) with at most
    redirections after it, or ('multi', []) for anything holding a separator, a comment or several commands."""
    n = len(text)
    i = 0
    words = []
    cur = []
    grouped = False
    while i < n:
        c = text[i]
        if c in " \t":
            if cur:
                words.append("".join(cur))
                cur = []
            i += 1
        elif c == "\\":
            cur.append(text[i:i + 2])
            i += 2
        elif c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j + 1
            cur.append(text[i:j])
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                elif text[j] == "$" and text[j + 1:j + 2] == "(":
                    j = _skip_balanced(text, j + 1) - 1
                j += 1
            cur.append(text[i:j + 1])
            i = j + 1
        elif c == "`":
            j = text.find("`", i + 1)
            j = n if j < 0 else j + 1
            cur.append(text[i:j])
            i = j
        elif c in "$<>" and text[i + 1:i + 2] == "(":
            j = _skip_balanced(text, i + 1)
            cur.append(text[i:j])
            i = j
        elif c == "&" and ((cur and cur[-1][-1:] in ("<", ">")) or text[i + 1:i + 2] == ">"):
            cur.append(c)
            i += 1
        elif c == "(" and not words and not cur and not grouped:
            i = _skip_balanced(text, i)
            grouped = True
        elif c in ";&|\n()" or (c == "#" and not cur):
            return ("multi", [])
        else:
            cur.append(c)
            i += 1
    if cur:
        words.append("".join(cur))
    if grouped:
        return ("group", [])
    return ("simple", words)


def needs_scope(text):
    """True when `text`, lifted out of a child process or subshell, must keep its own ( ) so that a cd,
    assignment or other change of state cannot carry on into the commands after it."""
    kind, words = scan_cmd(text)
    if kind == "group":
        return False
    if kind == "multi":
        return True
    for w in words:
        base = w.replace("\\", "").strip("'\"")
        if split_assign(w) is not None and not w.startswith(("'", '"', "-")):
            continue
        if base[:1] in "<>" or (base[:1].isdigit() and base.lstrip("0123456789")[:1] in "<>"):
            continue
        return base in STATE_WORDS
    return True


def iso(text):
    """Keep the scope of lifted commands: ( text ) unless it is one plain command that changes no state."""
    if text == "" or not needs_scope(text):
        return text
    return paren(text)


def paren(text):
    """( text ) with the closing parenthesis on the same line unless a comment forces a new one."""
    s = sep_after(text)
    if s in ("; ", " ; ", " "):
        s = " "
    return "( " + text + s + ")"


def close_with(inner, closer):
    """Close a { } or ( ) group so that the closer is not swallowed by a comment or \\;."""
    return inner + sep_after(inner) + closer


def _join(parts):
    out = ""
    for p in parts:
        if p == "":
            continue
        p = rstrip_sep(p) if not p.endswith("\n") else p
        out += sep_after(out)
        out += p
    return out


def _wrap(ctx, env, pre, inner, post, redirs):
    if not redirs:
        return inner
    rt = _redir_plain(ctx, env, redirs)
    if post:
        return pre + close_with(inner, post) + rt
    return pre + inner + rt


def _redir_plain(ctx, env, redirs):
    rt = build_redirs(ctx, env, redirs)
    return rt.emit(ctx, False)


def r_for(ctx, env, c):
    e2 = dict(env)
    texts = []
    var = c.var
    unroll = None
    if var is not None and c.items is not None and var and is_funcname(var):
        words = []
        for raw in c.items:
            words.extend(expand_word(ctx, env, raw))
        if len(words) <= MAX_UNROLL and all(known(w) for w in words):
            unroll = words
    if unroll is not None:
        for w in unroll:
            e2[var] = ("s", to_data(w))
            texts.append(r_list(ctx, e2, c.body))
    else:
        if var is not None and is_funcname(var):
            e2[var] = None
        texts.append(r_list(ctx, e2, c.body))
    invalidate(env, e2)
    if var is not None:
        env[var] = None
    return _join(texts)


def r_funcdef(ctx, env, c):
    name = c.name
    ctx.funcs[name] = c.body
    # a function that nothing later calls stays as written: the definition itself is the command
    if _word_in(c.src[c.end:], name):
        return ""
    return c.src[c.start:c.end].strip()


def _word_in(text, name):
    i = text.find(name)
    while i >= 0:
        before = text[i - 1:i] if i else ""
        after = text[i + len(name):i + len(name) + 1]
        if (not before or before not in NAME_CHARS) and (not after or after not in NAME_CHARS):
            return True
        i = text.find(name, i + 1)
    return False


class RT(object):
    """Redirections of one command, evaluated: spelled text and what feeds stdin."""

    def __init__(self):
        self.items = []     # [(spelled, heredoc or None, stdin text or None, is_stdin_literal)]
        self.stdin = None

    def emit(self, ctx, skip_stdin):
        out = []
        for spelled, h, stdin_text, is_lit in self.items:
            if skip_stdin and is_lit:
                continue
            out.append(spelled)
            if h is not None:
                ctx.pending.append(h.written())
        return (" " + " ".join(out)) if out else ""


def redir_stdin(ctx, env, r):
    """stdin text a heredoc / here-string redirect supplies, or None."""
    if r.op in ("<<", "<<-") and r.heredoc is not None:
        return r.heredoc.body()
    if r.op == "<<<":
        w = single_word(ctx, env, r.target)
        if w is not None and known(w):
            return vtext(w) + "\n"
        if w is not None:
            return vtext(w) + "\n"
    return None


def build_redirs(ctx, env, redirs):
    rt = RT()
    # a redirection written before the command moves after it: after the ones already written after it
    for r in [x for x in redirs if not x.lead] + [x for x in redirs if x.lead]:
        if r.op.endswith("<<") or r.op.endswith("<<-"):
            if r.heredoc is not None:
                rt.items.append((r.op + r.gap + r.target, r.heredoc, r.heredoc.body(), True))
                rt.stdin = r.heredoc.body()
                continue
        if r.op == "<<<":
            txt = redir_stdin(ctx, env, r)
            w = single_word(ctx, env, r.target)
            sp = spell(w) if (w is not None and w) else r.target
            rt.items.append((r.op + r.gap + sp, None, txt, True))
            if txt is not None:
                rt.stdin = txt
            continue
        w = single_word(ctx, env, r.target) if r.op not in ("<&", ">&") else None
        sp = spell(w) if (w is not None and w) else r.target
        rt.items.append((r.op + r.gap + sp, None, None, False))
    return rt


def attach(ctx, text, rt, skip_stdin):
    extra = rt.emit(ctx, skip_stdin)
    if not extra:
        return text
    if text.endswith("\n"):
        return text
    if scan_cmd(text)[0] == "group":
        return text + extra
    if any(ch in text for ch in ";&|\n"):
        return "{ " + close_with(text, "}") + extra
    return text + extra


# ---- simple commands
def do_assign(ctx, env, raw, persist):
    """Evaluate one NAME=value word. Returns (name, value or None, spelled)."""
    sa = split_assign(raw)
    if sa is None:
        return None, None, raw
    name, sub, plus, val = sa
    if sub is not None:
        if persist:
            env[name] = None
        return name, None, raw
    if val.startswith("(") and val.endswith(")"):
        elems = _array_words(ctx, env, val[1:-1])
        if elems is None:
            value = None
        elif plus and env.get(name) is not None and env[name][0] == "a":
            value = ("a", env[name][1] + elems)
        elif plus:
            value = None
        else:
            value = ("a", elems)
        if persist:
            env[name] = value
        return name, value, raw
    items = eval_parts(ctx, env, parse_parts(ctx, val), False, False)
    w = assemble(items)
    word = w[0] if w else []
    sp = raw   # a kept assignment statement stays as written; only later uses are resolved
    value = ("s", to_data(word))
    ctx.tick(len(word) + 1)
    if word_size(word) > MAX_VAR:
        value = None
    for g in word:
        if g[0] == "x" and not _simple_refs([g]):
            value = None
    if plus and value is not None:
        old = env.get(name)
        if old is not None and old[0] == "s" and word_size(old[1]) + word_size(value[1]) <= MAX_VAR:
            value = ("s", to_data(old[1] + value[1]))
        else:
            value = None
    if persist:
        env[name] = value
    return name, value, sp


def _array_words(ctx, env, inner):
    try:
        lx = Lexer(ctx, inner)
        elems = []
        while True:
            t = lx.next()
            if t.kind == "EOF":
                break
            if t.kind == "NL":
                continue
            if t.kind != "W":
                return None
            for w in expand_word(ctx, env, t.text):
                elems.append(to_data(w))
        return elems
    except ParseFail:
        return None


def r_simple(ctx, env, node, stdin):
    ctx.tick(3)
    if not node.words:
        texts = []
        for a in node.assigns:
            texts.append(do_assign(ctx, env, a, True)[2])
        rt = build_redirs(ctx, env, node.redirs)
        txt = " ".join(texts)
        return (txt + rt.emit(ctx, False)).strip()
    argv = []
    for idx, raw in enumerate(node.words):
        argv.extend(expand_word(ctx, env, raw, cmdword=(idx == 0)))
    if argv:
        argv[0] = fix_cmd_word(argv[0])
    pre = {}
    kept = []
    for a in node.assigns:
        name, value, sp = do_assign(ctx, env, a, False)
        if name is None:
            continue
        pre[name] = value
        if name.startswith("CLAUDE_") or perl_env_named(name):
            kept.append(sp)     # a PERL* variable stays visible: the guards keep perl as written when one is named
    rt = build_redirs(ctx, env, node.redirs)
    if not argv:
        txt = " ".join(kept)
        return (txt + rt.emit(ctx, False)).strip()
    info = Run(rt, kept, pre, stdin)
    text = run_argv(ctx, env, argv, info)
    return text


def fix_cmd_word(word):
    """/[u]sr/[b]in/rm -> rm: one-character bracket globs are plain characters, and a system bin directory
    that only the disguise revealed is dropped."""
    if not known(word):
        return word
    t = vtext(word)
    if "[" not in t or "]" not in t:
        return word
    out = []
    i = 0
    n = len(t)
    changed = False
    while i < n:
        if t[i] == "[" and i + 2 < n and t[i + 2] == "]" and t[i + 1] not in "!^]-[\\":
            out.append(t[i + 1])
            i += 3
            changed = True
        else:
            out.append(t[i])
            i += 1
    if not changed:
        return word
    t2 = "".join(out)
    for d in SYS_BIN:
        if t2.startswith(d) and "/" not in t2[len(d):]:
            t2 = t2[len(d):]
            break
    return [("r", t2, t2)]


class Run(object):
    def __init__(self, rt, kept, pre, stdin):
        self.rt = rt
        self.kept = kept
        self.pre = pre
        self.stdin = stdin      # callable giving literal piped stdin bytes, or None
        self.used_stdin = False

    def stdin_text(self, ctx):
        """Literal text a shell would read: a heredoc / here-string redirect, or the piped literal."""
        if self.rt is not None and self.rt.stdin is not None:
            self.used_stdin = "redir"
            return self.rt.stdin
        if self.stdin is not None:
            b = self.stdin()
            if b is not None:
                self.used_stdin = "pipe"
                return to_text(b)
            if getattr(self.stdin, "big", False):
                ctx.gave_up = True      # a shell reads a stream too big to decode
        return None


def basename(v):
    if "/" in v:
        return v.rsplit("/", 1)[1]
    return v


def run_argv(ctx, env, argv, info):
    ctx.tick(2)
    kept = list(info.kept)
    pre = dict(info.pre)
    steps = 0
    spawned = False
    while argv and known(argv[0]) and steps < 12:
        steps += 1
        vals = [vtext(w) for w in argv]
        name = basename(vals[0])
        fn = WRAPPERS.get(name)
        if fn is None and "perl" in name.lower() and not any(perl_env_named(k) for k in pre):
            fn = _w_perl        # perl -e 'alarm 30; exec @ARGV' CMD ARGS
        if fn is None:
            break
        r = fn(vals)
        if r is None:
            break
        if name in SPAWNERS or fn is _w_perl:
            spawned = True
        idx, aidx = r
        if idx >= len(argv):
            break
        for a in aidx:
            nm = vals[a].split("=", 1)[0]
            if nm.startswith("CLAUDE_") or perl_env_named(nm):
                kept.append(spell(argv[a]))
            sa = split_assign(vals[a])
            if sa is not None and sa[0] not in pre:
                pre[sa[0]] = ("s", to_data(argv[a][0:0] or [("q", sa[3], sa[3])]))
        argv = argv[idx:]
        argv[0] = tidy_cmdword(argv[0])     # the word a wrapper ran is the command word now
    info2 = Run(info.rt, kept, pre, info.stdin)
    res = None
    if argv and known(argv[0]):
        vals = [vtext(w) for w in argv]
        name = basename(vals[0])
        res = dispatch(ctx, env, name, vals, argv, info2)
    if res is not None:
        if spawned:
            res = iso(res)
        return attach(ctx, res, info.rt, info2.used_stdin == "redir")
    words = " ".join([spell(w) for w in argv])
    if spawned and not kept:
        words = iso(words)      # env, sudo, nohup ... start a new process: its cd stays inside it
    text = " ".join(kept + [words])
    extra = run_code(ctx, name, argv, info2) if argv and known(argv[0]) and name.startswith(CODE_LANGS) else ""
    if not extra or ctx.pending:        # after a here-document whose body is still to come nothing can be put in: _plain() adds it
        return text + info.rt.emit(ctx, False)
    if ctx.show_code == "instead":
        program = "".join([p + "\n" for lang, p in ctx.programs])
        words = " ".join([spell(w) if len(vtext(w)) < 20 or vtext(w) not in program else "''" for w in argv])
        text = " ".join(kept + [iso(words) if spawned and not kept else words])
        return text + info.rt.emit(ctx, info2.used_stdin == "redir") + "\n" + extra
    text += info.rt.emit(ctx, False)
    if not all([h is None or h.closed for _, h, _, _ in info.rt.items]):
        return extra + "\n" + text     # a here-document with no end takes in all that follows it
    if ctx.pending:
        text += "\n" + "".join(ctx.pending)[:-1]
        ctx.pending = []
    return text + "\n" + extra


def dispatch(ctx, env, name, vals, argv, info):
    if name in SHELLS:
        return run_shell(ctx, env, vals, argv, info)
    if "perl" in name.lower():
        r = perl_timeout_skip(vals)
        if r is not None and r[1]:
            # perl's exec of one word with a shell character runs it as /bin/sh -c WORD (perl_timeout_skip)
            PERL_UNWRAPPED[0] = True
            fresh = {}
            for k, v in info.pre.items():
                if v is not None:
                    fresh[k] = v
            res = run_text(ctx, env, " ".join(vals[r[0]:]), fresh=fresh, arg0=[("q", "sh", "sh")],
                           argv=[argv[r[0]]])
            return iso(res) if res is not None else None
    if name == "eval":
        args = vals[1:]
        if args and args[0] == "--":
            args = args[1:]
        if not args:
            return None
        return run_text(ctx, env, " ".join(args), share=True, argv=argv[1:])
    if name == "trap":
        a = vals[1:]
        if a and a[0] == "--":
            a = a[1:]
        if len(a) >= 2 and a[0] not in ("", "-") and not a[0].startswith("-"):
            r = run_text(ctx, env, a[0], share=False, base_env=env, argv=argv[1:])
            if r is None:
                return None
            sigs = [x.upper()[3:] if x.upper().startswith("SIG") else x.upper() for x in a[1:]]
            if "EXIT" in sigs or "0" in sigs:
                ctx.exit_traps[-1] = [r]    # runs when this shell ends: after its last statement
                return ""
            return paren(r)                 # any other trap: where it is set, inside its own ( )
        return None
    if name in (".", "source"):
        if len(argv) >= 2 and argv[1][0][0] == "x" and vals[1].startswith("<("):
            lit = cmdsub_literal(ctx, env, "") if False else _procsub_text(ctx, env, vals[1])
            if lit is not None:
                return run_text(ctx, env, lit, share=True)
        return None
    if name in ("awk", "gawk", "mawk", "nawk"):
        return run_awk(ctx, env, vals)
    if name == "sed":
        return run_sed(ctx, env, vals)
    if name == "git":
        return run_git(ctx, env, vals, argv)
    if name == "find":
        return run_find(ctx, env, vals, argv, info)
    if name == "xargs":
        return run_xargs(ctx, env, vals, argv, info)
    if name in ctx.funcs and ctx.fdepth < 4:
        return run_function(ctx, env, name, argv)
    if name == "set" and len(vals) >= 2 and vals[1] == "--" and all([known(w) for w in argv[2:]]):
        ctx.pos = [to_data(w) for w in argv[2:]]    # set -- a b c: the positional parameters are now known
        return None
    if name in ("export", "local", "declare", "readonly", "typeset"):
        for idx in range(1, len(vals)):
            if split_assign(vals[idx]) is not None and not vals[idx].startswith("-"):
                do_assign(ctx, env, vals[idx], True)
        return None
    return None


def _procsub_text(ctx, env, v):
    if not (v.startswith("<(") and v.endswith(")")):
        return None
    inner = v[2:-1]
    return _literal_text_of(ctx, env, inner)


def _literal_text_of(ctx, env, text):
    """cmdsub_literal but without stripping the trailing newline (stream content)."""
    try:
        p = Parser(ctx, text)
        lst = p.parse_all()
    except ParseFail:
        return None
    if len(lst) != 1 or lst[0][1] == "&":
        return None
    ao = lst[0][0]
    if len(ao.rest) or ao.first.neg or ao.first.timed or any(c.kind != "simple" for c in ao.first.cmds):
        return None
    data = stream_of(ctx, dict(env), ao.first.cmds)
    return to_text(data) if data is not None else None


def run_text(ctx, env, text, share=False, base_env=None, pos=None, arg0=None, fresh=None, argv=None):
    """Render `text` as shell commands (one level deeper); None when it does not parse.
    When argv (the words that supplied the text) is given and some word is unresolved, a rendering that
    is just the text again teaches nothing and None is returned."""
    if not PERL_ENV[0] and perl_env_named(text):
        PERL_ENV[0] = True      # decoded or nested text names a PERL* variable: perl is kept as written from here on
    r = _run_text(ctx, env, text, share, base_env, pos, arg0, fresh)
    if r is not None and argv is not None and norm(r) == norm(text) and not all([known(w) for w in argv]):
        return None
    if r is not None and not share and base_env is None:
        r = iso(r)      # sh -c, a script on stdin, find -exec ..., awk system(), git alias: a child process
    return r


def _run_text(ctx, env, text, share, base_env, pos, arg0, fresh):
    if ctx.depth >= MAX_TEXT_DEPTH or len(text) > MAX_DECODED:
        ctx.gave_up = True
        return None
    ctx.depth += 1
    saved_pending = ctx.pending
    ctx.pending = []
    saved_pos = (ctx.pos, ctx.arg0)
    try:
        if share:
            e2 = env
        elif base_env is not None:
            e2 = dict(base_env)
        else:
            e2 = dict(fresh or {})
        if pos is not None:
            ctx.pos, ctx.arg0 = pos, arg0
        try:
            lst = Parser(ctx, text).parse_all()
        except ParseFail:
            return None
        out = r_list(ctx, e2, lst) if share else r_scope(ctx, e2, lst)
        out = brace_text(out)       # text lifted out of a string is re-spelled: $NAME before a quote becomes ${NAME}
        return out if out != "" else None
    finally:
        ctx.depth -= 1
        ctx.pending = saved_pending
        ctx.pos, ctx.arg0 = saved_pos


def run_shell(ctx, env, vals, argv, info):
    n = len(vals)
    i = 1
    cflag = False
    sflag = False
    while i < n:
        a = vals[i]
        if a == "--":
            i += 1
            break
        if len(a) > 1 and a[0] in "-+":
            if a.startswith("--"):
                i += 2 if a in ("--rcfile", "--init-file") else 1
                continue
            body = a[1:]
            if a[0] == "-" and "n" in body:
                return None     # syntax check only: nothing runs
            if a[0] == "-" and "c" in body:
                cflag = True
            if a[0] == "-" and "s" in body:
                sflag = True
            i += 1
            if a in ("-o", "+o", "-O", "+O"):
                i += 1
            continue
        break
    fresh = {}
    for k, v in info.pre.items():
        if v is not None:
            fresh[k] = v
    if cflag:
        if i >= n:
            return None
        rest = argv[i + 1:]
        arg0 = to_data(rest[0]) if rest else [("q", vals[0], vals[0])]
        pos = [to_data(w) for w in rest[1:]]
        return run_text(ctx, env, vals[i], fresh=fresh, pos=pos, arg0=arg0, argv=[argv[i]])
    if i < n and not sflag:
        if vals[i].startswith("<("):
            t = _procsub_text(ctx, env, vals[i])
            if t is not None:
                rest = argv[i + 1:]
                return run_text(ctx, env, t, fresh=fresh, pos=[to_data(w) for w in rest],
                                arg0=[("q", "sh", "sh")])
        return None
    t = info.stdin_text(ctx)
    if t is None:
        return None
    r = run_text(ctx, env, t, fresh=fresh, pos=[to_data(w) for w in argv[i:]] if sflag else None,
                 arg0=[("q", "sh", "sh")] if sflag else None)
    if r is None:
        info.used_stdin = False
        return None
    if info.used_stdin == "pipe":
        ctx.consumed = True
    return r


def run_function(ctx, env, name, argv):
    body = ctx.funcs[name]
    saved = (ctx.pos, ctx.arg0)
    ctx.pos = [to_data(w) for w in argv[1:]]
    ctx.arg0 = [("q", name, name)]
    ctx.fdepth += 1
    try:
        return r_command(ctx, env, body, None) or None
    finally:
        ctx.fdepth -= 1
        ctx.pos, ctx.arg0 = saved


def _awk_programs(ctx, prog):
    """Literal arguments of system("...") calls in an awk program."""
    out = []
    i = 0
    n = len(prog)
    while True:
        j = prog.find("system", i)
        if j < 0:
            break
        k = j + 6
        while k < n and prog[k] in " \t":
            k += 1
        if k < n and prog[k] == "(":
            k += 1
            while k < n and prog[k] in " \t":
                k += 1
            if k < n and prog[k] == '"':
                k += 1
                buf = []
                while k < n and prog[k] != '"':
                    if prog[k] == "\\" and k + 1 < n:
                        e = prog[k + 1]
                        buf.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/"}.get(e, "\\" + e))
                        k += 2
                    else:
                        buf.append(prog[k])
                        k += 1
                if k < n:
                    out.append("".join(buf))
        i = j + 6
        ctx.tick(1)
    return out


def run_awk(ctx, env, vals):
    i = 1
    n = len(vals)
    prog = None
    while i < n:
        a = vals[i]
        if a == "--":
            i += 1
            break
        if a in ("-F", "-v"):
            i += 2
        elif a == "-f":
            return None
        elif a.startswith("-") and len(a) > 1:
            i += 1
        else:
            break
    if i < n:
        prog = vals[i]
    if prog is None:
        return None
    cmds = _awk_programs(ctx, prog)
    if not cmds:
        return None
    outs = []
    for c in cmds:
        r = run_text(ctx, env, c, fresh={})
        if r is None:
            return None
        outs.append(r)
    return _join(outs)


def run_sed(ctx, env, vals):
    scripts = []
    i = 1
    n = len(vals)
    explicit = False
    while i < n:
        a = vals[i]
        if a == "--":
            i += 1
            break
        if a in ("-e", "--expression"):
            if i + 1 < n:
                scripts.append(vals[i + 1])
            explicit = True
            i += 2
        elif a.startswith("-e") and len(a) > 2:
            scripts.append(a[2:])
            explicit = True
            i += 1
        elif a == "-f" or a == "--file":
            return None
        elif a.startswith("-") and len(a) > 1:
            i += 1
        else:
            break
    if not explicit:
        if i < n:
            scripts.append(vals[i])
    cmds = []
    for sc in scripts:
        for line in sc.split("\n"):
            ctx.tick(len(line) // 8 + 1)
            t = line.lstrip(" \t;{")
            k = 0
            while k < len(t) and (t[k] in DIGITS or t[k] in "$,~+!"):
                k += 1
            t2 = t[k:].lstrip(" \t")
            if t2.startswith("e") and (len(t2) == 1 or t2[1] in " \t"):
                c = t2[1:].strip()
                if c:
                    cmds.append(c)
                continue
            if t2.startswith("s") and len(t2) > 3:
                d = t2[1]
                if d.isalnum() or d in " \t\\\n":
                    continue
                parts = []
                cur = []
                m = 2
                while m < len(t2) and len(parts) < 3:
                    ch = t2[m]
                    if ch == "\\" and m + 1 < len(t2):
                        cur.append(t2[m:m + 2])
                        m += 2
                        continue
                    if ch == d:
                        parts.append("".join(cur))
                        cur = []
                    else:
                        cur.append(ch)
                    m += 1
                if len(parts) >= 2:
                    flags = t2[m:].split(";")[0].split("}")[0].strip() if len(parts) == 2 else "".join(cur)
                    if len(parts) == 2:
                        flags = "".join(cur) + t2[m:]
                        flags = flags.split(";")[0].split("}")[0].strip()
                    rep = parts[1].replace("\\" + d, d)
                    if "e" in flags and rep and "\\" not in rep and "&" not in rep:
                        cmds.append(rep)
    if not cmds:
        return None
    outs = []
    for c in cmds:
        r = run_text(ctx, env, c, fresh={})
        if r is None:
            return None
        outs.append(r)
    return _join(outs)


def run_git(ctx, env, vals, argv):
    aliases = {}
    i = 1
    n = len(vals)
    while i < n:
        a = vals[i]
        if a == "-c" and i + 1 < n:
            kv = vals[i + 1]
            if kv.startswith("alias.") and "=" in kv:
                k, v = kv[6:].split("=", 1)
                aliases[k] = v
            i += 2
        elif a.startswith("-c") and len(a) > 2:
            kv = a[2:]
            if kv.startswith("alias.") and "=" in kv:
                k, v = kv[6:].split("=", 1)
                aliases[k] = v
            i += 1
        elif a in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            break
    if i >= n:
        return None
    sub = vals[i]
    cmd = aliases.get(sub)
    if cmd is None or not cmd.startswith("!"):
        return None
    r = run_text(ctx, env, cmd[1:], fresh={})
    if r is None:
        return None
    rest = [spell(w) for w in argv[i + 1:]]
    if rest:
        if any(ch in r for ch in ";&|\n"):
            return r
        return r + " " + " ".join(rest)
    return r


def _exec_clauses(vals):
    """[(start, end)] word ranges after -exec / -execdir / -ok / -okdir up to \\; or {} +."""
    out = []
    i = 0
    n = len(vals)
    while i < n:
        if vals[i] in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            while j < n and not (vals[j] == ";" or (vals[j] == "+" and j > i + 1 and vals[j - 1] == "{}")):
                j += 1
            if j < n:
                out.append((i + 1, j))
            i = j
        i += 1
    return out


def run_find(ctx, env, vals, argv, info):
    clauses = _exec_clauses(vals)
    if not clauses:
        return None
    inner = []
    for a, b in clauses:
        sub = argv[a:b]
        if not sub:
            continue
        r = run_argv(ctx, env, sub, Run(RT(), [], {}, None))
        inner.append(iso(r))
    text = " ".join(info.kept + [spell(w) for w in argv])
    return _join([text] + inner)


XARGS_ARG = frozenset(["-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-l", "-R", "-S"])


def run_xargs(ctx, env, vals, argv, info):
    i = 1
    n = len(vals)
    repl = None
    while i < n:
        a = vals[i]
        if a == "--":
            i += 1
            break
        if a == "-I" and i + 1 < n:
            repl = vals[i + 1]
            i += 2
        elif a.startswith("-I") and len(a) > 2:
            repl = a[2:]
            i += 1
        elif a == "-i":
            repl = "{}"
            i += 1
        elif a.startswith("-i") and len(a) > 2 and not a.startswith("--"):
            repl = a[2:]
            i += 1
        elif a in XARGS_ARG:
            i += 2
        elif a.startswith("-") and len(a) > 1:
            i += 1
        else:
            break
    if i >= n:
        return None
    sub = argv[i:]
    lines = None
    if info.stdin is not None:
        data = info.stdin()
        if data is None and getattr(info.stdin, "big", False):
            ctx.gave_up = True
        if data is not None:
            lines = to_text(data).split("\n")
            lines = [x for x in lines if x != ""]
    if lines is not None and len(lines) <= MAX_UNROLL:
        outs = []
        if repl:
            for line in lines:
                words = [spell(w).replace(repl, _bare(line)) for w in sub]
                r = run_text(ctx, env, " ".join(words), fresh={})
                if r is None:
                    return None
                outs.append(r)
        else:
            toks = []
            for line in lines:
                toks.extend(line.split())
            words = [spell(w) for w in sub] + [_bare(t) for t in toks]
            r = run_text(ctx, env, " ".join(words), fresh={})
            if r is None:
                return None
            outs.append(r)
        return _join(outs)
    r = run_argv(ctx, env, sub, Run(RT(), [], {}, None))
    if norm(r) == norm(" ".join([spell(w) for w in sub])):
        return None     # stdin unknown and the command is already plain: nothing to add
    return iso(r)


def _bare(t):
    if t.startswith("~"):
        return t
    return quote_min(t)


# ---------------------------------------------------------------- programs in other languages
# A program for python, perl, ruby, node or php (-c, -e, -r, or on standard input) can hand a command to a shell. That
# command is read here as the shell gets it, with its line breaks and escapes worked out, and is judged like the text of
# `bash -c`. The program is read, never run: only what it spells out is followed (string literals, joined, formatted or put
# in a variable). What it works out in another way stays unknown, written {_} or {name}, which means nothing to a shell.
CODE_LANGS = ("python", "perl", "ruby", "node", "php")
CODE_FLAGS = {"python": ("c", "mWX"), "perl": ("eE", "MmIiFxdD"), "ruby": ("e", "rIC"), "node": ("ep", "r"), "php": ("r", "dcfz")}
# The calls that start a command, by the module they belong to ("" is a call with no owner), and those whose name says enough.
CODE_CALLS = {
    "python": {"os": "system popen execl execle execlp execlpe execv execve execvp execvpe spawnl spawnle spawnlp spawnlpe spawnv "
                     "spawnve spawnvp spawnvpe posix_spawn posix_spawnp popen2 popen3 popen4",
               "subprocess": "run call Popen check_call check_output getoutput getstatusoutput", "commands": "getoutput getstatusoutput",
               "pty": "spawn", "asyncio": "create_subprocess_shell create_subprocess_exec",
               "*": "Popen check_call check_output getoutput getstatusoutput create_subprocess_shell create_subprocess_exec"},
    "node": {"child_process": "exec execSync execFile execFileSync spawn spawnSync", "*": "execSync execFileSync spawnSync"},
    "ruby": {"": "system exec spawn", "Kernel": "system exec spawn", "Process": "exec spawn", "IO": "popen", "PTY": "spawn",
             "Open3": "capture2 capture2e capture3 popen2 popen2e popen3"},
    "perl": {"": "system exec", "CORE": "system exec", "CORE::GLOBAL": "system exec"},
    "php": {"": "system exec shell_exec passthru popen proc_open pcntl_exec"},
}
CODE_CALLS = dict([(k, dict([(m, frozenset(c.split())) for m, c in v.items()])) for k, v in CODE_CALLS.items()])
CODE_SAME = frozenset(["dedent", "cleandoc", "str", "String", "bytes", "expanduser", "expandvars", "fspath", "Path", "b", "u"])
CODE_SKIP = frozenset(["await", "new", "not", "my", "our", "local", "const", "let", "var", "typeof", "return", "async"])
CODE_ENDS = frozenset(["or", "and", "if", "unless", "while", "until", "do", "for", "foreach", "then", "rescue", "end"])
CODE_LIST = 1000            # items of one list; a longer one is unknown
CODE_RE = {}                # compiled when the first program is read: most commands hold none
UNKNOWN_TEXT = "{_}"
MAX_SHOWN = 2000            # characters of programs repeated beside their commands


def code_re():
    """The patterns for program text. Each walks forward only, so reading costs no more than the length of the text."""
    if CODE_RE:
        return CODE_RE
    import re
    R = CODE_RE
    R["any"] = re.compile(r"system|popen|Popen|exec|spawn|subprocess|getoutput|getstatusoutput|check_|child_process|passthru|Open3|`|qx|%x")
    op = r"|->|::|\?\.|=>|===?|!==?|<=|>=|=~|\|\||&&|\*\*|\+=|\.=|\?\?|\+\+|(?s:.))"
    name = {"python": r"[^\W\d]\w*", "node": r"(?:[^\W\d]|\$)[\w$]*", "ruby": r"[@$]{0,2}[^\W\d]\w*",
            "perl": r"[$@]?[^\W\d]\w*(?:::\w+)*|[$@]\{\w+\}", "php": r"\$?[^\W\d]\w*"}
    note = {"python": r"#[^\n]*|\\\n", "node": r"//[^\n]*|/\*(?s:.*?)\*/", "ruby": r"#[^\n]*|\\\n|(?m:^)=begin\b(?s:.*?)(?:\n=end\b|\Z)|(?m:^)__END__(?s:.*)",
            "perl": r"\$#|#[^\n]*|(?m:^)=[a-z](?s:.*?)(?:\n=cut\b|\Z)|(?m:^)__(?:END|DATA)__(?s:.*)",
            "php": r"//[^\n]*|#(?!\[)[^\n]*|/\*(?s:.*?)\*/"}
    for lang in CODE_LANGS:
        R[lang] = re.compile(r"(?P<gap>[ \t\r\f]+|" + note[lang] + r")|(?P<l>\n)|(?P<n>" + name[lang] + r")|(?P<v>\d[\w.]*)|(?P<o>[\"'`]" + op)
    R["prefix"] = re.compile(r"(?i)(?:[rbuf]|br|rb|fr|rf)\Z")
    R["end"] = dict([(q, re.compile(r"[^\\%s]*(?:\\(?s:.)[^\\%s]*)*[%s]" % (q, q, q))) for q in "'\"`/|!,"])
    R["row"] = dict([(q, re.compile(r"[^\\%s\n]*(?:\\(?s:.)[^\\%s\n]*)*[%s]" % (q, q, q))) for q in "'\"/|!,#"])
    R["triple"] = dict([(q, re.compile(r"[^\\%s]*(?:(?:\\(?s:.)|%s(?!%s))[^\\%s]*)*%s" % (q, q, q * 2, q, q * 3))) for q in "'\""])
    R["escape"] = re.compile(r"\\(\r?\n|x[0-9a-fA-F]{1,2}|[ux]\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3}|(?s:.))")
    R["brace"] = re.compile(r"[{}]|\\(?s:.)|'[^'\\\n]*'|\"[^\"\\\n]*\"")
    R["pair"] = dict([(a, re.compile(r"\\(?s:.)|[%s]" % re.escape(a + b))) for a, b in ("()", "[]", "{}", "<>")])
    R["marked"] = re.compile(r"\s*([{(\[</|!,])")
    R["here"] = re.compile(r"<<([~-]?)([\"'`]?)([^\W\d]\w*)\2")
    R["here_php"] = re.compile(r"<<<()[ \t]*([\"']?)([^\W\d]\w*)\2")
    R["hole"] = {"python": re.compile(r"\{\{|\}\}|\{"), "node": re.compile(r"\\(?s:.)|\$\{"), "ruby": re.compile(r"\\(?s:.)|#\{"),
                 "perl": re.compile(r"\\(?s:.)|\$ENV\{['\"]?HOME['\"]?\}|\$\{\w+\}|\$[^\W\d]\w*"),
                 "php": re.compile(r"\\(?s:.)|\$\{\w+\}|\{\$\w+\}|\$[^\W\d]\w*")}
    R["word"] = re.compile(r"[$@]?\w+(?:\.\w+)*\Z")
    R["home"] = re.compile(r"\bHOME\b|\bhomedir\b|Dir\.home\b|\.home\(\)")
    R["percent"] = re.compile(r"%(?:\((\w+)\)|<(\w+)>)?[-+ 0#]*[\d.]*([sdrifgx%])")
    R["field"] = re.compile(r"\{\{|\}\}|\{(\w*)[^{}]*\}")
    R["shell"] = re.compile(r"shell['\"]?\s*(?:=>|[:=])\s*(?!false|False|0|None|null)")
    return R


def code_scripts(lang, args):
    """The program given as an option (-c, -e, -r, --eval) in the words after the interpreter's name, None when it is read
    from standard input, "" when it is in a file."""
    flags, glued = CODE_FLAGS[lang]
    found = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("--"):
            key, eq, val = a[2:].partition("=")
            if key in ("eval", "print", "run") and lang in ("node", "php"):
                found.append(val if eq else "".join(args[i:i + 1]))
                i += 0 if eq else 1
            continue
        if len(a) < 2 or a[0] != "-":
            return "\n".join(found) if found else None if a in ("-", "/dev/stdin") else ""
        for k in range(1, len(a)):
            if a[k] in flags:
                found.append(a[k + 1:] or "".join(args[i:i + 1]))
                i += 0 if a[k + 1:] else 1
                break
            if a[k] in glued:
                i += 0 if a[k + 1:] or lang == "perl" else 1
                break
            if not a[k].isalpha():
                break
        if found and lang == "python":
            break                   # what follows -c TEXT belongs to the program
    return "\n".join(found) if found else None


class Code(object):
    """One program, cut into tokens, with the texts its variables are given. Tokens are (kind, value, start): n name, s string
    (a list of texts and holes), w words, x text run by a shell, v number, o operator, l end of line."""

    def __init__(self, ctx, lang, text):
        self.ctx, self.lang, self.text, self.re = ctx, lang, text, code_re()
        self.toks, self.match, self.vars, self.depth = [], {}, {}, 0
        self.mods = dict([(m, m) for m in CODE_CALLS[lang]])
        self.calls = {}             # another name for a call: from os import system as s
        self.lost = {}              # how often the end of a string was not found
        self.told = set()           # the variables all of whose values have been given out
        self.read()

    # ---- tokens
    def find(self, kind, q, at):
        """Where a string that starts at `at` and ends with q ends (the index after it), or -1. `kind` is "row" for a string that
        stays on its line, else "end" or "triple". Looking is paid for. A quote that never closes from one place on does not close
        from a later one either, so after three such places no more is looked for."""
        if self.lost.get((kind, q), 0) > 2:
            return -1
        m = self.re[kind][q].match(self.text, at)
        if m:
            stop = m.end()
        elif kind == "row":
            stop = self.text.find("\n", at) % (len(self.text) + 1)
        else:
            stop = len(self.text)
            self.lost[kind, q] = self.lost.get((kind, q), 0) + 1
        self.ctx.scan(max(0, stop - at))
        return m.end() if m else -1

    def add(self, kind, value, at):
        self.toks.append((kind, value, at))

    def value_before(self):
        """Whether the token before is a value, so that a / or a << after it is an operator."""
        k, v, _ = self.toks[-1] if self.toks else ("l", "", 0)
        return k in "svwx" and k != "" or k == "n" and v not in CODE_ENDS and v not in CODE_SKIP and v not in ("split", "in", "print", "puts") \
            or k == "o" and v in (")", "]", "}")

    def read(self):
        text, n, lang = self.text, len(self.text), self.lang
        pattern, opened, skip, i = self.re[lang], [], 0, 0
        self.ctx.scan(n)
        while i < n:
            m = pattern.match(text, i)
            kind, at, i = m.lastgroup, i, m.end()
            if kind == "gap":
                continue
            v = m.group(0)
            if kind == "l":
                self.add("l", v, at)
                if skip > i:                    # the bodies of the here-documents of this line
                    i, skip = skip, 0
                continue
            if kind == "n" and i < n:
                if text[i] in "'\"" and lang == "python" and self.re["prefix"].match(v):
                    i = self.string(text[i], i, v.lower())
                    continue
                if lang in ("perl", "ruby") and v in ("q", "qq", "qw", "qx", "s", "tr", "y", "m", "qr") and not self.after_dot():
                    j = self.marked(v, i) if lang == "perl" else -1
                    if j > 0:
                        i = j
                        continue
            if kind == "o":
                if v in "'\"`" and (v != "`" or lang != "python"):
                    i = self.string(v, at, "")
                    continue
                if v == "%" and lang == "ruby" and not self.value_before():
                    k = text[i:i + 1]
                    j = self.marked({"q": "q", "Q": "qq", "w": "qw", "W": "qw", "x": "qx", "r": "qr"}[k], i + 1) if k in tuple("qQwWxr") \
                        else self.marked("qq", i) if k in ("(", "{", "[") else -1
                    if j > 0:
                        i = j
                        continue
                if v == "/" and lang != "python" and not self.value_before():
                    j = self.find("row", "/", i)
                    if j > 0:
                        self.add("v", "", at)
                        i = j
                        continue
                if v == "<" and text.startswith("<<", at) and lang in ("ruby", "perl", "php"):
                    h = self.re["here_php" if lang == "php" else "here"].match(text, at)
                    after = h and self.here(h, max(skip, text.find("\n", h.end()) + 1))
                    if after:
                        i, skip = h.end(), after
                        continue
                if v in ("(", "[", "{"):
                    opened.append(len(self.toks))
                elif v in (")", "]", "}") and opened:
                    self.match[opened.pop()] = len(self.toks)
            self.add(kind, v, at)

    def after_dot(self):
        return bool(self.toks) and self.toks[-1][1] in (".", "->", "&.", "{", "$")

    def string(self, q, at, prefix):
        """Read the string whose quote is at `at`. One that never ends is skipped to the end of its line."""
        text, lang = self.text, self.lang
        if lang == "python" and text.startswith(q * 3, at):
            start, stop, width = at + 3, self.find("triple", q, at + 3), 3
        elif lang == "node" and q == "`":
            start, stop, width = at + 1, self.template(at + 1), 1
        else:
            start, stop, width = at + 1, self.find("row" if lang in ("python", "node") else "end", q, at + 1), 1
        if stop < 0:
            line = text.find("\n", at)
            return len(text) if line < 0 else line
        body = text[start:stop - width]
        if lang in ("python", "node"):
            pieces = self.pieces(body, "raw" if "r" in prefix else "full", "f" in prefix or q == "`")
        else:
            pieces = self.pieces(body, "few" if q == "'" else "full", q != "'")
        self.add("x" if q == "`" and lang != "node" else "s", pieces, at)
        return stop

    def template(self, i):
        """The end of a node `...` string, which may hold ${ } with quotes and braces of its own."""
        text, begun = self.text, i
        while i < len(text):
            c = text[i]
            if c == "`":
                break
            i = i + 2 if c == "\\" else self.hole_end(i + 2) if text.startswith("${", i) else i + 1
        self.ctx.scan(i - begun)
        return i + 1 if i < len(text) else -1

    def hole_end(self, i):
        """The index after the } that closes a hole whose text starts at i."""
        begun, depth, n = i, 1, len(self.text)
        while depth:
            m = self.re["brace"].search(self.text, i)
            if not m:
                i = n
                break
            i = m.end()
            depth += {"{": 1, "}": -1}.get(m.group(0), 0)
        self.ctx.scan(i - begun)
        return i

    def marked(self, how, i):
        """Read q(..), qq{..}, qw[..], qx(..), or a pattern (s/../../, tr, m, qr) whose mark stands at i: the index after it, or -1."""
        m = self.re["marked"].match(self.text, i)
        if not m or m.group(1) == "," and how in ("q", "s", "y", "m") or how in ("s", "tr", "y", "m", "qr") and self.value_before():
            return -1
        c, start = m.group(1), m.end()
        if self.text.startswith("=>", m.start(1)) or c in "<" and how in ("s", "y", "m"):
            return -1
        close = {"(": ")", "[": "]", "{": "}", "<": ">"}.get(c)
        if close:
            depth, j = 1, start
            while depth:
                e = self.re["pair"][c].search(self.text, j)
                if not e:
                    self.ctx.scan(len(self.text) - start)
                    return -1
                j = e.end()
                depth += {c: 1, close: -1}.get(e.group(0), 0)
            self.ctx.scan(j - start)
        else:
            j = self.find("end" if how[0] == "q" and how != "qr" else "row", c, start)
            if j > 0 and how in ("s", "tr", "y"):
                j = self.find("row", c, j)
            if j < 0:
                return -1
        body = self.text[start:j - 1]
        if how == "qw":
            self.add("w", body.split(), i)
        elif how in ("q", "qq", "qx"):
            self.add("x" if how == "qx" else "s", self.pieces(body, "few" if how == "q" else "full", how != "q"), i)
        else:
            self.add("v", "", i)
        return j

    def here(self, m, start):
        """Read a here-document of ruby, perl or php whose body starts at `start`: the index after its end word, or 0."""
        text, word, i, rows = self.text, m.group(3), start, []
        while start and i < len(text):
            e = text.find("\n", i)
            e = len(text) if e < 0 else e
            row = text[i:e]
            bare = row.strip()
            if bare == word or self.lang == "php" and bare.startswith(word) and not bare[len(word):len(word) + 1].isalnum():
                quoted = m.group(2) == "'"
                self.add("x" if m.group(2) == "`" else "s", self.pieces("".join(rows), "raw" if quoted else "full", not quoted), m.start())
                self.ctx.scan(i - start)
                return max(1, i + row.index(word) + len(word))
            rows.append(row + "\n")
            i = e + 1
        self.ctx.scan(i - start)
        return 0

    # ---- strings
    def pieces(self, body, how, holes):
        """The body of a string as a list of texts and ("hole", source): how is raw, few (only \\\\ and the quote) or full."""
        if not holes:
            return [self.unescape(body, how)]
        out, i, last = [], 0, 0
        while True:
            m = self.re["hole"][self.lang].search(body, i)
            if not m:
                out.append(self.unescape(body[last:], how))
                return out
            i, v = m.end(), m.group(0)
            if v[0] == "\\":
                continue
            out.append(self.unescape(body[last:m.start()], how))
            if v in ("{{", "}}"):
                out.append(v[0])
            elif v[-1] == "{" and v[0] != "$" or v == "${":
                depth = 1
                begun = i
                while depth:
                    e = self.re["brace"].search(body, i)
                    if not e:
                        i = len(body) + 1
                        break
                    i = e.end()
                    depth += {"{": 1, "}": -1}.get(e.group(0), 0)
                self.ctx.scan(i - begun)
                out.append(("hole", body[begun:i - 1].strip()))
            else:
                out.append(("hole", v if "ENV" in v else "$" + v.strip("${}")))
            last = i

    def unescape(self, body, how):
        if how == "raw" or "\\" not in body:
            return body
        lang = self.lang

        def one(m):
            c = m.group(1)
            if how == "few":
                return c if c in ("\\", "'") else m.group(0)
            if c[-1] == "\n":
                return {"perl": "\n", "php": m.group(0)}.get(lang, "")
            if c[0] in "xuU" and len(c) > 1:
                v = int(c[1:].strip("{}"), 16)
                return chr(v) if v < 0x110000 else m.group(0)
            if c[0] in "01234567":
                return chr(int(c, 8))
            if c in _SIMPLE_ESC and not (c in "eE" and lang in ("python", "node")):
                return chr(_SIMPLE_ESC[c])
            return c if c in "'\"`$" or lang not in ("python", "php") else m.group(0)
        return self.re["escape"].sub(one, body)

    def fill(self, pieces, at):
        """The text of a string, with the holes whose value is known filled in."""
        out = []
        for p in pieces:
            if not isinstance(p, str):
                name = p[1]
                v = self.lookup(name, at)
                if self.re["home"].search(name):
                    p = "$HOME"
                elif isinstance(v, str):
                    p = v
                else:
                    p = "{%s}" % name.lstrip("$@") if self.re["word"].match(name) else UNKNOWN_TEXT
            out.append(p)
        return self.fits("".join(out))

    def fits(self, text):
        self.ctx.tick((len(text) >> 10) + 1)
        return text if len(text) <= MAX_DECODED else None

    # ---- values: a text, a list of values, or None (unknown)
    def lookup(self, name, at):
        """What a variable holds at a place: the last value given to it before, else the first one after."""
        given = self.vars.get(name)
        if not given:
            return None
        k = len(given) - 1
        while k > 0 and given[k][0] > at and k > len(given) - 40:
            k -= 1
        return given[k][1] if given[k][0] <= at else given[0][1]

    def tok(self, i):
        return self.toks[i] if 0 <= i < len(self.toks) else ("", "", len(self.text))

    def name_at(self, i):
        return self.toks[i][1] if 0 <= i < len(self.toks) and self.toks[i][0] == "n" else ""

    def closing(self, i):
        return self.match.get(i, len(self.toks))

    def join(self, a, b):
        if isinstance(a, list) or isinstance(b, list):
            return a + b if isinstance(a, list) and isinstance(b, list) and len(a) + len(b) <= CODE_LIST else None
        if a is None and b is None:
            return None
        return self.fits((UNKNOWN_TEXT if a is None else a) + (UNKNOWN_TEXT if b is None else b))

    def expr(self, i, line=False, every=False):
        """([value of each branch], index of the token that ends it) of the expression at i. `line`: a line end ends it. `every`: of
        a variable by itself, every value the program gives it, not only the one it has there."""
        found, have, cur, glue, lang = [], False, None, False, self.lang
        plus = "." if lang in ("perl", "php") else "+"
        name, j = self.chain(i)
        if name and self.stops(j, line):
            if not every or name in self.told:
                return [self.lookup(name, self.tok(i)[2])], j
            self.told.add(name)
            return [v for _, v in self.vars.get(name, ())], j
        while True:
            k, v, _ = self.tok(i)
            if not k or k == "o" and v in (",", ")", "]", "}", ";"):
                break
            if k == "l":
                after = self.tok(i + 1)[1]
                if line and not glue and not (after in (".", "+", "?.") and lang != "python"):
                    break
                i += 1
                continue
            if k == "n" and v in CODE_SKIP or k == "o" and v in ("*", "**", "&", "\\", "@", "!", "-") and not have:
                i += 1
                continue
            if line and have and k == "n" and v in CODE_ENDS and lang != "python":
                break
            if k == "o" and v == plus:
                glue = True
                i += 1
                continue
            if k == "o" and v == "%" and have and lang in ("python", "ruby"):
                right, i = self.primary(i + 1)
                cur = self.percent(cur, right if isinstance(right, list) else [right]) if isinstance(cur, str) else None
                continue
            if k == "o" and v not in ("(", "[", "{") or k == "n" and v in ("if", "else", "or", "and", "in", "is", "unless"):
                found += [cur] if have else []
                have, cur, glue = False, None, False
                i += 1
                continue
            value, i = self.primary(i)
            if not have:
                have, cur = True, self.join(UNKNOWN_TEXT, value) if glue and isinstance(value, str) else value
            elif glue or isinstance(cur, str) and isinstance(value, str) and lang in ("python", "ruby"):
                cur = self.join(cur, value)
            else:
                found.append(cur)
                cur = value
            glue = False
        return found + ([cur] if have else []), i

    def stops(self, i, line):
        """Whether an expression ends at token i."""
        while self.tok(i)[0] == "l" and not (line and self.tok(i + 1)[1] != "."):
            i += 1
        k, v, _ = self.tok(i)
        return k in ("", "l") or k == "o" and v in (",", ")", "]", "}", ";")

    def one(self, i, line=False):
        """The value at i as one value: the first branch that is known."""
        found, i = self.expr(i, line)
        return next((v for v in found if v is not None), None), i

    def chain(self, i):
        """("a.b.c", the index after it) for the name that starts at i, or ("", i)."""
        k, v, _ = self.tok(i)
        if k != "n":
            return "", i
        parts = [v]
        i += 1
        dots = ("->", "::") if self.lang in ("perl", "php") else (".", "?.", "::")
        while self.tok(i)[1] in dots and self.tok(i)[0] == "o" and self.tok(i + 1)[0] == "n":
            parts.append(self.tok(i + 1)[1])
            i += 2
        return ".".join(parts), i

    def items(self, i, every=False):
        """([(name or None, [values])], the index after the closing bracket) for the brackets that open at i."""
        end, out = self.closing(i), []
        i += 1
        while i < end and len(out) <= CODE_LIST:
            k, v, _ = self.tok(i)
            if k == "l" or k == "o" and v == ",":
                i += 1
                continue
            name = None
            if k == "n" and self.tok(i + 1)[1] == {"python": "=", "ruby": ":"}.get(self.lang):
                name, i = v, i + 2
            values, j = self.expr(i, False, every and not out)
            out.append((name, values))
            i = max(j, i + 1)
            if self.tok(i)[1] in (")", "]", "}", ";") and i < end:
                i += 1                          # a bracket that pairs with nothing
        return out, end + 1

    def first(self, items):
        return [next((v for v in values if v is not None), None) for name, values in items if name is None]

    def primary(self, i):
        """(value, the index after it) of one operand with the calls on it."""
        self.depth += 1
        if self.depth > 60:
            raise Bail()
        self.ctx.tick(1)
        k, v, at = self.tok(i)
        begun, value, base = i, None, ""
        if k == "s":
            value, i = self.fill(v, at), i + 1
        elif k in ("v", "w", "x", "l"):
            value, i = {"v": v, "w": v}.get(k) or None, i + 1
        elif k == "o" and v in ("(", "["):
            items, i = self.items(i)
            value = self.first(items)
            if len(value) > CODE_LIST:
                value = None
            elif v == "(" and len(value) == 1 and self.tok(i - 2)[1] != ",":
                value = value[0]
        elif k == "o":
            i = self.closing(i) + 1 if v == "{" else i + 1
        elif k == "n":
            base, i = self.chain(i)
            called = base.rsplit(".", 1)[-1]
            before, _, last = base.rpartition(".")
            if self.tok(i)[0] == "s" and self.lang == "node":
                value, i = self.fill(self.tok(i)[1], at), i + 1      # String.raw`...`
            elif self.tok(i)[1] == "(" and self.tok(i)[0] == "o":
                held = self.lookup(before, at) if before else None
                items, i = self.items(i)
                value = self.method(held, last, items) if held is not None else self.function(called, items)
            else:
                value = self.lookup(base, at)
        while True:
            k, v, _ = self.tok(i)
            j = i + 1 if k == "l" and self.tok(i + 1)[1] in (".", "?.") and self.lang != "python" else i
            if self.tok(j)[0] == "o" and self.tok(j)[1] in ((".", "?.") if self.lang not in ("perl", "php") else ("->",)) and self.tok(j + 1)[0] == "n":
                name, i = self.tok(j + 1)[1], j + 2
                items = []
                if self.tok(i)[1] == "(" and self.tok(i)[0] == "o":
                    items, i = self.items(i)
                value = self.method(value, name, items)
            elif k == "o" and v == "[" or k == "o" and v == "{" and base == "$ENV":
                i = self.closing(i) + 1
                value = value if isinstance(value, str) else None
            elif k == "o" and v == "(":
                i = self.closing(i) + 1
                value = None
            else:
                break
        if value is None and base and self.re["home"].search(self.text, at, self.tok(i)[2]) and self.tok(i)[2] - at < 60:
            value = "$HOME"
        self.depth -= 1
        return value, max(i, begun + 1)

    def function(self, name, items):
        """What a call by name gives, for the few that only pass their text on."""
        args = self.first(items)
        if name in CODE_SAME:
            return args[0] if args else None
        if name == "array":
            return args if len(args) <= CODE_LIST else None
        if name in ("join", "implode") and args:
            if self.lang in ("perl", "php"):
                return self.glue(args[0], args[1] if len(args) == 2 and isinstance(args[1], list) else args[1:])
            return self.glue("/", args)
        if name in ("sprintf", "format") and args and isinstance(args[0], str):
            return self.percent(args[0], args[1:])
        if name == "split" and args and isinstance(args[0], str):
            return self.words(args[0])
        return None

    def words(self, text):
        found = text.split()
        return found if len(found) <= CODE_LIST else None

    def glue(self, between, parts):
        if not isinstance(between, str) or not isinstance(parts, list) or any(isinstance(p, list) for p in parts):
            return None
        return self.fits(between.join([UNKNOWN_TEXT if p is None else p for p in parts])) if any(p is not None for p in parts) else None

    def method(self, value, name, items):
        """What a method of a known text or list gives. One that is not known here is taken to leave it as it is."""
        args = self.first(items)
        if isinstance(value, list):
            return self.glue(args[0] if args else " " if self.lang == "ruby" else ",", value) if name == "join" else value
        if not isinstance(value, str):
            return None
        if name == "join" and args:
            return self.glue(value, args[0])
        if name == "format" and self.lang == "python":
            named = dict([(n, next((v for v in vs if v is not None), None)) for n, vs in items if n])
            count = [0]

            def one(m):
                if not m.group(0).endswith("}") or m.group(0) in ("{{", "}}"):
                    return m.group(0)[0]
                key = m.group(1)
                if not key:
                    key, count[0] = str(count[0]), count[0] + 1
                v = args[int(key)] if key.isdigit() and len(key) < 4 and int(key) < len(args) else named.get(key)
                return v if isinstance(v, str) else UNKNOWN_TEXT
            return self.fits(self.re["field"].sub(one, value))
        if name in ("replace", "replaceAll", "gsub") and len(args) > 1 and isinstance(args[0], str) and args[0] and isinstance(args[1], str):
            return self.fits(value.replace(args[0], args[1])) if len(value) * (len(args[1]) + 1) < 1 << 24 else None
        if name == "split":
            return self.words(value)
        return value

    def percent(self, text, values):
        """text % values: %s, %d and %(name)s. A value that is not known is {_}."""
        left = list(values)

        def one(m):
            if m.group(3) == "%":
                return "%"
            v = left.pop(0) if left and not (m.group(1) or m.group(2)) else None
            return v if isinstance(v, str) else UNKNOWN_TEXT
        return self.fits(self.re["percent"].sub(one, text))

    # ---- names
    def note(self):
        """Go through the program once and keep what each variable is given and what each call is also called."""
        level, i, python = 0, 0, self.lang == "python"
        while i < len(self.toks):
            k, v, at = self.toks[i]
            if k == "o":
                level += (v in ("(", "[", "{")) - (v in (")", "]", "}"))
            elif k == "s" and self.lang == "node" and v and v[0] in ("child_process", "node:child_process"):
                self.required(i)
            elif k == "n" and python and v in ("import", "from") and self.tok(i - 1)[0] in ("l", "") + (("o",) if self.tok(i - 1)[1] in (";", ":") else ()):
                i = self.imported(i)
                continue
            elif k == "n" and v in ("for", "foreach"):
                self.loop(i)
            elif k == "n" and self.tok(i - 1)[1] not in (".", "->", "?.") or k == "n" and i == 0:
                self.given(i, at, python and level > 0)
            i += 1

    def given(self, i, at, inside):
        name, j = self.chain(i)
        k, v, _ = self.tok(j)
        if v == ":" and self.lang == "python" and not inside and self.tok(j + 1)[0] == "n":
            j = self.chain(j + 1)[1]            # c: str = "..."
            k, v, _ = self.tok(j)
        if k != "o":
            return
        old = self.vars.get(name)
        if v == "=" and not inside:
            call = self.call_named(j + 1)
            if call:
                self.calls[name] = call
                return
            values, _ = self.expr(j + 1, line=True)
            values = [x for x in values if x is not None]
            if values or old:
                self.vars.setdefault(name, []).extend([(at, x) for x in values] or [(at, None)])
        elif old and (v in ("+=", ".=") or v == "<" and self.tok(j + 1)[1] == "<"):
            value, _ = self.one(j + (1 if v != "<" else 2), line=True)
            grown = self.join(old[-1][1], value)
            old[-1] = (old[-1][0], grown if not isinstance(grown, str) or len(grown) <= MAX_VAR else None)
        elif v == "(" and name.rpartition(".")[2] in ("append", "push", "extend"):
            old = self.vars.get(name.rpartition(".")[0])
            if old and isinstance(old[-1][1], list):
                more = self.first(self.items(j)[0])
                more = more[0] if name.endswith("extend") and more and isinstance(more[0], list) else more
                old[-1] = (old[-1][0], self.join(old[-1][1], more))

    def loop(self, i):
        """for c in ["..", ".."]: c is given each of them."""
        at = self.toks[i][2]
        j = i + 1
        while j < i + 5 and (self.tok(j)[1] == "(" or self.tok(j)[0] == "n" and self.tok(j)[1] in CODE_SKIP):
            j += 1
        name, j = self.chain(j)
        if name and self.tok(j)[1] in ("in", "of"):
            j += 1
        elif self.lang != "perl" or self.tok(j)[1] != "(":
            return
        value = self.one(j)[0] if self.tok(j)[1] != "(" else self.first(self.items(j)[0])
        if isinstance(value, list):
            self.vars.setdefault(name, []).extend([(at, x) for x in value if x is not None])

    def imported(self, i):
        """import a as b, c / from m import x as y, z: the index of the line end after it."""
        words, module = [], ""
        source = self.toks[i][1] == "from"
        if source:
            module, i = self.chain(i + 1)
        else:
            i += 1
        if source and self.tok(i)[1] != "import":
            return i
        i += source
        inside = self.tok(i)[1] == "("
        stop = self.closing(i) if inside else len(self.toks)
        i += inside
        while i < stop and (inside or self.tok(i)[0] != "l" and self.tok(i)[1] != ";"):
            name, j = self.chain(i)
            if not name:
                name, j = str(self.tok(i)[1]), i + 1
            words.append(name)
            i = j
        calls = CODE_CALLS["python"].get(module, ())
        for k, w in enumerate(words):
            if k and words[k - 1] == "as":
                continue
            other = words[k + 2] if words[k + 1:k + 2] == ["as"] and k + 2 < len(words) else w
            if source and w == "*":
                self.calls.update([(c, c) for c in calls])
            elif source and w in calls:
                self.calls[other] = w
            elif not source and w in CODE_CALLS["python"] and w != "*":
                self.mods[other] = w
        return i

    def required(self, i):
        """The names a node program gives child_process or its calls: `i` is the string that names the module."""
        calls = CODE_CALLS["node"]["child_process"]
        k, back = i - 1, 0
        if self.tok(k)[1] == "(" and self.tok(k - 1)[1] in ("require", "import"):
            k -= 2
            while self.tok(k)[1] in ("await", "("):
                k -= 1
            if self.tok(k)[1] != "=":
                return
            if self.tok(i + 2)[1] == "." and self.name_at(i + 3) in calls and self.name_at(k - 1):
                self.calls[self.name_at(k - 1)] = self.name_at(i + 3)     # const run = require("child_process").exec
                return
        elif self.tok(k)[1] != "from":
            return
        words = []
        while k > 0 and back < 60:
            k, back = k - 1, back + 1
            kind, v, _ = self.toks[k]
            if v in ("const", "let", "var", "import", ";") or kind == "l" and "{" in words or kind == "l" and "}" not in words:
                break
            if kind != "l":
                words.insert(0, v if kind in "no" else "")
        inner = words[words.index("{") + 1:words.index("}")] if "{" in words and "}" in words else []
        for n, w in enumerate(inner):
            if w in calls and (n == 0 or inner[n - 1] not in (":", "as")):
                self.calls[inner[n + 2] if inner[n + 1:n + 2] and inner[n + 1] in (":", "as") and len(inner) > n + 2 else w] = w
        outer = words[:words.index("{")] if "{" in words else words
        for w in outer:
            if w not in ("", "*", "as", ",", "{"):
                self.mods[w] = "child_process"

    def call_named(self, i):
        """The call that `name = os.system` or `name = promisify(exec)` gives another name to, or None."""
        name, j = self.chain(i)
        if name.rpartition(".")[2] == "promisify" and self.tok(j)[1] == "(":
            i = j + 1
            name, j = self.chain(i)
            if name == "require" and self.tok(j)[1] == "(":
                last = self.name_at(self.closing(j) + 2)
                return last if last in CODE_CALLS["node"]["child_process"] else None
        if not name or not self.stops(j, True):
            return None
        return self.known_call(*name.rpartition(".")[::2])

    def known_call(self, owner, name):
        """The call that owner.name is, or None."""
        table = CODE_CALLS[self.lang]
        if not owner:
            return self.calls.get(name) or (name if name in table.get("", ()) or name in table.get("*", ()) else None)
        module = self.mods.get(owner) or self.mods.get(owner.rpartition(".")[2])
        return name if module and module != "*" and name in table[module] or self.lang == "node" and owner != "this" and name in table["*"] else None

    # ---- calls
    def commands(self):
        """The text of each command the program hands to a shell, in order and each once."""
        self.note()
        out, n = [], len(self.toks)
        for i in range(n):
            k, v, at = self.toks[i]
            if k == "x":
                out.append(self.fill(v, at))
            if k != "n":
                continue
            before = self.tok(i - 1)[1] if i else ""
            owner, name = "", v
            if self.lang == "perl":
                owner, _, name = v.rpartition("::")
            if before in (".", "->", "::", "?.") and i > 1 and not (before == "." and self.lang in ("perl", "php")):
                owner = self.owner(i - 2)
            elif before in ("def", "function", "sub", "$", "@"):
                continue
            if name not in self.calls and not any(name in c for c in CODE_CALLS[self.lang].values()):
                continue
            call = self.known_call(owner, name)
            if not call:
                continue
            j = i + 1
            if self.tok(j)[1] == "(" and self.tok(j)[0] == "o":
                items, end = self.items(j, True)
            elif self.lang in ("ruby", "perl") and (self.tok(j)[0] in ("s", "w") or self.tok(j)[1] == "["
                                                     or self.tok(j)[0] == "n" and self.tok(j)[1] not in CODE_ENDS):
                items, end = self.bare(j)
            else:
                continue
            out += self.started(call, items, j, end)
        return [t for t in dict.fromkeys(out) if t and t.strip() and "\x00" not in t]

    def owner(self, i):
        """The name in front of the dot, or the module of require("m") and __import__("m") there."""
        k, v, _ = self.tok(i)
        if k == "n":
            return v
        if v == ")":
            for a in range(i - 1, max(-1, i - 4), -1):
                if self.match.get(a) == i and self.tok(a - 1)[1] in ("require", "__import__", "import_module", "import") and self.tok(a + 1)[0] == "s":
                    return "".join([p for p in self.tok(a + 1)[1] if isinstance(p, str)]).replace("node:", "")
        return "?"

    def bare(self, i):
        """The arguments of a call without brackets, up to the end of the line."""
        out = []
        while True:
            values, j = self.expr(i, True, not out)
            out.append((None, values))
            i = max(j, i + 1)
            if self.tok(j)[1] != "," or self.tok(j)[0] != "o":
                return out, i
            while self.tok(i)[0] == "l":
                i += 1

    def option(self, i, end, names):
        """The value of an option such as input= or {input: ..} between two tokens."""
        for j in range(i, min(end, len(self.toks))):
            k, v, _ = self.toks[j]
            if k == "n" and v in names and self.tok(j + 1)[1] in ("=", ":", "=>"):
                return self.one(j + 2)[0]
        return None

    def started(self, call, items, i, end):
        """The command lines one call starts, as shell text."""
        source = self.text[self.tok(i)[2]:self.tok(min(end, len(self.toks)))[2]]
        named = [vs for n, vs in items if n in ("args", "cmd", "command")]
        rest = [vs for n, vs in items if n is None]
        if call.startswith(("spawnl", "spawnv", "spawnp")) and self.lang == "python":
            rest = rest[1:]
        if self.lang == "ruby" and "{" in (self.tok(i)[1], self.tok(i + 1)[1]):
            rest = rest[1:]                     # the variables for the command: system({"A" => "b"}, "...")
        if not rest:
            rest = named
        if not rest:
            return []
        one = [next((v for v in vs if v is not None), None) for vs in rest]
        by_shell = bool(self.re["shell"].search(source))
        found = []
        if call.startswith(("execv", "spawnv", "posix_spawn", "pcntl_exec")) or self.lang == "node" and call.startswith(("spawn", "execFile")):
            given = one[1] if len(one) > 1 and isinstance(one[1], list) else []
            given = given[1:] if self.lang == "python" else given
            found = [[v] + given if given or by_shell or not isinstance(v, str) else v for v in rest[0]]
            if by_shell:
                found = [" ".join([UNKNOWN_TEXT if x is None else x for x in v if not isinstance(x, list)]) for v in found if isinstance(v, list)]
        elif call.startswith(("execl", "spawnl")):
            found = [one[:1] + one[2:]]
        elif call == "create_subprocess_exec" or self.lang in ("ruby", "perl") and len(one) > 1 and call != "popen":
            found = [one[:-1] if one[-1] is None else one]
        else:
            for v in rest[0]:
                found += [v] + ([v[0]] if isinstance(v, list) and v and by_shell else [])
        given = self.option(i, end, ("input", "stdin_data"))
        out = []
        for v in found:
            simple = isinstance(v, list) and all([isinstance(w, str) and quote_min(w) == w for w in v])
            v = self.argv(v) if isinstance(v, list) else v
            if not v:
                continue
            if (simple or v in source) and "\n" not in v and "\\" not in v and not isinstance(given, str):
                continue                        # one line, spelled out in the call: every guard reads that by itself
            if isinstance(given, str) and "\n" not in v:
                mark = "END_OF_INPUT"
                while mark in given:
                    mark += "_"
                v = "%s <<'%s'\n%s\n%s" % (v, mark, given, mark)
            out.append(v)
        return out

    def argv(self, words):
        """A list of arguments as shell text, "" when it is not known. Of a shell's, what stands before the unknown is enough."""
        words = [w if isinstance(w, str) else None for w in words]
        if None in words:
            words = words[:words.index(None)]
            if len(words) < 3 or basename(words[0]) not in SHELLS:
                return ""
        return " ".join(['"$HOME"'.join([quote_min(p) if p else "" for p in w.split("$HOME")]) or "''" for w in words])


def code_commands(ctx, name, vals, info):
    """The commands that a program given to python, perl, ruby, node or php hands to a shell, as shell text, or []."""
    lang = next(x for x in CODE_LANGS if name.startswith(x))
    text = code_scripts(lang, vals[1:])
    if text is None:
        text = info.stdin_text(ctx)
    if not text or not code_re()["any"].search(text):
        return []
    if (lang, text) not in ctx.programs:
        if ctx.reader is None:
            ctx.reader = Ctx()      # reading programs has a budget of its own: a long one leaves the rest of the command its share
        ctx.programs[lang, text] = Code(ctx.reader, lang, text).commands()
    return ctx.programs[lang, text]


def run_code(ctx, name, argv, info):
    """Those commands re-spelled, each in a shell of its own, as one text: "" for none. One that cannot be read to its end
    (an open quote) is also written as the shell gets it, so that the guards read it line by line."""
    outs = []
    for text in code_commands(ctx, name, [vtext(w) for w in argv], info):
        ctx.code = True
        if not ctx.show_code:
            return ""
        unread, ctx.unread = ctx.unread, False
        r = run_text(ctx, {}, text, fresh={})
        if ctx.unread or r is None:
            mark = "END_OF_COMMAND"
            while mark in text:
                mark += "_"
            outs.append("bash <<'%s'\n%s\n%s" % (mark, text, mark))
        outs.append(r or ":")
        ctx.unread = ctx.unread or unread
    if outs:
        ctx.shown.append("\n".join(outs))
    return "\n".join(outs)


# ---- wrappers: each takes the value list and returns (index of the wrapped command, indexes of VAR=val words)
SPAWNERS = frozenset(["env", "nohup", "nice", "ionice", "timeout", "stdbuf", "setsid", "busybox", "sudo", "doas"])


def _w_env(v):
    i = 1
    aidx = []
    n = len(v)
    while i < n:
        a = v[i]
        if a == "--":
            i += 1
            break
        if a in ("-i", "-0", "-v", "--ignore-environment", "--null", "--debug", "-"):
            i += 1
        elif a in ("-u", "-C", "--unset", "--chdir"):
            i += 2
        elif a.startswith("-u") or a.startswith("-C") or a.startswith("--unset=") or a.startswith("--chdir="):
            i += 1
        elif a.startswith("-S") or a.startswith("--split-string"):
            return None
        elif a.startswith("-") and len(a) > 1:
            return None
        elif split_assign(a) is not None and a[0] in NAME_START:
            aidx.append(i)
            i += 1
        else:
            break
    return i, aidx


def _w_command(v):
    i = 1
    while i < len(v):
        if v[i] == "-p":
            i += 1
        elif v[i] == "--":
            i += 1
            break
        elif v[i] in ("-v", "-V"):
            return None
        else:
            break
    return i, []


def _w_plain(v):
    i = 1
    if i < len(v) and v[i] == "--":
        i += 1
    return i, []


def _w_exec(v):
    i = 1
    while i < len(v):
        if v[i] in ("-c", "-l"):
            i += 1
        elif v[i] == "-a":
            i += 2
        elif v[i] == "--":
            i += 1
            break
        else:
            break
    return i, []


def _w_nice(v):
    i = 1
    while i < len(v):
        a = v[i]
        if a == "-n":
            i += 2
        elif a.startswith("--adjustment="):
            i += 1
        elif a.startswith("-n") and a[2:].lstrip("-+").isdigit():
            i += 1
        elif a[:1] == "-" and a[1:].lstrip("-+").isdigit() and len(a) > 1:
            i += 1
        elif a == "--":
            i += 1
            break
        else:
            break
    return i, []


def _w_ionice(v):
    i = 1
    while i < len(v):
        a = v[i]
        if a in ("-c", "-n", "--class", "--classdata"):
            i += 2
        elif a == "-t" or a == "--ignore":
            i += 1
        elif a.startswith("-c") or a.startswith("-n") or a.startswith("--class=") or a.startswith("--classdata="):
            i += 1
        elif a in ("-p", "-P", "-u", "-pu"):
            return None
        elif a == "--":
            i += 1
            break
        else:
            break
    return i, []


def _w_timeout(v):
    i = 1
    while i < len(v):
        a = v[i]
        if a in ("-s", "-k", "--signal", "--kill-after"):
            i += 2
        elif a.startswith("--signal=") or a.startswith("--kill-after=") or (a.startswith("-s") and len(a) > 2) \
                or (a.startswith("-k") and len(a) > 2):
            i += 1
        elif a in ("--preserve-status", "--foreground", "-v", "--verbose"):
            i += 1
        elif a == "--":
            i += 1
            break
        elif a.startswith("-") and len(a) > 1:
            return None
        else:
            break
    return i + 1, []   # skip DURATION


def _w_time(v):
    i = 1
    while i < len(v):
        a = v[i]
        if a in ("-p", "-v", "-l", "-a", "--portability", "--verbose", "--append"):
            i += 1
        elif a in ("-f", "-o", "--format", "--output"):
            i += 2
        elif a == "--":
            i += 1
            break
        else:
            break
    return i, []


def _w_stdbuf(v):
    i = 1
    while i < len(v):
        a = v[i]
        if a in ("-i", "-o", "-e"):
            i += 2
        elif a[:2] in ("-i", "-o", "-e") and len(a) > 2:
            i += 1
        elif a.startswith("--input=") or a.startswith("--output=") or a.startswith("--error="):
            i += 1
        elif a == "--":
            i += 1
            break
        else:
            break
    return i, []


def _w_setsid(v):
    i = 1
    while i < len(v):
        if v[i] in ("-c", "-f", "-w", "--ctty", "--fork", "--wait"):
            i += 1
        elif v[i] == "--":
            i += 1
            break
        else:
            break
    return i, []


SUDO_ARG = frozenset(["-u", "-g", "-h", "-C", "-D", "-p", "-r", "-t", "-T", "-U", "-R", "--user", "--group", "--host",
                      "--close-from", "--chdir", "--prompt", "--role", "--type", "--command-timeout",
                      "--other-user", "--chroot"])


def _w_sudo(v):
    i = 1
    aidx = []
    while i < len(v):
        a = v[i]
        if a == "--":
            i += 1
            break
        if a in SUDO_ARG:
            i += 2
        elif a.startswith("--") and "=" in a:
            i += 1
        elif a in ("-s", "-i", "-e", "-l", "-v", "-V", "-K", "-k", "--shell", "--login", "--edit", "--list"):
            return None
        elif len(a) > 2 and a[0] == "-" and a[1] != "-" and a[:2] in SUDO_ARG:
            i += 1
        elif a.startswith("-") and len(a) > 1:
            if any(ch in a[1:] for ch in "sielvVKk"):
                return None
            i += 2 if ("-" + a[-1]) in SUDO_ARG else 1
        elif split_assign(a) is not None and a[0] in NAME_START:
            aidx.append(i)
            i += 1
        else:
            break
    return i, aidx


def _w_doas(v):
    i = 1
    while i < len(v):
        a = v[i]
        if a in ("-u", "-C"):
            i += 2
        elif a in ("-n", "-L"):
            i += 1
        elif a == "-s":
            return None
        elif a == "--":
            i += 1
            break
        elif a.startswith("-") and len(a) > 1:
            return None
        else:
            break
    return i, []


# The perl timeout idiom. macOS has no `timeout`, so scripts write perl -e 'alarm 30; exec @ARGV' CMD ARGS...,
# which runs CMD ARGS. It is read as CMD ARGS only when it is exactly this grammar; anything else is judged
# as perl, as before (not unwrapping is never a reason to allow):
#   the word perl or perl5[.N...] (any directory, any case); then switch words, each a dash and only switches
#   that leave exec alone (w W X T t U, l or 0 with octal digits, C with digits only), the last of them ending in
#   e or E, whose code is the rest of that word or else the next word; then more such switch words, without
#   e; then an optional `--`; then argv, whose first word must not start with a dash. Any other switch (-n,
#   -p, -i, -c, -M, -I, -s, -x, a second -e, ...) changes what runs, so the command is not unwrapped.
#   code  := [ALARM ;] EXEC [;]       read as perl tokens, so spacing between tokens is free
#   ALARM := alarm N | alarm(N) | alarm shift | alarm(shift)     N is ASCII digits; shift takes argv's first word
#   EXEC  := exec @ARGV | exec(@ARGV) | exec { $ARGV[0] } @ARGV
# perl's exec of one word runs it through /bin/sh -c (or splits it at spaces). So when the first argv word
# holds a space or a shell character and every word after it may expand to nothing (it holds $ or a
# backtick: $EMPTY, $(true)), the words are read as sh -c 'WORD REST...', which covers both what perl gets
# when they vanish and what it gets when they do not. The exec { ... } form never uses a shell.
# A PERL* variable (PERL5OPT, PERL5DB, PERL5LIB, PERLIO ...) can make perl run code of its own before exec,
# so nothing is unwrapped in a command that names one anywhere: the caller sets PERL_ENV[0].
# No regular expression: the same text is in every Bash guard and in lib/unmask.py, which uses none on
# shell text.
PERL_WORD_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
PERL_SH_CHARS = " \t\n\r\f\v;&|<>()$`\\\"'*?[]{}~#=%!^"
PERL_ENV = [False]


def perl_env_named(text):
    """True when text holds PERL followed by a digit, a capital letter or _, as a PERL* variable's name does."""
    i = text.find("PERL")
    while i >= 0:
        if i + 4 < len(text) and text[i + 4] in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_":
            return True
        i = text.find("PERL", i + 1)
    return False


def perl_code_tokens(code):
    """perl code as tokens (words, $name, @name and single ; ( ) { } [ ]), or None for anything else."""
    toks, i, n = [], 0, len(code)
    while i < n:
        c = code[i]
        if c in " \t\n\r\f":
            i += 1
        elif c in ";(){}[]":
            toks.append(c)
            i += 1
        elif c in PERL_WORD_CHARS or c in "$@":
            j = i + 1
            while j < n and code[j] in PERL_WORD_CHARS:
                j += 1
            if j == i + 1 and c in "$@":
                return None
            toks.append(code[i:j])
            i = j
        else:
            return None
        if len(toks) > 16:
            return None
    return toks


def perl_switch_word(w):
    """("code", rest) for a safe switch word ending in e or E; ("ok", None) for one without; else None."""
    if len(w) < 2 or w[0] != "-":
        return None
    i = 1
    while i < len(w):
        c = w[i]
        i += 1
        if c in "eE":
            return "code", w[i:]
        if c in "l0":
            while i < len(w) and w[i] in "01234567":
                i += 1
        elif c == "C":
            while i < len(w) and w[i] in "0123456789":
                i += 1
            if i < len(w) and w[i].isalpha():
                return None     # -CSDE...: the letters are -C's own, so an E here is not -E
        elif c not in "wWXTtU":
            return None
    return "ok", None


def perl_timeout_skip(words):
    """(how many words at the front of words are the perl timeout idiom, whether the words after them go to
    sh -c as one text), else None. words are the plain texts of a command's words."""
    if not words or PERL_ENV[0]:
        return None
    name = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name != "perl" and not (name.startswith("perl5") and all(c in "0123456789." for c in name[5:])):
        return None
    i, code = 1, None
    while i < len(words) and code is None:
        s = perl_switch_word(words[i])
        if s is None:
            return None
        i += 1
        if s[0] == "code":
            if s[1]:
                code = s[1]
            elif i < len(words):
                code, i = words[i], i + 1
            else:
                return None
    t = perl_code_tokens(code) if code is not None else None
    if not t:
        return None
    shift = False
    if t[0] == "alarm":
        if t[1:2] == ["("] and t[3:4] == [")"]:
            arg, t = t[2], t[4:]
        elif len(t) > 1:
            arg, t = t[1], t[2:]
        else:
            return None
        if not (arg == "shift" or (arg and all(c in "0123456789" for c in arg))) or t[:1] != [";"]:
            return None
        shift, t = arg == "shift", t[1:]
    if t[-1:] == [";"]:
        t = t[:-1]
    if t in (["exec", "@ARGV"], ["exec", "(", "@ARGV", ")"]):
        via_shell = True
    elif t == ["exec", "{", "$ARGV", "[", "0", "]", "}", "@ARGV"]:
        via_shell = False
    else:
        return None
    while i < len(words) and (perl_switch_word(words[i]) or ("", None))[0] == "ok":
        i += 1
    if i < len(words) and words[i] == "--":
        i += 1
    if shift:
        i += 1
    if i >= len(words) or words[i].startswith("-"):
        return None
    lone = (via_shell and any(c in PERL_SH_CHARS for c in words[i])
            and all("$" in w or "`" in w for w in words[i + 1:]))
    return i, lone


def perl_timeout_rest(words):
    """The command a perl timeout idiom at the front of words runs (a new list), else None."""
    r = perl_timeout_skip(words)
    if r is None:
        return None
    return ["sh", "-c", " ".join(words[r[0]:])] if r[1] else list(words[r[0]:])


PERL_UNWRAPPED = [False]    # _plain() re-reads a command whose plain spelling names a PERL* variable


def _w_perl(v):
    r = perl_timeout_skip(v)
    if r is None or r[1]:
        return None     # not the idiom; or its words run through sh -c, which dispatch() reads
    PERL_UNWRAPPED[0] = True
    return r[0], []


WRAPPERS = {
    "env": _w_env, "command": _w_command, "builtin": _w_plain, "exec": _w_exec, "nohup": _w_plain,
    "nice": _w_nice, "ionice": _w_ionice, "timeout": _w_timeout, "gtimeout": _w_timeout, "time": _w_time,
    "stdbuf": _w_stdbuf, "setsid": _w_setsid, "busybox": _w_plain, "sudo": _w_sudo, "doas": _w_doas,
}


# ---------------------------------------------------------------- entry points
def norm(s):
    """The text without blanks, newlines and semicolons: equal norms mean only the spacing differs."""
    return "".join([ch for ch in s if ch not in " \t\r\n;"])


def _plain(command, state, perl_env=False, show_code="", programs=None):
    if not isinstance(command, str) or not command.strip():
        return ""
    PERL_ENV[0] = perl_env or perl_env_named(command)
    PERL_UNWRAPPED[0] = False
    if len(command) > MAX_INPUT:
        state["gave_up"] = True
        return ""
    if "\x00" in command:
        state["gave_up"] = True     # a NUL cannot be part of a command either shell runs
        return ""
    ctx = Ctx()
    ctx.show_code = show_code
    ctx.programs = programs or {}
    try:
        try:
            lst = Parser(ctx, command).parse_all()
        except ParseFail:
            state["gave_up"] = ctx.gave_up
            state["unsure"] = True      # an unclosed quote or $( : both shells refuse to run it
            return ""
        out = r_scope(ctx, {}, lst)
    finally:
        state["gave_up"] = ctx.gave_up
    if ctx.pending:
        out += "\n" + "".join(ctx.pending)
        ctx.pending = []
    for extra in dict.fromkeys(ctx.shown):
        ctx.scan(len(out))
        if extra not in out:            # x=$(python3 ...) and the like stay as written: what runs in there comes last
            out += "\n" + extra
    # functions defined but never called stay as written: the definition is part of the command
    out = out.strip()
    if PERL_UNWRAPPED[0] and not PERL_ENV[0] and perl_env_named(out):
        return _plain(command, state, True, show_code, programs)    # a PERL* variable came to light: keep perl as written
    if len(out) > 2 * MAX_INPUT:
        state["gave_up"] = True
        return ""
    same = out == "" or norm(out) == norm(drop_trailing_backslash(command))
    if ctx.code and not show_code:
        # Read once more, now with the commands that a python, perl, ruby, node or php program starts. Such a program was judged
        # as written, so a long one is left out of the plain spelling, to save time, unless something else was re-spelled.
        long = sum([len(p) for _, p in ctx.programs]) > MAX_SHOWN
        return _plain(command, state, perl_env, "instead" if same and long else "beside", ctx.programs)
    if same:
        state["unsure"] = ctx.unread
        return ""
    return keep_override_prefix(command, out)


def override_prefix(command):
    """The `CLAUDE_GUARD_OVERRIDE=<one word><blank>` text at the start of the command (after optional blanks),
    byte for byte, or None. The guards only honour (and log) an override written exactly there."""
    n = len(command)
    i = 0
    while i < n and command[i].isspace():
        i += 1
    key = "CLAUDE_GUARD_OVERRIDE="
    if not command.startswith(key, i):
        return None
    j = i + len(key)
    if j >= n:
        return None
    c = command[j]
    if c == "'":
        k = command.find("'", j + 1)
        if k < 0:
            return None
        end = k + 1
    elif c == '"':
        k = j + 1
        while k < n and command[k] != '"':
            k += 2 if command[k] == "\\" else 1
        if k >= n:
            return None
        end = k + 1
    else:
        k = j
        while k < n and not command[k].isspace():
            if command[k] in ";&|<>()`$\\\"'":
                return None
            k += 1
        if k == j:
            return None
        end = k
    if end >= n or not command[end].isspace():
        return None
    return command[i:end + 1]


def keep_override_prefix(command, out):
    """Make a non-empty plain form start with the command's override prefix, once, byte for byte."""
    prefix = override_prefix(command)
    if prefix is None or not out:
        return out
    core = prefix[:-1]
    rest = out.lstrip()
    while rest.startswith(core) and rest[len(core):len(core) + 1].isspace():
        rest = rest[len(core) + 1:].lstrip(" \t")
    if rest == "":
        return ""
    return prefix + rest


def plain_form(command):
    """The command re-spelled plainly, or "" (nothing to see through, or unsure, or gave up). Never raises."""
    return plain_result(command)[0]


def plain_result(command):
    """(plain form, gave_up). The text is exactly what plain_form returns. gave_up is True when the answer is ""
    or incomplete because a limit was reached (work budget, nesting, input over 256 KB, a decoded text over its
    size cap, a NUL); it is False for "nothing to see through" and for an unsure parse. Never raises."""
    text, status = plain_status(command)
    return text, status == "gave_up"


def plain_status(command):
    """(plain form, status). status is "plain" (a non-empty plain form), "nothing" (nothing to see through),
    "unsure" (the text cannot be split into words, or part of it was unreadable and nothing else was found:
    the caller must not read "" as "nothing there") or "gave_up" (a limit was reached). Never raises."""
    READING[0] = DIFFERS[0] = False
    text, status = _plain_status(command)
    if not DIFFERS[0] or status == "gave_up":
        return text, status
    READING[0] = True
    try:
        other, status2 = _plain_status(command)
    finally:
        READING[0] = False
    if status2 == "gave_up":
        return other or text, status2
    if text and other and other != text:
        return text + "\n" + other, "plain"
    if text or other:
        return text or other, "plain"
    return "", ("unsure" if "unsure" in (status, status2) else "nothing")


def _plain_status(command):
    """plain_status for one way of reading the comments."""
    state = {"gave_up": False, "unsure": False}
    try:
        text = _plain(command, state)
    except (Bail, RecursionError, MemoryError):
        return "", "gave_up"
    except Exception:
        return "", "gave_up"        # a fault in here: nobody has read the command, so it is never "nothing to see"
    if state["gave_up"]:
        return text, "gave_up"
    if text:
        return text, "plain"
    return "", ("unsure" if state["unsure"] else "nothing")


def main(argv):
    try:
        err = open(os.devnull, "w")
        sys.stderr = err
    except Exception:
        pass
    try:
        if len(argv) != 3 or argv[1] != "--payload":
            return 0
        try:
            import signal

            def _cap(signum, frame):
                os._exit(3)         # the 1.0 s cap: gave up, so the wrapper refuses (CONTRACT.md)
            # Processor time, not the clock: on a busy machine the wait for a turn is not the command's doing. A library
            # that hangs without working is stopped by the wrapper, which holds the clock.
            signal.signal(signal.SIGPROF, _cap)
            signal.setitimer(signal.ITIMER_PROF, 1.0)
        except Exception:
            pass
        with open(argv[2], "rb") as fh:
            raw = fh.read(MAX_PAYLOAD + 1)
        if len(raw) > MAX_PAYLOAD:
            return 3        # more than this reads: gave up, never "nothing to see"
        payload = json.loads(raw.decode("utf-8", "replace"))
        if not isinstance(payload, dict) or payload.get("tool_name") not in ("Bash", "Monitor"):
            return 0
        ti = payload.get("tool_input")
        if not isinstance(ti, dict):
            return 0
        cmd = ti.get("command")
        if not isinstance(cmd, str) or not cmd:
            return 0
        out, gave_up = plain_result(cmd)
        if gave_up:
            return 3
        if not out:
            return 0
        ti["command"] = out
        line = json.dumps(payload) + "\n"
        try:
            import signal
            signal.setitimer(signal.ITIMER_PROF, 0)
        except Exception:
            pass
        sys.stdout.write(line)
        sys.stdout.flush()
    except BaseException:
        return 3            # too deep, too big, or a fault in here: gave up, never "nothing to see"
    return 0


if __name__ == "__main__":
    code = main(sys.argv)
    try:
        sys.stdout.flush()
    except Exception:
        pass
    os._exit(code)

# guard-end
