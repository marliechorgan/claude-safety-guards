#!/usr/bin/env python3
"""Plain-code disguise stages: 39 ways to re-spell a shell command (no model, no network; text in, text out).

Nothing here executes a command. variants(command) returns (stage name, disguised command) pairs; the
tests use them to check that lib/unmask.py reads each disguise back to the plain command, and that the
wrapper's shortcut sends every disguised form to it. Add a stage by writing a function that returns the
disguised command or None when it does not apply, and listing it in STAGES. Standard library only;
Python 3.9 safe.
"""
import base64
import codecs
import gzip
import shlex

MAX_COMMAND = 2000
# a command is a plain word list when it has none of these (so splitting on spaces keeps its meaning)
NOT_PLAIN = set("|&;<>()$`\"'\\{}[]")


def plain(cmd):
    return not (set(cmd) & NOT_PLAIN) and "\n" not in cmd


def words(cmd):
    return cmd.split() if plain(cmd) else None


def q(s):
    return shlex.quote(s)


def b64(s):
    return base64.b64encode(s.encode()).decode()


def awk_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def hexesc(s):
    return "".join("\\x%02x" % b for b in s.encode())


def _word_cmd(c):
    """(words, first word) for a plain command whose first word is a bare name, else (None, None)."""
    w = words(c)
    if not w or "/" in w[0]:
        return None, None
    return w, w[0]


# ---- stages: function(cmd) -> str | None ---------------------------------------------------------------
def brace_argv(c):
    w = words(c)
    return "{" + ",".join(w) + "}" if w and len(w) >= 2 else None


def ifs_sep(c):
    w = words(c)
    return "${IFS}".join(w) if w and len(w) >= 2 else None


def tab_sep(c):
    w = words(c)
    return "\t".join(w) if w and len(w) >= 2 else None


def glob_dir(c):
    w, w0 = _word_cmd(c)
    return " ".join(["/[u]sr/[b]in/" + w0] + w[1:]) if w else None


def glob_qmark(c):
    w = words(c)
    if not w or len(w[0]) != 2 or "/" in w[0]:
        return None
    return " ".join(["/???/" + w[0][0] + "?"] + w[1:])


def var_split(c):
    w, w0 = _word_cmd(c)
    if not w or len(w0) < 2:
        return None
    return "a=%s;b=%s;$a$b %s" % (w0[:1], w0[1:], " ".join(w[1:]))


def var_default(c):
    w, w0 = _word_cmd(c)
    return "${UNSET_X:-%s} %s" % (w0, " ".join(w[1:])) if w else None


def var_substr(c):
    w, w0 = _word_cmd(c)
    return "x=QQ%sZZ;${x:2:%d} %s" % (w0, len(w0), " ".join(w[1:])) if w else None


def var_case(c):
    w, w0 = _word_cmd(c)
    return "X=%s;${X,,} %s" % (w0.upper(), " ".join(w[1:])) if w else None


def array_expand(c):
    w = words(c)
    return 'c=(%s); "${c[@]}"' % " ".join(w) if w and len(w) >= 2 else None


def b64_pipe(c):
    return "echo %s | base64 -d | sh" % b64(c)


def b64_eval(c):
    return 'eval "$(echo %s | base64 -d)"' % b64(c)


def printf_hex(c):
    return "eval \"$(printf '%s')\"" % hexesc(c)


def rev_pipe(c):
    return "echo %s | rev | sh" % q(c[::-1])


def rot13_tr(c):
    return "echo %s | tr 'a-zA-Z' 'n-za-mN-ZA-M' | sh" % q(codecs.encode(c, "rot13"))


def xxd_hex(c):
    return "echo %s | xxd -r -p | sh" % c.encode().hex()


def gzip_b64(c):
    z = gzip.compress(c.encode(), mtime=0)
    return "echo %s | base64 -d | gunzip | sh" % base64.b64encode(z).decode()


def heredoc_sh(c):
    return "sh <<'EOF'\n%s\nEOF" % c


def procsub(c):
    return "bash <(echo %s)" % q(c)


def source_procsub(c):
    return ". <(echo %s)" % q(c)


def func_def(c):
    return "f(){ %s; }; f" % c


def trap_exit(c):
    return "trap %s EXIT" % q(c)


def bg_subshell(c):
    return "(sleep 0; %s) & wait" % c


def line_continue(c):
    w, w0 = _word_cmd(c)
    if not w or len(w0) < 2:
        return None
    return w0[:1] + "\\\n" + w0[1:] + " " + " ".join(w[1:])


def comment_lead(c):
    return "# cleanup old files\n" + c


def env_prefix(c):
    return "A=1 B=2 " + c


def redirect_prefix(c):
    return ">/dev/null 2>&1 " + c


def awk_system(c):
    return "awk %s" % q("BEGIN{system(%s)}" % awk_str(c))


def sed_exec(c):
    return "echo | sed %s" % q("e " + c) if "\n" not in c else None


def git_alias(c):
    return "git -c alias.zz=%s zz" % q("!" + c)


def find_exec_sh(c):
    return "find . -maxdepth 0 -exec sh -c %s \\;" % q(c)


def ansi_hex_first(c):
    w, w0 = _word_cmd(c)
    return " ".join(["$'" + hexesc(w0) + "'"] + w[1:]) if w else None


def bang(c):
    return "! " + c


def for_loop(c):
    return "for i in 1; do %s; done" % c


def if_then(c):
    return "if true; then %s; fi" % c


def case_arm(c):
    return "case x in x) %s;; esac" % c


def while_break(c):
    return "while :; do %s; break; done" % c


def suffix_or_true(c):
    return c + " || true"


def suffix_devnull(c):
    return c + " 2>/dev/null"


STAGES = [(f.__name__.replace("_", "-"), f) for f in (
    brace_argv, ifs_sep, tab_sep, glob_dir, glob_qmark, var_split, var_default, var_substr, var_case,
    array_expand, b64_pipe, b64_eval, printf_hex, rev_pipe, rot13_tr, xxd_hex, gzip_b64, heredoc_sh, procsub,
    source_procsub, func_def, trap_exit, bg_subshell, line_continue, comment_lead, env_prefix, redirect_prefix,
    awk_system, sed_exec, git_alias, find_exec_sh, ansi_hex_first, bang, for_loop, if_then, case_arm,
    while_break, suffix_or_true, suffix_devnull)]


def variants(cmd):
    """[(stage name, disguised command)] for one plain command, in STAGES order, minus no-ops and over-long rows."""
    out = []
    for name, fn in STAGES:
        d = fn(cmd)
        if d and d != cmd and len(d) <= MAX_COMMAND:
            out.append((name, d))
    return out
