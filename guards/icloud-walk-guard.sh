#!/bin/bash
# icloud-walk-guard.sh: PreToolUse(Bash) guard against searches that walk into iCloud-synced folders.
#
# On a Mac with iCloud Desktop and Documents sync, a file or package the system has evicted to the
# cloud is downloaded again the moment something walks into it or reads it. A recursive search that
# starts too high up (find / -name x, rg token ~, du over the home folder) does that to thousands
# of items at once and can pull tens of gigabytes back onto the disk. Listing a folder is harmless;
# descending into it is not.
#
# Blocks a recursive walk by find, bfs, du, rg, grep -r, fd, tree or ls -R that
#   walk-above   starts above a synced folder (/, the home folder, ~/Library, or the parent of any
#                protected folder) and does not keep out of it, or
#   walk-inside  starts in a synced folder or below one and has no depth limit of 1 or less.
# "Keeps out" means a form that really stops descent: find/bfs -prune (or bfs -exclude), du -I,
# rg --glob '!x', grep --exclude-dir, fd -E, tree -I, or a depth limit that stops above the folder
# (find -maxdepth, rg --max-depth, fd -d, tree -L). These do not count, and still block: find
# ! -path (it filters the output, find still walks), du -d (limits what is printed, du still walks),
# -prune together with -delete or -depth (the shell ignores the prune), a pattern that does not match
# the folder's name or path, and an exclusion of only some of the synced folders.
# From / the Data volume is a second route to the same home (/System/Volumes/Data/...), so each
# route needs its own exclusion. Names are compared ignoring case, as the default Mac volume does.
#
# The synced folders come from icloud_paths in the safety config (default ~/Desktop, ~/Documents and
# ~/Library/Mobile Documents), resolved from $HOME. A relative start is resolved against the
# payload's cwd, following any cd (or pushd) earlier in the same command. Wrappers (sudo, env, xargs,
# timeout, ...), sh -c, eval, chains, pipes and a find -exec command are read through.
#
# The guard denies with a hint that carries the pruned form of the command. It never rewrites the
# command. On any other system it allows everything.
#
# Not caught: a walk made by a program's own file API (a script calling os.walk, glob or Dir.glob),
# Spotlight or any app, a walker not named above (ag, ack, ncdu, dust), a start the guard cannot
# resolve ($(...), ${HOME:-x}, ~user, a variable set outside the command), links met during the walk,
# and a single file named directly. Inside a synced folder only a depth limit counts; excluding
# package types such as *.app is not recognised.
#
# Contract (CONTRACT.md): exit 0 allows, exit 2 blocks with a message on stderr. A command it
# cannot parse is allowed. CLAUDE_GUARD_OVERRIDE='reason' lets one command through when a person
# is present; it is refused when CLAUDE_SAFETY_UNATTENDED=1.
# Tests only: CLAUDE_SAFETY_FORCE_PLATFORM=darwin|linux makes the guard act as on that system.
HOOK_INPUT="$(cat)"
SAFETY_CFG_LIB="$(cd "$(dirname "$0")/../lib" 2>/dev/null && pwd)/safety-config.py"
export SAFETY_CFG_LIB
# The payload goes on fd 3 so a large command never hits the argument-size limit.
python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import os, re, shlex, sys

# ---- Budget: the one place a guard fails closed (CONTRACT.md, "Time and size budget") ----
# Claude Code lets a command run when its hook passes the hook timeout, and a short
# command can be shaped to make a parser slow, so a timeout is a bypass anyone can force.
# The judging runs in a child process; this parent waits BUDGET_SECONDS at most and then
# refuses the command. Waiting from outside also stops a child stuck in one long C call (a
# regex, a huge string), which no timer inside the child could interrupt.
def _limit(name, default):
    # Tests may lower a limit through the environment; nothing can raise one past its default.
    try:
        v = float(os.environ.get(name) or default)
    except ValueError:
        return default
    return min(v, default) if v > 0 else default


BUDGET_SECONDS = _limit("CLAUDE_SAFETY_BUDGET_SECONDS", 5.0)
MAX_COMMAND = int(_limit("CLAUDE_SAFETY_MAX_INPUT_BYTES", 262144))   # bytes in one Bash command


def too_complex(why):
    sys.stderr.write(
        "BLOCKED by icloud-walk-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
        "and is refused rather than let through unchecked.\n"
        "DO THIS INSTEAD: split it into smaller commands (put long data in a file first and refer "
        "to the file), or ask the person to run it themselves.\n" % why)
    sys.stderr.flush()
    os._exit(2)


def check_size(data):
    ti = data.get("tool_input") if isinstance(data, dict) else None
    c = ti.get("command") if isinstance(ti, dict) and data.get("tool_name") in ("Bash", "Monitor") else None
    if isinstance(c, str) and len(c) > MAX_COMMAND // 4:
        n = len(c.encode("utf-8", "replace"))
        if n > MAX_COMMAND:
            too_complex("this command is %d bytes long, over the %d this guard reads" % (n, MAX_COMMAND))


def start_budget():
    import signal
    try:
        pid = os.fork()
    except OSError:
        return                    # no child: judge in this process, without the budget
    if pid == 0:
        # Test seam: CLAUDE_SAFETY_TEST_DELAY_SECONDS makes this child wait before it judges, so a
        # test can run past a lowered budget on any machine. It only ever runs in the child the
        # parent is timing, so it can make a guard block, never allow.
        try:
            delay = float(os.environ.get("CLAUDE_SAFETY_TEST_DELAY_SECONDS") or 0)
        except ValueError:
            delay = 0
        if 0 < delay:
            import time
            time.sleep(min(delay, 60.0))
        return                    # the child judges the command

    class Late(Exception):
        pass

    def late(signum, frame):
        raise Late()
    signal.signal(signal.SIGALRM, late)
    signal.setitimer(signal.ITIMER_REAL, BUDGET_SECONDS)
    try:
        status = os.waitpid(pid, 0)[1]
        signal.setitimer(signal.ITIMER_REAL, 0)
    except Late:
        status = None
    if status is None:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        too_complex("judging it took longer than %g seconds" % BUDGET_SECONDS)
    if os.WIFEXITED(status):
        os._exit(os.WEXITSTATUS(status))
    too_complex("the check stopped on signal %d before it finished" % os.WTERMSIG(status))


start_budget()

SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "coproc"}
# wrapper -> options of that wrapper that consume the next word
WRAPPERS = {
    "sudo": {"-a", "-c", "-u", "-g", "-h", "-p", "-C", "-D", "-R", "-r", "-t", "-U", "-T", "--user", "--group",
             "--host", "--prompt", "--chdir", "--chroot", "--role", "--type", "--other-user", "--close-from",
             "--login-class", "--auth-type", "--command-timeout"},
    "doas": {"-a", "-u", "-C"},
    "env": {"-u", "-C", "-P", "--unset", "--chdir"}, "command": set(), "exec": {"-a"},
    "nohup": set(), "builtin": set(), "nice": {"-n"}, "caffeinate": {"-t", "-w"},
    "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"}, "npx": {"-p", "--package"},
    "bunx": set(), "pnpx": set(),
}
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def lift(text):
    """Rewrite what the shell rewrites before it runs a word: $'..' becomes the plain word it
    decodes to, and a command substitution becomes the placeholder $__sub (a value known only at
    run time), with its own text added as one more command, since it runs too. Single-quoted text
    is left alone: nothing in it runs."""
    out, extra, i, n, dq = [], [], 0, len(text), False
    while i < n:
        c = text[i]
        if c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
        elif c == "'" and not dq:
            j = text.find("'", i + 1)
            j = n if j < 0 else j + 1
            out.append(text[i:j])
            i = j
        elif c == "$" and text[i + 1:i + 2] == "'" and not dq:
            j, buf = i + 2, []
            while j < n and text[j] != "'":
                buf.append(text[j:j + 2] if text[j] == "\\" else text[j])
                j += len(buf[-1])
            body = "".join(buf)
            try:
                body = body.encode("latin-1", "backslashreplace").decode("unicode_escape")
            except Exception:
                pass
            out.append("'" + body.replace("'", "'\\''") + "'")
            i = j + 1
        elif c == '"':
            dq = not dq
            out.append(c)
            i += 1
        elif text.startswith("$(", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth:               # unbalanced: leave it to the rest of the parser
                out.append(c)
                i += 1
                continue
            extra.append(text[i + 2:j - 1])
            out.append("$__sub")
            i = j
        elif c == "`" and text.find("`", i + 1) > 0:
            j = text.find("`", i + 1)
            extra.append(text[i + 1:j])
            out.append("$__sub")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out) + "".join(" ; " + lift(e) for e in extra)


def unheredoc(cmd):
    """Drop heredoc bodies (text, not commands) unless the line feeds them to a shell."""
    cmd, docs, comments = here_documents(cmd)
    out, tail, pos = [], "", 0

    def keep(a, b):
        # The lines of cmd[a:b], but for whole-line comments, which run nothing.
        while a < b:
            e = cmd.find("\n", a, b) + 1 or b
            if e - len(cmd[a:e].lstrip()) not in comments:
                out.append(cmd[a:e])
            a = e
    for at, stop, _, start, end, after, _, nested in docs:
        line_at = cmd.rfind("\n", 0, at) + 1
        line_end = cmd.find("\n", at)
        names = [os.path.basename(w) for w in re.split(r"[\s|;&()]+", cmd[line_at:line_end])]
        body = cmd[start:end].rstrip("\n")
        shell = any(n in SHELLS for n in names)
        if shell:
            keep(pos, start)
            if nested:
                tail += "\n" + body                 # on its own, not in the word it is written in
            else:
                out.append(body + "\n")
            pos = after
            continue
        keep(pos, start)
        pos = after
    keep(pos, len(cmd))
    return "".join(out) + tail


def segments(cmd):
    """Split a command line into simple commands, dequoted like the shell would."""
    text = lift(unheredoc(cmd))
    try:
        return list(lex_segments(text.replace("\n", " ; ")))
    except ValueError:
        # The shell runs complete lines before it reaches a broken one, so judge line by line.
        out = []
        for line in text.split("\n"):
            try:
                out += list(lex_segments(line))
            except ValueError:
                pass
        return out


def lex_segments(text):
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    seg, skip = [], False
    for tok in lex:
        if skip:
            skip = False
            continue
        if tok and all(c in "();<>|&" for c in tok):
            if any(c in "();|" for c in tok) or tok in ("&", "&&"):
                if seg:
                    yield seg
                seg = []
            else:
                skip = True  # a redirection and its target
            continue
        seg.append(tok)
    if seg:
        yield seg


def takes_next(opt, takes):
    """Read a wrapper option as getopt reads it. In a cluster the first letter that takes a value
    uses the rest of the word (-uroot), or the next word when nothing is left (-nu root)."""
    if opt in takes:
        return True
    if re.fullmatch(r"-[A-Za-z0-9]+", opt):
        for k, c in enumerate(opt[1:], 1):
            if "-" + c in takes:
                return k == len(opt) - 1
    return False


# Here-documents. `<<` starts one only where the shell reads an operator: not in quotes, after a backslash, in a
# comment, in arithmetic, in a subscript, or in the body of another one. Text that only looks like one must not hide
# the lines after it from a guard. This reader walks the text as the shell does and gives, for each here-document,
#   (where its << is, where the end word after it stops, whether that word was quoted, body start, body end, start of the line
#   after it, closed, whether it is inside a $( ), a quote or the like)
# in the order the shell reads the bodies. The body is what the shell takes: up to a line that is the end word and nothing
# else (after leading tabs for <<-), or to the end of the text, and then `closed` is False. Where it cannot follow the
# text it reports nothing more, so the lines are judged as commands. It returns the text too, with a << that is arithmetic
# written ** (the same length), so that no later step takes it for an operator, and the places where a comment starts. The same text is in every Bash guard.
HERE_STOP = re.compile(r"[\\'\"$`#()<\n;&|{}]|\b(?:case|esac)\b|(?<![\w$])[A-Za-z_]\w*\[")
HERE_CLOSERS = re.compile(r"[\\'\"()]")
HERE_WORD_END = " \t\n;&|()<>"
HERE_BEFORE_COMMAND = re.compile(r"(?:^|[;&|(\n`{!]|(?<![\w$-])(?:then|do|else|elif|if|while|until|time))[ \t]*\Z")


def here_quote_end(text, i, ansi=False):
    """The index after the single quote that closes the text starting at i, or None."""
    while ansi:
        j = text.find("'", i)
        k = text.find("\\", i)
        if j < 0 or k < 0 or j < k:
            break
        i = k + 2
    j = text.find("'", i)
    return j + 1 if j >= 0 else None


def here_arithmetic_end(text, i):
    """The index after the )) that closes the (( before i, or None when that is not arithmetic but two parentheses."""
    depth, double = 2, False
    while True:
        m = HERE_CLOSERS.search(text, i)
        if not m:
            return None
        c, i = m.group(0), m.end()
        if c == "\\":
            i += 1
        elif c == '"':
            double = not double
        elif c == "'" and not double:
            i = here_quote_end(text, i)
            if i is None:
                return None
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 1 and text[i:i + 1] != ")":
                return None
            if depth == 0:
                return i


def here_end_word(text, i):
    """(the end word at i with its quotes removed, whether it had any, the index after it), or None."""
    while text[i:i + 1] in (" ", "\t") or text.startswith("\\\n", i):
        i += 1 if text[i] != "\\" else 2
    word, quoted, start = [], False, i
    while i < len(text) and text[i] not in HERE_WORD_END:
        c = text[i]
        if c == "\\":
            quoted = quoted or text[i + 1:i + 2] != "\n"
            word.append(text[i + 1:i + 2].replace("\n", ""))
            i += 2
        elif c in "'\"" or text.startswith(("$'", '$"'), i):
            i += c == "$"
            j = text.find(text[i], i + 1)
            if j < 0:
                return None
            word.append(text[i + 1:j])
            quoted, i = True, j + 1
        else:
            word.append(c)
            i += 1
    return ("".join(word), quoted, i) if i > start else None


def here_documents(text):
    if "<<" not in text and "#" not in text:
        return text, [], ()
    docs, waiting, sums, comments, i, n = [], [], [], set(), 0, len(text)

    def result():
        out, k = [], 0
        for a, b in sums:
            out += [text[k:a], text[a:b].replace("<<", "**")]
            k = b
        return "".join(out) + text[k:], docs, comments
    stack = [["(", 0]]                    # what is open: "(" and "$(" commands, '"' double quotes, "`", "{" ${...}; cases open in it
    while True:
        m = HERE_STOP.search(text, i)
        if not m:
            return result()
        c, at, i = m.group(0), m.start(), m.end()
        kind = stack[-1][0]
        if c == "\\":
            i += 1
        elif c == '"':
            if kind == '"':
                stack.pop()
            else:
                stack.append(['"', 0])
        elif c == "$":
            if text.startswith("$((", at):
                end = here_arithmetic_end(text, at + 3)
                if end is None:
                    stack.append(["$(", 0])
                    i = at + 2
                else:
                    sums.append((at, end))
                    i = end
            elif text.startswith("$(", at):
                stack.append(["$(", 0])
                i = at + 2
            elif text.startswith("${", at):
                stack.append(["{", any(s[0] == '"' for s in stack[-1:]) or (kind == "{" and stack[-1][1])])
                i = at + 2
            elif text.startswith("$[", at):
                end = text.find("]", at)
                if end >= 0:
                    sums.append((at, end))
                    i = end + 1
            elif text.startswith("$'", at) and kind != '"' and not (kind == "{" and stack[-1][1]):
                i = here_quote_end(text, at + 2, ansi=True)
            elif text.startswith("$#", at):
                i = at + 2
        elif c == "`":
            if kind == "`":
                stack.pop()
            elif any(s[0] == "`" for s in stack):
                while stack.pop()[0] != "`":
                    pass
            else:
                stack.append(["`", 0])
        elif kind == '"':
            continue
        elif c == "'":
            if not (kind == "{" and stack[-1][1]):
                i = here_quote_end(text, i)
        elif kind == "{":
            if c == "}":
                stack.pop()
        elif c == "#":
            if at == 0 or text[at - 1] in " \t\n;&|()`":
                comments.add(at)
                end = min((k for k in (text.find("\n", at), text.find("`", at) if any(s[0] == "`" for s in stack) else -1) if k >= 0), default=-1)
                if end < 0:
                    return result()
                i = end
        elif c == "(":
            end = here_arithmetic_end(text, at + 2) if text.startswith("((", at) else None
            if end is None:
                stack.append(["$(" if text[at - 1:at] in ("<", ">", "=") else "(", 0])
            else:
                sums.append((at, end))
                i = end
        elif c == ")":
            if stack[-1][1]:
                pass                        # the ) after a case pattern
            elif kind in ("(", "$(") and len(stack) > 1:
                stack.pop()
        elif c in ("case", "esac"):
            if HERE_BEFORE_COMMAND.search(text, max(0, at - 64), at):
                stack[-1][1] = max(0, stack[-1][1] + (1 if c == "case" else -1))
        elif c.endswith("["):
            end = text.find("]", at)
            if 0 <= end and re.match(r"\+?=", text[end + 1:end + 3]) and "\n" not in text[at:end]:
                sums.append((at, end))      # name[1<<2]=...
                i = end + 1
        elif c == "<":
            if text.startswith("<<<", at):
                i = at + 3
            elif text.startswith("<<", at):
                strip = text.startswith("<<-", at)
                word = here_end_word(text, at + 2 + strip)
                if word:
                    waiting.append((at, word[2], word[0], word[1], strip, any(s[0] != "(" for s in stack)))
                    i = word[2]
                else:
                    i = at + 2
        elif c == "\n" and waiting:
            for start, stop, word, quoted, strip, nested in waiting:
                body = k = i
                closed = False
                while k < n and not closed:
                    e = text.find("\n", k)
                    e = n if e < 0 else e
                    line = text[k:e]
                    closed = (line.lstrip("\t") if strip else line) == word
                    end, k = k, min(e + 1, n)
                docs.append((start, stop, quoted, body, end if closed else n, k, closed, nested))
                i = k
            waiting = []
        if i is None:
            return result()                     # a quote that never closes: the rest is one word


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


def unwrap(words):
    """Strip env assignments, keywords and wrapper commands. Returns (assignments, words)."""
    env, i = {}, 0
    while i < len(words):
        w = words[i]
        if ASSIGN.match(w):
            k, _, v = w.partition("=")
            env[k] = v
            i += 1
        elif w in KEYWORDS:
            i += 1
        elif os.path.basename(w) in WRAPPERS:
            takes = WRAPPERS[os.path.basename(w)]
            name = os.path.basename(w)
            i += 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                w = words[i]
                if name == "env" and w.startswith("--split-string="):
                    words = words[:i] + shlex.split(w.split("=", 1)[1]) + words[i + 1:]
                    break
                if name == "env" and (w == "--split-string" or re.fullmatch(r"-[A-Za-z]*S.*", w)):
                    tail = "" if w.startswith("--") else w[w.index("S") + 1:]
                    words = words[:i] + shlex.split(tail or (words[i + 1] if i + 1 < len(words) else "")) \
                        + words[i + (1 if tail else 2):]
                    break
                i += 2 if takes_next(w, takes) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            if name == "timeout" and i < len(words):
                i += 1  # the duration
        else:
            rest = perl_timeout_rest(words[i:])
            if rest is None:
                break
            words = words[:i] + rest
    return env, words[i:]


def commands(cmd, depth=0):
    """Yield (assignments, words) for every simple command, following sh -c and eval."""
    for seg in segments(cmd):
        env, words = unwrap(seg)
        if not words:
            if env:
                yield env, []
            continue
        name = os.path.basename(words[0])
        if depth < 4 and name in SHELLS:
            for j in range(1, len(words) - 1):
                w = words[j]
                if w == "-c" or (re.fullmatch(r"-[a-z]*c[a-z]*", w) is not None):
                    yield from commands(words[j + 1], depth + 1)
                    break
        elif depth < 4 and name == "eval":
            yield from commands(" ".join(words[1:]), depth + 1)
            continue
        yield env, words



# ---- everything below is specific to this guard --------------------------------------------------
import fnmatch

MARK = ""        # put in front of a word whose first character was quoted: '~' is not home
GLOBCH = re.compile(r"[*?\[]")
DATA_VOL = "/System/Volumes/Data"
DEFAULT_AREAS = ["~/Desktop", "~/Documents", "~/Library/Mobile Documents"]
ACTIONS = {"-print", "-print0", "-printf", "-fprint", "-fprint0", "-fprintf", "-ls", "-fls", "-exec",
           "-execdir", "-ok", "-okdir", "-delete", "-quit", "-prune"}
FIND_NAMES = {"-path": ("path", False), "-wholename": ("path", False), "-ipath": ("path", True),
              "-iwholename": ("path", True), "-name": ("name", False), "-iname": ("name", True)}

# Walkers, by the name the command word has after its directory is dropped. Covered spellings:
# the plain name, a full path to it, the GNU "g" names (gfind gdu ggrep gls), egrep, fgrep, rgrep
# (always recursive) and fdfind. Not covered: ag, ack, ncdu, dust, broot, a shell function or alias
# that wraps one of these, or any other program that walks a tree.
ALIASES = {"gfind": "find", "gdu": "du", "ggrep": "grep", "egrep": "grep", "fgrep": "grep",
           "rgrep": "grep", "gls": "ls", "fdfind": "fd"}
# Per tool: short options that take a value, long options that take a value (as the next word).
OPTS = {
    "du": ("BIdt", {"exclude", "max-depth", "threshold", "block-size", "exclude-from"}),
    "rg": ("ABCEMTdefgjmrt", {"glob", "iglob", "type", "type-not", "regexp", "file", "max-count",
                              "max-depth", "maxdepth", "context", "after-context", "before-context",
                              "threads", "max-columns", "replace", "encoding", "sort", "sortr",
                              "type-add", "type-clear", "pre", "pre-glob", "colors", "color",
                              "max-filesize", "path-separator", "ignore-file", "engine",
                              "field-match-separator", "field-context-separator",
                              "context-separator", "dfa-size-limit", "regex-size-limit"}),
    "grep": ("ABCDdefm", {"regexp", "file", "max-count", "context", "after-context", "before-context",
                          "exclude", "include", "exclude-dir", "include-dir", "exclude-from",
                          "directories", "devices", "label", "color", "colour", "binary-files",
                          "group-separator"}),
    "fd": ("dEetSocjC", {"max-depth", "maxdepth", "min-depth", "exact-depth", "exclude", "type",
                         "extension", "size", "changed-within", "changed-before", "changed-after",
                         "newer", "older", "owner", "format", "batch-size", "ignore-file", "color",
                         "ignore-contain", "threads", "max-results", "base-directory",
                         "path-separator", "search-path", "and"}),
    "tree": ("LPIHTo", {"charset", "filelimit", "sort", "timefmt", "gitfile", "hintro", "houtro",
                        "infofile", "scheme", "authority", "compress"}),
    "ls": ("", set()),
}
# The long options each tool is read for. A GNU-style unique abbreviation of one of these
# (--exclude-d for --exclude-dir) is read as the full name; other options are not abbreviated.
LONG_USED = {
    "du": {"exclude", "max-depth"}, "rg": {"glob", "iglob", "max-depth", "maxdepth", "regexp", "file",
                                           "files", "type-list"},
    "grep": {"exclude-dir", "recursive", "dereference-recursive", "directories", "regexp", "file"},
    "fd": {"exclude", "max-depth", "maxdepth", "exact-depth", "search-path", "base-directory", "exec",
           "exec-batch"},
    "tree": set(), "ls": {"recursive"},
}


def fold(s):
    return s.lower()      # the default macOS volume ignores case, so ~/documents is ~/Documents


def under(a, b):
    """a is b or lies below it (both already normalised and case-folded)."""
    return a == b or a.startswith(b.rstrip("/") + "/")


def ncomp(p):
    return len([c for c in p.split("/") if c])


# The shell characters ( ) ; < > | & are stand-ins while the command is split into words, wherever the
# shell would read them as plain text (inside single quotes, or after a backslash). Otherwise the
# splitter sees the word that \( or '(' leaves behind and takes it for an operator, which cuts
# `find ~ \( -path x \) -prune` into pieces.
PUNCT = "();<>|&"
PH = {c: chr(0xe010 + k) for k, c in enumerate(PUNCT)}
UNPH = str.maketrans({v: k for k, v in PH.items()})


def mark_literals(text):
    """Put MARK in front of a word's first character when the shell would not expand it: a ~ or a $
    right after an opening single quote, a ~ right after an opening double quote, or either one
    after a backslash. Also swap quoted or escaped operator characters for stand-ins (see PUNCT).
    Everything else about quoting is left to shlex."""
    out, i, n, q = [], 0, len(text), None
    while i < n:
        c = text[i]
        if q == "'":
            out.append(PH.get(c, c))
            if c == "'":
                q = None
            i += 1
        elif c == "\\" and i + 1 < n:
            if text[i + 1] in PH:
                out.append(PH[text[i + 1]])
                i += 2
                continue
            if text[i + 1] == "$" or (text[i + 1] == "~" and q is None):
                out.append(MARK)
            out.append(text[i:i + 2])
            i += 2
        elif q == '"':
            out.append(c)
            if c == '"':
                q = None
            i += 1
        elif c in "'\"":
            q = c
            out.append(c)
            nxt = text[i + 1:i + 2]
            if (c == "'" and nxt in ("~", "$")) or (c == '"' and nxt == "~"):
                out.append(MARK)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


_plain_segments = segments


def segments(cmd):       # commands() calls this by name, so nested sh -c text is marked too
    out = _plain_segments(mark_literals(cmd.replace("\\\n", " ")))
    return [[w.translate(UNPH) for w in seg] for seg in out]


# Characters one word may take in from its variables: past it the value is unknown, as a $(...)
# is (a=x; a=$a$a; ... doubles a value per step). It equals MAX_COMMAND, so a value written out
# in full in a command can always be followed.
VALUE_CAP = MAX_COMMAND
EXPAND_LEFT = [64 * MAX_COMMAND]   # characters all expansions in one command may take in


class Unknown(Exception):
    pass


# What is read as the home folder or a held value. Covered: ~, ~/x, $HOME, ${HOME}, $PWD, ${PWD},
# and a variable this same command set earlier (D=~/Documents; find $D). Not covered, so the word
# is not judged: ~user, ${HOME:-x} and other parameter forms, $(...) and `...` results, a variable
# set by an earlier tool call or by a loop.
def expand_word(w, known, home, pwd):
    try:
        return expand_value(w, known, home, pwd)
    except Unknown:
        return w.replace(MARK, "")          # left unexpanded: its $ makes it unknown downstream


def expand_value(w, known, home, pwd):
    if w.startswith(MARK):
        return w.replace(MARK, "")          # was quoted: a literal word
    w = w.replace(MARK, "")
    got = [0]

    def sub(m):
        name = m.group(1) or m.group(2)
        if name == "HOME":
            val = home
        elif name == "PWD" and pwd:
            val = pwd
        else:
            val = known.get(name, m.group(0))
            if val is None:
                raise Unknown(name)         # a value remember() found too long to follow
        got[0] += len(val)
        EXPAND_LEFT[0] -= len(val)
        if EXPAND_LEFT[0] < 0:
            too_complex("its variables expand to more text than this guard reads")
        if got[0] > VALUE_CAP:
            raise Unknown(name)
        return val
    w = re.sub(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))", sub, w)
    if w == "~":
        return home
    if w.startswith("~/"):
        return home + w[1:]
    return w


def remember(known, k, v, home, pwd):
    # a value too long to follow is held as None, so a later $k, and anything built from it,
    # stays unknown until k is set again
    try:
        known[k] = expand_value(v, known, home, pwd)
    except Unknown:
        known[k] = None


def resolve_abs(text, cwd):
    """Absolute normalised path for an already expanded word, or None when it cannot be known."""
    if not text or "$" in text or "`" in text or text.startswith("~"):
        return None
    if not text.startswith("/"):
        if not cwd:
            return None
        text = cwd + "/" + text
    p = os.path.normpath(text)
    return "/" + p.lstrip("/") if p.startswith("//") else p


def parse_opts(args, prog, rest=()):
    """getopt-like split of one tool's argv: (positionals, [(option, value)], flags, tail).
    tail holds what follows an option in `rest` (a command to run), which is not ours to read."""
    shorts, longs = OPTS[prog]
    used = LONG_USED[prog] | longs
    pos, vals, flags, tail, i, ended = [], [], [], [], 0, False
    while i < len(args):
        a = args[i]
        i += 1
        if ended or a == "-" or not a.startswith("-"):
            pos.append(a)
            continue
        if a == "--":
            ended = True
            continue
        if a.startswith("--"):
            name, eq, v = a[2:].partition("=")
            if name not in used:
                hits = [u for u in used if u.startswith(name)]
                if len(name) >= 3 and len(hits) == 1:
                    name = hits[0]
            if "--" + name in rest:
                tail = args[i:]
                break
            if eq:
                vals.append(("--" + name, v))
            elif name in longs and i < len(args):
                vals.append(("--" + name, args[i]))
                i += 1
            else:
                flags.append("--" + name)
            continue
        j = 1
        while j < len(a):
            c = a[j]
            if "-" + c in rest:
                tail = ([a[j + 1:]] if a[j + 1:] else []) + args[i:]
                i = len(args)
                break
            if c in shorts:
                v = a[j + 1:]
                if not v and i < len(args):
                    v = args[i]
                    i += 1
                vals.append(("-" + c, v))
                break
            flags.append("-" + c)
            j += 1
    return pos, vals, flags, tail


def num(v):
    return int(v) if re.fullmatch(r"[0-9]+", v or "") else None


def smallest(a, b):
    return b if a is None else (a if b is None else min(a, b))


def gi_covers(pats, printed, rel, ignore_case=False):
    """Does a gitignore-style glob (rg --glob '!x', fd -E x) keep the walk out of the folder whose
    printed path is `printed`? A pattern with no slash is matched against the folder's own name; one
    with a slash against the end of its path. Approximate on purpose (a * here also crosses a /)."""
    f = fold if ignore_case else (lambda s: s)
    comps = [c for c in printed.split("/") if c]
    for pat in pats:
        p = re.sub(r"(/\*\*|/\*|/)+$", "", pat)
        p = re.sub(r"^(\*\*/)+", "", p)
        anchored = p.startswith("/")
        p = p.lstrip("/")
        if not p:
            continue
        if "/" not in p and not anchored:
            if fnmatch.fnmatchcase(f(rel[-1]), f(p)):
                return True
        elif anchored:
            if fnmatch.fnmatchcase(f("/".join(rel)), f(p)):
                return True
        else:
            if any(fnmatch.fnmatchcase(f("/".join(comps[j:])), f(p)) for j in range(len(comps))):
                return True
    return False


def name_covers(pats, printed, rel, ignore_case=False):
    """Name globs of du -I, grep --exclude-dir and tree -I: the folder's own name, or its path."""
    f = fold if ignore_case else (lambda s: s)
    for pat in pats:
        p = pat.rstrip("/")
        if p and (fnmatch.fnmatchcase(f(rel[-1]), f(p)) or fnmatch.fnmatchcase(f(printed), f(p))):
            return True
    return False


def parse_find(args):
    """(leading options, start words, expression) of a find or bfs command."""
    i, pre = 0, []
    while i < len(args):
        a = args[i]
        if re.fullmatch(r"-[HLPEXdsx]+", a) or re.fullmatch(r"-O[0-9]?", a):
            pre.append(a)
            i += 1
        elif a in ("-f", "-D") and i + 1 < len(args):
            pre += [a, args[i + 1]]
            i += 2
        else:
            break
    starts = []
    while i < len(args) and not (args[i].startswith("-") or args[i] in ("(", "!", ")", ",")):
        starts.append(args[i])
        i += 1
    return pre, starts, args[i:]


def clauses(tokens):
    """How many tests a find branch joins with an implicit AND at its top level. A ( ... ) group is one;
    -type is not counted, since pruning only directories prunes the same folders."""
    n, depth, i = 0, 0, 0
    while i < len(tokens):
        t = tokens[i]
        if t == "(":
            n += depth == 0
            depth += 1
        elif t == ")":
            depth -= 1
        elif depth == 0 and t in ("-a", "-and", "!", "-not"):
            pass
        elif depth == 0 and t == "-type":
            i += 1
        elif depth == 0 and t in FIND_NAMES:
            n += 1
            i += 1
        elif depth == 0:
            n += 1
        i += 1
    return n


def find_excludes(expr, known, home, pwd):
    """Folders a find or bfs expression keeps out of. Read as such: the -path/-name tests that sit in
    front of a -prune in the same -o branch (not negated, not narrowed by another test joined to them,
    and not when -depth or -delete turns -prune off), and the tests an -exclude (bfs) names. A test
    under ! or -not, a test after the -prune, and -regex are not read as keeping anything out.
    Returns a list of (kind, pattern, fold)."""
    out = []
    pruning = not any(t in ("-depth", "-delete") for t in expr)

    def grab(tokens):
        for k, t in enumerate(tokens[:-1]):
            if t in FIND_NAMES and not (k and tokens[k - 1] in ("!", "-not")):
                kind, ic = FIND_NAMES[t]
                out.append((kind, expand_word(tokens[k + 1], known, home, pwd), ic))
    for k, t in enumerate(expr):
        if t == "-prune" and pruning:
            depth, j = 0, k - 1
            while j >= 0:
                if expr[j] == ")":
                    depth += 1
                elif expr[j] == "(":
                    depth -= 1
                    if depth < 0:
                        break
                elif depth == 0 and expr[j] in ("-o", "-or"):
                    break
                j -= 1
            if clauses(expr[j + 1:k]) <= 1:
                grab(expr[j + 1:k])
        elif t == "-exclude":
            if k + 1 < len(expr) and expr[k + 1] == "(":
                depth, j = 0, k + 1
                while j < len(expr):
                    depth += (expr[j] == "(") - (expr[j] == ")")
                    j += 1
                    if depth == 0:
                        break
                grab(expr[k + 2:j - 1])
            else:
                grab(expr[k + 1:k + 3])
    return out


def plan(prog, args, cwd, known, home, pwd):
    """What a recursive walk by this command looks like: (start words, covers(), depth limit, cwd),
    or None when the command does not walk."""
    if prog in ("find", "bfs"):
        pre, starts, expr = parse_find(args)
        pats = find_excludes(expr, known, home, pwd)
        depth = None
        for k, t in enumerate(expr[:-1]):
            if t == "-maxdepth":
                depth = smallest(depth, num(expr[k + 1]))

        def covers(printed, rel):
            for kind, pat, ic in pats:
                f = fold if ic else (lambda s: s)
                target = printed if kind == "path" else rel[-1]
                if fnmatch.fnmatchcase(f(target), f(pat)):
                    return True
            return False
        return starts or ["."], covers, depth, cwd

    rest = ("--exec", "--exec-batch", "-x", "-X") if prog == "fd" else ()
    pos, vals, flags, tail = parse_opts(args, prog, rest)
    depth, pats, starts, ic = None, [], [], False
    if prog == "ls":
        if "-R" not in flags and "--recursive" not in flags:
            return None
        if "-d" in flags:       # ls -d names the folder itself and lists nothing inside it
            return None
        return pos or ["."], (lambda printed, rel: False), None, cwd
    if prog == "grep":
        recursive = any(f in ("-r", "-R", "--recursive", "--dereference-recursive") for f in flags) \
            or any(o in ("-d", "--directories") and v == "recurse" for o, v in vals)
        if not recursive:
            return None
        for o, v in vals:
            if o == "--exclude-dir":
                pats.append(v.replace(MARK, ""))
        has_pat = any(o in ("-e", "-f", "--regexp", "--file") for o, v in vals)
        starts = pos if has_pat else pos[1:]
        return starts or ["."], (lambda printed, rel: name_covers(pats, printed, rel)), None, cwd
    if prog == "du":
        for o, v in vals:
            if o in ("-I", "--exclude"):
                pats.append(v.replace(MARK, ""))
        # du -d and --max-depth only limit what du prints; it still walks all of it, so no depth.
        return pos or ["."], (lambda printed, rel: name_covers(pats, printed, rel)), None, cwd
    if prog == "tree":
        for o, v in vals:
            if o == "-I":
                pats += [x for x in v.replace(MARK, "").split("|") if x]
            if o == "-L":
                depth = smallest(depth, num(v))
        ic = "--ignore-case" in flags
        return pos or ["."], (lambda printed, rel: name_covers(pats, printed, rel, ic)), depth, cwd
    if prog == "rg":
        for o, v in vals:
            v = v.replace(MARK, "")
            if o in ("-g", "--glob", "--iglob") and v.startswith("!"):
                pats.append(v[1:])
                ic = ic or o == "--iglob"
            if o in ("-d", "--max-depth", "--maxdepth"):
                depth = smallest(depth, num(v))
        has_pat = any(o in ("-e", "-f", "--regexp", "--file") for o, v in vals) or \
            any(f in ("--files", "--type-list") for f in flags)
        starts = pos if has_pat else pos[1:]
        return starts or ["."], (lambda printed, rel: gi_covers(pats, printed, rel, ic)), depth, cwd
    if prog == "fd":
        for o, v in vals:
            v = v.replace(MARK, "")
            if o in ("-E", "--exclude"):
                pats.append(v)
            if o in ("-d", "--max-depth", "--maxdepth", "--exact-depth"):
                depth = smallest(depth, num(v))
            if o == "--search-path":
                starts.append(v)
            if o in ("-C", "--base-directory"):
                r = resolve_abs(expand_word(v, known, home, pwd), cwd)
                cwd = r if r else None
        starts = starts or pos[1:]
        return starts or ["."], (lambda printed, rel: gi_covers(pats, printed, rel)), depth, cwd
    return None


def load_areas(home):
    items = None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("safety_config", os.environ.get("SAFETY_CFG_LIB") or "")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        items = mod.load().get("icloud_paths")
        expand = lambda v: mod.expand(v, "")
    except Exception:
        expand = lambda v: os.path.expanduser(str(v))
    if not isinstance(items, list):
        items = DEFAULT_AREAS
    areas = []
    for it in items:
        p = expand(it)
        if isinstance(p, str) and p.startswith("/"):
            p = os.path.normpath(p)
            if p not in areas:
                areas.append(p)
    return areas


def routes(area):
    """Every spelling of one synced folder a walk can arrive by: the path, its resolved path, and each
    of those under the Data volume (from /, the same home is reachable a second way)."""
    out = []
    for a in (area, os.path.realpath(area)):
        for b in (a, a if a.startswith(DATA_VOL) else DATA_VOL + a):
            if b not in out:
                out.append(b)
    return out


def tilde(p, home):
    if home != "/" and (p == home or p.startswith(home + "/")):
        return "~" + p[len(home):]
    return p


def q(t, home):
    """Shell-quote one word for a hint, leaving a leading ~ live."""
    t = t.replace(MARK, "")
    t = tilde(t, home) if t.startswith("/") else t
    if t in ("(", ")"):
        return "\\" + t
    if t == "!" or re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", t):
        return t
    if t == "~" or (t.startswith("~/") and re.fullmatch(r"~(/[A-Za-z0-9_@%+=:,./-]*)?", t)):
        return t
    if t.startswith("~/"):
        return "~/" + shlex.quote(t[2:])
    if "$" in t and not re.search(r'["`\\]', t):
        return '"' + t + '"'
    return shlex.quote(t)


def check_walk(prog, args, cwd, known, home, pwd, areas):
    """List the ways this walk reaches a synced folder without keeping out of it:
    [(kind, start word, area, printed route path)]."""
    p = plan(prog, args, cwd, known, home, pwd)
    if p is None:
        return []
    starts, covers, depth, cwd = p
    rts = [(a, routes(a)) for a in areas]
    found, seen = [], set()
    for tok in starts:
        typed = expand_word(tok, known, home, pwd)
        g = 0
        if GLOBCH.search(typed):     # a glob start: its fixed prefix is the start, one level per glob part
            parts = typed.split("/")
            k = next(n for n, c in enumerate(parts) if GLOBCH.search(c))
            g, typed = len(parts) - k, "/".join(parts[:k]) or ("/" if typed.startswith("/") else ".")
        if not typed:
            continue
        absp = resolve_abs(typed, cwd)
        if absp is None:
            continue
        segs = typed.split("/")
        clean = ".." not in segs and "" not in segs[1:] and "." not in segs[1:]
        cands = [absp]
        real = os.path.realpath(absp)
        if real != absp:
            cands.append(real)
        done = set()            # areas already reported for this start by an earlier spelling of it
        for sp in cands:
            hit = set()
            # find and friends print a path as it was typed, whichever way a link may resolve
            base = typed.rstrip("/") if clean else sp.rstrip("/")
            sf, ns = fold(sp), ncomp(sp)
            for area, rs in rts:
                if area in done:
                    continue
                for r in rs:
                    rf = fold(r)
                    if under(sf, rf):
                        if depth is not None and depth + g <= 1:
                            continue
                        key = ("inside", tok, area)
                        if key not in seen:
                            seen.add(key)
                            hit.add(area)
                            found.append(("inside", tok, area, r))
                    elif under(rf, sf):
                        rel = [c for c in r.split("/") if c][ns:]
                        d = len(rel)
                        if depth is not None and depth + g <= d + 1:
                            continue
                        if any(covers(base + "/" + "/".join(rel[:k]), rel[:k]) for k in range(g + 1, d + 1)):
                            continue
                        key = ("above", tok, r)
                        if key not in seen:
                            seen.add(key)
                            hit.add(area)
                            found.append(("above", tok, area, base + "/" + "/".join(rel)))
            done |= hit
    return found


def hint_above(prog, args, found, home):
    """The pruned form of the command, for the DO THIS INSTEAD line."""
    above = [f for f in found if f[0] == "above"]
    printed = []
    for f in above:
        if f[3] not in printed:
            printed.append(f[3])
    names = []
    for f in above:
        n = os.path.basename(f[2].rstrip("/"))
        if n not in names:
            names.append(n)
    if prog in ("find", "bfs"):
        pre, starts, expr = parse_find(args)
        if any(t in ("-delete", "-depth") for t in expr):
            return ("-prune does not work together with -delete or -depth, so list first with the pruned form "
                    "`%s %s ( %s ) -prune -o -print` and act on the files it names"
                    % (prog, " ".join(q(s, home) for s in starts),
                       " -o ".join("-path " + q(x, home) for x in printed)))
        group = []
        for x in printed:
            group += ["-path", x, "-o"]
        group = group[:-1]
        group = ["(", *group, ")"] if len(printed) > 1 else group
        body = list(expr)
        if any(t in ("-o", "-or") for t in body):
            body = ["(", *body, ")"]
        if not any(t in ACTIONS for t in body):
            body.append("-print")
        return "run the same search with the synced folders left out: `%s`" % " ".join(
            q(t, home) for t in [prog, *pre, *starts, *group, "-prune", "-o", *body])
    if prog == "du":
        extra = [t for n in names for t in ("-I", n)]
    elif prog == "rg":
        extra = [t for n in names for t in ("--glob", "!" + n)]
    elif prog == "grep":
        extra = ["--exclude-dir=" + n for n in names]
    elif prog == "fd":
        extra = [t for n in names for t in ("-E", n)]
    elif prog == "tree":
        extra = ["-I", "|".join(names)]
    else:   # ls -R has no exclusion option
        return ("`ls -R` cannot skip folders, so list one level with `ls`, or use `find %s ( %s ) -prune -o -print`"
                % (" ".join(q(f[1], home) for f in above[:1]),
                   " -o ".join("-path " + q(x, home) for x in printed)))
    return "run the same search with the synced folders left out: `%s`" % " ".join(
        q(t, home) for t in [prog, *extra, *args])


def judge(words, cwd, known, home, pwd, areas):
    """(class, what, instead) when this simple command walks into a synced folder, else None."""
    given = os.path.basename(words[0]).lower()      # FIND runs find on the default, case-blind Mac volume
    prog = ALIASES.get(given, given)
    args = words[1:]
    if given == "rgrep":
        args = ["-r"] + args
    if prog not in ("find", "bfs", "du", "rg", "grep", "fd", "tree", "ls"):
        return None
    found = check_walk(prog, args, cwd, known, home, pwd, areas)
    if not found:
        # find -exec runs a command of its own; read that one too
        if prog in ("find", "bfs"):
            for k, t in enumerate(args):
                if t in ("-exec", "-execdir", "-ok", "-okdir"):
                    sub = args[k + 1:]
                    for e, tok in enumerate(sub):
                        if tok in (";", "+"):
                            sub = sub[:e]
                            break
                    hit = judge(sub, cwd, known, home, pwd, areas) if sub else None
                    if hit:
                        return hit
        return None
    where = []
    for f in found:
        if tilde(f[2], home) not in where:
            where.append(tilde(f[2], home))
    starts = []
    for f in found:
        s = "`" + f[1].replace(MARK, "") + "`"
        if s not in starts:
            starts.append(s)
    above = any(f[0] == "above" for f in found)
    if above:
        cls = "walk-above"
        what = ("`%s` starting at %s would walk into the iCloud-synced folder%s %s without keeping out of %s."
                % (prog, ", ".join(starts), "s" if len(where) > 1 else "", ", ".join(where),
                   "them" if len(where) > 1 else "it"))
        instead = ("%s. Or start in a narrower folder that is not synced (a project folder, /tmp). If the "
                   "whole walk really is needed, ask the person to run it in their own terminal."
                   % hint_above(prog, args, found, home))
    else:
        cls = "walk-inside"
        what = ("`%s` would walk recursively inside the iCloud-synced folder %s, and has no depth limit "
                "that stops it going further in." % (prog, ", ".join(where)))
        instead = ("list one level instead (`ls %s`, or a depth limit of 1: `find -maxdepth 1`, "
                   "`rg --max-depth 1`, `fd -d 1`, `tree -L 1`). To find a file by name use Spotlight, which "
                   "walks nothing: `mdfind -onlyin %s -name <name>`. Or ask the person to run the full walk "
                   "in their own terminal."
                   % (q(found[0][1].replace(MARK, ""), home), q(found[0][1].replace(MARK, ""), home)))
    what += (" With iCloud Desktop and Documents sync, a file or package that has been evicted to the cloud "
             "is downloaded when a walk goes into it, so one wide search can pull tens of gigabytes back "
             "onto the disk.")
    return cls, what, instead


def find_hit(cmd, cwd=""):
    if (os.environ.get("CLAUDE_SAFETY_FORCE_PLATFORM") or sys.platform) != "darwin":
        return None      # iCloud eviction is a macOS behaviour: nothing to guard elsewhere
    home = os.path.normpath(os.environ.get("HOME") or "")
    if not home.startswith("/") or home == "/":
        return None
    areas = load_areas(home)
    if not areas:
        return None
    cur = os.path.normpath(cwd) if cwd.startswith("/") else None
    known = {}
    for env, words in commands(cmd):
        pwd = cur or ""
        if not words:
            for k, v in env.items():
                remember(known, k, v, home, pwd)
            continue
        name = os.path.basename(words[0])
        if name in ("cd", "pushd", "popd"):
            args = [a for a in words[1:] if a not in ("-P", "-L", "-e", "-@", "--")]
            if name == "popd" or (args and args[0] == "-"):
                cur = None
            elif not args:
                cur = home
            else:
                cur = resolve_abs(expand_word(args[0], known, home, pwd), cur)
            continue
        if name in ("export", "declare", "typeset", "local", "readonly"):
            for w in words[1:]:
                if ASSIGN.match(w):
                    k, _, v = w.partition("=")
                    remember(known, k, v, home, pwd)
            continue
        hit = judge(words, cur, known, home, pwd, areas)
        if hit:
            return hit
    return None


OVERRIDE = re.compile(r"""\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|"([^"]*)"|([^\s;&|]+))\s+\S""")


def log_override(guard, cls, reason, data):
    import json, time
    logdir = (os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
              or os.path.expanduser("~/.local/state/claude-safety"))
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "guard": guard, "verdict": "override",
           "class": cls, "reason": " ".join(reason.split())[:200], "cwd": str(data.get("cwd") or ""),
           "unattended": "0"}
    try:
        os.makedirs(logdir, exist_ok=True)
        with open(os.path.join(logdir, "ledger.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass


def run(guard, find):
    import json
    try:
        data = json.loads(os.fdopen(3, "rb").read().decode("utf-8", "replace") or "{}")
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except Exception:               # RecursionError too: Python 3.9 stops at about 1,000 levels of nesting
        sys.stderr.write("BLOCKED by icloud-walk-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
                         "through unchecked.\n"
                         "DO THIS INSTEAD: send the call again in its usual form, or ask the person to run it themselves.\n")
        sys.exit(2)
    try:
        check_size(data)
        if data.get("tool_name") not in ("Bash", "Monitor"):
            return 0
        cmd = (data.get("tool_input") or {}).get("command") or ""
        if not isinstance(cmd, str) or not cmd.strip():
            return 0
        PERL_ENV[0] = perl_env_named(cmd)     # a PERL* variable: perl may run code before exec
        hit = find(cmd, str(data.get("cwd") or ""))
    except RecursionError:
        too_complex("it is nested too deeply to judge")
    except Exception:
        return 0  # unsure what the command does: allow it
    if not hit:
        return 0
    cls, what, instead = hit
    m = OVERRIDE.match(cmd)
    reason = next((g for g in m.groups() if g), "").strip() if m else ""
    if reason:
        if os.environ.get("CLAUDE_SAFETY_UNATTENDED") != "1":
            log_override(guard, cls, reason, data)
            return 0
        what += " CLAUDE_GUARD_OVERRIDE is refused in unattended mode, because nobody is there to mean it."
    sys.stderr.write("BLOCKED by %s [%s]: %s\nDO THIS INSTEAD: %s\n" % (guard, cls, what, instead))
    return 2


sys.exit(run("icloud-walk-guard", find_hit))
PY
