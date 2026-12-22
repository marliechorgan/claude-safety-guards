#!/bin/bash
# listen-bind-guard.sh: PreToolUse(Bash) guard against servers and tunnels exposed beyond this machine.
#
# A dev or preview server started without a bind address often listens on 0.0.0.0, which
# publishes whatever it serves to everyone on the same network: a cafe, an office, a shared
# flat. A tunnel goes further and publishes it to the internet. Agents start these servers
# to check their own work and then forget them, so the exposure outlives the task.
#
# Blocks:
#   static-server   python -m http.server, http-server, serve or php -S without a loopback bind
#   wildcard-bind   --host/--bind/--ip/-H and similar set to 0.0.0.0, ::, * or ':PORT';
#                   a bare vite-style --host; HOST=0.0.0.0 style variables; runserver 0:8000
#   public-tunnel   ngrok, cloudflared, localtunnel, tailscale funnel, bore, zrok, ssh -R
#                   to public tunnel services
#   docker-publish  docker/podman run -p PORT or -p HOST:CONTAINER without 127.0.0.1, and -P
# Loopback binds (127.0.0.1, localhost, ::1) are always allowed. Client flags such as
# `psql --host db.internal` are untouched: only wildcard addresses count there.
#
# Contract (CONTRACT.md): exit 0 allows, exit 2 blocks with a message on stderr. A command
# it cannot parse is allowed. CLAUDE_GUARD_OVERRIDE='reason' lets one command through when
# a person is present; it is refused when CLAUDE_SAFETY_UNATTENDED=1.
HOOK_INPUT="$(cat)"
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
        "BLOCKED by listen-bind-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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


def decode_ansi_c(text):
    """Rewrite $'...' (outside other quotes) into the single-quoted word it decodes to, so
    $'ngrok' http 3000 reads as ngrok http 3000. Quoted text is left alone: in '...' or "..." a
    $' is ordinary."""
    out, i, n, single, double = [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if c == "\\" and not single and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
        elif c == "'" and not double:
            single = not single
            out.append(c)
            i += 1
        elif c == '"' and not single:
            double = not double
            out.append(c)
            i += 1
        elif c == "$" and text[i + 1:i + 2] == "'" and not single and not double:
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
        else:
            out.append(c)
            i += 1
    return "".join(out)


def segments(cmd):
    """Split a command line into simple commands, dequoted like the shell would."""
    text = decode_ansi_c(unheredoc(cmd)).replace("`", " ; ")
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


LOOPBACK = re.compile(r"(127(\.\d{1,3}){1,3}|localhost|::1|0:0:0:0:0:0:0:1|ip6-localhost)", re.I)
WILDCARD = {"0.0.0.0", "::", "*", "::0", "0:0:0:0:0:0:0:0"}
BIND_FLAGS = {"--host", "--hostname", "--bind", "-b", "--ip", "--listen", "--address", "--addr",
              "--bind-address", "--bind-addr", "--listen-address", "--listen-addr", "--http-address",
              "--interface", "-H"}
ADDR_ENV = re.compile(r"(?:[A-Z0-9]+_)*(?:HOST|HOSTNAME|BIND|BIND_ADDR|BIND_ADDRESS|LISTEN|LISTEN_ADDR"
                      r"|LISTEN_ADDRESS|ADDR|ADDRESS)")
# static file servers that listen on every interface unless told otherwise: name -> bind flags
STATIC = {"http-server": {"-a", "--address"}, "serve": {"-l", "--listen"}}
TUNNEL_HOSTS = ("serveo.net", "localhost.run", "pinggy.io", "pinggy.link")


def host_part(value):
    v = value.strip().strip("\"'")
    v = re.sub(r"^[a-z]+://", "", v)
    if v.startswith("["):
        return v[1:v.find("]")] if "]" in v else v[1:]
    if v.count(":") == 1:
        return v.split(":")[0]
    return v


def is_wild(value):
    """True for an address meaning every interface: 0.0.0.0, ::, *, or ':8080' / '0:8080'."""
    h = host_part(value)
    return h in WILDCARD or (h in ("", "0") and ":" in value)


def is_loopback(value):
    return LOOPBACK.fullmatch(host_part(value)) is not None


def flag_values(words, flags):
    """Yield (flag, value) for `--flag value`, `--flag=value`; value None when the flag stands alone."""
    for i, w in enumerate(words):
        name, eq, val = w.partition("=")
        if name in flags and eq:
            yield name, val
        elif w in flags:
            nxt = words[i + 1] if i + 1 < len(words) else None
            yield w, (None if nxt is None or nxt.startswith("-") else nxt)


def docker_publish(words):
    """Why a docker/podman run publishes beyond loopback, or None."""
    sub = [w for w in words[1:4] if not w.startswith("-")]
    if not (sub[:1] in (["run"], ["create"]) or sub[:2] in (["container", "run"], ["container", "create"],
                                                          ["service", "create"], ["compose", "run"])):
        return None
    for i, w in enumerate(words):
        specs = []
        if w in ("-P", "--publish-all") or re.fullmatch(r"-[a-zA-Z]*P[a-zA-Z]*", w):
            return "`%s` publishes every exposed port on all interfaces" % w
        if w in ("-p", "--publish") or re.fullmatch(r"-[a-zA-Z]+p", w):
            specs.append(words[i + 1] if i + 1 < len(words) else "")
        elif w.startswith("--publish="):
            specs.append(w.split("=", 1)[1])
        elif re.fullmatch(r"-p\d.*", w):
            specs.append(w[2:])
        for spec in specs:
            if "published=" in spec or "target=" in spec:
                return "`--publish %s` opens the port on every node interface" % spec
            s = re.sub(r"/(tcp|udp|sctp)$", "", spec)
            if s.startswith("["):
                ip, rest = s[1:s.find("]")], s[s.find("]") + 2:]
                ports = rest.split(":")
            else:
                parts = s.split(":")
                ip, ports = (parts[0], parts[1:]) if len(parts) == 3 else (None, parts)
            if not ports or not all(re.fullmatch(r"\d*(-\d+)?", p) for p in ports) or not ports[-1]:
                continue  # not a port spec; some other tool's -p
            if ip is None or not is_loopback(ip):
                return "`-p %s` publishes the port on %s" % (
                    spec, "every interface" if not ip or is_wild(ip + ":0") else ip)
    return None


def find(cmd, cwd=""):
    for env, words in commands(cmd):
        if words and words[0] == "export":
            env = dict(env, **{w.split("=", 1)[0]: w.split("=", 1)[1] for w in words[1:] if ASSIGN.match(w)})
        for k, v in env.items():
            if ADDR_ENV.fullmatch(k) and is_wild(v):
                return ("wildcard-bind", "`%s=%s` makes the server listen on every network interface, "
                        "so anyone on the same network can reach it." % (k, v),
                        "set %s=127.0.0.1 (or localhost)." % k)
        if not words:
            continue
        name = os.path.basename(words[0])

        # Static file servers: they expose a whole directory and default to every interface.
        if ("-m" in words and "http.server" in words) or "-mhttp.server" in words or "SimpleHTTPServer" in words:
            binds = [v for _, v in flag_values(words, {"--bind", "-b"}) if v]
            if not binds or not all(is_loopback(b) for b in binds):
                return ("static-server", "`python -m http.server` %s, publishing the directory to the "
                        "whole network." % ("is bound to %s" % binds[0] if binds else
                                            "with no --bind listens on every interface"),
                        "add a loopback bind: `python3 -m http.server 8000 --bind 127.0.0.1`.")
        if name in STATIC:
            binds = [v for _, v in flag_values(words, STATIC[name]) if v]
            if not binds or not all(is_loopback(b) for b in binds):
                return ("static-server", "`%s` listens on every interface unless given a loopback "
                        "address, publishing the directory to the whole network." % name,
                        "`http-server -a 127.0.0.1` or `serve -l tcp://127.0.0.1:3000`.")
        if name == "php" and "-S" in words:
            i = words.index("-S")
            if i + 1 < len(words) and not is_loopback(words[i + 1]):
                return ("static-server", "`php -S %s` serves beyond this machine." % words[i + 1],
                        "`php -S 127.0.0.1:8000`.")
        if "runserver" in words:
            pos = [w for w in words[words.index("runserver") + 1:] if not w.startswith("-")]
            if pos and (":" in pos[0] or "." in pos[0]) and not re.fullmatch(r"\d+", pos[0]) and not is_loopback(pos[0]):
                return ("wildcard-bind", "`runserver %s` listens beyond this machine." % pos[0],
                        "`runserver 127.0.0.1:8000` (or just the port).")

        # Explicit bind flags set to a wildcard address, or vite-style bare --host.
        for flag, val in flag_values(words, BIND_FLAGS):
            if val is None and flag == "--host":
                return ("wildcard-bind", "a bare `--host` makes the dev server listen on every "
                        "interface, so anyone on the same network can reach it.",
                        "drop it, or use `--host 127.0.0.1`.")
            if val is not None and is_wild(val):
                return ("wildcard-bind", "`%s %s` makes the server listen on every network interface, "
                        "so anyone on the same network can reach it." % (flag, val),
                        "use `%s 127.0.0.1` (or localhost)." % flag)

        # Public tunnels: a URL anyone on the internet can open.
        args = words[1:]
        tunnel = None
        if name == "ngrok" and args[:1] and args[0] in ("http", "tcp", "tls", "start", "tunnel"):
            tunnel = "ngrok"
        elif name == "cloudflared" and ("run" in args or any(a == "--url" or a.startswith("--url=") for a in args)):
            tunnel = "cloudflared"
        elif name in ("lt", "localtunnel") and any(a in ("-p", "--port") or a.startswith("--port=") for a in args):
            tunnel = "localtunnel"
        elif name == "tailscale" and "funnel" in args and not ({"status", "reset", "off"} & set(args)):
            tunnel = "tailscale funnel"
        elif name == "bore" and args[:1] == ["local"]:
            tunnel = "bore"
        elif name == "zrok" and args[:2] == ["share", "public"]:
            tunnel = "zrok"
        elif name in ("ssh", "autossh") and any(a.startswith("-R") for a in args) and \
                any(h in a for a in args for h in TUNNEL_HOSTS):
            tunnel = "ssh reverse tunnel"
        if tunnel:
            return ("public-tunnel", "`%s` opens a public URL to a local port, reachable by anyone on "
                    "the internet." % tunnel,
                    "keep the server on 127.0.0.1. If the user wants a public tunnel, they can start "
                    "it themselves in their own terminal.")

        if name in ("docker", "podman", "nerdctl"):
            why = docker_publish(words)
            if why:
                return ("docker-publish", why + ", so anyone on the same network can reach the container.",
                        "bind it to loopback: `-p 127.0.0.1:8080:80`.")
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
        sys.stderr.write("BLOCKED by listen-bind-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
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


sys.exit(run("listen-bind-guard", find))
PY
