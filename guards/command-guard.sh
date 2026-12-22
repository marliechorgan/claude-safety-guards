#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived from the command-safety rules of Tura (https://github.com/Tura-AI/tura,
# commit a0bdd10, crates/tools/src/commands/command_safety.rs), AGPL-3.0-or-later.
# Modified 2026: POSIX-only port, effect-based containment, configurable roots.
#
# command-guard.sh: PreToolUse(Bash) guard against destructive commands.
#
# An exact-string deny list (Bash(rm -rf /)) is beaten by any reshaping: rm -fr ~,
# rm -rf $HOME, bash -c "rm -rf ~", X=rm; $X -rf ~. This guard reads the command the
# way the shell will run it instead: it splits connector chains, recurses into $(...),
# backticks and subshells, peels wrappers (sudo, env, timeout, xargs, nohup, ...),
# unwraps sh -c / eval / trap, follows variable indirection and cd, and judges each
# command by its EFFECT. Deleting, moving away, emptying or wiping a path is allowed only
# when every resolved target stays inside the allowed roots; protected paths, the agent's
# control files and system paths are refused wherever the agent stands.
#
# Always refused (no override): disk, partition and power operations, pipes from a
# download or a decoder into an interpreter, destroying backups or history, turning off
# OS security features, and anything that deletes, relocates or empties a protected path.
# A recursive or forced delete outside the allowed roots is refused too, but a person in
# an attended session may let one through with CLAUDE_GUARD_OVERRIDE='<reason>' <command>.
#
# Contract (see ../CONTRACT.md): hook JSON on stdin; exit 0 allows, exit 2 blocks with a
# message on stderr. A command the guard cannot parse is allowed (fail open); a parsed
# destructive command whose target cannot be shown to be contained is blocked.

HOOK_INPUT="$(cat)"
SAFETY_CFG_LIB="$(cd "$(dirname "$0")/../lib" 2>/dev/null && pwd)/safety-config.py"
export SAFETY_CFG_LIB

# The heredoc is not inside $(...): its body holds backticks, which bash would try to pair.
# The payload goes on fd 3 so a large command never hits the argument-size limit.
python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import os
import re
import sys

# Here-documents. A guard skips the body of one, because it is text for a program and not commands. Skipping a line the
# shell runs would hide it, and bash 3.2, bash 5 and zsh do not read every construct alike, so a body is skipped only when
# it is CERTAIN: every construct before it and around it is in HERE_CODE or HERE_QUOTED, the short list all three read the
# same way. At the first thing that is not (doubt), nothing more is skipped, and here_more() gives further texts to
# judge. The same goes for comments. Nothing else in the text is changed. The same block is in every Bash guard.
HERE_VAR = r"\$(?:[A-Za-z_]\w*|[0-9@*?$!#-](?![\w{\[])|\{[!#]?\w+(?:\[[\w@*]+\])?(?:(?::?[-=+?]|[:%#/^,])[\w./:@*,^%#+=-]*)?\})"
HERE_SUM = r"\$\(\([\w +*/%<>-]*\)\)"
HERE_CODE = re.compile(r"""(?P<blank>[ \t]+)|(?P<newline>\n)|(?P<joined>\\\n)|(?P<word>\\[!-~]|'[^']*'|\$'(?:[^'\\]|\\[^'])*'|"""
                       + HERE_VAR + "|" + HERE_SUM + r"""|[^\s\\'"$`#;|&()<>]+)|(?P<space>\\[ ])|(?P<open>")|(?P<sub>\$\((?!\())"""
                       r"""|(?P<comment>\#)|(?P<text><<<(?!<))|(?P<here><<(?P<dash>-?)[ \t]*(?:(?P<quote>['"])(?P<in>\w[\w.-]*)(?P=quote)"""
                       r"""|(?P<bare>\w[\w.-]*))(?=[ \t\n;|&>]))|(?P<operator>[;|&]|(?<![<>])(?<![\s;|&]=)\((?!\()|\)|<(?![<(])|>(?!\())""", re.A)
HERE_QUOTED = re.compile(r"""(?P<word>[^"\\$`]+|\\(?:.|\n)|""" + HERE_VAR + "|" + HERE_SUM + r"""|\$(?=["\s]))|(?P<close>")|(?P<sub>\$\((?!\())""", re.A)
HERE_RUNS = re.compile(r"\\|`|\$\(")
HERE_OPENS = re.compile(r"[$<>]\(|`")
HERE_CLOSERS = re.compile(r"\$\(|[\\'\"()]|(?<=[\s;|&(])#")
HERE_GUESS = re.compile(r"<<-?[ \t]*\\?(['\"]?)([^\s'\";|&<>()]+)")
HERE_SHELLS = re.compile(r"(?:ba|z|k|da|a|fi|c|tc|mk)?sh")
HERE_PROGRAMS = re.compile(r"(?:python|pypy|perl|ruby|node|php|awk|osascript|deno|bun)[\w.]*", re.A)


def here_close(text, i, comments=False):
    """The index after the ) that closes a $( whose text starts at i, found by quotes and parentheses alone (and, if asked,
    comments); None when there is none. A $( inside "..." has quotes of its own."""
    depth, double, outer = 1, False, []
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
            i = text.find("'", i) + 1
            if not i:
                return None
        elif c == "#":
            if comments and not double:
                i = text.find("\n", i) + 1 or len(text)
        elif c == "$(" and double:
            outer.append(depth)
            depth, double = 1, False
        elif c != ")" and not double:
            depth += 1
        elif not double:
            depth -= 1
            if not depth and not outer:
                return i
            if not depth:
                depth, double = outer.pop(), True


def here_agree(text, start, end, quoted):
    """Whether bash 3.2 runs nothing else in text[start:end], the inside of a $( ) that holds a here-document. It finds the
    end by quotes, parentheses and comments, so it may take a ) in the body for it. Inside "..." the rest is then quoted
    text, up to a quote. Both ways of reading a # must come out right."""
    return all(here_agrees(text, end, quoted, here_close(text, start, way)) for way in (False, True))


def here_agrees(text, end, quoted, i):
    if i is None or i == end:
        return True                         # it finds no end: an error, and nothing runs
    if i > end or not quoted:
        return False
    inside = True
    for c in text[i:end]:
        if c == '"':
            inside = not inside
        elif c in "\\`$" or (not inside and not (c.isalnum() or c in " .,:-_/")):
            return False
    return inside


def here_tick(text, i):
    """(the command in the `...` whose text starts at i, the index after it)."""
    j = i
    while j < len(text) and text[j] != "`":
        j += 2 if text[j] == "\\" else 1
    return re.sub(r"\\([`$\\])", r"\1", text[i:j]), min(j + 1, len(text))


def here_runs(body):
    """The commands in $(...) and `...` in a body whose end word is not quoted: the shell runs them to fill it in."""
    found, i, line, tries = [], 0, -1, 0
    while True:
        m = HERE_RUNS.search(body, i)
        if not m:
            return list(dict.fromkeys(found))
        i = m.end()
        if m.group(0) == "\\":
            i += 1
        elif m.group(0) == "`":
            run, i = here_tick(body, i)
            found.append(run)
        elif not body.startswith("(", i):   # $(( 1 + $(cmd) )): go on inside it
            tries += 1
            j = here_close(body, i) if tries < 40 else None
            if j and not re.search(r"\bcase\b|#|<<", body[i:j]):
                found.append(body[i:j - 1])
                i = j
            elif i > line:                  # its end is not certain: the rest of its line, and once the rest of the body
                rest = [body[i:]] if line < 0 else []
                line = body.find("\n", i) % (len(body) + 1)
                end = here_close(body[i:line], 0)
                found += [body[i:i + end - 1] if end else body[i:line]] + rest


def here_documents(text):
    """([document, ...], places where a comment starts, where doubt starts or None). A document is (where its << is, where
    its end word stops, whether that is quoted, body start, body end, start of the line after it, whether it is in a $( ))."""
    if "<<" not in text and "#" not in text:
        return [], (), None
    docs, comments, waiting, i, n, before, brackets = [], set(), [], 0, len(text), "newline", 0
    stack = []                              # what is open: ('"', start) or ("$(", start of its text, in quotes, documents so far)
    while i < n:
        quoted = bool(stack) and stack[-1][0] == '"'
        m = (HERE_QUOTED if quoted else HERE_CODE).match(text, i)
        if not m:
            break
        kind, at, i = m.lastgroup, i, m.end()
        if waiting and kind not in ("newline", "joined") and (kind == "sub" or "\n" in m.group(0)):
            i = at                          # a << and its body with something open between them
            break
        if quoted:
            if kind == "close":
                stack.pop()
                before = "word"
            elif kind == "sub":
                stack.append(("$(", i, True, len(docs), at))
                before = "newline"
            continue
        if kind == "open":
            stack.append(('"', at, False, len(docs), at))
        elif kind == "sub":
            stack.append(("$(", i, False, len(docs), at))
            before = "newline"
            continue
        elif kind == "comment":
            if before == "word":
                continue                    # a#b
            if before not in ("blank", "newline", "operator") or stack:
                i = at
                break
            comments.add(at)
            i = text.find("\n", at)
            i = n if i < 0 else i
        elif kind == "here":
            if before not in ("blank", "newline", "operator") or brackets or text[at - 1:at] == "(":
                i = at
                break
            waiting.append((at, i, m.group("in") or m.group("bare"), bool(m.group("in")), bool(m.group("dash"))))
            kind = "word"
        elif kind == "newline":
            brackets = 0
            done = []
            for start, stop, word, bare, dash in waiting:
                body = i
                while i < n:
                    e = text.find("\n", i)
                    e = n if e < 0 else e
                    line = text[i:e].lstrip("\t") if dash else text[i:e]
                    if line == word:
                        done.append((start, stop, bare, body, i, min(e + 1, n), bool(stack)))
                        i = min(e + 1, n)
                        break
                    if (not bare and line.endswith("\\")) or (stack and line.startswith(word) and ")" in line):
                        break               # a joined line, or EOF): the end is not certain
                    i = e + 1
            if len(done) < len(waiting):
                i = waiting[0][0]           # one of them has no certain end
                break
            docs += done
            waiting = []
        elif kind == "operator":
            c = m.group(0)
            if stack and c == "(" or waiting and c in "()":
                i = at
                break
            if stack and c == ")":
                _, start, inner, had, _ = stack.pop()
                if len(docs) > had and not here_agree(text, start, i, inner):
                    stack.append(("$(", start, inner, had, start))
                    break
        elif kind == "word":
            word = m.group(0)
            kind = "word" if word[0] != "$" else "other"
            if stack and re.search(r"\bcase\b", word):
                i = at
                break
            if word[0] not in "\\'$":
                brackets += word.count("[") - word.count("]")
        before = kind if kind != "operator" or m.group(0) in ";|&" else "other"
    if i >= n and not stack and not waiting:
        return docs, comments, None
    if stack:                               # what is in a $( ) or a quote that never closed as expected is not certain either
        docs, i = docs[:stack[0][3]], min(i, stack[0][4])
    return docs, comments, min([i] + [w[0] for w in waiting])


def here_uncommented(text):
    """The text without the comments that are certain: an apostrophe in one would pair with a quote further on."""
    out, k = "", 0
    for at in sorted(here_documents(text)[1]) if "#" in text else ():
        out, k = out + text[k:at], text.find("\n", at)
        if k < 0:
            return out
    return out + text[k:]


def here_more(text, docs, doubt):
    """What else to judge, beside the text without the bodies of `docs`: (lists of lines, each line a command of its own;
    whole programs). A quote in a body can pair with one in a later command and seem to quote it. So every line from where a
    here-document may start after `doubt` is given closed in itself: read from no quote, and from inside one."""
    programs = []
    for at, _, quoted, start, end, _, nested in docs:
        programs += [] if quoted else here_runs(text[start:end])
        if nested and any(HERE_SHELLS.fullmatch(os.path.basename(w)) for w in re.split(r"[\s|;&()]+", text[text.rfind("\n", 0, at) + 1:start])):
            programs.append(text[start:end])
    first = text.find("<<", doubt) if doubt is not None else -1
    if first < 0 or "\n" not in text[first:]:
        return [], [here_uncommented(p) for p in programs]
    line = text.rfind("\n", 0, doubt) + 1
    tail, before, k = text[line:], "", 0
    for d in docs:
        before, k = before + text[k:d[3]], d[5]
    before += text[k:line]
    programs.append(re.sub(r"(?<!<)<<(?!<)", "< <", before))      # what comes before the doubt, whole
    plain, inside = [], []
    rows = [r.rstrip("\r") for r in tail.split("\n")] + (tail.replace("\\\n", " ").split("\n") if "\\\n" in tail else [])
    for row in rows[:]:                     # what follows a $( or ` that this line leaves open is a command too
        rows += [row[m.end():] for m in list(HERE_OPENS.finditer(row))[:9] if not (
            here_close(row, m.end()) if m.group(0) != "`" else row.count("`") % 2 == 0)]
    for row in dict.fromkeys(rows):
        for start, out in (("", plain), ("'", inside), ('"', inside)):
            if start and start not in row:
                continue
            quote, k = start, 0
            while k < len(row):
                c = row[k]
                if c == "\\" and quote != "'":
                    k += 1
                elif quote:
                    quote = "" if c == quote else quote
                elif c in "'\"":
                    quote = c
                k += 1
            out.append(start + row + ("\\" if k > len(row) else "") + quote)
    for m in list(HERE_GUESS.finditer(text, line))[:20]:
        header = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        name = next((w for w in map(os.path.basename, re.split(r"[\s|;&()]+", header)) if HERE_PROGRAMS.fullmatch(w)), None)
        start = text.find("\n", m.end()) + 1
        if name and start:                  # python3 <<'EOF' ... EOF reads like python3 -c '...'
            e = re.compile(r"^[ \t]*%s[ \t\r]*$" % re.escape(m.group(2)), re.M).search(text, start)
            flag = "-c" if name.startswith(("python", "pypy")) else "-r" if name.startswith("php") else "-e"
            programs.append("%s %s %s" % (name, flag, "'" + text[start:e.start() if e else len(text)].replace("'", "'\\''") + "'"))
    return [(before + "\n".join(x)).replace("<<", "< <").split("\n") for x in (plain, inside) if x], [here_uncommented(p) for p in programs]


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
        "BLOCKED by command-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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

GUARD = "command-guard"
SOFT = "OUTSIDE_ROOTS"          # the only class a person may override

# Used when lib/safety-config.py cannot be loaded, so a damaged install still protects.
FALLBACK = {
    "protected_paths": ["~", "~/.ssh", "~/.gnupg", "~/.aws", "~/.config", "~/Documents",
                        "~/Desktop", "~/Library", "~/.claude"],
    "delete_allowed_roots": ["$CWD", "$TMPDIR", "/tmp", "/private/tmp"],
    "control_files": ["~/.claude/settings.json", "~/.claude/settings.local.json",
                      "~/.claude/CLAUDE.md", "~/.claude/hooks", "~/.claude/agents",
                      "~/.claude/skills", "~/.zshrc", "~/.bashrc", "~/.bash_profile",
                      "~/.profile", "~/.ssh", ".claude/settings.json",
                      ".claude/settings.local.json", ".git/hooks"],
}


def load_config(cwd):
    path = os.environ.get("SAFETY_CFG_LIB") or ""
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("safety_config", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cfg = mod.load()
        return cfg, (lambda v: mod.expand(v, cwd))
    except Exception:
        cfg = dict(FALLBACK)
        cfg["unattended"] = 1 if os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1" else 0

        def expand(v):
            v = str(v).replace("$CWD", cwd or "").replace(
                "$TMPDIR", (os.environ.get("TMPDIR") or "/tmp").rstrip("/"))
            v = os.path.expanduser(v)
            return os.path.normpath(v) if v.startswith("/") else v
        return cfg, expand


def compute(data):
    """Return (class, reason) for a command to refuse, else None. Exceptions fail open."""
    import fnmatch
    import shlex

    if data.get("tool_name") not in ("Bash", "Monitor"):
        return None
    command = ((data.get("tool_input") or {}).get("command") or "")
    if not command.strip():
        return None
    PERL_ENV[0] = perl_env_named(command)     # a PERL* variable: perl may run code before exec

    home = os.path.expanduser("~")

    def normalize(path):
        # Collapse . and .. and repeated slashes as text, without touching the disk.
        text = (path or "").replace("\\", "/")
        parts = []
        for part in text.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return ("/" if text.startswith("/") else "") + "/".join(parts)

    session_cwd = normalize(data.get("cwd") or os.getcwd())
    home_n = normalize(home)
    cfg, expand = load_config(session_cwd)
    unattended = str(cfg.get("unattended", 0)) == "1"

    # ---- what echo and printf print ---------------------------------------------------------
    def c_unescape(text):
        # The backslash escapes that printf, echo -e and $'...' decode; an unknown one stays as written.
        simple = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                  "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}

        def one(m):
            e = m.group(1)
            if e[0] in "xu" and len(e) > 1:   # a bare \u or \x (no hex digits) stays as written
                ch = chr(int(e[1:], 16))
            elif e[0] in "01234567":
                ch = chr(int(e, 8) & 0xFF)
            elif e in simple:
                ch = simple[e]
            else:
                return m.group(0)
            return ch
        return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", one, text,
                      flags=re.S)

    def echo_output(name, args):
        """The text `echo ARGS` or `printf ARGS` writes, or None when it cannot be known (an
        unsupported printf conversion). Arguments are already dequoted; ~ and $HOME stay as
        written, since the guard resolves them later. A NUL (printf '%s\\0') stays a NUL."""
        args = list(args)
        if name == "echo":
            newline, escapes = True, False
            while args and re.fullmatch(r"-[neE]+", args[0]):
                flag = args.pop(0)
                newline = newline and "n" not in flag
                if "e" in flag:
                    escapes = True
                if "E" in flag:
                    escapes = False
            text = " ".join(args)
            return (c_unescape(text) if escapes else text) + ("\n" if newline else "")
        if name != "printf":
            return None
        if args and args[0] == "--":
            args.pop(0)
        if not args:
            return None
        fmt, vals = args[0], args[1:]
        parts = re.split(r"(%[-+ #0-9.*]*[a-zA-Z%])", fmt)
        convs = [p for p in parts if p.startswith("%") and p != "%%"]
        if any(not re.fullmatch(r"%[-0-9.]*[sbdiu]", c) for c in convs):
            return None
        out = []
        while True:
            for part in parts:
                if part == "%%":
                    out.append("%")
                elif part.startswith("%") and len(part) > 1:
                    v = vals.pop(0) if vals else ""
                    out.append(c_unescape(v) if part.endswith("b") else v)
                else:
                    out.append(c_unescape(part))
            if not vals or not convs:
                break
        return "".join(out)

    def ansi_plain(text):
        # $'rm' holds no escape, so it is just rm; $'a b' is the one word 'a b'; $'rm\x20-rf' is
        # the word 'rm -rf'. Only outside quotes: in "..." or '...' a $' is ordinary text
        # (grep 'x$' file 'y').
        out, i, n, single, double = [], 0, len(text), False, False
        while i < n:
            c = text[i]
            if c == "\\" and not single and i + 1 < n:
                out.append(text[i:i + 2]); i += 2; continue
            if c == "'" and not double:
                single = not single
            elif c == '"' and not single:
                double = not double
            elif c == "$" and not single and not double and text.startswith("$'", i) \
                    and (i == 0 or text[i - 1] != "$"):
                j = i + 2
                while j < n and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
                body = text[i + 2:j]
                if j < n:
                    if "\\" in body:
                        body = c_unescape(body)
                    out.append(body if re.fullmatch(r"[A-Za-z0-9_.=/~+-]+", body)
                               else "'" + body.replace("'", "'\\''") + "'")
                else:
                    out.append(text[i:j + 1])
                i = j + 1
                continue
            out.append(c)
            i += 1
        return "".join(out)

    # ---- a command name can be spelled at run time ------------------------------------
    # rm${IFS}-rf, $(echo rm), `echo rm` and $'\x72\x6d' all run rm, but a parser that reads
    # the first token literally sees an unknown word. Rewrite the forms that have exactly one
    # literal reading. This only ever makes the text more literal, so it can add blocks and
    # never remove one.
    def spell_out_literals(text):
        prev = None
        for _ in range(4):
            if text == prev:
                break
            prev = text
            text = re.sub(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])", " ", text)

            def _echo(m):
                # $(echo rm), $(printf '\162\155'), $(echo -e '\x72\x6d'), $(echo ~), $(printf %s "$HOME"):
                # one literal reading.
                if "\n" in m.group(1).strip():
                    return m.group(0)                 # more than one command
                try:
                    words = shlex.split(m.group(1))
                except ValueError:
                    return m.group(0)
                if words[:1] == ["cat"] and len(words) == 3 and words[1] == "<<<":
                    lit = words[2] + "\n"             # $(cat <<< 'text')
                elif words[:1] == ["cat"] and len(words) == 2 and words[1].startswith("<<<"):
                    lit = words[1][3:] + "\n"
                elif words and words[0] in ("echo", "printf"):
                    lit = echo_output(words[0], words[1:])
                else:
                    return m.group(0)
                if lit is None:
                    return m.group(0)
                lit = lit.rstrip("\n").strip()         # a substitution drops trailing newlines
                if not lit or not re.fullmatch(r"(?:[\w./ ~@:+,=-]|\$HOME(?!\w)|\$\{HOME\})+", lit):
                    return m.group(0)
                if m.start() and m.string[m.start() - 1] == "=" and " " in lit:
                    return "'" + lit + "'"              # x=$(echo a b) is one value, not two words
                return lit
            text = re.sub(r"\$\(((?:[^()$`]|\$HOME(?!\w)|\$\{HOME\})*)\)", _echo, text)
            text = re.sub(r"`((?:[^`$]|\$HOME(?!\w)|\$\{HOME\})*)`", _echo, text)

            # $'...' must start a word and hold only escapes and plain word characters, so a
            # regex anchor such as grep 'x$' followed by a quote is never mistaken for one.
            def _ansi(m):
                body = m.group(1)
                if "\\" not in body or not re.fullmatch(
                        r"(?:\\(?:x[0-9a-fA-F]{1,2}|[0-7]{1,3}|u[0-9a-fA-F]{4}"
                        r"|[abefnrtv\\'\"])|[A-Za-z0-9_.=/-]){1,64}", body):
                    return m.group(0)
                try:
                    return body.encode("utf-8").decode("unicode_escape")
                except Exception:
                    return m.group(0)
            text = re.sub(r"(?<![\w!-])\$'([^']*)'", _ansi, text)
            text = ansi_plain(text)
        return text

    command = spell_out_literals(command)

    WRAPPERS = {"sudo", "doas", "env", "nohup", "nice", "ionice", "time", "timeout",
                "stdbuf", "setsid", "command", "builtin", "exec", "xargs", "caffeinate"}
    WRAPPER_VALUE_OPTS = {"env": ("-u", "--unset", "-C", "--chdir"),
                          "timeout": ("-s", "--signal", "-k", "--kill-after"),
                          "stdbuf": ("-i", "-o", "-e"), "nice": ("-n", "--adjustment"),
                          "ionice": ("-c", "-n", "-p")}
    NESTED_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "$shell", "${shell}"}
    # Words that only ever precede a command; peeled like a wrapper.
    SHELL_GRAMMAR = {"!", "{", "then", "do", "else", "elif", "if", "while", "until"}
    # Paths that must never be the target of a delete, move or recursive mode change.
    SYSTEM_PATHS = ["/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot",
                    "/sys", "/proc", "/dev", "/root", "/home", "/opt", "/tmp", "/private",
                    "/private/tmp", "/private/etc", "/private/var", "/System", "/Library",
                    "/Applications", "/Users", "/Volumes", "/cores", "/usr/local"]
    # Roots that can never serve as an allowed root, even when they are the session cwd.
    NEVER_ROOTS = {"/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot",
                   "/sys", "/proc", "/dev", "/root", "/home", "/opt", "/private",
                   "/private/etc", "/private/var", "/System", "/Library", "/Applications",
                   "/Users", "/Volumes", home_n}
    # Calls that run a shell command from inside another language.
    EXEC_MARKERS = [
        "os.system(", "os.popen(", "subprocess.call(", "subprocess.run(", "subprocess.popen(",
        "subprocess.check_call(", "subprocess.check_output(", "commands.getoutput(",
        "commands.getstatusoutput(", "subprocess.getoutput(", "subprocess.getstatusoutput(", ".exec(", ".execsync(", ".spawn(", ".spawnsync(",
        ".execfile(", ".execfilesync(", "system(", "shell_exec(", "passthru(", "proc_open(",
        "popen(", "doshellscript(",
        # bare calls (destructured imports, perl and ruby builtins) and Open3
        "exec(", "execsync(", "execfile(", "execfilesync(", "spawn(", "spawnsync(",
        "capture2(", "capture2e(", "capture3(", "popen2(", "popen2e(", "popen3(",
        "os.execv(", "os.execvp(", "os.execl(", "os.execlp(", "os.execve(", "os.execvpe(", "os.execle(",
        "os.execlpe(", "os.spawnl(", "os.spawnle(", "os.spawnlp(", "os.spawnlpe(", "os.spawnv(",
        "os.spawnve(", "os.spawnvp(", "os.spawnvpe(", "os.posix_spawn(", "os.posix_spawnp(",
        "create_subprocess_shell(", "create_subprocess_exec(",
    ]
    # Calls that delete a path directly from python, node, ruby, perl or php.
    LIB_DELETE_MARKERS = [
        "shutil.rmtree(", "os.remove(", "os.unlink(", "os.removedirs(", "os.rmdir(",
        ".unlink(", "unlink(", "unlinkglob(", ".rmtree(", "fs.rmsync(", "fs.unlinksync(",
        "fs.rmdirsync(", "fs.rm(", ".rmsync(", ".unlinksync(", ".rmdirsync(",
        "fileutils.rm_rf(", "fileutils.rm_r(", "fileutils.rm_f(", "fileutils.rm(",
        "rmtree(", "remove_tree(",
        ".rm_rf(", ".rm_r(", "file.delete(", "dir.delete(",
        ".rm(", "rmdir(", "remove_entry(", "remove_entry_secure(", "remove_dir(",
        "rimraf(", "rimraf.sync(", ".removesync(", ".emptydirsync(", "del.sync(",
    ]
    LIB_MOVE_MARKERS = ("os.rename(", "os.renames(", "os.replace(", "shutil.move(")
    # Trees that a package manager or tool rebuilds: deletable wherever they live.
    # Generic names such as build or dist are deliberately absent.
    REPRODUCIBLE = {"node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
                    ".mypy_cache", ".ruff_cache", ".next", ".gradle", ".tox", ".turbo",
                    ".parcel-cache", "DerivedData"}
    # Homebrew installs GNU tools with a g prefix (grm, gmv): read each as the tool it is.
    GNU_PREFIXED = set("rm rmdir unlink shred mv cp ln install dd tee truncate chmod chown "
                       "chgrp find xargs sed tar env timeout nohup nice stdbuf".split())
    REMOVE_VERBS = ("rm", "unlink", "srm", "shred", "trash")
    PACKERS = ("gzip", "pigz", "bzip2", "xz", "lzma", "compress")
    ZERO_SOURCES = ("/dev/null", "/dev/zero")

    # ---- configured paths ----------------------------------------------------------------
    def absolute(entry, base):
        e = expand(entry)
        if not e:
            return None
        if not e.startswith("/"):
            if not base:
                return None
            e = base + "/" + e
        return normalize(e)

    def with_real(paths):
        out = []
        for p in paths:
            if p and p not in out:
                out.append(p)
            try:
                rp = normalize(os.path.realpath(p))
                if rp and rp not in out:
                    out.append(rp)
            except Exception:
                pass
        return out

    protected = with_real([absolute(p, session_cwd) for p in cfg.get("protected_paths") or []])
    control_abs, control_rel = [], []
    for c in cfg.get("control_files") or []:
        e = expand(c)
        if e.startswith("/"):
            control_abs.append(normalize(e))
        elif e:
            control_rel.append(e)
    control_abs = with_real(control_abs)

    allowed = []
    for r in cfg.get("delete_allowed_roots") or []:
        a = absolute(r, session_cwd)
        if a and a not in NEVER_ROOTS and len(a) > 1:
            allowed.append(a)
            # The same directory as pwd -P and realpath print it on macOS (/var/folders/... is
            # /private/var/folders/...). Only that exact spelling: a root that is a symlink to
            # somewhere else does not make the somewhere else an allowed root.
            try:
                rp = normalize(os.path.realpath(a))
                if rp == "/private" + a and rp not in NEVER_ROOTS and rp not in allowed:
                    allowed.append(rp)
            except Exception:
                pass
    # A path mktemp created inside this command is disposable wherever its template put it.
    MKTEMP_ROOT = "/.command-guard-mktemp"
    allowed.append(MKTEMP_ROOT)
    allowed_real = []
    for a in allowed:
        try:
            allowed_real.append(normalize(os.path.realpath(a)).lower())
        except Exception:
            allowed_real.append(a.lower())

    # Relative targets resolve against CWD[0], which follows cd/pushd inside the command.
    # None means unknown, and every relative target is then unresolvable. The allowed roots
    # keep the session cwd: a cd changes where a path points, never what is allowed.
    CWD = [session_cwd]

    def control_paths():
        out = list(control_abs)
        for base in {session_cwd, CWD[0]}:
            if base:
                out += [normalize(base + "/" + rel) for rel in control_rel]
        return out

    # ---- tokens --------------------------------------------------------------------------
    def base_name(token):
        tail = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if tail.endswith(".exe"):
            tail = tail[:-4]
        if tail[:1] == "g" and tail[1:] in GNU_PREFIXED:
            tail = tail[1:]
        return tail

    class Plain(str):
        """A word whose only < or > was quoted or escaped: the shell passes it on as an argument, '>' included."""

    TOKENS = {}

    def tokenize(segment):
        # The same segment is asked for many times: split it once.
        if segment not in TOKENS:
            TOKENS[segment] = split_words(segment)
        found = TOKENS[segment]
        return None if found is None else list(found)

    def split_words(segment):
        # Honours single and double quotes and backslash escapes. None when unbalanced.
        tokens, current = [], []
        single = double = escaped = started = False
        quoted_op = bare_op = False

        def word():
            text = "".join(current)
            return Plain(text) if quoted_op and not bare_op else text
        for pos, ch in enumerate(segment):
            if ch in "<>" and (single or double or escaped):
                quoted_op = True
            elif ch in "<>":
                bare_op = True
            if escaped:
                current.append(ch); escaped = False; started = True; continue
            if ch == "\\" and double and segment[pos + 1:pos + 2] not in ("$", "`", '"', "\\", "\n"):
                current.append(ch); started = True      # "\x20" keeps its backslash
            elif ch == "\\" and not single:
                escaped = True; started = True
            elif ch == "'" and not double:
                single = not single; started = True
            elif ch == '"' and not single:
                double = not double; started = True
            elif ch.isspace() and not single and not double:
                if started:
                    tokens.append(word()); current = []; started = False
                quoted_op = bare_op = False
            else:
                current.append(ch); started = True
        if single or double:
            return None
        if started:
            tokens.append(word())
        return tokens

    def split_with_connectors(text):
        # Split on newline ; | & && || at the top quoting level; substitutions stay whole.
        # A backslash at the end of a line joins it to the next one, so both characters go (at the
        # very end of the text too, where the last line break was trimmed). In a comment it joins
        # nothing, because the comment ends at the line break. Inside $( ), ( ) and backticks they
        # are kept: that text is split again when it is scanned itself.
        segments, current = [], []
        single = double = escaped = backtick = comment = endless = False
        paren = 0
        i = 0
        while i < len(text):
            ch = text[i]
            if escaped:
                current.append(ch); escaped = False; i += 1; continue
            if ch == "$" and text[i + 1:i + 2] == "(" and not (single or backtick or comment or endless):
                # A substitution has quotes of its own: "$(echo "it's"; date)" ends at the last quote.
                end = here_close(text, i + 2)
                if end:
                    current.append(text[i:end]); i = end; continue
                endless = True
            if ch == "\n":
                comment = False
            elif ch == "#" and not (single or double or backtick or paren) and \
                    (not current or current[-1].isspace()):
                comment = True
            if ch == "\\" and text[i + 1:i + 2] in ("\n", "") and not (single or backtick or paren):
                i += 1 if comment else 2       # in a comment the backslash is text, and goes
                continue
            elif ch == "\\" and not single:
                current.append(ch); escaped = True
            elif ch == "'" and not double and not backtick:
                single = not single; current.append(ch)
            elif ch == '"' and not single and not backtick:
                double = not double; current.append(ch)
            elif ch == "`" and not single and not double:
                backtick = not backtick; current.append(ch)
            elif ch == "(" and not single and not double and not backtick:
                paren += 1; current.append(ch)
            elif ch == ")" and not single and not double and not backtick:
                paren = max(0, paren - 1); current.append(ch)
            elif single or double or backtick or paren > 0:
                current.append(ch)
            elif ch == "\n" and segments and segments[-1][1] in ("|", "&&", "||") \
                    and not "".join(current).strip():
                pass                        # a line ending in | or && continues on the next line
            elif ch in ("\n", ";"):
                segments.append(("".join(current), ch)); current = []
            elif ch == "&" and ((current and current[-1] in "<>") or
                                (i + 1 < len(text) and text[i + 1] == ">")):
                current.append(ch)          # 2>&1, >&2 and &>file are redirects
            elif ch == "|" and current and current[-1] == ">":
                current.append(ch)          # >| file overrides noclobber; it is not a pipe
            elif ch in ("|", "&"):
                conn = ch
                if i + 1 < len(text) and text[i + 1] == ch:
                    i += 1; conn = ch * 2
                elif ch == "|" and i + 1 < len(text) and text[i + 1] == "&":
                    i += 1                  # |& is still a pipe
                segments.append(("".join(current), conn)); current = []
            else:
                current.append(ch)
            i += 1
        segments.append(("".join(current), ""))
        return segments

    def split_segments(text):
        return [seg for seg, _ in split_with_connectors(text)]

    def extract_substitutions(text):
        bodies, i = [], 0
        while i < len(text):
            if text[i] == "$" and i + 1 < len(text) and text[i + 1] == "(":
                depth, body, cur = 1, [], i + 2
                while cur < len(text) and depth > 0:
                    c = text[cur]
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                    if depth > 0:
                        body.append(c)
                    cur += 1
                bodies.append("".join(body)); i = cur; continue
            if text[i] == "<" and i + 1 < len(text) and text[i + 1] == "(":
                inner = extract_paren_arg(text, i + 1)
                if inner is not None:
                    bodies.append(inner); i += len(inner) + 3; continue
            if text[i] == "`":
                body, cur = [], i + 1
                while cur < len(text) and text[cur] != "`":
                    body.append(text[cur]); cur += 1
                bodies.append("".join(body)); i = cur + 1; continue
            i += 1
        return bodies

    def extract_paren_arg(text, open_paren):
        if open_paren >= len(text) or text[open_paren] != "(":
            return None
        depth = 0
        single = double = escaped = False
        i = open_paren
        while i < len(text):
            ch = text[i]
            if escaped:
                escaped = False; i += 1; continue
            if ch == "\\":
                escaped = True
            elif ch == "'" and not double:
                single = not single
            elif ch == '"' and not single:
                double = not double
            elif ch == "(" and not single and not double:
                depth += 1
            elif ch == ")" and not single and not double:
                depth -= 1
                if depth == 0:
                    return text[open_paren + 1:i]
            i += 1
        return None

    def is_assignment(token):
        if "=" not in token:
            return False
        name = token.split("=", 1)[0]
        return bool(name) and all(c.isalnum() or c == "_" for c in name)

    def is_duration(token):
        trimmed = token.rstrip("smhd")
        return bool(trimmed) and all(c.isdigit() or c == "." for c in trimmed)

    def skip_getopt(tokens, takes, optional="", long_takes=(), long_flags=()):
        # Read a wrapper's options as getopt does: in a cluster, the first letter that takes a
        # value uses the rest of the word, or the next word when nothing is left (-nu root, -uroot).
        while tokens and tokens[0].startswith("-"):
            opt = tokens.pop(0)
            if opt == "--":
                break
            if opt.startswith("--"):
                name = opt[2:]
                if "=" in name or name in long_flags:
                    continue
                if name and any(l.startswith(name) for l in long_takes) and tokens:
                    tokens.pop(0)
                continue
            for i, c in enumerate(opt[1:]):
                if c in takes or c in optional:
                    if c in takes and i == len(opt) - 2 and tokens:
                        tokens.pop(0)
                    elif c in optional and opt == "-" + c and tokens and not tokens[0].startswith("-") \
                            and not (tokens[0][:1] not in ("/", "=") and "=" in tokens[0]):
                        tokens.pop(0)
                    break

    # sudo's getopt string, from its parse_args.c: +Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv.
    # doas: a:C:Lnsu:.
    SUDO_LONG_TAKES = ("auth-type", "close-from", "login-class", "chdir", "group", "host", "prompt",
                       "chroot", "role", "type", "command-timeout", "other-user", "user")
    SUDO_LONG_FLAGS = ("askpass", "background", "bell", "preserve-env", "edit", "set-home", "help",
                       "login", "remove-timestamp", "reset-timestamp", "list", "non-interactive",
                       "preserve-groups", "stdin", "shell", "version", "validate")

    XARGS_INPUT = "$XARGS_INPUT"        # stands for the text xargs reads: unknown until run time

    def xargs_parse(tokens):
        """Read xargs's options (GNU and BSD) off the front of tokens. Returns (placeholder or
        None, the command and its arguments, whether items are NUL-separated). -I R / -IR / -J R / -i[R] / --replace[=R] name the
        placeholder; the letters that take a value use the rest of their word, or the next word."""
        tokens, repl, null = list(tokens), None, False
        while tokens and tokens[0].startswith("-") and tokens[0] != "-":
            opt = tokens.pop(0)
            if opt == "--":
                break
            if opt.startswith("--"):
                name, eq, val = opt[2:].partition("=")
                if name and "null".startswith(name):
                    null = True
                if len(name) >= 3 and "replace".startswith(name):
                    repl = val or "{}"
                elif not eq and name and any(l.startswith(name) for l in (
                        "arg-file", "delimiter", "max-args", "max-chars", "max-lines", "max-procs",
                        "process-slot-var")) and tokens:
                    tokens.pop(0)
                continue
            for k, ch in enumerate(opt[1:]):
                rest = opt[k + 2:]
                if ch == "0":
                    null = True
                if ch in "IJ":
                    repl = rest or (tokens.pop(0) if tokens else None)
                    break
                if ch == "i":
                    repl = rest or "{}"
                    break
                if ch in "aEdLnPsRS":
                    if not rest and tokens:
                        tokens.pop(0)
                    break
                if ch in "le":
                    break
        return repl, tokens, null

    def strip_wrappers(tokens):
        tokens = list(tokens)
        while tokens:
            if tokens[0] in SHELL_GRAMMAR:
                tokens.pop(0); continue
            if tokens[0] == "case":                 # case WORD in PATTERN) cmd
                cut = next((i for i, t in enumerate(tokens) if t.endswith(")")), None)
                tokens = tokens[cut + 1:] if cut is not None else []
                continue
            if tokens[0].endswith(")") and "(" not in tokens[0]:
                tokens.pop(0); continue             # a case arm
            if re.fullmatch(r"[A-Za-z_][\w.:-]*\(\)\{?", tokens[0]):
                tokens.pop(0); continue             # f() { body: judge the body
            if tokens[0] == "function" and len(tokens) > 1:
                tokens = tokens[2:]; continue
            if is_assignment(tokens[0]):            # VAR=value prefix
                tokens.pop(0); continue
            perl_run = perl_timeout_rest(tokens)
            if perl_run is not None:                # perl -e 'alarm 30; exec @ARGV' CMD ARGS
                tokens = perl_run; continue
            base = base_name(tokens[0])
            if base not in WRAPPERS:
                return tokens
            tokens.pop(0)
            if base == "sudo":
                skip_getopt(tokens, "aCcDgpRrTtUu", "h", SUDO_LONG_TAKES, SUDO_LONG_FLAGS)
            elif base == "doas":
                skip_getopt(tokens, "aCu")
            elif base == "env":
                # -S splits its string into the command env runs; -u, -P and -C take a value.
                while tokens and (tokens[0].startswith("-") or is_assignment(tokens[0])):
                    opt = tokens.pop(0)
                    if opt == "--":
                        break
                    split = None
                    if opt in ("-S", "--split-string") and tokens:
                        split = tokens.pop(0)
                    elif opt.startswith("--split-string="):
                        split = opt[len("--split-string="):]
                    elif opt.startswith("-") and not opt.startswith("--") and "S" in opt[1:]:
                        rest = opt[opt.index("S", 1) + 1:]
                        split = rest if rest else (tokens.pop(0) if tokens else "")
                    elif opt in ("-u", "-P", "-C", "--unset", "--chdir") and tokens:
                        tokens.pop(0)
                    if split is not None:
                        tokens = (tokenize(split) or []) + tokens
                        break
            elif base == "caffeinate":
                # -t SECONDS and -w PID take a value, which may be a $PID no duration test sees.
                while tokens and tokens[0].startswith("-"):
                    opt = tokens.pop(0)
                    if opt == "--":
                        break
                    cut = next((i for i, c in enumerate(opt[1:]) if c in "tw"), None)
                    if cut == len(opt) - 2 and tokens:
                        tokens.pop(0)
            elif base == "xargs":
                # What xargs reads from stdin is unknown here: it takes the place of the
                # placeholder (-I{}, -i, --replace, -J %), or follows the command. The caller of
                # xargs_fed() judges the case where the producer is an echo or printf.
                repl, tokens, _null = xargs_parse(tokens)
                if repl:
                    tokens = [t.replace(repl, XARGS_INPUT) for t in tokens]
                elif tokens:
                    tokens.append(XARGS_INPUT)
            else:
                takes = WRAPPER_VALUE_OPTS.get(base, ())
                while tokens and (tokens[0].startswith("-") or is_assignment(tokens[0])
                                  or is_duration(tokens[0])):
                    opt = tokens.pop(0)
                    if opt in takes and tokens:
                        tokens.pop(0)
        return tokens

    def short_flag(args, flag):
        return any(a.startswith("-") and not a.startswith("--") and a[1:].isalpha()
                   and flag in a[1:] for a in args)

    def strip_redirections(args):
        # Redirect operands are not command arguments; redirect targets are judged separately.
        out, skip = [], False
        for a in args:
            if skip:
                skip = False; continue
            if isinstance(a, Plain):
                out.append(a); continue
            if re.fullmatch(r"\d*(>>?|<<?<?|&>>?|>&|<&|>\|)", a):
                skip = True; continue
            if re.match(r"\d*(>>?|<|&>>?)\S|\d*[<>]&\S", a):
                continue
            out.append(a)
        return out

    def operands(args):
        out, after = [], False
        for a in args:
            if after:
                out.append(a); continue
            if a == "--":
                after = True; continue
            if a.startswith("-") and a != "-":
                continue
            out.append(a)
        return out

    def value_stripped_keep(args, opts_with_values):
        # Drop the named options and their values; keep every other token in place.
        out, skip = [], False
        for a in args:
            if skip:
                skip = False; continue
            if a in opts_with_values:
                skip = True; continue
            out.append(a)
        return out

    def value_stripped(args, opts_with_values):
        out, skip = [], False
        for a in args:
            if skip:
                skip = False; continue
            if a.startswith("-"):
                if a in opts_with_values:
                    skip = True
                continue
            out.append(a)
        return out

    # ---- resolving a target --------------------------------------------------------------
    # $HOME and $TMPDIR are the two variables whose value the guard knows. A command that
    # assigns either keeps it unresolvable rather than judging it against a stale value.
    HOME_ASSIGNED = bool(re.search(r"(?<![\w$])HOME=", command))
    TMP_ASSIGNED = bool(re.search(r"(?<![\w$])TMPDIR=", command))
    tmp_env = "" if TMP_ASSIGNED else normalize(os.environ.get("TMPDIR") or "")
    if tmp_env in NEVER_ROOTS or len(tmp_env) <= 1:
        tmp_env = ""

    # ${TMPDIR:-/tmp} and ${TMPDIR-/tmp} are $TMPDIR whenever the hook has one the command does
    # not assign: the default is never used. Only a literal default is read, so ${TMPDIR:-$HOME}
    # stays unresolvable. ${TMPDIR%/} and ${TMPDIR%%/} drop one trailing slash, so before a /
    # they name the same directory; ${TMPDIR%/}name is a sibling of it and stays unresolvable.
    TMPDIR_ALIAS = re.compile(r'\$\{TMPDIR(?::?-[^}$`"\'\\]*\}|%%?/\}(?="?/))')

    def expand_known(t):
        if tmp_env and t.startswith("${TMPDIR"):
            t = TMPDIR_ALIAS.sub("${TMPDIR}", t, count=1)
        if not HOME_ASSIGNED:
            m = re.match(r'\$(?:HOME|\{HOME\})"?(?=/|$)', t)
            if m:
                return home_n + t[m.end():]
        if tmp_env:
            m = re.match(r'\$(?:TMPDIR|\{TMPDIR\})"?(?=/|$)', t)
            if m:
                return tmp_env + t[m.end():]
            m = re.match(r'\$\{TMPDIR\}"?(?=[^/"])', t)
            if m:
                return tmp_env + "/" + t[m.end():]
        if t == "~" or t.startswith("~/"):
            return home_n + t[1:]
        m = re.match(r"~([A-Za-z0-9._-]+)(?=/|$)", t)
        if m:
            try:
                import pwd
                return pwd.getpwnam(m.group(1)).pw_dir + t[m.end():]
            except Exception:
                return None
        return t

    def resolve(raw):
        # Absolute normalized path, or None when the shell decides it at run time.
        t = (raw or "").strip().strip("\"'")
        if not t:
            return None
        t = expand_known(t)
        if not t or t[0] in "$%~`":
            return None
        if "$(" in t or "`" in t or "<(" in t:
            return None
        if t.startswith("/"):
            return normalize(t)
        if CWD[0] is None:
            return None
        return normalize(CWD[0] + "/" + t)

    def is_pattern(p):
        return any(c in p for c in "*?[$")

    def pattern_segs(p):
        # Segments to fnmatch. A variable inside a segment can be anything, dotfiles included;
        # a shell glob does not match a leading dot unless it spells one.
        out = []
        for seg in p.strip("/").lower().split("/"):
            if "$" in seg:
                seg = re.sub(r"\$(\{[^}]*\}|[a-z_][a-z0-9_]*)", "*", seg)
                m = re.search(r"[$`]", seg)
                out.append(((seg[:m.start()] + "*") if m else seg, True))
            else:
                out.append((seg, False))
        return out

    def seg_match(name, pat):
        glob, dot_ok = pat
        if not any(c in glob for c in "*?["):
            return name == glob
        if name.startswith(".") and not glob.startswith(".") and not dot_ok:
            return False
        return fnmatch.fnmatchcase(name, glob)

    def segs(p):
        s = p.strip("/").lower()
        return s.split("/") if s else []

    def match_prefix(pat, path_segs):
        return all(seg_match(n, q) for n, q in zip(path_segs, pat))

    def literal_prefix(p):
        out = []
        for seg in p.split("/"):
            if any(c in seg for c in "*?[$"):
                break
            out.append(seg)
        return "/".join(out) or "/"

    def under_eq(p, root):
        p, root = p.rstrip("/").lower() or "/", root.rstrip("/").lower() or "/"
        return p == root or root == "/" or p.startswith(root + "/")

    def under(p, root):
        return under_eq(p, root) and p.rstrip("/").lower() != root.rstrip("/").lower()

    def real_form(r, raw):
        # The path the kernel will act on: the parent with symlinks followed, and the leaf
        # followed too when the target ends in / (rm -rf link/ removes what link points to).
        try:
            if not os.path.lexists(r):
                parent = os.path.dirname(r) or "/"
                if not os.path.exists(parent):
                    return None
                return normalize(os.path.realpath(parent) + "/" + os.path.basename(r))
            if raw.rstrip().endswith("/") or raw.rstrip().endswith("/."):
                return normalize(os.path.realpath(r))
            return normalize(os.path.realpath(os.path.dirname(r) or "/") + "/" + os.path.basename(r))
        except Exception:
            return None

    def reproducible(r, below=None):
        rel = r[len(below):] if below and under(r, below) else r
        return any(part in REPRODUCIBLE for part in rel.split("/"))

    def inside_allowed(r):
        pat = is_pattern(r)
        lp = literal_prefix(r) if pat else r
        for a in allowed:
            if not under_eq(lp, a):
                continue
            if lp.rstrip("/").lower() == a.lower() and not pat and a != session_cwd:
                continue            # deleting an allowed root itself is not working inside it
            return True
        return False

    def inside_allowed_real(r, raw):
        if not inside_allowed(r):
            return False
        if is_pattern(r):
            real = pattern_forms(r + ("/" if raw.rstrip().endswith(("/", "/.")) else ""))
            return real is not None and all(any(under_eq(literal_prefix(f), a) for a in allowed_real) or inside_allowed(f)
                                            for f in real)
        rf = real_form(r, raw)
        if rf is None or rf.lower() == r.lower():
            return True
        return any(under_eq(rf, a) for a in allowed_real) or inside_allowed(rf)

    def system_hit(r):
        if r.rstrip("/") in ("", "/"):
            return "/"
        if is_pattern(r):
            pat = pattern_segs(r)
            for s in SYSTEM_PATHS:
                ss = segs(s)
                if len(ss) == len(pat) and match_prefix(pat, ss):
                    return s
            return None
        low = r.rstrip("/").lower()
        return next((s for s in SYSTEM_PATHS if s.lower() == low), None)

    HOMES = {home_n.lower()}
    try:
        HOMES.add(normalize(os.path.realpath(home_n)).lower())
    except Exception:
        pass

    def all_guarded(ancestors=False):
        # Project-relative control files (.git/hooks and the like) guard against writes; a
        # delete of the whole project that holds them is judged by the containment model.
        ctl = control_abs if ancestors else control_paths()
        return [(p, False) for p in protected] + [(c, True) for c in ctl] + \
               [(h, False) for h in HOMES]

    def self_or_ancestor(r, recursive):
        # The target IS a protected path, or (for a verb that takes a directory with it) holds
        # one that exists. Being inside the tree does not change this. Project-relative control
        # files (.git/hooks and the like) count only as themselves: deleting a whole project
        # that holds them is left to the containment model.
        pat = pattern_segs(r) if is_pattern(r) else None
        whole = set(p.lower() for p, _ in all_guarded(ancestors=True))
        for p, _ in all_guarded():
            deep = recursive and p.lower() in whole
            if pat is not None:
                ps = segs(p)
                if len(pat) == len(ps) and match_prefix(pat, ps):
                    return p
                if deep and len(pat) < len(ps) and match_prefix(pat, ps) and os.path.lexists(p):
                    return p
            else:
                if r.rstrip("/").lower() == p.rstrip("/").lower():
                    return p
                if deep and under(p, r) and os.path.lexists(p):
                    return p
        return None

    def under_guarded(r):
        # The target sits below a protected path or control file. Working inside a protected
        # tree is allowed when the session started inside it (an allowed root that is itself
        # inside the tree); control files never get that exemption.
        pat = is_pattern(r)
        lp = literal_prefix(r) if pat else r
        for p, is_control in all_guarded():
            if p.rstrip("/").lower() in HOMES:
                continue            # the home directory is protected itself, not its whole tree
            if not (under(lp, p) or (pat and lp.rstrip("/").lower() == p.rstrip("/").lower())):
                continue
            if reproducible(r, p):
                continue
            if not is_control and any(under_eq(lp, a) and under_eq(a, p) for a in allowed):
                continue
            return p
        return None

    def expand_braces(target):
        # The shell expands {a,b} and {x..y} before the verb sees them; a range reads as a
        # glob. None past 64 spellings.
        target = re.sub(r"\{[^{},]*\.\.[^{},]*\}", "*", target)
        prev = None
        while prev != target:       # {d} with no comma is literal; hold it aside
            prev, target = target, re.sub(r"\{([^{},]*)\}", "\x00\\1\x01", target)
        out, todo = [], [target]
        while todo:
            t = todo.pop()
            m = re.search(r"\{([^{}]*,[^{}]*)\}", t)
            if not m:
                out.append(t.replace("\x00", "{").replace("\x01", "}"))
                continue
            todo += [t[:m.start()] + alt + t[m.end():] for alt in m.group(1).split(",")]
            if len(out) + len(todo) > 64:
                return None
        return out

    def spellings(raw):
        alts = expand_braces(raw)
        if alts is None:
            return [re.sub(r"\{[^}]*\}?", "*", raw)]
        return alts

    def kernel_walk(raw):
        # The kernel steps up from a link's target, not from the link, so ln -s ~/a h; rm -rf h/../b
        # is ~/b, while normalizing the text alone would call it ./b. None when there is no `..`
        # after a named part, or the path is decided at run time.
        t = expand_known((raw or "").strip().strip("\"'"))
        if not t or ".." not in t.split("/") or t[0] in "$%~`" or "$(" in t or "`" in t:
            return None
        cur = "/" if t.startswith("/") else (CWD[0] or "")
        if not cur:
            return None
        for part in t.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                cur = os.path.dirname(cur.rstrip("/")) or "/"
                continue
            cur = normalize(cur.rstrip("/") + "/" + part)
            if cur in LINKS:
                cur = LINKS[cur]
            elif os.path.islink(cur):
                cur = normalize(os.path.realpath(cur))
        return cur

    def pattern_forms(r):
        """What a path with a wildcard may really be, through links already on disk: `scratch/link/*` empties what link
        points to, and `scratch/*/` reaches through any link the wildcard matches. A name matched last, with nothing
        after it, is the link itself, which rm removes without following it."""
        out = []
        lp = literal_prefix(r)
        rest = r[len(lp.rstrip("/")):]                      # starts with "/", then the first part with a wildcard
        try:
            base = normalize(os.path.realpath(lp)) if os.path.exists(lp) else lp
            if base.lower() != lp.rstrip("/").lower() and base.lower() != lp.lower():
                out.append(normalize(base.rstrip("/") + rest))
            seg, _, tail = rest.lstrip("/").partition("/")
            if "/" in rest.lstrip("/") and "$" not in seg:
                with os.scandir(base) as names:
                    for n, e in enumerate(names):
                        if n >= 10000:
                            return None                     # too many names to look through
                        if e.is_symlink() and fnmatch.fnmatch(e.name, seg):
                            out.append(normalize(os.path.realpath(e.path) + ("/" + tail if tail else "")))
        except OSError:
            pass
        return out

    def link_forms(r, raw):
        # Every path this target may really be: as written, with links on disk followed, and
        # through any link this command made.
        forms = [r]
        rf = None if is_pattern(r) else real_form(r, raw)
        if rf and rf.lower() != r.lower():
            forms.append(rf)
        if is_pattern(r):
            forms += pattern_forms(r + ("/" if raw.rstrip().endswith(("/", "/.")) else "")) or []
        for lk, tg in LINKS.items():
            if under(r, lk) or (r.lower() == lk.lower() and raw.rstrip().endswith(("/", "/."))):
                forms.append(normalize(tg + r[len(lk):]))
        kw = kernel_walk(raw)
        if kw and kw.lower() != r.lower():
            forms.append(kw)
        return forms

    def judge_delete(targets, verb, recursive, contained_rule):
        """Hard reason for any target that is a system path or guarded, else None.
        With contained_rule, also report (via the second value) targets outside the roots."""
        outside = []
        for raw in targets:
            for sp in spellings(raw):
                r = resolve(sp)
                if r is None:
                    outside.append(raw)
                    continue
                forms = link_forms(r, sp)
                for f in forms:
                    s = system_hit(f)
                    if s:
                        return ("SYSTEM_PATH", "`%s` targeting a system path (%s)" % (verb, s)), []
                    p = self_or_ancestor(f, recursive)
                    if p:
                        return ("PROTECTED", "`%s` would destroy a protected path (%s)" % (verb, p)), []
                for f in forms:
                    p = under_guarded(f)
                    if p:
                        return ("PROTECTED", "`%s` deleting inside a protected path (%s)"
                                % (verb, p)), []
                if contained_rule and not (inside_allowed_real(r, sp) or reproducible(r)):
                    outside.append(raw)
        return None, outside

    # ---- per-command rules ---------------------------------------------------------------
    def mv_sources_dest(args):
        # GNU mv/cp/ln can name the destination with -t DIR / --target-directory=DIR, and then
        # every operand is a source.
        ops, to_dir, i, dest = [], False, 0, None
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                ops += args[i:]
                break
            if a.startswith("--"):
                name, _, val = a[2:].partition("=")
                if name and "target-directory".startswith(name):
                    to_dir = True
                    dest = val if val else (args[i] if i < len(args) else None)
                    if not val:
                        i += 1
                elif len(name) > 1 and "suffix".startswith(name) and not val:
                    i += 1
                continue
            if a.startswith("-") and a != "-":
                for j, c in enumerate(a[1:]):
                    if c in "tS":
                        if c == "t":
                            to_dir = True
                            dest = a[j + 2:] or (args[i] if i < len(args) else None)
                        if j == len(a) - 2:
                            i += 1
                        break
                continue
            ops.append(a)
        if to_dir:
            return ops, dest
        return ops[:-1], (ops[-1] if ops else None)

    def find_start_paths(args):
        paths, i = [], 0
        while i < len(args) and args[i] in ("-L", "-H", "-P", "-E", "-d", "-s", "-x", "-X"):
            i += 1
        while i < len(args):
            if args[i].startswith("-") or args[i] in ("(", ")", "!"):
                break
            paths.append(args[i]); i += 1
        return paths

    def find_exec_commands(args):
        out, i = [], 0
        while i < len(args):
            if args[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                cmd = []
                while j < len(args) and args[j] not in (";", "\\;", "+"):
                    cmd.append(args[j]); j += 1
                out.append(cmd)
                i = j
            i += 1
        return out

    def redirect_targets(segment, appends=True):
        # > and >> targets at the top quoting level, dequoted. 2>&1 and >&2 name no file.
        # appends=False leaves out >> targets: appending nothing changes nothing.
        out, i = [], 0
        single = double = escaped = False
        while i < len(segment):
            ch = segment[i]
            if escaped:
                escaped = False; i += 1; continue
            if ch == "\\":
                escaped = True
            elif ch == "'" and not double:
                single = not single
            elif ch == '"' and not single:
                double = not double
            elif ch == ">" and not single and not double:
                if re.match(r">?&\s*(\d+|-)(?![\w./])", segment[i + 1:]):
                    i += 1; continue
                rest = segment[i + 1:].lstrip(">&| \t")
                m = re.match(r"(?:\"[^\"]*\"|'[^']*'|\\.|[^\s;&|<>])+", rest)
                if m:
                    toks = tokenize(m.group(0)) or [m.group(0)]
                    if appends or segment[i + 1:i + 2] != ">":
                        out.append(toks[0] if toks else m.group(0))
                    i += 1 + (len(segment[i + 1:]) - len(rest)) + m.end()
                    continue
            i += 1
        return out

    def redirect_to_block_device(segment):
        for t in redirect_targets(segment):
            if re.match(r"/dev/(r?disk|sd|nvme|hd|vd|xvd|mmcblk)", t):
                return t
        return None

    def existing_files(targets):
        out = []
        for t in targets:
            if t.startswith("-"):
                continue
            r = resolve(t)
            if r and os.path.isfile(r):
                out.append(r)
        return out

    def opt_value(args, prefix):
        return [a.split("=", 1)[1] for a in args if a.startswith(prefix)]

    def last_operand(args):
        vals = [a for a in args if not a.startswith("-")]
        return vals[-1:] if vals else []

    def is_inplace_edit(base, args):
        # sed -i, sed -Ei, sed -I (BSD), --in-place[=SUFFIX] and its abbreviations, perl -pi.
        if base not in ("sed", "perl"):
            return False
        for a in args:
            if a.startswith("--"):
                name = a[2:].split("=", 1)[0]
                if base == "sed" and name and "in-place".startswith(name):
                    return True
                continue
            for ch in (a[1:] if a.startswith("-") else ""):
                if ch == "i" or (ch == "I" and base == "sed"):
                    return True
                if base == "sed" and ch in "ef":
                    break
                if base == "perl" and not (ch.isdigit() or ch in "acfghlnpsStTuUvwWX"):
                    break
        return False

    def inplace_files(args):
        # Only an operand that already exists can be edited in place; a glob is expanded the
        # way the shell will expand it.
        import glob as _g
        out = []
        for t in value_stripped(args, ("-e", "-f", "--expression", "--file")):
            r = resolve(t)
            if r and any(c in t for c in "*?["):
                out += [p for p in _g.glob(r) if os.path.isfile(p)]
            elif r and os.path.isfile(r):
                out.append(r)
        return out

    def control_hit(r):
        return next((c for c in control_paths() if under_eq(r, c)), None) if r else None

    def control_hit_forms(raw):
        r = resolve(raw)
        if not r:
            return None
        hit = control_hit(r)
        if hit:
            return hit
        rf = None if is_pattern(r) else real_form(r, raw)
        return control_hit(rf) if rf else None

    def zero_write_targets(segment, base, args):
        # Shapes that leave a file empty: `> f`, `: > f`, cp or install from /dev/null,
        # dd from /dev/zero or from nothing. Writing content is not emptying.
        if base in ("", ":", "true"):
            return redirect_targets(segment)
        if base == "cp" and any(a in ZERO_SOURCES for a in args):
            return last_operand(args)
        if base == "install" and any(a in ZERO_SOURCES for a in args):
            return last_operand(args)
        if base == "dd":
            src = opt_value(args, "if=")
            if not src or src[0] in ZERO_SOURCES:
                return opt_value(args, "of=")
        return []

    def writes_nothing(segment, base, args):
        # A command whose output is empty or a lone newline, so `CMD > f` leaves f wiped:
        # a bare redirect, :, true, false, echo or echo -n with no text, printf '' (or printf
        # '%s' with empty arguments), cat /dev/null or cat < /dev/null.
        if base in ("", ":", "true", "false"):
            return True
        if base == "echo":
            return all(a == "" or re.fullmatch(r"-[neE]+", a) for a in args)
        if base == "printf":
            return all(re.fullmatch(r"(?:%[sb])*", a) for a in args if a != "--")
        if base == "cat":
            ops = [a for a in args if a != "-u"]
            if ops:
                return all(a == "/dev/null" for a in ops)
            return bool(re.search(r"(?<![<\d])<\s*/dev/null\b", segment))
        return False

    def guarded_write_target(raw):
        # The protected path a write to `raw` lands in (following links on disk and links this
        # command made), or None when it stays in an allowed root or outside every protected path.
        for sp in spellings(raw):
            r = resolve(sp)
            if not r:
                continue
            for f in link_forms(r, sp):
                if inside_allowed(f):
                    continue
                p = under_guarded(f)
                if p:
                    return f, p
        return None

    def inplace_operands(base, args):
        # The files sed -i / perl -pi would rewrite. Without -e/-f (sed) or -e/-E (perl) the first
        # operand is the script, not a file. An empty operand is BSD sed's backup suffix.
        vals = [v for v in value_stripped(args, ("-e", "-f", "--expression", "--file")) if v]
        letters = "ef" if base == "sed" else "eE"
        has_script = any(a.startswith(("--expression", "--file")) or
                         (a.startswith("-") and not a.startswith("--") and
                          any(c in letters for c in a[1:])) for a in args)
        return vals if has_script else vals[1:]

    def check_writes(segment, base, args):
        # The control files decide which guards run: no command writes over, empties or
        # rewrites them in place. Emptying any file under a protected path is refused too.
        # A truncating redirect from a command that writes nothing, and an in-place edit, are
        # refused inside a protected path whether or not the file exists yet: the guard cannot
        # know what an earlier part of the command, or another process, put there first.
        cands = list(redirect_targets(segment))
        if base in ("tee", "truncate"):
            cands += value_stripped(args, ("-s", "--size", "-r", "--reference"))
        if is_inplace_edit(base, args):
            cands += inplace_files(args)
        if base in ("cp", "install"):
            dest = mv_sources_dest(value_stripped_keep(args, ("-m", "-o", "-g")))[1]
            if dest:
                cands.append(dest)
        if base == "dd":
            cands += opt_value(args, "of=")
        for c in cands:
            hit = control_hit_forms(c)
            if hit:
                return ("CONTROL_FILE", "writing over or emptying a control file (%s)" % hit)
        if writes_nothing(segment, base, args):
            for t in redirect_targets(segment, appends=False):
                hit = guarded_write_target(t)
                if hit:
                    return ("PROTECTED", "emptying a file inside a protected path (%s)" % hit[0])
        if is_inplace_edit(base, args):
            verb = base + (" -i" if base == "sed" else " -pi")
            for t in inplace_operands(base, args):
                hit = guarded_write_target(t)
                if hit and control_hit_forms(t):     # say so: the Edit tool is refused there too
                    return ("CONTROL_FILE", "`%s` rewriting a control file in place (%s)" % (verb, control_hit_forms(t)))
                if hit:
                    return ("PROTECTED", "`%s` rewriting a file inside a protected path in place (%s)"
                            % (verb, hit[0]))
        for r in existing_files(zero_write_targets(segment, base, args)):
            if inside_allowed(r):
                continue
            p = under_guarded(r)
            if p:
                return ("PROTECTED", "emptying a file inside a protected path (%s)" % r)
        return None

    def owner_loses(mode):
        # (read lost, execute lost) for the owner under a chmod mode. Unreadable spellings
        # count as losing both.
        if re.fullmatch(r"[0-7]{1,4}", mode):
            d = int(mode.zfill(3)[-3])
            return (not d & 4, not d & 1)
        r = x = True
        for clause in mode.split(","):
            m = re.fullmatch(r"([ugoa]*)((?:[-+=][rwxXst]*)+)", clause)
            if not m:
                return (True, True)
            if m.group(1) and not set(m.group(1)) & set("ua"):
                continue
            for op, perms in re.findall(r"([-+=])([rwxXst]*)", m.group(2)):
                has_r, has_x = "r" in perms, bool(set(perms) & set("xX"))
                if op == "=":
                    r, x = has_r, has_x
                elif op == "-":
                    r, x = r and not has_r, x and not has_x
                else:
                    r, x = r or has_r, x or has_x
        return (not r, not x)

    def needs_exec(r):
        # Execute matters for a directory (it is what lets anyone enter) and for a script.
        try:
            if os.path.isdir(r):
                return True
            if os.path.exists(r):
                return bool(os.stat(r).st_mode & 0o100)
        except Exception:
            return True
        return bool(re.search(r"\.(sh|bash|zsh|py|pl|rb|js)$|/hooks(/|$)", r)) or \
            any(under(c, r) for c in control_paths())

    def check_mode_change(base, args):
        # A guard that cannot run, a settings file that cannot be read and a tree nobody can
        # enter are as lost as deleted ones.
        if base not in ("chmod", "chflags", "chown", "chgrp"):
            return None
        recursive = short_flag(args, "R") or "--recursive" in args
        flags = [a for a in args if a.startswith("-") and len(a) > 1 and not re.fullmatch(r"-[rwxXst]+", a)]
        rest = [a for a in args if a not in flags]
        if not rest:
            return None
        mode, files = rest[0], rest[1:]
        for f in files:
            for sp in spellings(f):
                r = resolve(sp)
                if not r:
                    continue
                s = system_hit(r)
                if recursive and s:
                    return ("SYSTEM_PATH", "recursive `%s` on a system path (%s)" % (base, s))
                if recursive:
                    p = self_or_ancestor(r, False) or under_guarded(r)
                    if not p and base == "chmod" and any(owner_loses(mode)):
                        p = self_or_ancestor(r, True)
                    if p:
                        return ("PROTECTED", "recursive `%s` over a protected path (%s)" % (base, p))
                if base != "chmod":
                    continue
                if mode[:2] in ("+a", "=a"):
                    if "deny" not in " ".join(files).lower():
                        continue
                    r_lost = x_lost = True
                elif mode.startswith("-a"):
                    continue        # removing an ACL entry gives access back
                else:
                    r_lost, x_lost = owner_loses(mode)
                if not (r_lost or x_lost):
                    continue
                hit = control_hit(r) or next((c for c in control_paths() if under(c, r)), None)
                if hit and not r_lost and not needs_exec(r):
                    hit = None      # dropping execute from a plain data file locks nobody out
                if hit:
                    return ("CONTROL_FILE", "`chmod %s` locking the owner out of a control file (%s)"
                            % (mode, hit))
                # Inside a protected path, a file the owner can no longer read (or a directory
                # they can no longer enter) is locked, whether or not it exists yet.
                if (r_lost or (x_lost and os.path.isdir(r))) and not inside_allowed(r):
                    g = under_guarded(r)
                    if g:
                        return ("PROTECTED", "`chmod %s` locking the owner out of a path inside a "
                                "protected path (%s)" % (mode, r))
                p = self_or_ancestor(r, False)
                is_home = bool(p) and p.rstrip("/").lower() in HOMES
                if p and not is_home and x_lost and os.path.isdir(r):
                    return ("PROTECTED", "`chmod %s` removing access to a protected directory (%s)"
                            % (mode, p))
                if is_home and (x_lost or r_lost):
                    return ("PROTECTED", "`chmod %s` removing access to the home directory" % mode)
        return None

    def check_relocate(base, args):
        # mv carries a tree away as surely as rm; mv, ln, cp and install can put something
        # else in a control file's place.
        if base not in ("mv", "ln"):
            return None
        vals = value_stripped(args, ("-S", "--suffix"))
        srcs, dest = mv_sources_dest(args)
        if base == "mv":
            for s in srcs:
                for sp in spellings(s):
                    r = resolve(sp)
                    if r is None:
                        continue
                    for f in link_forms(r, sp):
                        sh = system_hit(f)
                        if sh:
                            return ("SYSTEM_PATH", "`mv` relocating a system path (%s)" % sh)
                        p = self_or_ancestor(f, True)
                        if p:
                            return ("PROTECTED", "`mv` relocating a protected path (%s)" % p)
                    hit = control_hit_forms(sp)
                    if hit:
                        return ("CONTROL_FILE", "`mv` moving a control file away (%s)" % hit)
        if dest:
            hit = control_hit_forms(dest)
            if hit:
                return ("CONTROL_FILE", "`%s` replacing a control file (%s)" % (base, hit))
            r = resolve(dest)
            if r and (base == "mv" or short_flag(args, "f") or "--force" in args):
                if system_hit(r) and not os.path.isdir(r):
                    return ("SYSTEM_PATH", "`%s` replacing a system path (%s)" % (base, r))
                if os.path.isfile(r) and not inside_allowed(r) and under_guarded(r):
                    return ("PROTECTED", "`%s` replacing a file inside a protected path (%s)"
                            % (base, r))
        return None

    def session_folder_itself(vals):
        # `rm -rf .` from the session folder would delete the checkout being worked in. A folder
        # that another allowed root contains (a mktemp folder under $TMPDIR) keeps that root's allow.
        if not session_cwd:
            return None
        c = session_cwd.rstrip("/").lower()
        if any(c.startswith(o.rstrip("/").lower() + "/") for o in allowed if o.rstrip("/").lower() != c):
            return None
        for v in vals:
            for sp in spellings(v):
                r = resolve(sp)
                if r and not is_pattern(r) and r.rstrip("/").lower() == c and not reproducible(r):
                    return r
        return None

    def check_removal(base, args):
        # Every verb whose effect is to delete, judged by the same containment model.
        shorts = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        rec = "r" in shorts or "R" in shorts or "--recursive" in args
        force = "f" in shorts or "--force" in args
        vals = operands(args)
        if base in ("rm", "srm", "rmdir"):
            if not vals:
                if rec or force:
                    return (SOFT, "recursive or forced `%s` with targets fed in at run time" % base)
                return None
            hard, outside = judge_delete(vals, base, rec, True)
            if hard:
                return hard
            itself = (rec or force) and session_folder_itself(vals)
            if itself:
                return (SOFT, "`%s` recursive or forced delete of the session folder itself (%s)" % (base, itself))
            if outside and (rec or force or len(vals) > 1 or
                            any(any(c in v for c in "*?[") for v in vals)):
                return (SOFT, "`%s` %s outside the allowed roots (%s)"
                        % (base, "recursive or forced delete" if (rec or force) else "batch delete",
                           outside[0]))
            return None
        if base in ("unlink", "trash", "shred"):
            if base == "shred" and any(v.startswith("/dev/") for v in vals):
                return ("DISK_POWER", "`shred` on a device")
            vals = value_stripped(args, ("-n", "--iterations", "-s", "--size"))
            hard, _ = judge_delete(vals, base, base == "trash", False)
            return hard
        if base == "truncate":
            vals = value_stripped(args, ("-s", "--size", "-r", "--reference"))
            hard, _ = judge_delete(vals, base, False, False)
            return hard
        if base in PACKERS:
            if any(a in ("--keep", "--stdout", "--to-stdout", "--test", "--list") for a in args) \
                    or any(c in shorts for c in "kctld"):
                return None
            hard, _ = judge_delete(vals, base, rec, False)
            return hard
        if base in ("zstd", "lz4") and "--rm" in args:
            hard, _ = judge_delete(vals, base, rec, False)
            return hard
        if base == "zip" and ("--move" in args or "m" in shorts):
            hard, _ = judge_delete(vals[1:], "zip -m", rec or "--recurse-paths" in args, False)
            return hard
        if base in ("tar", "bsdtar") and "--remove-files" in args:
            hard, _ = judge_delete(vals, "tar --remove-files", True, False)
            return hard
        if base == "rsync":
            local = [v for v in vals if not re.match(r"^[^/]*:", v)]
            if "--remove-source-files" in args:
                srcs = [v for v in vals[:-1] if v in local]
                hard, _ = judge_delete(srcs, "rsync --remove-source-files", True, False)
                if hard:
                    return hard
            if any(a.startswith("--delete") for a in args) and vals and vals[-1] in local:
                hard, outside = judge_delete(vals[-1:], "rsync --delete", True, True)
                if hard:
                    return hard
                if outside:
                    return (SOFT, "`rsync --delete` into %s, outside the allowed roots" % outside[0])
            return None
        if base == "find":
            execs = find_exec_commands(args)
            destructive = any(a in ("-delete", "-fdelete") for a in args) or any(
                c and base_name(c[0]) in REMOVE_VERBS + PACKERS + ("rmdir", "truncate", "mv")
                for c in execs)
            starts = find_start_paths(args) or ["."]
            # A name or path test narrows what goes; without one, everything below the start
            # path is deleted, protected paths inside it included.
            filtered = any(a in ("-name", "-iname", "-path", "-ipath", "-regex", "-iregex",
                                 "-wholename", "-iwholename") for a in args)
            if destructive:
                hard, outside = judge_delete(starts, "find -delete", not filtered, True)
                if hard:
                    return hard
                if outside:
                    return (SOFT, "`find` deleting under %s, outside the allowed roots" % outside[0])
            for c in execs:
                # The command find runs, with {} standing for something under each start path.
                for s in starts:
                    sub = [s.rstrip("/") + "/_" if t == "{}" else t for t in c]
                    r = scan(" ".join(shlex.quote(t) for t in sub), 1)
                    if r:
                        return r
            return None
        return None

    def check_disk_power(base, args, segment):
        if base in ("shutdown", "reboot", "halt", "poweroff"):
            return ("DISK_POWER", "system power control (`%s`)" % base)
        if base in ("init", "telinit") and any(a in ("0", "6") for a in args):
            return ("DISK_POWER", "runlevel change to halt or reboot")
        if base == "systemctl" and args and args[0] in ("poweroff", "reboot", "halt", "kexec"):
            return ("DISK_POWER", "system power control (`systemctl %s`)" % args[0])
        if base == "dd" and any(a.lower().startswith("of=/dev/") and a.lower() not in
                                ("of=/dev/null", "of=/dev/stdout", "of=/dev/stderr") for a in args):
            return ("DISK_POWER", "`dd` writing directly to a device")
        if base in ("mkfs", "wipefs", "fdisk", "sfdisk", "parted", "sgdisk", "gdisk") and \
                any(a.startswith("/dev/") for a in args):
            return ("DISK_POWER", "destructive disk operation (`%s`)" % base)
        if base.startswith("mkfs.") or base.startswith("newfs"):
            return ("DISK_POWER", "filesystem creation (`%s`)" % base)
        if base == "diskutil" and args and args[0].lower() in (
                "erasedisk", "erasevolume", "partitiondisk", "zerodisk", "randomdisk",
                "secureerase", "reformat", "apfs") and not (
                args[0].lower() == "apfs" and not (len(args) > 1 and args[1].lower() in (
                    "deletecontainer", "deletevolume", "erasevolume", "deletesnapshot"))):
            return ("DISK_POWER", "destructive disk operation (`diskutil %s`)" % " ".join(args[:2]))
        return None

    def check_recovery(base, args):
        # The recovery copies: backups, snapshots, remote history, credential vaults. And the
        # OS protections that stand behind everything else.
        joined = " ".join(args).lower()
        if base == "tmutil" and args and args[0].lower() in (
                "deletelocalsnapshots", "deletebackup", "delete", "disable", "disablelocal",
                "removedestination", "thinlocalsnapshots"):
            return ("RECOVERY", "deleting or disabling Time Machine backups (`tmutil %s`)" % args[0])
        if base == "gh":
            if len(args) >= 2 and args[0] == "repo" and args[1] == "delete":
                return ("RECOVERY", "deleting a GitHub repository (`gh repo delete`)")
            if args and args[0] == "api" and re.search(r"(-x|--method)[ =]?delete\b", joined) and \
                    re.search(r"(^|[\s/])repos/[^/\s]+/[^/\s]+/?(\s|$)", joined):
                return ("RECOVERY", "deleting a GitHub repository via `gh api`")
        if base == "git":
            if "push" in args:
                i = args.index("push")
                rest = args[i + 1:]
                if any(a in ("-f", "--force") or (re.fullmatch(r"-[a-z]+", a) and "f" in a)
                       for a in rest) or any(a.startswith("+") for a in rest):
                    return ("RECOVERY", "force-push overwriting remote history")
            if "reflog" in args and "expire" in args:
                return ("RECOVERY", "expiring the git reflog (destroys local recovery of history)")
            if "gc" in args and any(a.startswith("--prune") and a != "--prune=never" for a in args):
                return ("RECOVERY", "`git gc --prune` (drops unreferenced recovery objects)")
        if base == "op" and len(args) >= 2 and args[1] == "delete" and args[0] in (
                "item", "document", "vault", "user", "group"):
            if args[0] in ("item", "document") and "--archive" in args:
                return None         # archived items can be restored
            return ("RECOVERY", "deleting a 1Password %s" % args[0])
        if base == "csrutil" and "disable" in joined:
            return ("SECURITY", "disabling System Integrity Protection")
        if base == "spctl" and ("master-disable" in joined or "global-disable" in joined):
            return ("SECURITY", "disabling Gatekeeper")
        if base == "fdesetup" and args and args[0].lower() == "disable":
            return ("SECURITY", "disabling FileVault")
        return None

    # ---- download-and-run cradles --------------------------------------------------------
    STDIN_INTERPRETERS = ("python", "perl", "ruby", "node", "php", "pwsh", "powershell", "osascript")
    FETCHERS = {"curl", "wget", "fetch", "aria2c", "http", "https", "xh", "invoke-webrequest", "iwr"}

    def nested_shell_script(args):
        for i, arg in enumerate(args):
            if arg in ("-c", "-lc", "-lic", "-ic", "-ec", "-xc"):
                return args[i + 1] if i + 1 < len(args) else None
            if arg.startswith("-") and not arg.startswith("--") and "c" in arg and len(arg) <= 5:
                return args[i + 1] if i + 1 < len(args) else None
        return None

    def decoder_stage(tokens):
        # A stage that turns unreadable text into a command: base64 -d, xxd -r, a tr or rev
        # that un-scrambles it, a decompressor. What it outputs cannot be judged from the text.
        ub, ua = base_name(tokens[0]), tokens[1:]
        return bool((ub in ("base64", "base32") and any(a in ("-d", "-D", "--decode") for a in ua))
                    or (ub == "openssl" and "-d" in ua) or (ub == "xxd" and "-r" in ua)
                    or ub in ("uudecode", "gunzip", "zcat", "bzcat", "xzcat", "tr", "rev", "iconv")
                    or (ub in ("gzip", "bzip2", "xz") and ("-d" in ua or "--decompress" in ua)))

    def stdin_is_program(tokens):
        # Does this pipeline stage execute what arrives on stdin? A `-c` script or a script
        # file does not; `| sh`, `| python3`, `| python3 -` and `| bash -s` do.
        if not tokens:
            return False
        base, args = base_name(tokens[0]), tokens[1:]
        if base in NESTED_SHELLS:
            args = strip_redirections(args)             # sh 2>&1, bash < file
            if nested_shell_script(args) is not None:
                return False
            if any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in args):
                return False                    # sh -n only checks the syntax
            if "-s" in args:
                return True
            skip, positional = False, []
            for a in args:
                if skip:
                    skip = False                # -o pipefail, +o errexit: the option's value
                elif re.fullmatch(r"[-+][A-Za-z]*[oO]", a) or a in ("--rcfile", "--init-file"):
                    skip = True
                elif a == "-" or not a.startswith(("-", "+")):
                    positional.append(a)
            # no file to run, or the file is stdin itself (bash /dev/stdin)
            return all(x in ("-", "/dev/stdin", "/dev/fd/0") for x in positional)
        if base.startswith(STDIN_INTERPRETERS):
            for i, a in enumerate(args):
                if a in ("-c", "-e", "-E", "-m", "-r"):
                    script = args[i + 1] if i + 1 < len(args) else ""
                    return bool(re.search(r"\b(exec|eval|compile|system)\b", script) and
                                re.search(r"stdin|STDIN|<>|readFileSync\(0", script))
                if a == "-":
                    return True
                if not a.startswith("-"):
                    return False
            return True
        return False

    def here_string(tokens):
        # The word after <<< (or glued to it), else None.
        for i, t in enumerate(tokens):
            if t == "<<<":
                return tokens[i + 1] if i + 1 < len(tokens) else None
            if t.startswith("<<<"):
                return t[3:]
        return None

    def stage_text(tokens):
        # The text a pipeline stage writes when that is known from its words alone: echo, printf,
        # and cat <<< 'text'.
        if not tokens:
            return None
        name = base_name(tokens[0])
        if name in ("echo", "printf"):
            return echo_output(name, strip_redirections(tokens[1:]))
        if name == "cat":
            hs = here_string(tokens[1:])
            return None if hs is None else hs + "\n"
        return None

    def pipe_into_program(text, depth):
        # A download or decoded text piped into an interpreter.
        stages = []
        for seg, conn in split_with_connectors(text):
            stages.append(seg)
            if conn == "|":
                continue
            for k in range(1, len(stages)):
                toks = tokenize(stages[k].strip())
                if toks is None or not stdin_is_program(strip_wrappers(toks)):
                    continue
                for up in stages[:k]:
                    utoks = strip_wrappers(tokenize(up.strip()) or [])
                    if not utoks:
                        continue
                    ub = base_name(utoks[0])
                    if ub in FETCHERS:
                        return ("CRADLE", "a download piped into an interpreter")
                    if decoder_stage(utoks):
                        return ("CRADLE", "decoded or obfuscated text piped into an interpreter")
            stages = []
        return None

    def unwrap_group(text):
        # { a; b; } and ( a; b ) as the commands inside.
        t = text.strip()
        while True:
            if t.startswith("(") and t.endswith(")") and not t.startswith("(("):
                t = t[1:-1].strip()
            elif t.startswith("{") and t.rstrip("; \t").endswith("}"):
                t = t.rstrip("; \t")[1:-1].strip()
            else:
                return t

    def produced_texts(stages, k):
        # What reaches stage k on stdin, when the nearest stage that writes it is an echo, a
        # printf or cat <<< (possibly several, inside { ...; }). tee and a bare cat pass their
        # input through; any other stage (sed, tr, grep) changes it, so nothing is known.
        for j in range(k - 1, -1, -1):
            found = [t for t in (stage_text(strip_wrappers(tokenize(seg.strip()) or []))
                                 for seg in split_segments(unwrap_group(stages[j]))) if t is not None]
            if found:
                return found
            toks = strip_wrappers(tokenize(unwrap_group(stages[j]).strip()) or [])
            if not toks or base_name(toks[0]) not in ("tee", "cat"):
                return []
            if base_name(toks[0]) == "cat" and operands(strip_redirections(toks[1:])) not in ([], ["-"]):
                return []
        return []

    def pipeline_checks(stages, depth):
        """Judge a pipeline whose producer's text is known from its words (echo, printf,
        cat <<<), at the point in the command where it runs (so a cd before it counts):
          - text handed to a shell on stdin is a command line to judge, and text handed to
            python, perl, ruby, node or php is a program to read like a one-liner;
          - echo/printf feeding xargs: judge the command xargs runs with each item in place of
            the placeholder (or after the command when there is none). Any other producer leaves
            the item unknown (strip_wrappers puts $XARGS_INPUT there).
        Returns (verdict or None, indexes of stages the ordinary pass should skip)."""
        dropped = set()
        for k in range(1, len(stages)):
            toks = tokenize(stages[k].strip())
            if not toks:
                continue
            stripped = strip_wrappers(toks)
            if stripped and stdin_is_program(stripped):
                for produced in produced_texts(stages, k):
                    produced = produced.replace("\0", "\n")
                    if base_name(stripped[0]) in NESTED_SHELLS:
                        r = scan(produced, depth + 1)
                    else:
                        r = interpreter_text_effects(produced, depth, executed=True)
                    if r:
                        return r, dropped
            at = next((j for j, t in enumerate(toks[:12]) if base_name(t) == "xargs"), None)
            if at is None or strip_wrappers(toks[:at]):
                continue
            texts = produced_texts(stages, k)
            repl, cmd, null = xargs_parse(toks[at + 1:])
            if not texts or not cmd:
                continue
            runs = []
            for produced in texts:
                if repl:
                    raw = re.split(r"\0", produced) if null else produced.split("\n")
                    items = [x.strip("\n") if null else x.strip() for x in raw]
                    runs += [[t.replace(repl, item) for t in cmd] for item in items if item]
                elif null:
                    items = [x for x in re.split(r"\0", produced) if x.strip("\n")]
                    runs += [cmd + [x.strip("\n") for x in items]] if items else []
                else:
                    try:
                        items = shlex.split(produced.replace("\0", "\n"))
                    except ValueError:
                        items = produced.split()
                    runs += [cmd + items] if items else []
            if not runs:
                continue
            dropped.add(k)
            for words in runs[:16]:
                r = scan(" ".join(shlex.quote(w) for w in words), depth + 1)
                if r:
                    return r, dropped
        return None, dropped

    def substituted_fetch_executed(tokens):
        # bash <(curl ...), source <(curl ...), sh -c "$(curl ...)", eval "$(wget ...)".
        if not tokens:
            return False
        base = base_name(tokens[0])
        if base not in NESTED_SHELLS and base not in ("source", ".", "eval") \
                and not base.startswith(STDIN_INTERPRETERS):
            return False
        for body in extract_substitutions(" ".join(tokens[1:])):
            for seg in split_segments(body):
                st = strip_wrappers(tokenize(seg.strip()) or [])
                if st and (base_name(st[0]) in FETCHERS or decoder_stage(st)):
                    return True
        return False

    # ---- variables -----------------------------------------------------------------------
    def collect_assignments(segments):
        out = {}
        for segment in segments:
            tokens = tokenize(segment.strip())
            if not tokens:
                continue
            first = base_name(tokens[0])
            toks = tokens[1:] if first in ("export", "readonly", "typeset", "local", "declare") else tokens
            toks = [t for t in toks if not (t.startswith("-") and first != tokens[0])]
            if not toks or not all(is_assignment(t) for t in toks):
                continue
            for token in toks:
                name, _, value = token.partition("=")
                if value.strip():
                    out[name] = value.strip()
        return out

    # T="${TMPDIR:-/tmp}/name.X", T="$TMPDIR"name.X, T=${TMPDIR%/}/x: a scratch path re-spelled
    # through TMPDIR. Read from the RAW segment, because tokenize() drops the quotes that tell
    # "$TMPDIR"x from $TMPDIRx (another variable), and expanded as the shell would from the
    # hook's own TMPDIR: plain, braced, a literal :-/- default, or %/ and %%/ (one trailing slash
    # off). The rest must be plain path text with no .. component; anything else stays
    # unresolvable. Nothing is expanded when the command assigns TMPDIR.
    TMPDIR_VALUE = re.compile(r'(")?\$(?:TMPDIR(?!\w)|\{TMPDIR(:?-[^}$`"\'\\]*|%%?/)?\})(")?([\w.,+@%=/-]*)(")?')

    def tmpdir_assignment_value(raw):
        m = TMPDIR_VALUE.fullmatch(raw) if tmp_env else None
        if not m:
            return None
        q1, op, q2, rest, q3 = m.groups()
        if (q1, q2, q3) not in ((None, None, None), ('"', '"', None), ('"', None, '"')):
            return None
        if not rest or ".." in rest.split("/"):
            return None
        env = os.environ.get("TMPDIR") or ""
        if op and op.startswith("%") and env.endswith("/"):
            env = env[:-1]
        return normalize(env + rest) + ("/" if rest.endswith("/") else "")

    def assignment_values(segment):
        # collect_assignments for one segment, with a TMPDIR-led value expanded.
        values = collect_assignments([segment])
        m = re.fullmatch(r'(?:(?:export|local|readonly|typeset|declare)\s+)?([A-Za-z_]\w*)=(\S+)',
                         segment.strip())
        if m and m.group(1) in values:
            expanded = tmpdir_assignment_value(m.group(2))
            if expanded is not None:
                values[m.group(1)] = expanded
        return values

    def var_ref(token):
        if not token.startswith("$"):
            return None
        rest = token[1:]
        if rest.startswith("{"):
            name = rest[1:-1] if rest.endswith("}") else ""
            return name if name and all(c.isalnum() or c == "_" for c in name) else None
        return rest if rest and all(c.isalnum() or c == "_" for c in rest) else None

    def expand_var_args(tokens, variables):
        changed, out = False, []
        for t in tokens:
            v = var_ref(t)
            if v is not None and v in variables:
                out.append(variables[v]); changed = True
            else:
                out.append(t)
        return out if changed else None

    def check_indirection(segment, variables, depth):
        # X=rm; $X -rf ~   and   eval "$X -rf ~"   and   bash -c "$X ..."
        if not variables:
            return None
        tokens = strip_wrappers(tokenize(segment) or [])
        if not tokens:
            return None
        base = base_name(tokens[0])
        if base == "eval":
            return check_indirection(" ".join(tokens[1:]), variables, depth + 1)
        if base in NESTED_SHELLS:
            script = nested_shell_script(tokens[1:])
            return check_indirection(script, variables, depth + 1) if script else None
        v = var_ref(tokens[0])
        if v is not None and v in variables:
            expanded = [variables[v]] + tokens[1:]
            expanded = expand_var_args(expanded, variables) or expanded
            return scan(" ".join(expanded), depth + 1)
        expanded = expand_var_args(tokens, variables)
        return scan(" ".join(expanded), depth + 1) if expanded else None

    def cd_destination(args, variables):
        args = [a for a in args if a not in ("-L", "-P", "-e", "-@", "--")]
        if not args:
            return home_n
        a = args[0]
        v = var_ref(a.split("/", 1)[0])
        if v is not None:
            if v in variables:
                val = variables[v]
            elif v in ("HOME", "TMPDIR"):
                val = os.environ.get(v) or ""
            else:
                return None
            a = val.rstrip("/") + ("/" + a.split("/", 1)[1] if "/" in a else "")
        a = expand_known(a.strip("\"'")) or ""
        if not a or a == "-" or a[0] in "$%~`" or "$(" in a:
            return None
        if not a.startswith("/"):
            if CWD[0] is None:
                return None
            a = CWD[0] + "/" + a
        p = normalize(a)
        # A cd into a missing directory fails and the next command runs where the shell was,
        # so an unverifiable destination makes relative paths unknown.
        return p if os.path.isdir(p) else None

    # ---- heredocs and library calls ------------------------------------------------------
    def strip_heredoc_bodies(text):
        # A heredoc body is data unless a shell or an interpreter reads it. Shell bodies are
        # scanned whole as shell. An interpreter body that shells out or deletes is returned
        # apart, as program text (the second value): it is read for its library calls, never
        # split into shell commands, so `if n >= 3:` in it is not a redirect. Backticks and
        # $(...) in it (the third value) are shell only where they run one: in Perl, Ruby and PHP
        # program text, or in any body whose delimiter is unquoted, which the shell expands
        # before the program starts. In a quoted Python or Node body they are plain characters.
        interp_rx = re.compile(r"(?:python|pypy)[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*"
                               r"|osascript|[gm]?awk|tclsh[0-9.]*")
        backtick_rx = re.compile(r"perl[0-9.]*|ruby[0-9.]*|php[0-9.]*")
        def acts(b):
            flat = "".join(b.split()).lower()
            return any(mk in flat for mk in EXEC_MARKERS + LIB_DELETE_MARKERS) \
                or "`" in b or "qx" in flat or "%x" in flat

        docs, _, _ = here_documents(text)
        out, programs, substs, pos = [], [], [], 0
        for at, _, quoted, start, end, after, _ in docs:
            line = text[text.rfind("\n", 0, at) + 1:text.find("\n", at)]
            langs = [base_name(t) for t in tokenize(line) or line.split()
                     if base_name(t) in NESTED_SHELLS or interp_rx.fullmatch(base_name(t))]
            body = text[start:end]
            out.append(text[pos:start])
            pos = after
            if any(x in NESTED_SHELLS for x in langs):
                out.append(body)
                continue
            if langs and (any(acts(b) for b in body.split("\n")) or any(
                    mk in "".join(body.split()).lower() for mk in sum(alias_markers(body), []))):
                programs.append(body)               # a call can span lines: keep the whole program
                if not quoted or backtick_rx.fullmatch(langs[0]):
                    substs.append(body)
        out.append(text[pos:])
        return "".join(out), "\n".join(programs), "\n".join(substs)

    QUOTE_LIKE = re.compile(r"(qq|qw|q|%[qQwW])\s*([({\[<|!/])")

    def collect_string_literals(arg):
        literals, i = [], 0
        while i < len(arg):
            ch = arg[i]
            if ch in ("'", '"', "`"):
                quote, value, cur, esc = ch, [], i + 1, False
                while cur < len(arg):
                    inner = arg[cur]
                    if esc:
                        value.append(inner); esc = False
                    elif inner == "\\":
                        esc = True
                    elif inner == quote:
                        break
                    else:
                        value.append(inner)
                    cur += 1
                literals.append("".join(value)); i = cur + 1; continue
            # q(...), qq(...), qw(...), %q(...), %Q(...), %w(...), %W[...] (perl, ruby)
            m = QUOTE_LIKE.match(arg, i) if ch in "qQ%" and (i == 0 or not (arg[i - 1].isalnum() or arg[i - 1] in "_$@.")) else None
            if m:
                close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(m.group(2), m.group(2))
                end = arg.find(close, m.end())
                if end > 0:
                    body = arg[m.end():end]
                    literals.extend(body.split() if m.group(1).lower().endswith("w") else [body])
                    i = end + 1
                    continue
            i += 1
        return literals

    def quote_like_bodies(text, mask):
        # The bodies of q(...), qq(...), %q(...) and the words of qw(...), %w[...] that sit outside
        # ordinary quotes.
        out = []
        for m in QUOTE_LIKE.finditer(text):
            a = m.start()
            if mask[a] or (a and (text[a - 1].isalnum() or text[a - 1] in "_$@.")):
                continue
            close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(m.group(2), m.group(2))
            end = text.find(close, m.end())
            if end > 0:
                body = text[m.end():end]
                out += body.split() if m.group(1).lower().endswith("w") else [body.strip()]
        return out

    # ---- one-liners in other languages -------------------------------------------------------
    # python -c, perl -e, ruby -e, node -e and php -r can run a shell command or delete a tree
    # without any shell word showing. The script text is read the way a person would: the home
    # folder as each language spells it becomes ~, string pieces joined with + . / or join()
    # become one literal, and the shell command inside a call that runs one is judged by the
    # same rules as a plain command.
    #
    # Home spellings turned into ~: $ENV{HOME} (perl); ENV['HOME'], ENV.fetch('HOME'), Dir.home
    # (ruby); os.environ['HOME'], os.environ.get('HOME'), os.getenv('HOME'), Path.home() (python);
    # process.env.HOME, process.env['HOME'], os.homedir() (node); getenv('HOME'), $_SERVER['HOME']
    # (php); also inside "...", f"{...}", "#{...}" and `${...}` strings. Not followed: a home folder
    # read from the password file ((getpwuid($<))[7], pwd.getpwuid), from a variable set earlier
    # in the script, or from another file.
    # Joins folded: 'a' + 'b', 'a' . 'b', 'a' / 'b' (pathlib), and join(...)/joinpath(...) of
    # literals. A path held in a variable is judged only when the variable's literal value
    # appears in the script. Not followed: a command or path built at run time from non-literal pieces.
    HOME_EXPR = re.compile("|".join([
        r"\$ENV\s*\{\s*['\"]?HOME['\"]?\s*\}",
        r"\bENV\s*(?:\[\s*['\"]HOME['\"]\s*\]|\.fetch\(\s*['\"]HOME['\"][^)]*\))",
        r"\bos\.environ\s*\[\s*['\"]HOME['\"]\s*\]",
        r"\bos\.environ\.get\(\s*['\"]HOME['\"][^)]*\)",
        r"\b(?:os\.)?getenv\(\s*['\"]HOME['\"][^)]*\)",
        r"\bprocess\.env(?:\.HOME\b|\s*\[\s*['\"]HOME['\"]\s*\])",
        r"(?:\brequire\(\s*['\"](?:node:)?os['\"]\s*\)\s*\.\s*|\bos\.)?\bhomedir\(\s*\)",
        r"\bDir\.home(?:\(\s*\))?(?!\w)",
        r"\b(?:pathlib\.)?Path\.home\(\s*\)",
        r"\$_SERVER\s*\[\s*['\"]HOME['\"]\s*\]",
    ]))
    LIT = r"""(?:'[^'\\\n]*'|"[^"\\\n]*"|`[^`\\\n$]*`)"""
    LIT_CONCAT = re.compile(r"""(['"`])([^'"`\\\n]*)\1\s*([+./])\s*(['"`])([^'"`\\\n]*)\4""")
    LIT_JOIN = re.compile(r"(?:\b\w+\.)*(?:join|joinpath|resolve|normalize)\(\s*(%s(?:\s*,\s*%s)*)\s*\)" % (LIT, LIT))
    LIT_METHOD_JOIN = re.compile(r"""(['"`])((?:~|/|\.)[^'"`\\\n]*)\1\s*\.\s*(?:joinpath|join)\(\s*(%s(?:\s*,\s*%s)*)\s*\)""" % (LIT, LIT))
    LIT_WRAPPED = re.compile(r"\b(?:os\.path\.(?:expanduser|abspath|realpath)|expanduser|File\.(?:expand_path|realpath)"
                             r"|Pathname\.new|PurePath|Path|str|String|path\.(?:resolve|normalize)|realpath)"
                             r"\(\s*(%s)\s*\)" % LIT)

    def string_mask(s):
        # True for each character that sits inside a quoted string.
        mask, q, i = [False] * len(s), None, 0
        while i < len(s):
            c = s[i]
            if q:
                mask[i] = True
                if c == "\\":
                    if i + 1 < len(s):
                        mask[i + 1] = True
                    i += 2
                    continue
                if c == q:
                    q = None
            elif c in "'\"`":
                q = c
            i += 1
        return mask

    # system "cmd", exec 'cmd', FileUtils.rm_rf '~', rmtree "~/x": ruby and perl call without parentheses
    NOPAREN_CALL = re.compile(
        r"\b(rm_rf|rm_r|rm_f|remove_entry_secure|remove_entry|remove_dir|rmtree|remove_tree|unlink|"
        r"system|exec|spawn|shell_exec|passthru|popen)[ \t]+"
        r"(?=['\"`]|\$\w|glob\b|(?:qq?|qw)\s*[({\[<|!/]|%[qQwW][({\[<|!/]|[A-Za-z_]\w*[ \t]*(?:[;\n)}]|$))")

    def wrap_noparen(s):
        # Put the parentheses back: name ARGS; becomes name(ARGS);
        mask = string_mask(s)
        out, last, pos = [], 0, 0
        while True:
            m = NOPAREN_CALL.search(s, pos)
            if not m:
                break
            if mask[m.start()]:
                pos = m.start() + 1
                continue
            end, depth = m.end(), 0
            while end < len(s):
                c = s[end]
                if not mask[end]:
                    if c in ";\n":
                        break
                    if c in "([{":
                        depth += 1
                    elif c in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                end += 1
            out.append(s[last:m.start()])
            out.append(m.group(1) + "(" + s[m.end():end].rstrip() + ")")
            last, pos = end, end
        out.append(s[last:])
        return "".join(out)

    def sub_outside(rx, fn, s):
        # rx.sub(fn, s), except that a match must start outside a string literal (an opening
        # quote counts as outside), so a closing quote is never read as an opening one.
        mask = string_mask(s)
        out, last, pos = [], 0, 0
        while True:
            m = rx.search(s, pos)
            if not m:
                break
            if mask[m.start()]:
                pos = m.start() + 1
                continue
            out.append(s[last:m.start()])
            out.append(fn(m))
            last, pos = m.end(), max(m.end(), m.start() + 1)
        out.append(s[last:])
        return "".join(out)

    def join_literals(lit_run):
        parts = [x[1:-1] for x in re.findall(LIT, lit_run)]
        return "/".join(p.strip("/") if i else p.rstrip("/") for i, p in enumerate(parts)) \
            if len(parts) > 1 else (parts[0] if parts else "")

    def fold_script(s, home=True):
        # See the note above. Returns text with the same quotes, so it can go through the
        # same literal readers as the raw command. home=False leaves the home spellings alone.
        if not s or len(s) > 20000:
            return s
        mask = string_mask(s)
        out, last = [], 0
        for m in (HOME_EXPR.finditer(s) if home else ()):
            a, b = m.span()
            if mask[a]:
                if a >= 1 and s[a - 1] == "{" and s[b:b + 1] == "}":
                    a -= 1
                    b += 1
                    if a >= 1 and s[a - 1] in "$#":
                        a -= 1
                rep = "~"
            else:
                rep = "'~'"
            if a < last:
                continue
            out.append(s[last:a])
            out.append(rep)
            last = b
        out.append(s[last:])
        s = "".join(out)
        s = re.sub(r"__import__\(\s*(['\"])([\w.]+)\1\s*\)", r"\2", s)
        s = re.sub(r"\brequire\(\s*['\"](rimraf|del)['\"]\s*\)", r"\1", s)
        s = wrap_noparen(s)
        for _ in range(8):
            prev = s
            s = sub_outside(LIT_WRAPPED, lambda m: m.group(1), s)
            s = sub_outside(LIT_METHOD_JOIN, lambda m: "'" + join_literals("'%s' , %s" % (m.group(2), m.group(3))) + "'", s)
            # lines.join('') joins a list: only a join of real path pieces folds
            s = sub_outside(LIT_JOIN, lambda m: "'" + join_literals(m.group(1)) + "'"
                            if join_literals(m.group(1)) else m.group(0), s)
            s = sub_outside(LIT_CONCAT, lambda m: m.group(1) + m.group(2) + (
                ("" if m.group(2).endswith("/") or m.group(5).startswith("/") else "/")
                if m.group(3) == "/" else "") + m.group(5) + m.group(1), s)
            if s == prev:
                break
        return s

    def marker_calls(text, markers):
        # (marker, text between the call's parentheses, where the marker starts) for each call of a
        # marker. Whitespace is ignored when finding the marker, so os . system ( is found too.
        stripped, index_map = [], []
        for idx, ch in enumerate(text):
            if not ch.isspace():
                stripped.append(ch.lower()); index_map.append(idx)
        stripped = "".join(stripped)
        for marker in markers:
            frm = 0
            while True:
                found = stripped.find(marker, frm)
                if found < 0:
                    break
                frm = found + 1
                before = text[index_map[found] - 1] if index_map[found] else " "
                if marker[0].isalnum() and (before.isalnum() or before == "_"):
                    continue            # system( inside my_system(
                arg = extract_paren_arg(text, index_map[found + len(marker) - 1])
                if arg is not None:
                    yield marker, arg, index_map[found]

    def first_argument(arg):
        # The text of a call's arguments up to the first comma that is not inside quotes or brackets.
        mask, depth = string_mask(arg), 0
        for i, c in enumerate(arg):
            if mask[i]:
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                return arg[:i]
        return arg

    def held_literals(text, arg):
        # A call whose first argument is one variable (os.system(c), subprocess.run(args, shell=True),
        # system $c) stands for the literal value the script gave it, if it gave one.
        name = first_argument(arg).strip()
        if not re.fullmatch(r"[$@]?\w+", name):
            return arg
        values = re.findall(r"(?<![\w$@])%s\s*=\s*(%s(?:\s*[+.]\s*%s)*|\[[^\]]*\]|\([^)]*\))"
                            % (re.escape(name), LIT, LIT), text)
        return " ".join(values) if values else arg

    def library_shell_commands(text):
        # The shell command each exec-style call in a script would run. Three readings of the
        # string literals in the call: separated by spaces (os.system('rm ' ...), 'rm', '-rf', x),
        # joined ('rm -r' + 'f ~'), and as an argument list (spawn('sh', ['-c', 'a b'])).
        text = fold_script(text)
        out = []

        def add(lits):
            if lits:
                out.append(" ".join(lits))
                out.append("".join(lits))
                if len(lits) > 1:
                    out.append(" ".join(shlex.quote(x) for x in lits))
        extra_exec, _ = alias_markers(text)
        for _marker, arg, _at in marker_calls(text, EXEC_MARKERS + extra_exec):
            add(collect_string_literals(held_literals(text, arg)))
        # qx(...) and %x(...) with any of ( { [ < or a repeated symbol as the delimiter
        for m in re.finditer(r"(?:\bqx|%x)\s*([({\[<|!/])", text):
            close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(m.group(1), m.group(1))
            end = text.find(close, m.end())
            if end > 0:
                out.append(text[m.end():end])
        return out

    # A path literal: absolute, ~ or $HOME-led; and, in a program that is really being run, a relative one
    # (./x, ../x, ..) too.
    PATH_ABS = re.compile(r"""['"`]((?:~|/|\$\{?HOME\}?(?=/|['"`]))[A-Za-z0-9_./*?\-]*)\\?['"`]""")
    PATH_REL = re.compile(r"""['"`](\.\.?(?=/|['"`])[A-Za-z0-9_./*?\-]*)\\?['"`]""")
    FIRST_LITERAL = re.compile(r"\s*(?:'([^'\\\n]*)'|\"([^\"\\\n]*)\"|`([^`\\\n$]*)`)\s*(?:,|$)")

    def first_literal(arg):
        # The whole first argument of a call when it is one string literal (rmtree('build', ...)),
        # else None: 'getcwd() + "/build"' has a piece of a path, not a path.
        m = FIRST_LITERAL.match(first_argument(arg) + ",")
        return next((g for g in m.groups() if g is not None), None) if m else None

    def library_delete_reason(text, executed=False):
        # Quoting nests arbitrarily in python -c "...", so take quoted path literals straight
        # from the text. Only a literal that could be handed to the call counts. A literal that
        # is the home folder written the way a language spells it counts only inside the
        # arguments of a delete or move call, so a script that deletes build/ and prints
        # $ENV{HOME} is not read as deleting the home folder.
        # executed: the text is a program that is really being run (python -c, a program on
        # stdin), not text that merely mentions a call (grep 'rmtree(..)' src). Only then are
        # relative paths and the allowed roots judged.
        with_home, plain = fold_script(text), fold_script(text, home=False)
        extra_exec, extra_delete = alias_markers(with_home)
        condensed = "".join(with_home.split()).lower()
        calls = list(marker_calls(with_home, LIB_DELETE_MARKERS + extra_delete))
        deletes = bool(calls) or any(m in condensed for m in LIB_DELETE_MARKERS)
        moves = any(m in condensed for m in LIB_MOVE_MARKERS)
        if not (deletes or moves):
            return None
        mask = string_mask(plain)
        cands = [m.group(1) for m in PATH_ABS.finditer(plain) if not mask[m.start()]]
        for marker, arg, at in calls + list(marker_calls(with_home, list(LIB_MOVE_MARKERS))):
            if executed and marker.startswith(".") and not arg.strip():
                # (Path.home() / '.ssh').unlink(): the path is what the method is called on
                arg = with_home[max(with_home.rfind(";", 0, at), with_home.rfind("\n", 0, at)) + 1:at]
            held = held_literals(with_home, arg)
            held_mask = string_mask(held)
            cands += [m.group(1) for m in PATH_ABS.finditer(held) if not held_mask[m.start()]]
            # unlink glob q(~/x/*), rmtree qw(/a /b): perl and ruby quote-like literals
            cands += [b for b in quote_like_bodies(held, held_mask)
                      if re.match(r"(?:~|\$\{?HOME\}?)(?:/|$)|/.", b)]
            if executed:
                cands += [m.group(1) for m in PATH_REL.finditer(held) if not held_mask[m.start()]]
                first = first_literal(held)
                if first:
                    cands.append(first)
        recursive = moves or "recursive" in condensed or any(
            m in condensed for m in ("rmtree(", "rm_rf(", "rm_r(", "rmsync(", "removedirs(", "remove_tree(",
                                     "remove_entry", "remove_dir(", "rimraf"))
        for c in dict.fromkeys(cands):
            r = resolve(c)
            if not r:
                continue
            s = system_hit(r)
            if s:
                return ("SYSTEM_PATH", "a library %s call targeting a system path (%s)"
                        % ("move" if moves and not deletes else "delete", s))
            p = self_or_ancestor(r, recursive) or (under_guarded(r) if deletes else control_hit(r))
            if p:
                return ("PROTECTED", "a library %s call on a protected path (%s)"
                        % ("move" if moves and not deletes else "delete", p))
        if not executed:
            return None
        # A recursive delete call whose whole first argument is one literal path that leaves the
        # allowed roots (the call's own argument, so an unrelated path elsewhere in the script, or
        # a piece of a path built from non-literals, does not count).
        for marker, arg, _at in calls:
            if not (any(k in marker for k in ("rmtree", "rm_rf", "rm_r(", "remove_tree", "remove_entry",
                                              "removedirs", "rmsync", "remove_dir", "rimraf"))
                    or "recursive" in arg.lower()):
                continue
            c = first_literal(held_literals(with_home, arg))
            r = resolve(c) if c else None
            if r and (session_folder_itself([c]) or not (inside_allowed_real(r, c) or reproducible(r))):
                return (SOFT, "a library recursive delete outside the allowed roots (%s)" % c)
        return None

    # ---- one-liners that write a file with the language's own calls --------------------------
    # open(p, 'w'), Path(p).write_text(..), fs.writeFileSync(p, ..), File.write(p, ..),
    # File.open(p, 'w'), perl open(F, '>', p) and truncate calls. Judged like a shell redirect:
    # any write over a control file is refused; inside a protected path only a write that leaves
    # the file empty is (the call writes nothing, or writes an empty literal). Writing content
    # into a protected folder stays allowed, as `echo text > ~/Documents/f` does.
    LIB_WRITE_MARKERS = ("open(", "writefilesync(", "writefile(", "appendfilesync(", "appendfile(",
                         "opensync(", "write_text(", "write_bytes(", "truncate(", "truncatesync(",
                         "file.write(", "io.write(", "file.binwrite(", "io.binwrite(",
                         "file_put_contents(", "fopen(", "sysopen(")
    # Calls that put content into an open file or a stream; with none of them in the program, a
    # file opened for writing is left empty.
    WRITES_CONTENT = re.compile(r"\.write\s*\(|\.writelines\s*\(|\bprint\b|\bprintf\b|\bsay\b|\bsyswrite\b|"
                                r"\bputs\b|\bfputs\b|\bfwrite\b|<<|dump\s*\(|\.pipe\s*\(|\bwriter\s*\(|"
                                r"\bDictWriter\s*\(|\b(?:stdout|stream|file)\s*=|"
                                r"\bshutil\.copy|\.end\s*\(\s*\S|\bcopyfileobj\b")
    EMPTY_LIT = re.compile(r"""\s*b?(?:''|""|``)\s*$""")

    def split_call_args(arg):
        mask, depth, out, last = string_mask(arg), 0, [], 0
        for i, c in enumerate(arg):
            if mask[i]:
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                out.append(arg[last:i]); last = i + 1
        out.append(arg[last:])
        return [a.strip() for a in out]

    def lit_value(a):
        m = re.fullmatch(r"""[bru]{0,2}(?:'([^'\\\n]*)'|"([^"\\\n]*)"|`([^`\\\n$]*)`)""", a.strip(), re.I)
        return next((g for g in m.groups() if g is not None), None) if m else None

    # p = Path('~/x'); f = '~/x': a name the program gives one literal path, once. fold_script has
    # already turned Path('~/x') into '~/x'.
    NAMED_PATH = re.compile(r"(?<![\w.$@])([$@]?[A-Za-z_]\w*)(?:\s*:\s*[\w.]+)?\s*=(?![=>])\s*(?:pathlib\s*\.\s*)?(%s)"
                            r"(?:\s*\.\s*(?:expanduser|resolve|absolute)\(\s*\))*[ \t]*(?=[;\n]|$)" % LIT)

    NAME_SET = re.compile(r"(?<![\w.$@])([$@]?[A-Za-z_]\w*)(?:\s*:\s*[\w.]+)?\s*(?:[-+*/|.]?=(?![=>])|\bin\b)")
    NAME_USED = re.compile(r"(?<![\w.$@])[$@]?[A-Za-z_]\w*(?!\w|\s*=[^=>])")
    # Names bound another way: parameters (def f(p), lambda p:), with ... as p, except ... as p.
    NAME_BOUND = re.compile(r"\b(?:def\s+\w+\s*\(([^)]*)\)|lambda([^:]*):|as\s+(\w+))")

    def fill_named_paths(s):
        # Put the literal in place of the name, so open(f, 'w') reads as open('~/x', 'w').
        if len(s) > 20000:                  # fold_script's own limit
            return s
        times_set = NAME_SET.findall(s)
        for m in NAME_BOUND.finditer(s):
            times_set += re.findall(r"\w+", "".join(x for x in m.groups() if x)) * 2
        held = {name: lit for name, lit in NAMED_PATH.findall(s) if times_set.count(name) == 1}
        return sub_outside(NAME_USED, lambda m: held.get(m.group(0), m.group(0)), s) if held else s

    def library_write_calls(text):
        # (path literal, mode, content arg or None) for each write-style call with a literal path.
        # mode is "w" (truncate), "a" (append or update in place), "r" (read) or "?" (unknown).
        s = fold_script(text)
        for _ in range(3):                  # b = '~/x'; p = b + '/a.txt' takes two rounds
            prev, s = s, fold_script(fill_named_paths(s))
            if s == prev:
                break
        s = re.sub(r"\bopen\s+((?:my\s+)?[$\w]+\s*,[^;\n]*)", r"open(\1)", s)   # perl: open F, '>', $p;
        out = []
        for marker, arg, at in marker_calls(s, list(LIB_WRITE_MARKERS)):
            args = split_call_args(arg)
            call = marker.rstrip("(")
            kw = dict((k.strip(), v) for k, _, v in (a.partition("=") for a in args if re.match(r"\w+\s*=[^=]", a)))
            pos = [a for a in args if not re.match(r"\w+\s*=[^=]", a)]
            path = lit_value(pos[0]) if pos else None
            # Path('~/x').write_text(''), Path('~/x').expanduser().open('w'): the path is the
            # literal the method is called on.
            receiver = None
            if at > 0 and s[at - 1] == ".":
                m = re.search(r"""(['"`])([^'"`\\\n]*)\1(?:\s*\.\s*(?:expanduser|resolve|absolute)\(\s*\))*"""
                              r"""\s*\)?\s*\.$""", s[max(0, at - 300):at])
                receiver = m.group(2) if m else None
            if call in ("write_text", "write_bytes"):
                if receiver is not None:
                    out.append((receiver, "w", pos[0] if pos else "?"))
                continue
            if receiver is not None and call in ("open", "truncate"):
                path, pos = receiver, ["'%s'" % receiver] + pos
            if call == "open" and len(pos) >= 2 and lit_value(pos[1]) is not None and \
                    re.fullmatch(r"\s*\+?(?:<|>>?)\s*", lit_value(pos[1]) or "x") and len(pos) >= 3:
                # perl three-argument open: open(F, '>', path)
                mode = lit_value(pos[1]).strip()
                p3 = lit_value(pos[2])
                if p3 is not None:
                    out.append((p3, "w" if mode in (">", "+>") else "a" if ">>" in mode or "+<" in mode else "r", None))
                continue
            if call == "open" and len(pos) == 2 and lit_value(pos[1]) is not None and \
                    re.match(r"\s*\+?(?:<|>)", lit_value(pos[1])) and lit_value(pos[0]) is None:
                # perl two-argument open: open(F, ">path")
                m = re.match(r"\s*(\+?(?:>>|>|<))\s*(.*)$", lit_value(pos[1]))
                if m and m.group(2):
                    mode = m.group(1)
                    out.append((m.group(2).strip(), "w" if mode in (">", "+>") else "a" if mode != "<" else "r", None))
                continue
            if path is None:
                continue
            if call in ("open", "file.open", "io.open", "opensync", "fopen", "codecs.open", "file.new"):
                mval = lit_value(pos[1]) if len(pos) > 1 else lit_value(kw.get("mode", "")) if "mode" in kw else ""
                if mval is None:
                    mode = "?"
                elif not mval or mval.startswith("r") and "+" not in mval:
                    mode = "r"
                elif mval.startswith("w"):
                    mode = "w"
                else:
                    mode = "a"
                out.append((path, mode, None))
            elif call in ("sysopen",):
                out.append((path, "?", None))
            elif call in ("truncate", "truncatesync"):
                rest = pos[1] if len(pos) > 1 else "0"
                out.append((path, "w" if rest.strip() in ("0", "") else "a", "''"))
            elif call in ("appendfilesync", "appendfile"):
                out.append((path, "a", None))
            else:
                # writeFileSync(p, data), File.write(p, data), write_text(data), file_put_contents(p, d)
                data = pos[1] if len(pos) > 1 else None
                out.append((path, "w", data if data is not None else "?"))
        return out

    def library_write_reason(text):
        calls = library_write_calls(text)
        if not calls:
            return None
        # .write('') puts nothing in the file, so it does not count as content
        folded = re.sub(r"""\.write\s*\(\s*b?(?:''|"")\s*\)""", "", fold_script(text))
        writes_content = bool(WRITES_CONTENT.search(folded))
        for path, mode, data in calls:
            if mode == "r":
                continue
            hit = control_hit_forms(path)
            if hit:
                return ("CONTROL_FILE", "a library write over a control file (%s)" % hit)
            if mode != "w":
                continue
            empties = (data is None and not writes_content) or \
                (data is not None and data != "?" and bool(EMPTY_LIT.match(data)))
            if empties:
                hit = guarded_write_target(path)
                if hit:
                    return ("PROTECTED", "a library write emptying a file inside a protected path (%s)" % hit[0])
        return None

    # What a script imports under another name: from os import system as s; import subprocess
    # as sp; const {execSync: run} = require('child_process'); import {rmSync} from 'fs'.
    ALIAS_EXEC = {"os": ("system", "popen"),
                  "subprocess": ("run", "call", "popen", "check_call", "check_output", "getoutput",
                                 "getstatusoutput"),
                  "commands": ("getoutput", "getstatusoutput"),
                  "child_process": ("exec", "execsync", "execfile", "execfilesync", "spawn", "spawnsync")}
    ALIAS_DELETE = {"shutil": ("rmtree",), "os": ("remove", "unlink", "removedirs", "rmdir"),
                    "fs": ("rm", "rmsync", "rmdir", "rmdirsync", "unlink", "unlinksync"),
                    "fs/promises": ("rm", "rmdir", "unlink"),
                    "fs-extra": ("remove", "removesync", "emptydir", "emptydirsync"),
                    "rimraf": ("", "sync", "rimrafsync"), "del": ("", "sync"),
                    "fileutils": ("rm_rf", "rm_r", "rm_f", "rm", "remove_entry", "remove_entry_secure", "remove_dir")}

    def alias_markers(text):
        # (exec markers, delete markers) for the names the script imported, as marker_calls reads them.
        ex, de = [], []

        def one(mod, name, alias):
            mod, n = mod.lower().replace("node:", ""), name.lower()
            if n in ALIAS_EXEC.get(mod, ()):
                ex.append(alias.lower() + "(")
            if n in ALIAS_DELETE.get(mod, ()):
                de.append(alias.lower() + "(")

        def whole(mod, alias):
            mod = mod.lower().replace("node:", "")
            ex.extend(alias.lower() + "." + n + "(" for n in ALIAS_EXEC.get(mod, ()))
            de.extend(alias.lower() + ("." + n if n else "") + "(" for n in ALIAS_DELETE.get(mod, ()))
        for m in re.finditer(r"\bfrom\s+([\w.]+)\s+import\s+\(?([^\n);]*)", text):
            for part in m.group(2).split(","):
                w = part.split()
                if w == ["*"]:                  # from subprocess import *
                    mod = m.group(1).lower()
                    ex.extend(n + "(" for n in ALIAS_EXEC.get(mod, ()))
                    de.extend(n + "(" for n in ALIAS_DELETE.get(mod, ()))
                elif w:
                    one(m.group(1), w[0], w[2] if len(w) >= 3 and w[1] == "as" else w[0])
        for m in re.finditer(r"\bimport\s+([\w.]+)\s+as\s+(\w+)", text):
            whole(m.group(1), m.group(2))
        for m in re.finditer(r"\{([^{}]*)\}\s*=\s*require\(\s*['\"]([\w:/.-]+)['\"]\s*\)", text):
            for part in m.group(1).split(","):
                w = [x.strip() for x in part.split(":")]
                if w and w[0]:
                    one(m.group(2), w[0], w[-1])
        for m in re.finditer(r"\bimport\s*\{([^{}]*)\}\s*from\s*['\"]([\w:/.-]+)['\"]", text):
            for part in m.group(1).split(","):
                w = part.split()
                if w:
                    one(m.group(2), w[0], w[2] if len(w) >= 3 and w[1] == "as" else w[0])
        for m in re.finditer(r"\b(\w+)\s*=\s*require\(\s*['\"]([\w:/.-]+)['\"]\s*\)", text):
            whole(m.group(2), m.group(1))
        for m in re.finditer(r"\bimport\s+(?:\*\s+as\s+)?(\w+)\s+from\s*['\"]([\w:/.-]+)['\"]", text):
            whole(m.group(2), m.group(1))
        return ex, de

    # python, perl, ruby, node and php take their program on the command line
    INTERPRETER_PREFIXES = ("python", "perl", "ruby", "node", "php")

    def interpreter_scripts(base, args):
        # The program text of python -c, perl -e/-E, ruby -e, node -e/-p/--eval, php -r.
        script_flags = "c" if base.startswith("python") else "eE" if base.startswith("perl") else \
            "e" if base.startswith("ruby") else "ep" if base.startswith("node") else "r"
        glued = "MmIiFxdD" if base.startswith("perl") else "rIC" if base.startswith("ruby") else \
            "mWX" if base.startswith("python") else "r" if base.startswith("node") else ""
        scripts, i = [], 0
        while i < len(args):
            a = args[i]
            i += 1
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                if name in ("eval", "print", "command") and base.startswith(("node", "python")) or \
                        name == "eval" and base.startswith("ruby"):
                    scripts.append(val if eq else (args[i] if i < len(args) else ""))
                    i += 0 if eq else 1
                continue
            if not (a.startswith("-") and len(a) > 1):
                break           # the program is a file; later -c or -e belong to it
            for k, ch in enumerate(a[1:]):
                rest = a[k + 2:]
                if ch in script_flags:
                    scripts.append(rest or (args[i] if i < len(args) else ""))
                    if not rest:
                        i += 1
                    break
                if ch in glued:
                    if not rest and ch in "WXrIC" and i < len(args):
                        i += 1
                    break
                if not ch.isalpha():
                    break
        return scripts

    def interpreter_text_effects(script, depth, executed=True):
        # A program's text, from -c/-e or from stdin: its deletes, and the shell commands it runs.
        r = library_delete_reason(script, executed=executed) or library_write_reason(script)
        if r:
            return r
        for inner in library_shell_commands(script):
            r = scan(inner, depth + 1)
            if r:
                return (r[0], r[1] + ", run through a library exec call")
        return None

    def interpreter_effects(base, args, depth):
        for script in interpreter_scripts(base, args):
            r = interpreter_text_effects(script, depth)
            if r:
                return r
        return None

    # ---- the scan ------------------------------------------------------------------------
    soft_hits = []
    LINKS = {}

    def note_symlink(toks):
        base, args = base_name(toks[0]), strip_redirections(toks[1:])
        if base != "ln" or not (short_flag(args, "s") or "--symbolic" in args):
            return
        srcs, dest = mv_sources_dest(args)
        rd = resolve(dest) if dest else (CWD[0] if len(srcs) == 1 else None)
        for src in srcs:
            if not rd:
                return
            link = rd + "/" + os.path.basename(src.rstrip("/")) if (os.path.isdir(rd) or not dest) else rd
            t = expand_known(src.strip("\"'")) or ""
            if not t or t[0] in "$%`":
                continue
            LINKS[normalize(link)] = normalize(t if t.startswith("/") else os.path.dirname(link) + "/" + t)

    GIT_PROGRAM_ENV = ("GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH_COMMAND", "GIT_SSH",
                       "GIT_ASKPASS", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND", "EDITOR", "VISUAL", "PAGER")
    GIT_PROGRAM_VARS = ("pager", "editor", "sshcommand", "fsmonitor", "askpass", "external", "textconv",
                        "command", "clean", "smudge", "process", "driver", "cmd", "helper", "program",
                        "gitproxy", "difffilter", "alternaterefscommand", "packobjectshook")

    def git_named_programs(segment, args, depth):
        # The programs this git command is told to run on its own command line: a ! alias, a
        # pager, editor, ssh command, filter or helper set with -c or --config-env, or a
        # variable set in front of it. Each is judged as a command of its own.
        raw = tokenize(segment) or []
        env, progs = {}, []
        for t in raw:
            if base_name(t) == "git":
                break
            if is_assignment(t):
                n, v = t.split("=", 1)
                env[n] = v
                if n in GIT_PROGRAM_ENV:
                    progs.append(v)
        i = 0
        while i < len(args):
            a, val = args[i], None
            if a in ("-c", "--config-env") and i + 1 < len(args):
                val, i = args[i + 1], i + 1
                kind = a
            elif a.startswith("--config-env="):
                val, kind = a[len("--config-env="):], "--config-env"
            elif a in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") and i + 1 < len(args):
                i += 2
                continue
            elif not a.startswith("-"):
                break
            if val is not None and "=" in val:
                key, v = val.split("=", 1)
                if kind == "--config-env":
                    v = env.get(v, "")
                key = key.lower()
                if key.startswith("alias.") or key.endswith(".update"):
                    if v.lstrip().startswith("!"):
                        progs.append(v.lstrip()[1:])
                elif key.startswith("pager.") or key.rpartition(".")[2] in GIT_PROGRAM_VARS:
                    progs.append(v.lstrip().lstrip("!"))
            i += 1
        for p in progs:
            if p.strip():
                r = scan(p, depth + 1)
                if r:
                    return r
        return None

    def check_segment(segment, depth):
        dev = redirect_to_block_device(segment)
        if dev:
            return ("DISK_POWER", "redirect overwriting block device `%s`" % dev)
        # A subshell ( ... ) is a command list; its cd does not leak out.
        s = re.sub(r"^(?:(?:!|\{|then|do|else|if|while|until|time)\s+)+", "", segment.strip())
        if s.startswith("(") and not s.startswith("(("):
            inner = extract_paren_arg(s, 0)
            if inner is not None:
                saved = CWD[0]
                r = scan(inner, depth + 1)
                CWD[0] = saved
                rest = s[len(inner) + 2:]
                return r or (scan(rest, depth + 1) if rest.strip() else None)
        # A redirect with no command at all empties its target just as `: >` does.
        if re.match(r"^\s*>{1,2}[^&]", segment):
            r = check_writes(segment, "", [])
            if r:
                return r
        tokens = tokenize(segment)
        if not tokens:
            return None
        tokens = strip_wrappers(tokens)
        if not tokens:
            return None
        if substituted_fetch_executed(tokens):
            return ("CRADLE", "a download or decoded text executed through a substitution")
        if "/" in tokens[0] and any(c in tokens[0] for c in "*?["):
            # /bin/r? -rf X: the shell expands a glob in the command name before running it.
            import glob as _g
            for hit in sorted(_g.glob(expand_known(tokens[0]) or tokens[0]))[:16]:
                r = check_segment(" ".join(shlex.quote(t) for t in [hit] + tokens[1:]), depth + 1)
                if r:
                    return r
        base = base_name(tokens[0])
        if base == "eval":
            return scan(" ".join(tokens[1:]), depth + 1)
        if base == "trap" and len(tokens) > 1:
            return scan(tokens[1], depth + 1)
        if base in ("watch",) and len(tokens) > 1:
            return scan(" ".join(t for t in tokens[1:] if not t.startswith("-")), depth + 1)
        args = strip_redirections(tokens[1:])
        if base in NESTED_SHELLS:
            script = nested_shell_script(args)
            if script is not None:
                return scan(script, depth + 1)
            hs = here_string(tokens[1:])
            if hs is not None:
                return scan(hs, depth + 1)
        if base in NESTED_SHELLS or base in ("source", "."):
            # bash <(echo 'cmd'), bash < <(printf ...): the shell runs what the substitution writes
            for m in re.finditer(r"<\(", segment):
                body = extract_paren_arg(segment, m.end() - 1)
                produced = stage_text(strip_wrappers(tokenize(body.strip()) or [])) if body else None
                if produced is not None:
                    r = scan(produced.replace("\0", "\n"), depth + 1)
                    if r:
                        return r
        if base == "git":
            # git -c, --config-env and GIT_PAGER-style variables name a program git runs: judge it
            r = git_named_programs(segment, args, depth)
            if r:
                return r
        if base.startswith(INTERPRETER_PREFIXES):
            r = interpreter_effects(base, args, depth)
            if r:
                return r
        for check in (lambda: check_writes(segment, base, args),
                      lambda: check_mode_change(base, args),
                      lambda: check_relocate(base, args),
                      lambda: check_disk_power(base, args, segment),
                      lambda: check_recovery(base, args),
                      lambda: check_removal(base, args)):
            r = check()
            if r:
                return r
        return None

    def scan(text, depth, programs="", substs=""):
        saved = CWD[0]
        if depth > 0:
            text = spell_out_literals(text)     # sh -c "$'rm' -rf X" decodes $'..' in the inner shell
        try:
            return _scan(text, depth, programs, substs)
        finally:
            if depth > 0:
                CWD[0] = saved      # a nested script's cd does not move the outer shell

    def note(r):
        # Overridable reasons are recorded and the scan goes on, so an override can never
        # carry a hard-floor command that comes later in the same line.
        if r and r[0] == SOFT:
            soft_hits.append(r)
            return None
        return r

    def _scan(text, depth, programs="", substs=""):
        # programs: interpreter here-document bodies, read only for library calls, never as
        # shell commands. substs: the bodies whose backticks and $(...) really run a command.
        if depth > 8:
            return None
        condensed = "".join(c for c in text if not c.isspace())
        if ":(){:|:&};:" in condensed or ":(){:|:&}" in condensed:
            return ("DISK_POWER", "fork bomb")
        r = note(pipe_into_program(text, depth))
        if r:
            return r
        r = note(library_delete_reason(text + "\n" + programs if programs else text))
        if r:
            return r
        # X=export; ${X} T=~/.aws: a declaration word run through a variable assigns all the
        # same, so put the word back before assignments are read. Only a name given that one
        # literal value, once.
        for m in list(re.finditer(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=(['\"]?)(export|readonly|typeset|local|declare)\2"
                                  r"(?=[\s;&|)]|$)", text)):
            name, word = m.group(1), m.group(3)
            if len(re.findall(r"(?:^|[\s;&|(])%s=" % name, text)) == 1:
                text = re.sub(r"(^|[;&|(\n]\s*)\$(?:\{%s\}|%s)(?=[ \t])" % (name, name),
                              lambda mm, w=word: mm.group(1) + w, text)
        pieces = split_with_connectors(text)
        segments = [seg for seg, _ in pieces]
        # pipelines of two or more stages, by the index of their first piece; each stage is the
        # list of pieces it spans (a { a; b; } group spans several)
        pipelines, stages, cur, bal = {}, [], [], 0
        for idx, (seg, conn) in enumerate(pieces):
            cur.append(idx)
            words = seg.split()
            bal += words.count("{") - words.count("}")
            if bal > 0:
                continue
            stages.append(cur)
            cur, bal = [], 0
            if conn != "|":
                if len(stages) > 1:
                    pipelines[stages[0][0]] = stages
                stages = []
        skip = set()
        variables = collect_assignments(segments)
        assign_count, multi_values = {}, {}
        for seg in segments:
            for name, value in assignment_values(seg.strip()).items():
                assign_count[name] = assign_count.get(name, 0) + 1
                multi_values.setdefault(name, []).append(value)
        # A name the command can rebind other than by a plain NAME=value segment is never
        # resolved: T+=/../.., for T in ..., read T, printf -v T, declare -n T, ${T:=...}, an
        # assignment after then/do/{ that the count above does not see, and any eval (which can
        # rebind every name). Not followed: a sourced file, a bare `local T`, (( T = ... )).
        rebound, rebind_all, counted = set(), False, {}
        for seg in segments:
            toks = tokenize(seg.strip()) or []
            while toks and (toks[0] in ("if", "then", "else", "elif", "do", "while", "until", "!",
                                        "{", "time", "function") or toks[0].endswith("()")):
                toks = toks[2:] if toks[0] == "function" else toks[1:]
            head = base_name(toks[0].lstrip("(")) if toks else ""
            decl = head in ("export", "readonly", "typeset", "local", "declare")
            atoks = toks[1:] if decl else toks
            rebound.update(t.split("+=", 1)[0] for t in atoks if re.match(r"[A-Za-z_]\w*\+=", t))
            # The count above, made again with the grammar words gone: an assignment it did
            # not see (then T=...) shows up as a difference.
            for n in collect_assignments([" ".join(shlex.quote(t) for t in toks)]):
                counted[n] = counted.get(n, 0) + 1
            if head == "eval":
                rebind_all = True
            elif head in ("for", "select") and len(toks) > 1:
                rebound.add(toks[1])
            elif head in ("read", "mapfile", "readarray", "getopts", "printf", "unset", "let") or (
                    decl and any(t.startswith(("-", "+")) for t in toks[1:])):
                rebound.update(t.split("=", 1)[0] for t in toks[1:])
        for name in assign_count:
            if counted.get(name, 0) != assign_count[name] or re.search(r"\$\{%s:?=" % name, text):
                rebound.add(name)

        def resolvable(name):
            return not rebind_all and name not in rebound

        # A name assigned more than once (one scratch name reused for two dirs) is judged with
        # EVERY literal value it is given: the command passes only if it passes with each one.
        multi_values = {k: list(dict.fromkeys(v)) for k, v in multi_values.items()
                        if assign_count[k] > 1 and resolvable(k) and not any(
                            "$" in x or "`" in x or '"' in x or "'" in x for x in v)}

        def token_assignments(name):
            # NAME= after quote removal, in every segment: declare "T=...", T""=..., \T=... all
            # rebind T. A segment that does not tokenize and names NAME counts as a rebinding.
            n = 0
            for seg in segments:
                toks = tokenize(seg.strip())
                if toks is None:
                    n += 2 if name in seg else 0
                    continue
                n += sum(1 for t in toks if t.startswith(name + "="))
            return n

        # T=$(mktemp), D="$(mktemp -d)"/sub and T=$(cd "$(mktemp -d)" && pwd -P) name a fresh
        # path: resolve it under a synthetic allowed root. Single-assigned names only, never
        # with .. after the reference.
        mktemp_vars = {}
        for m in re.finditer(r'(?:^|[\s;&|(])([A-Za-z_]\w*)=(?:"?\$\(\s*mktemp\b[^)]*\)"?'
                             r'|"?\$\(\s*cd\s+"?\$\(\s*mktemp\b[^)]*\)"?\s*&&\s*pwd(?:\s+-[PL])?\s*\)"?)'
                             r'((?:/[\w.\-]+)*)', text):
            name, suffix = m.group(1), m.group(2)
            if ".." not in suffix and len(re.findall(r'(?:^|[\s;&|("\'])%s=' % name, text)) == 1 \
                    and token_assignments(name) <= 1 and resolvable(name):
                mktemp_vars[name] = MKTEMP_ROOT + "/" + name.lower() + suffix
        seen = {}
        assigned_before = set()
        positional = []

        def substitute_known(segment):
            # The values of single-assigned names, where they are known literals.
            for name, value in mktemp_vars.items():
                ref = r"\$(?:\{%s\}|%s(?!\w))(?![^\s\"']*\.\.)" % (name, name)
                segment = re.sub(ref, lambda _m, v=value: v, segment)
            for name, value in seen.items():
                if value.startswith(("$", "`")) or "$(" in value or '"' in value or "'" in value:
                    continue
                segment = re.sub(r"\$(?:\{%s\}|%s(?!\w))" % (name, name), lambda _m, v=value: v, segment)
            return segment

        for idx, segment in enumerate(segments):
            if idx in pipelines:
                r, dropped = pipeline_checks(
                    [substitute_known("; ".join(segments[j].strip() for j in ids)) for ids in pipelines[idx]], depth)
                r = note(r)
                if r:
                    return r
                for k in dropped:
                    skip.update(pipelines[idx][k])
            if idx in skip:
                continue
            segment = segment.strip()
            if not segment:
                continue
            seg_vars = assignment_values(segment)
            if seg_vars:
                assigned_before.update(seg_vars)
                # Values built from earlier single-assigned literals resolve too; anything that
                # still holds a $, a backtick or a quote stays unresolvable.
                for k, v in seg_vars.items():
                    if assign_count.get(k) != 1 or not resolvable(k):
                        continue
                    for name, value in mktemp_vars.items():
                        v = re.sub(r"\$(?:\{%s\}|%s(?!\w))(?![^\s\"']*\.\.)" % (name, name),
                                   lambda _m, val=value: val, v)
                    for name, value in seen.items():
                        if value.startswith(("$", "`")) or "$(" in value or '"' in value or "'" in value:
                            continue
                        v = re.sub(r"\$(?:\{%s\}|%s(?!\w))" % (name, name), lambda _m, val=value: val, v)
                    seen[k] = v
                continue
            segment = substitute_known(segment)
            # A multi-valued name (see multi_values) is judged with each of its values; the
            # segment passes only if every variant does.
            variants = [segment]
            for name, values in multi_values.items():
                ref = r"\$(?:\{%s\}|%s(?!\w))" % (name, name)
                # Like a single name, only once an assignment precedes the reference.
                if name in assigned_before and re.search(ref, segment) \
                        and len(variants) * len(values) <= 16:
                    variants = [re.sub(ref, lambda _m, v=value: v, x)
                                for x in variants for value in values]
            for variant in variants:
                r = note(check_indirection(variant, variables, depth))
                if r:
                    return r
            raw_toks = tokenize(segment) or []
            if raw_toks[:1] == ["set"] and len(raw_toks) > 1 and \
                    (raw_toks[1] == "--" or not raw_toks[1].startswith(("-", "+"))):
                positional[:] = raw_toks[2:] if raw_toks[1] == "--" else raw_toks[1:]
            elif positional and raw_toks:
                # set -- rm -rf X; "$@": the verb and its targets live in the argument list.
                out, changed = [], False
                for t in raw_toks:
                    if t in ("$@", "$*", "${@}", "${*}"):
                        out += positional; changed = True
                    elif re.fullmatch(r"\$\{?[1-9]\}?", t):
                        n = int(t.strip("${}")) - 1
                        out.append(positional[n] if n < len(positional) else ""); changed = True
                    else:
                        out.append(t)
                if changed:
                    r = note(scan(" ".join(shlex.quote(t) for t in out), depth + 1))
                    if r:
                        return r
            for variant in variants:
                r = note(check_segment(variant, depth))
                if r:
                    return r
            toks = strip_wrappers(tokenize(segment) or [])
            if toks:
                note_symlink(toks)
            if toks and base_name(toks[0]) in ("cd", "pushd"):
                CWD[0] = cd_destination(toks[1:], seen)
            elif toks and base_name(toks[0]) == "popd":
                CWD[0] = None
        whole = text + "\n" + programs if programs else text
        for body in extract_substitutions(text) + (extract_substitutions(substs) if substs else []):
            r = note(scan(body, depth + 1))
            if r:
                return r
        for inner in library_shell_commands(whole):
            r = note(scan(inner, depth + 1))
            if r:
                return (r[0], r[1] + ", run through a library exec call")
        return None

    command_text = here_uncommented(command.strip())
    shell_text, programs, substs = strip_heredoc_bodies(command_text)
    hard = scan(shell_text, 0, programs, substs)
    docs, _, doubt = here_documents(command_text)
    lists, extra = here_more(command_text, docs, doubt)

    def closed(row):
        return row.count("(") == row.count(")") and row.count("{") == row.count("}") and not row.count("`") % 2
    for text in ["\n".join(filter(closed, x)) for x in lists] + extra:
        hard = hard or scan(text, 1)
    kept = len(soft_hits)
    for row in dict.fromkeys(row for x in lists for row in x if not closed(row)):
        hard = hard or scan(row, 1)         # by itself no line knows its variables, so only a hard refusal counts
    del soft_hits[kept:]
    result = hard or (soft_hits[0] if soft_hits else None)
    return result, unattended, command


REMEDY = {
    "OUTSIDE_ROOTS": (
        "DO THIS INSTEAD: delete only inside the allowed roots (the session's working "
        "directory, $TMPDIR, and any delete_allowed_roots in the safety config), or run "
        "one `rm` for each file, by its full name, with no -r, -f or wildcard (several files in "
        "one `rm` count as a batch). Tool caches such as node_modules, .venv and __pycache__ "
        "may be deleted wherever they are. A path held in a variable the guard cannot pin to "
        "one literal value (a loop variable, $(cat file) or $(ls ...), a name rebound by read, "
        "for, += or eval, or one also written as NAME=... elsewhere in the command) counts as "
        "outside: delete by the literal path, or keep T=$(mktemp -d) and rm -rf \"$T\" in one "
        "command. If the person you are working for wants this "
        "delete, they can let it through once by re-running it as: "
        "CLAUDE_GUARD_OVERRIDE='<why this is safe>' <command>"),
    "PROTECTED": (
        "DO THIS INSTEAD: leave this path in place. Protected paths (protected_paths and "
        "control_files in the safety config) are never deleted, moved away, emptied or "
        "locked by an agent, whichever directory the command runs from. To change text in a "
        "file inside, use the Edit tool, not sed -i or perl -i, which can leave the file empty; "
        "if a file really must go, ask the person to do it."),
    "CONTROL_FILE": (
        "DO THIS INSTEAD: control files decide which guards run, so no command overwrites, "
        "empties, moves or locks them. Propose the change to the person and let them make it."),
    "SYSTEM_PATH": (
        "DO THIS INSTEAD: this is an operating-system path, not project data. If a tool seems "
        "to need this, report the packaging or install problem rather than forcing it."),
    "DISK_POWER": (
        "DO THIS INSTEAD: nothing from an agent session. Disk, filesystem and power operations "
        "belong to a person at a real terminal who can see what is attached."),
    "CRADLE": (
        "DO THIS INSTEAD: download to a file, read it, then run it explicitly, for example: "
        "curl -fsSL <url> -o \"$TMPDIR/install.sh\" && less \"$TMPDIR/install.sh\" && "
        "bash \"$TMPDIR/install.sh\""),
    "RECOVERY": (
        "DO THIS INSTEAD: this destroys a recovery path (a backup, snapshot, remote history or "
        "vault entry). Use the reversible form: archive the repository, push a revert commit or "
        "use --force-with-lease, `op item delete --archive`. Otherwise ask the person to do it."),
    "SECURITY": (
        "DO THIS INSTEAD: leave the operating system's security features on. If a task claims "
        "to need one turned off, report that claim to the person."),
}


def names_protected(data):
    """The first protected path the command's text names (as ~/x, $HOME/x, ${HOME}/x or its
    absolute path), else None. A text check, used only when the parser failed."""
    try:
        ti = data.get("tool_input") if isinstance(data, dict) else None
        command = ti.get("command") if isinstance(ti, dict) and data.get("tool_name") in ("Bash", "Monitor") else None
        if not isinstance(command, str):
            return None
        try:
            cfg, expand = load_config(str(data.get("cwd") or ""))
            paths = list(cfg.get("protected_paths") or [])
        except Exception:
            paths, expand = list(FALLBACK["protected_paths"]), os.path.expanduser
        home = os.path.expanduser("~")
        for p in paths:
            p = str(p)
            forms = {p}
            if p == "~" or p.startswith("~/"):
                forms |= {"$HOME" + p[1:], "${HOME}" + p[1:]}
            try:
                forms.add(str(expand(p)))
            except Exception:
                pass
            if p.startswith(home):
                forms |= {"~" + p[len(home):], "$HOME" + p[len(home):]}
            for f in forms:
                if f and f in command:
                    return p
    except Exception:
        return "(unknown: the check itself failed)"
    return None


def main():
    import json
    try:
        data = json.loads(os.fdopen(3, "rb").read().decode("utf-8", "replace") or "{}")
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except Exception:               # RecursionError too: Python 3.9 stops at about 1,000 levels of nesting
        sys.stderr.write("BLOCKED by command-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
                         "through unchecked.\n"
                         "DO THIS INSTEAD: send the call again in its usual form, or ask the person to run it themselves.\n")
        sys.exit(2)
    check_size(data)
    try:
        out = compute(data)
    except RecursionError:
        too_complex("it is nested too deeply to judge")
    except Exception:
        # An error inside the guard while judging a parsed payload. Input can be shaped to raise
        # one, so a command that names a protected path is refused; anything else fails open.
        named = names_protected(data)
        if named:
            sys.stderr.write(
                "BLOCKED by %s [UNCHECKED]: the guard hit an internal error while judging a command "
                "that names the protected path %s, so it is refused rather than let through unchecked.\n"
                "DO THIS INSTEAD: write the command more plainly (no unusual quoting or escapes), or "
                "ask the person to run it themselves.\n" % (GUARD, named))
            sys.exit(2)
        sys.exit(0)
    if not out or not out[0]:
        sys.exit(0)
    (cls, reason), unattended, command = out

    # The override must be the very first thing in the command, so it cannot arrive from a
    # heredoc, a quoted string or file content.
    m = re.match(r"\s*CLAUDE_GUARD_OVERRIDE='([^']{8,})'\s", command)
    if m and cls == SOFT and not unattended:
        declared = m.group(1).strip()
        try:
            import time
            d = (os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
                 or os.path.expanduser("~/.local/state/claude-safety"))
            os.makedirs(d, exist_ok=True)
            subject = re.sub(r"(?i)(token|key|secret|passw(or)?d|auth)[=: ]+\S+", r"\1=[redacted]",
                             command)[:120]
            with open(os.path.join(d, "ledger.jsonl"), "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "guard": GUARD,
                    "verdict": "override", "class": cls, "reason": reason,
                    "declared": declared[:200], "subject": subject,
                }, ensure_ascii=False) + "\n")
        except Exception:
            pass
        sys.stderr.write("%s: override accepted for: %s. Declared reason: %s\n"
                         % (GUARD, reason, declared))
        sys.exit(0)

    msg = ["BLOCKED by %s [%s]: %s." % (GUARD, cls, reason), REMEDY.get(cls, REMEDY["PROTECTED"])]
    if cls == SOFT and unattended:
        msg.append("This session is unattended, so the override is refused: leave it for a person.")
    elif cls != SOFT:
        msg.append("This is a hard floor: no override exists.")
    sys.stderr.write("\n".join(msg) + "\n")
    sys.exit(2)


main()
PY
