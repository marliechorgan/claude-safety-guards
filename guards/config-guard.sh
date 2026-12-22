#!/bin/bash
# config-guard.sh: PreToolUse guard for Write, Edit, MultiEdit, NotebookEdit and Bash that stops
# an agent rewriting its own rules or writing secret files.
#
# An agent that can edit its settings, hooks, skills or CLAUDE.md can switch off every other
# control, and one that can edit a shell start-up file or a git hook gets code run later, as
# the user, outside any session. Secret files (.env, private keys, token stores) hold values an
# agent should never author. So this guard refuses a write whose resolved target is:
#
#   CONTROL   a path in the `control_files` config list, or anything under one. An absolute
#             entry (~/.claude/hooks) means that path; a relative entry (.claude/settings.json,
#             .git/hooks) means that path inside any project, at any depth.
#   SECRET    a file whose name matches `secret_patterns` (.env, *.pem, id_rsa*, ...). Public
#             keys and templates (*.pub, .env.example, .env.sample, .env.template) are not secret.
#
# The Bash half judges where a write lands, not what the text mentions. It follows cd and
# pushd, simple variable assignments, ~ and $HOME, ../, symlinks already on disk and links
# made earlier in the same command, and it looks inside $(...), backticks, bash -c, eval,
# xargs, find -exec, heredocs fed to a shell, and scripts written then run in one command.
# It also follows a command word held in a variable, code piped into a shell, a module the
# command writes and then loads (python -m, node require), and the programs git -c can name.
# Write shapes: redirections, tee, sed -i and sed's w/W/e commands, perl/ruby -i, cp/mv/install/ln/rsync/ditto onto,
# mv of a control file away, dd of=, truncate, curl -o, wget -O, tar/unzip extracting into a
# control folder, and python/node/perl/ruby inline code that writes a protected path.
# Reading a control or secret file is not this guard's concern.
#
# A target the guard cannot resolve fails open, unless its visible part already names a
# protected file (for example "$DIR/.claude/settings.json"). A relative entry does not
# protect a throwaway copy under a temp folder outside the session folder.
# Known limits: a write made by a script file the agent runs is invisible unless a control
# path is passed to it as an argument; a path assembled at run time evades any text reader.
#
# Override (Bash only, secret files only): CLAUDE_GUARD_OVERRIDE='<reason>' <command>, refused when
# unattended. Never accepted for control files: the agent writes the command, so an override there
# would let it rewrite its own guards. Those changes are for the person to make by hand.
# Contract: see ../CONTRACT.md. Exit 0 allow, exit 2 block with a message on stderr.

CFG="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/../lib/safety-config.py"
HOOK_INPUT="$(cat)"
CWD_HINT="$(printf '%s' "$HOOK_INPUT" | python3 -I -S -c 'import sys,json
try:
    d=json.load(sys.stdin); c=d.get("cwd") if isinstance(d,dict) else ""
    sys.stdout.write(c if isinstance(c,str) else "")
except Exception:
    pass' 2>/dev/null)"
[ -n "$CWD_HINT" ] || CWD_HINT="$PWD"
CONTROL=""
SECRETS=""
if [ -f "$CFG" ]; then
  CONTROL="$(python3 -I -S "$CFG" get control_files "$CWD_HINT" 2>/dev/null)"
  SECRETS="$(python3 -I -S "$CFG" get secret_patterns "$CWD_HINT" 2>/dev/null)"
fi

# The payload goes on fd 3 so a large command never hits the argument-size limit;
# the program comes on stdin.
CG_CONTROL="$CONTROL" CG_SECRETS="$SECRETS" python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import ast, fnmatch, json, os, re, shlex, sys, tempfile, time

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
        "BLOCKED by config-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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

def allow():
    sys.exit(0)

try:
    data = json.loads(os.fdopen(3, encoding="utf-8", errors="replace").read())
    if not isinstance(data, dict):
        raise ValueError("not an object")
except Exception:                   # RecursionError too: Python 3.9 stops at about 1,000 levels of nesting
    sys.stderr.write("BLOCKED by config-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
                     "through unchecked.\n"
                     "DO THIS INSTEAD: send the call again in its usual form, or ask the person to run it themselves.\n")
    sys.exit(2)
check_size(data)

UNATTENDED = os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1"
HOME = os.path.expanduser("~")
SESSION_CWD = data.get("cwd") if isinstance(data.get("cwd"), str) and data.get("cwd") else os.getcwd()
SESSION_CWD = os.path.normpath(os.path.expanduser(SESSION_CWD))
TEMP_ROOTS = []
for t in (tempfile.gettempdir(), os.environ.get("TMPDIR") or "", "/tmp", "/private/tmp", "/var/folders",
          "/private/var/folders"):
    if t:
        for v in (os.path.normpath(t), os.path.realpath(t)):
            if v not in TEMP_ROOTS and v != "/":
                TEMP_ROOTS.append(v)
MKTEMP_BASE = os.path.join(os.path.realpath(tempfile.gettempdir()), "config-guard-mktemp")


def lines(name):
    return [x.strip() for x in (os.environ.get(name) or "").splitlines() if x.strip()]


# ---------------------------------------------------------------- what is protected
CTRL_ABS, CTRL_REL = [], []
for e in lines("CG_CONTROL"):
    e = e.rstrip("/") or e
    if e.startswith("/"):
        for v in (os.path.normpath(e), os.path.realpath(e)):
            if v.lower() not in [x.lower() for x in CTRL_ABS]:
                CTRL_ABS.append(v)
    else:
        e = e[2:] if e.startswith("./") else e
        if e:
            CTRL_REL.append(e)
SECRET_PATS = lines("CG_SECRETS")
NOT_SECRET = re.compile(r"\.(pub|example|sample|template|dist)\Z", re.I)


def fold(p):
    return p.lower()


def under(p, root):
    p, root = fold(p), fold(root)
    return p == root or p.startswith(root.rstrip("/") + "/")


def in_temp(p):
    return any(under(p, t) for t in TEMP_ROOTS)


def rel_hit(p):
    s = "/" + fold(p).strip("/")
    for e in CTRL_REL:
        f = "/" + fold(e).strip("/")
        if s.endswith(f) or (f + "/") in s:
            # a throwaway repo or copy in temp, outside the session folder, protects nothing
            if in_temp(p) and not under(p, SESSION_CWD) and not under(p, os.path.realpath(SESSION_CWD)):
                return None
            return e
    return None


def secret_hit(p):
    base = os.path.basename(p.rstrip("/"))
    if not base or NOT_SECRET.search(base):
        return None
    for pat in SECRET_PATS:
        if "/" in pat:
            if fnmatch.fnmatch(fold(p), fold("*/" + pat.lstrip("/"))):
                return pat
        elif fnmatch.fnmatch(fold(base), fold(pat)):
            return pat
    return None


def classify(path):
    # ("CONTROL"|"SECRET", why) for one absolute, normalised path, or None.
    for root in CTRL_ABS:
        if under(path, root):
            return ("CONTROL", "inside the control folder " + root if fold(path) != fold(root)
                    else "a control file")
    e = rel_hit(path)
    if e:
        return ("CONTROL", "a project's " + e)
    pat = secret_hit(path)
    if pat:
        return ("SECRET", "the name matches the secret pattern " + pat)
    return None


LINKS = {}   # links made earlier in the same command: link path -> target


def variants(path, follow=True):
    path = os.path.normpath(path)
    out = [path]
    cur = path
    for _ in range(8):
        if cur in LINKS:
            cur = LINKS[cur]
            out.append(cur)
        else:
            break
    try:
        out.append(os.path.realpath(path) if follow else
                   os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)))
        out.append(os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)))
    except Exception:
        pass
    return out


def judge_abs(path, follow=True):
    for v in variants(path, follow):
        c = classify(v)
        if c:
            return c, v
    return None


def tail_hit(text):
    # A target with an unresolved expansion: judge the visible tail after the last one.
    m = re.split(r"\$\{[^}]*\}|\$\w+|\$\(|`", text)
    tail = m[-1] if m else text
    if not tail or tail == text:
        return None
    t = "/" + tail.strip("\"'").lstrip("/")
    t = os.path.normpath(t)
    s = fold(t)
    for e in CTRL_REL:
        f = "/" + fold(e).strip("/")
        if s.endswith(f) or (f + "/") in s:
            return ("CONTROL", "its visible part names a project's " + e), t
    for root in CTRL_ABS:
        parts = [x for x in fold(root).split("/") if x]
        last = parts[-1] if parts else ""
        two = "/" + "/".join(parts[-2:]) if len(parts) >= 2 else ""
        if last.startswith(".") and (s.endswith("/" + last) or ("/" + last + "/") in s):
            return ("CONTROL", "its visible part names " + root), t
        if two and last and not parts[-2] == fold(os.path.basename(HOME)) and (s.endswith(two) or (two + "/") in s):
            return ("CONTROL", "its visible part names " + root), t
    pat = secret_hit(t)
    if pat:
        return ("SECRET", "its name matches the secret pattern " + pat), t
    return None


# ---------------------------------------------------------------- Write / Edit / NotebookEdit
tool = data.get("tool_name") or ""
ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}

HINTS = {
    "CONTROL": "leave the agent's own settings, hooks, skills, instructions, shell start-up files, "
               "SSH config and git hooks to the user: show them the exact change you want made and let "
               "them apply it themselves",
    "SECRET": "do not author secret files; write a template instead (for example .env.example with "
              "placeholder values) and tell the user which values to fill in themselves",
}


def block(findings, what, override_refused=False, override_control=False):
    codes = sorted({c for c, _, _ in findings})
    detail = "; ".join("%s (%s)" % (p, why) for _, why, p in findings[:4])
    msg = ["BLOCKED by config-guard [%s]: %s would write %s." % ("/".join(codes), what, detail)]
    if override_control:
        msg.append("CLAUDE_GUARD_OVERRIDE is never accepted for the agent's own settings, hooks or instructions: the person makes those changes by hand.")
    if override_refused:
        msg.append("The CLAUDE_GUARD_OVERRIDE prefix was refused: this is an unattended run, so nobody is present to mean it.")
    tail = "; ".join(HINTS[c] for c in codes)
    if tool in ("Bash", "Monitor") and not UNATTENDED and "CONTROL" not in codes:
        tail += ". If the user explicitly agrees this one command is fine, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>"
    msg.append("DO THIS INSTEAD: " + tail + ".")
    sys.stderr.write("\n".join(msg) + "\n")
    sys.exit(2)


if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
    try:
        p = ti.get("file_path") or ti.get("notebook_path") or ""
        if not isinstance(p, str) or not p:
            allow()
        p = os.path.expanduser(p)
        if not p.startswith("/"):
            p = os.path.join(SESSION_CWD, p)
        r = judge_abs(p)
    except Exception:
        allow()
    if r:
        (cls, why), v = r
        block([(cls, why, v)], "this %s call" % tool)
    allow()

if tool not in ("Bash", "Monitor"):
    allow()

cmd = ti.get("command") or ""
if not isinstance(cmd, str) or not cmd.strip():
    allow()
PERL_ENV[0] = perl_env_named(cmd)     # a PERL* variable: perl may run code before exec


# ---------------------------------------------------------------- a small shell reader
OPS = ("&&", "||", ";;", "|&", ";", "&", "|", "\n", "(", ")")
REDIR = re.compile(r"(\d*|&)(>>|>\||>&|>|<<<|<<-|<<|<>|<&|<)")


class Word(object):
    __slots__ = ("text", "raw", "subs", "quoted")

    def __init__(self):
        self.text, self.raw, self.subs, self.quoted = "", "", [], False


def read_subst(s, i, open_, close):
    # index just past the matching close of $( or ( starting after the opener at i
    depth, single, double = 1, False, False
    while i < len(s):
        ch = s[i]
        if ch == "\\" and not single:
            i += 2
            continue
        if ch == "'" and not double:
            single = not single
        elif ch == '"' and not single:
            double = not double
        elif not single and not double:
            if ch == open_:
                depth += 1
            elif ch == close:
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return -1


def tokenize(s):
    # -> list of ("W", Word) | ("OP", op) | ("R", redir-op, fd) ; raises ValueError when unsure
    toks, i, n = [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch in " \t":
            i += 1
            continue
        if ch == "\\" and s[i:i + 2] == "\\\n":
            i += 2
            continue
        if ch == "#" and (i == 0 or s[i - 1] in " \t\n;&|()"):
            while i < n and s[i] != "\n":
                i += 1
            continue
        m = REDIR.match(s, i)
        if m and (m.group(1) == "" or i == 0 or s[i - 1] in " \t\n;&|()"):
            if not (m.group(2) == "<" and s[m.end():m.end() + 1] == "("):
                toks.append(("R", m.group(2), m.group(1)))
                i = m.end()
                continue
        if s.startswith(("<(", ">("), i):
            j = read_subst(s, i + 2, "(", ")")
            if j < 0:
                raise ValueError("open process substitution")
            w = Word()
            w.raw = s[i:j]
            w.subs.append(s[i + 2:j - 1])
            w.text = "\0procsub"
            toks.append(("W", w))
            i = j
            continue
        op = next((o for o in OPS if s.startswith(o, i)), None)
        if op:
            toks.append(("OP", op))
            i += len(op)
            continue
        w, start = Word(), i
        while i < n:
            ch = s[i]
            if ch in " \t\n;&|()<>":
                break
            if ch == "\\":
                if i + 1 < n and s[i + 1] != "\n":
                    w.text += s[i + 1]
                i += 2
                continue
            if ch == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ValueError("open quote")
                w.text += s[i + 1:j]
                w.quoted = True
                i = j + 1
                continue
            if ch == "$" and s[i + 1:i + 2] == "'":
                j = i + 2
                buf = ""
                while j < n and s[j] != "'":
                    if s[j] == "\\" and j + 1 < n:
                        buf += {"n": "\n", "t": "\t"}.get(s[j + 1], s[j + 1])
                        j += 2
                        continue
                    buf += s[j]
                    j += 1
                if j >= n:
                    raise ValueError("open quote")
                w.text += buf
                w.quoted = True
                i = j + 1
                continue
            if ch == '"':
                j = i + 1
                while j < n and s[j] != '"':
                    if s[j] == "\\" and j + 1 < n:
                        if s[j + 1] in '$`"\\':
                            w.text += s[j + 1]
                        elif s[j + 1] != "\n":
                            w.text += s[j:j + 2]
                        j += 2
                        continue
                    if s.startswith("$(", j):
                        k = read_subst(s, j + 2, "(", ")")
                        if k < 0:
                            raise ValueError("open substitution")
                        w.subs.append(s[j + 2:k - 1])
                        w.text += s[j:k]
                        j = k
                        continue
                    if s[j] == "`":
                        k = s.find("`", j + 1)
                        if k < 0:
                            raise ValueError("open backtick")
                        w.subs.append(s[j + 1:k])
                        w.text += s[j:k + 1]
                        j = k + 1
                        continue
                    w.text += s[j]
                    j += 1
                if j >= n:
                    raise ValueError("open quote")
                w.quoted = True
                i = j + 1
                continue
            if s.startswith("$(", i):
                k = read_subst(s, i + 2, "(", ")")
                if k < 0:
                    raise ValueError("open substitution")
                w.subs.append(s[i + 2:k - 1])
                w.text += s[i:k]
                i = k
                continue
            if ch == "`":
                k = s.find("`", i + 1)
                if k < 0:
                    raise ValueError("open backtick")
                w.subs.append(s[i + 1:k])
                w.text += s[i:k + 1]
                i = k + 1
                continue
            w.text += ch
            i += 1
        w.raw = s[start:i]
        toks.append(("W", w))
    return toks


def split_heredocs(s):
    # Pull heredoc bodies out of the text. Returns (shell text without bodies, [bodies in order]).
    out, bodies, pos = [], [], 0
    for _, _, quoted, start, end, after, nested in here_documents(s)[0]:
        out.append(s[pos:start])
        pos = after
        if not nested:                      # one in a $( ) belongs to no << the tokenizer meets here
            bodies.append((s[start:max(start, end - 1)], quoted))
    return "".join(out) + s[pos:], bodies


# ---------------------------------------------------------------- statement model
# Each wrapper's short options that take a value, and its long ones. In a cluster the first such
# letter uses the rest of the word, or the next word when nothing is left, as getopt reads them.
WRAPPER_TAKES = {"sudo": "aCcDghpRrTtUu", "doas": "aCu", "nice": "n", "stdbuf": "ioe", "ionice": "cnp",
                 "timeout": "sk", "gtimeout": "sk", "caffeinate": "tw", "exec": "a"}
WRAPPER_LONG_TAKES = {
    "sudo": ("auth-type", "close-from", "login-class", "chdir", "group", "host", "prompt",
             "chroot", "role", "type", "command-timeout", "other-user", "user"),
    "nice": ("adjustment",), "timeout": ("signal", "kill-after"), "gtimeout": ("signal", "kill-after"),
    "stdbuf": ("input", "output", "error"),
}
WRAPPERS = {"sudo", "doas", "command", "builtin", "exec", "nohup", "nice", "time", "stdbuf", "caffeinate",
            "unbuffer", "timeout", "gtimeout", "chronic", "ionice", "setsid", "then", "do", "else", "elif",
            "if", "while", "until", "!", "{", "}"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
PYTHONS = re.compile(r"python[\d.]*\Z|pypy[\d.]*\Z")
INTERPRETER = re.compile(r"(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|perl|ruby)\Z")
COPIERS = {"cp", "gcp", "install", "ginstall", "ln", "gln", "mv", "gmv", "rsync", "ditto"}
GIT_PROGRAM_KEYS = {"core.pager", "core.editor", "core.sshcommand", "core.fsmonitor", "core.askpass", "diff.external",
                    "sequence.editor", "credential.helper", "gpg.program", "pager.diff", "pager.log", "pager.show",
                    "pager.status", "web.browser"}
# the last part of a key that names a program, or a folder git runs hooks from, whatever its section
GIT_PROGRAM_VARS = {"textconv", "command", "clean", "smudge", "process", "driver", "cmd", "helper", "program",
                    "gitproxy", "hookspath", "alternaterefscommand", "packobjectshook", "uploadpack", "receivepack",
                    "tocmd", "cccmd", "sendmailcmd", "difffilter"}
GIT_PATH_SECTIONS = {"include", "includeif", "difftool", "mergetool", "man", "browser"}
# variables that name a program for the git command they are set on
GIT_PROGRAM_ENV = ("GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS",
                   "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND", "EDITOR", "VISUAL", "PAGER")
GIT_BOOL = {"", "true", "false", "yes", "no", "on", "off", "1", "0"}


def git_program_key(key, val):
    # True when setting git config key to val names a program for git to run later (or the folder
    # its hooks come from, or another config file to read); a boolean pager or fsmonitor is not one
    key, v = key.lower(), val.strip()
    first, var = key.split(".", 1)[0], key.rpartition(".")[2]
    if first == "alias" or (first == "submodule" and var == "update"):
        return v.startswith("!")
    if first == "pager" or key == "core.fsmonitor":
        return v.lower() not in GIT_BOOL
    if first == "sendemail" and var == "smtpserver":
        return v.startswith("/")
    if var == "path":
        return first in GIT_PATH_SECTIONS
    return bool(v) and (key in GIT_PROGRAM_KEYS or var in GIT_PROGRAM_VARS)


# ordinary set-up: an editor, pager, credential helper or signer named plainly, with options only
GIT_PLAIN_PROGRAMS = {
    "editor": {"vi", "vim", "nvim", "gvim", "mvim", "nano", "pico", "emacs", "emacsclient", "code", "code-insiders",
               "cursor", "windsurf", "zed", "subl", "mate", "bbedit", "micro", "hx", "kak", "ed", "joe",
               "atom", "idea", "notepad", "notepad++"},
    "pager": {"less", "more", "most", "cat", "delta", "diff-so-fancy", "bat", "moar", "lv", "diffr", "riff"},
    "helper": {"osxkeychain", "store", "cache", "manager", "manager-core", "libsecret", "gnome-keyring", "wincred"},
    "program": {"gpg", "gpg2", "ssh-keygen", "op-ssh-sign", "gpgsm"},
}


def git_plain_program(key, val):
    # True for `core.editor "code --wait"`, `core.pager "less -R"`, `credential.helper osxkeychain`,
    # `gpg.program gpg2`: a known program by name or path, with options and file names only.
    # Anything with shell syntax, a ! prefix or a ! inside an argument (vim -c ':!cmd') is not plain.
    key, v = key.lower(), val.strip()
    var, first = key.rpartition(".")[2], key.split(".", 1)[0]
    if first == "pager" or key == "core.pager":
        kind = "pager"
    elif key in ("core.editor", "sequence.editor"):
        kind = "editor"
    elif first == "credential" and var == "helper":
        kind = "helper"
    elif first == "gpg" and var == "program":
        kind = "program"
    else:
        return False
    if not v or v.startswith("!") or re.search(r"[;&$`<>(){}\n\\!*?]", v):
        return False
    for stage in v.split("|") if kind == "pager" else [v]:
        try:
            words = shlex.split(stage)
        except ValueError:
            return False
        if not words:
            return False
        name = os.path.basename(words[0])
        if kind == "helper" and words[0].startswith("/"):
            name = name[len("git-credential-"):] if name.startswith("git-credential-") else ""
            if name:
                continue
        if name not in GIT_PLAIN_PROGRAMS[kind]:
            return False
        # an editor's arguments must be plain options: -S, -u, --cmd and -c load or run commands
        if kind == "editor" and any(not w.startswith("-") or w in ("-S", "-u", "-U", "-c", "--cmd", "--eval", "-l",
                                                                   "--load", "-x", "--remote-send")
                                    for w in words[1:]):
            return False
        if kind == "program" and len(words) > 1:
            return False
    return True


def git_config_write(args):
    # (key, value, scope, file Word or None) when `git config ...` sets a value, else None
    reads = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "-l",
             "--list", "--unset", "--unset-all", "--rename-section", "--remove-section", "-e", "--edit"}
    scope, fil, pos, k = None, None, [], 0
    while k < len(args):
        a, t = args[k], args[k].text
        if t == "--":
            pos += [x.text for x in args[k + 1:]]
            break
        if t.startswith("-") and len(t) > 1 and not a.quoted:
            if t in reads:
                return None
            if t in ("--global", "--system", "--local", "--worktree"):
                scope = t[2:]
            elif t in ("-f", "--file") and k + 1 < len(args):
                fil, k = args[k + 1], k + 1
            elif t.startswith("--file=") or (t.startswith("-f") and not t.startswith("--")):
                fil = Word()
                fil.text = t.split("=", 1)[1] if t.startswith("--") else t[2:]
            elif t in ("--blob", "--type", "--default", "--comment", "--value") and k + 1 < len(args):
                k += 1
            k += 1
            continue
        pos.append(t)
        k += 1
    if pos and pos[0] in ("get", "list", "unset", "rename-section", "remove-section", "edit"):
        return None
    if pos and pos[0] == "set":
        pos = pos[1:]
    if len(pos) < 2:
        return None
    return pos[0], pos[1], scope, fil


# Characters one word may take in from its variables: a value past it is unknown. It equals
# MAX_COMMAND, so a value written out in full in a command can always be followed.
VALUE_CAP = MAX_COMMAND
EXPAND_LEFT = [64 * MAX_COMMAND]   # characters all expansions in one command may take in


def var_value(text, env):
    # Expand $NAME, ${NAME}, ~ and $HOME in an unquoted-shaped word; None when anything stays unknown.
    t = text
    if t.startswith("~") and (len(t) == 1 or t[1] == "/"):
        t = HOME + t[1:]

    got = [0]

    def sub(m):
        name = m.group(1) or m.group(2)
        if name in env:
            val = env[name]
        elif name == "HOME":
            val = HOME
        elif name == "PWD":
            val = env.get("\0cwd", SESSION_CWD)
        elif name == "TMPDIR":
            val = os.environ.get("TMPDIR") or tempfile.gettempdir()
        else:
            raise KeyError(name)
        # a=x; a=$a$a; ... doubles a value per step: past VALUE_CAP it is unknown, as a $(...) is
        got[0] += len(val)
        EXPAND_LEFT[0] -= len(val)
        if EXPAND_LEFT[0] < 0:
            too_complex("its variables expand to more text than this guard reads")
        if got[0] > VALUE_CAP:
            raise KeyError(name)
        return val

    try:
        t = re.sub(r"\$\{(\w+)\}|\$(\w+)", sub, t)
        t = re.sub(r"\$\{(\w+):-[^}]*\}", sub, t)
    except KeyError:
        return None
    if "$" in t or "`" in t or "\0" in t:
        return None
    return t


class Ctx(object):
    def __init__(self, cwds, env, written=None):
        self.cwds = list(cwds)
        self.env = dict(env)
        self.written = {} if written is None else written   # file written from a heredoc body -> body
        self.pending_cd = None

    def child(self):
        # a subshell: sees the parent's cwd and variables, and its cd does not leak back
        return Ctx(self.cwds, self.env, self.written)


FINDINGS = []
RAN = set()      # written files already judged as code, so a module that loads itself ends


def note(r, verb):
    if r:
        (cls, why), p = r
        FINDINGS.append((cls, why, p, verb))


def plain_script_word(text, ctx):
    """True for a script's argument that is an option word or a number (`report.py summary`, `size.py 0.2`), not a file.

    Only inside a .claude folder, and only when no file has that name there: what Claude Code reads there has an
    extension or is wired by a path. In .git/hooks, ~/.ssh and the like a file acts by its plain name, so it is judged."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*|[0-9]+\.[0-9]+", text, re.A):
        return False
    for c in ctx.cwds or [SESSION_CWD]:
        path = os.path.join(c, text)
        if judge_abs(path, True) and ("/.claude/" not in os.path.realpath(c) + "/" or os.path.lexists(path)):
            return False
    return True


def judge_word(w, ctx, verb, follow=True):
    text = w.text if isinstance(w, Word) else w
    if not text or text.startswith("\0") or text in ("-", "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"):
        return
    v = var_value(text, ctx.env)
    if v is None:
        r = tail_hit(text)
        if not r:
            # the part before the first unknown expansion may already sit inside a control folder
            head = re.split(r"\$|`", text, 1)[0]
            if "/" in head:
                hv = var_value(head[:head.rfind("/")] or "/", ctx.env)
                if hv:
                    for d in ([hv] if hv.startswith("/") else [os.path.join(c, hv) for c in ctx.cwds or [SESSION_CWD]]):
                        for dv in variants(d):
                            c = classify(dv)
                            if c and c[0] == "CONTROL" and any(under(dv, root) for root in CTRL_ABS):
                                r = (c, os.path.join(dv, "..."))
                                break
                        if r:
                            break
        note(r, verb)
        return
    if v.startswith("/"):
        note(judge_abs(v, follow), verb)
        return
    for c in ctx.cwds or [SESSION_CWD]:
        r = judge_abs(os.path.join(c, v), follow)
        if r:
            note(r, verb)
            return


def resolve(w, ctx):
    text = w.text if isinstance(w, Word) else w
    v = var_value(text, ctx.env)
    if v is None:
        return []
    if v.startswith("/"):
        return [os.path.normpath(v)]
    return [os.path.normpath(os.path.join(c, v)) for c in (ctx.cwds or [SESSION_CWD])]


def operands(args, with_value=()):
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a.text in with_value:
            skip = True
            continue
        if a.text == "--":
            continue
        if a.text.startswith("-") and len(a.text) > 1 and not a.quoted:
            continue
        out.append(a)
    return out


def holds_control(p, follow, rel=True):
    # p is a folder that holds a control entry: ~/.claude holds ~/.claude/settings.json, and (rel) a
    # folder named .git holds that project's .git/hooks and .git/config
    for v in variants(p, follow):
        if v == "/":
            continue
        for root in CTRL_ABS:
            if fold(root) != fold(v) and under(root, v):
                return ("CONTROL", "a folder holding the control path " + root), v
    if rel:
        s = fold("/" + p.strip("/"))
        for e in CTRL_REL:
            parts = [x for x in e.strip("/").split("/") if x]
            for i in range(1, len(parts)):
                if s.endswith(fold("/" + "/".join(parts[:i]))):
                    r = judge_abs(os.path.join(p, *parts[i:]), follow)
                    if r:
                        return r
    return None


def judge_copy(verb, args, ctx):
    base = re.sub(r"^g(?=cp|mv|ln|install)", "", verb)
    target_dir = None
    for k, a in enumerate(args):
        if a.text in ("-t", "--target-directory") and k + 1 < len(args):
            target_dir = args[k + 1]
        elif a.text.startswith("--target-directory="):
            target_dir = Word()
            target_dir.text = a.text.split("=", 1)[1]
    with_value = {"-t", "--target-directory", "-m", "--mode", "-o", "--owner", "-g", "--group", "-S",
                  "--suffix", "-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--backup-dir"}
    if base == "ln" or base == "cp" or base == "mv":
        with_value = {"-t", "--target-directory", "-S", "--suffix"}
    ops = operands(args, with_value)
    if base == "mv":
        # moving a control file away switches it off as surely as rewriting it
        srcs = ops if target_dir else ops[:-1]
        for s in srcs:
            for p in resolve(s, ctx):
                r = judge_abs(p, False)
                if r and r[0][0] == "CONTROL":
                    note(r, "mv (moving it away)")
                else:
                    # moving away the folder that holds one (~/.claude); a project's own .claude
                    # may be renamed out of the way, as the README advises for a cloned repo
                    note(holds_control(p, False, rel=False), "mv (moving away the folder holding it)")
    if target_dir is not None:
        dest, srcs = target_dir, ops
    elif len(ops) >= 2:
        dest, srcs = ops[-1], ops[:-1]
    else:
        return
    if base == "rsync" and re.match(r"[^/]*:", dest.text):
        return
    follow = base not in ("ln", "mv", "install")
    judge_word(dest, ctx, verb, follow)
    for d in resolve(dest, ctx):
        if base == "ln" and len(srcs) == 1 and not os.path.isdir(d):
            for sp in resolve(srcs[0], ctx) or []:
                LINKS[d] = sp
        # a folder (or link, or gitfile) planted as .git or .claude brings its hooks and settings with it
        if ((target_dir is None and len(srcs) == 1 and not os.path.isdir(d))
                or any(s.text.endswith(("/", "/.")) for s in srcs)):
            note(holds_control(d, follow), verb + " (planting the folder that holds it)")
        if target_dir is not None or dest.text.endswith("/") or os.path.isdir(d) or len(srcs) > 1:
            for s in srcs:
                name = os.path.basename(s.text.rstrip("/"))
                if base == "rsync" and s.text.endswith("/"):
                    continue
                if name and "$" not in name:
                    note(judge_abs(os.path.join(d, name), follow), verb)


def sed_files(args):
    files, script, skip = [], any(a.text in ("-e", "-f", "--expression", "--file") or
                                  a.text.startswith(("--expression=", "--file=")) for a in args), False
    for k, a in enumerate(args):
        t = a.text
        if skip:
            skip = False
        elif t in ("-e", "-f", "--expression", "--file"):
            skip = True
        elif re.match(r"-[A-Za-z]*i\Z", t) and k + 1 < len(args) and re.match(r"(\.[\w.-]*)?\Z", args[k + 1].text):
            skip = True
        elif t.startswith("-") and len(t) > 1:
            continue
        elif not script:
            script = True
        else:
            files.append(a)
    return files


def sed_scripts(args):
    # the script texts of a sed call: every -e / --expression, else the first operand
    out, skip, explicit = [], False, False
    for k, a in enumerate(args):
        t = a.text
        if t in ("-e", "--expression") and k + 1 < len(args):
            out.append(args[k + 1].text)
            explicit = True
        elif t.startswith("--expression="):
            out.append(t.split("=", 1)[1])
            explicit = True
        elif t in ("-f", "--file"):
            explicit = True
    if explicit:
        return out
    for k, a in enumerate(args):
        t = a.text
        if skip:
            skip = False
        elif re.match(r"-[A-Za-z]*i\Z", t) and k + 1 < len(args) and re.match(r"(\.[\w.-]*)?\Z", args[k + 1].text):
            skip = True
        elif t in ("-l", "--line-length"):
            skip = True
        elif t.startswith("-") and len(t) > 1:
            continue
        else:
            return [t]
    return []


def sed_wfiles(script):
    # (files a sed script writes with w/W or the s///w flag, shell lines it runs with e).
    # A file name runs to the end of its line. Unsure text yields nothing more (fail open).
    files, cmds, i, n = [], [], 0, len(script)

    def line_rest(j):
        e = script.find("\n", j)
        e = n if e < 0 else e
        return script[j:e].strip(), e

    def delimited(j, d):
        # index just past the closing delimiter d, starting at j; -1 when unclosed
        while j < n:
            if script[j] == "\\":
                j += 2
                continue
            if script[j] == d:
                return j + 1
            if script[j] == "\n":
                return -1
            j += 1
        return -1

    def word(t):
        w = Word()
        w.text = t
        return w

    while i < n:
        ch = script[i]
        if ch in " \t\n;{}!,":
            i += 1
            continue
        if ch.isdigit() or ch in "$~+":
            i += 1
            continue
        if ch == "/" or (ch == "\\" and i + 1 < n):
            d = "/" if ch == "/" else script[i + 1]
            j = delimited(i + 1 if ch == "/" else i + 2, d)
            if j < 0:
                break
            i = j
            while i < n and script[i] in "IM":
                i += 1
            continue
        if ch in "wW":
            f, i = line_rest(i + 1)
            if f:
                files.append(word(f))
            continue
        if ch == "e":
            c, i = line_rest(i + 1)
            if c:
                cmds.append(c)
            continue
        if ch in "sy" and i + 1 < n and script[i + 1] not in "\n\\":
            d = script[i + 1]
            j = delimited(i + 2, d)
            j = delimited(j, d) if j > 0 else -1
            if j < 0:
                break
            i = j
            if ch == "s":
                while i < n and (script[i] in "gpiIeEmM" or script[i].isdigit()):
                    i += 1
                if i < n and script[i] == "w":
                    f, i = line_rest(i + 1)
                    if f:
                        files.append(word(f))
            continue
        if ch in "aicrR:#":
            # text, a file read, a label or a comment: the rest of the line is not a command
            _, i = line_rest(i + 1)
            continue
        if ch in "btTvQqlL":
            # a branch label or a number runs to the next ; or line
            while i < n and script[i] not in ";\n}":
                i += 1
            continue
        i += 1
    return files, cmds


# Write-capable calls in inline code. A protected path named in code with none of these is a read.
PY_WRITE = re.compile(
    r"open\s*\([^)]*,\s*(?:mode\s*=\s*)?(?:['\"][^'\"]*[waxWAX+]|[A-Za-z_])|\bmode\s*=|write_text|write_bytes|"
    r"\.write\s*\(|writelines|\bdump\s*\(|\bshutil\.|\bos\.(?:rename|replace|symlink|link|truncate|open|system|"
    r"popen|exec\w*|spawn\w*|remove|unlink)\b|\.(?:rename|replace|symlink_to|hardlink_to|touch|unlink)\s*\(|"
    r"\bsubprocess\b|\bexec\s*\(|\beval\s*\(|\bfileinput\b|\bcodecs\.open|\bio\.open|__import__|\bimportlib\b|"
    r"\bprint\s*\([^)]*\bfile\s*=")
OTHER_WRITE = re.compile(
    r"writeFile|appendFile|copyFile|createWriteStream|\brename|symlink|\bcp\b|\bmv\b|File\.(?:write|open|rename)|"
    r"FileUtils|IO\.write|open\s*\(\s*\w*\s*,?\s*['\"]?[>+]|\bsystem\s*\(|\bexec|`|\bspawn|child_process|"
    r"\bunlink|writeSync|\bprint\s*\{|\bopen\s*\(|"
    # perl's open with no parentheses (open( is above): a mode >, >>, +< or +> (a lone < reads) after the handle,
    # with , or =>, or a mode held in a variable before a third argument; and sysopen or truncate called
    r"\bopen\s+(?:(?:my|our|local)\s*\(?\s*)?[$*]?\w+\s*\)?\s*(?:,|=>)\s*"
    r"(?:(?:['\"]|q[qw]?\s*[^\w\s])\s*(?:\+?>|\+<)|\$\w+\s*(?:,|=>))|"
    r"\b(?:sysopen|truncate)\s*(?:\(|[$*A-Za-z_])", re.I)
STR_LIT = re.compile(r"'([^'\n]*)'|\"([^\"\n]*)\"")


RUNS_CODE = re.compile(r"\bexec\s*\(|\beval\s*\(|\brunpy\b|\bimportlib\b|__import__|\bcompile\s*\(")


def py_targets(code, argv):
    # (paths the python code writes, shell strings it runs, whether a write target was unresolvable)
    # or None when the code does not parse.
    try:
        tree = ast.parse(code)
    except Exception:
        return None
    argvals = ["-"] + [a.text for a in argv]
    binds, opens = {}, {"open"}

    def val(n, depth=0):
        if depth > 8 or n is None:
            return None
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return n.value
        if isinstance(n, ast.Name):
            return binds.get(n.id)
        if isinstance(n, ast.Subscript):
            base = n.value
            idx = n.slice.value if hasattr(n.slice, "value") and not isinstance(n.slice, ast.Constant) else n.slice
            if isinstance(base, ast.Attribute) and base.attr == "argv" and isinstance(idx, ast.Constant) \
                    and isinstance(idx.value, int) and 0 <= idx.value < len(argvals):
                return argvals[idx.value]
            return None
        if isinstance(n, ast.JoinedStr):
            parts = []
            for v in n.values:
                x = str(v.value) if isinstance(v, ast.Constant) else val(getattr(v, "value", None), depth + 1)
                if x is None:
                    return None
                parts.append(x)
            return "".join(parts)
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Div)):
            a, b = val(n.left, depth + 1), val(n.right, depth + 1)
            if a is None or b is None:
                return None
            return a + b if isinstance(n.op, ast.Add) else os.path.join(a, b)
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            args = [val(a, depth + 1) for a in n.args]
            if name == "join" and args and all(a is not None for a in args) and not (
                    isinstance(f, ast.Attribute) and isinstance(f.value, ast.Constant)):
                return os.path.join(*args)
            if name == "home" and not args:
                return HOME
            if name in ("strip", "lstrip", "rstrip") and isinstance(f, ast.Attribute) and not n.args:
                b = val(f.value, depth + 1)
                return getattr(b, name)() if b is not None else None
            if name == "joinpath" and isinstance(f, ast.Attribute):
                b = val(f.value, depth + 1)
                if b is not None and args and all(a is not None for a in args):
                    return os.path.join(b, *args)
            if name in ("Path", "PurePath", "PosixPath", "expanduser", "abspath", "realpath", "normpath",
                        "str", "fspath", "resolve", "absolute", "expandvars"):
                if not args and isinstance(f, ast.Attribute):
                    return val(f.value, depth + 1)
                if len(args) == 1:
                    return args[0]
                if len(args) > 1 and all(a is not None for a in args):
                    return os.path.join(*args)
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Name) and node.value.id in opens:
                opens.add(node.targets[0].id)
                continue
            v = val(node.value)
            if v is not None:
                binds[node.targets[0].id] = v
    targets, shells, unknown, contents = [], [], False, {}

    def add(n):
        nonlocal unknown
        v = val(n)
        if v is None:
            unknown = True
        else:
            targets.append(v)

    def write_mode(call, pos):
        m = call.args[pos] if len(call.args) > pos else next((k.value for k in call.keywords if k.arg == "mode"), None)
        if m is None:
            return False
        mv = val(m)
        return mv is None or bool(re.search(r"[waxWAX+]", mv))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr in ("write", "write_text") and node.args:
            body = val(node.args[0])
            inner = f.value
            if body is not None and isinstance(inner, ast.Call) and inner.args:
                path = val(inner.args[0])
                if path is not None:
                    contents[path] = body
            elif body is not None and f.attr == "write_text":
                path = val(inner)
                if path is not None:
                    contents[path] = body
        name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
        owner = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else ""
        a = node.args
        if isinstance(f, ast.Name) and name in opens and a:
            if write_mode(node, 1):
                add(a[0])
        elif name == "open" and owner in ("io", "codecs") and a:
            if write_mode(node, 1):
                add(a[0])
        elif name == "open" and owner == "os" and a:
            if len(a) > 1 and re.search(r"O_(WRONLY|RDWR|CREAT|APPEND|TRUNC)", ast.dump(a[1])):
                add(a[0])
        elif name in ("write_text", "write_bytes", "touch", "symlink_to", "hardlink_to") and isinstance(f, ast.Attribute):
            add(f.value)
        elif name == "open" and isinstance(f, ast.Attribute) and owner not in ("os", "io", "codecs"):
            if write_mode(node, 0):
                add(f.value)
        elif name in ("rename", "replace") and isinstance(f, ast.Attribute) and owner != "os" and a:
            if not isinstance(f.value, ast.Constant):
                add(a[0])
                add(f.value)
        elif owner == "shutil" and name in ("copy", "copy2", "copyfile", "copytree", "move", "copyfileobj") and len(a) >= 2:
            if name != "copyfileobj":
                add(a[1])
            if name == "move":
                add(a[0])
        elif owner == "os" and name in ("rename", "replace", "renames", "symlink", "link") and len(a) >= 2:
            add(a[1])
            if name in ("rename", "replace", "renames"):
                add(a[0])
        elif owner == "os" and name in ("truncate",) and a:
            add(a[0])
        elif (owner == "os" and name in ("system", "popen")) or owner == "subprocess" or name in ("check_output", "check_call", "Popen"):
            if a:
                x = a[0]
                if isinstance(x, (ast.List, ast.Tuple)):
                    parts = [val(e) for e in x.elts]
                    if all(p is not None for p in parts):
                        if len(parts) >= 3 and os.path.basename(parts[0]) in SHELLS and parts[1] == "-c":
                            shells.append(parts[2])
                        else:
                            shells.append(" ".join("'" + p.replace("'", "'\\''") + "'" for p in parts))
                    else:
                        unknown = True
                else:
                    v = val(x)
                    if v is None:
                        unknown = True
                    else:
                        shells.append(v)
    return targets, shells, unknown, contents


def judge_code(lang, code, argv, ctx, verb):
    if lang == "python":
        r = py_targets(code, argv)
        if r is not None:
            targets, shells, _unresolved, contents = r    # an unresolvable target fails open, by contract
            for t, body in contents.items():
                for p in resolve(t, ctx):
                    ctx.written[p] = body
            for t in targets:
                w = Word()
                w.text = t
                judge_word(w, ctx, verb)
            for s in shells:
                scan(s, ctx.child(), 1)
            # code that runs other code, handed a control file: judged like an unseen script
            if RUNS_CODE.search(code):
                for a in argv:
                    before = len(FINDINGS)
                    judge_word(a, ctx, verb)
                    if len(FINDINGS) > before and FINDINGS[-1][0] != "CONTROL":
                        FINDINGS.pop()
            return
        strs = {a or b for a, b in STR_LIT.findall(code)}
        writes = PY_WRITE.search(code)
        uses_argv = "argv" in code
    else:
        strs = {a or b for a, b in STR_LIT.findall(code)}
        writes = OTHER_WRITE.search(code)
        uses_argv = bool(re.search(r"argv|ARGV|\$ARGV|process\.argv|@ARGV", code))
        if lang == "node" and re.search(r"\brequire\s*\(|\bimport\b", code):
            # a module this command wrote, loaded by a name it does not spell out in full
            for s in strs:
                if not s or len(s) > 4096 or "\n" in s:
                    continue
                for cand in (s, s + ".js", s + ".mjs", s + ".cjs"):
                    for p in resolve(cand, ctx):
                        if p in ctx.written and p not in RAN:
                            RAN.add(p)
                            judge_code(lang, ctx.written[p], argv, ctx, verb)
    if not writes:
        return
    strs = {re.sub(r"^[+<>|\s]+", "", x) for x in strs}      # perl's two-argument open glues the mode on
    cands = [s for s in strs if "/" in s or s.startswith(".") or s.startswith("~")]
    if uses_argv:
        cands += [a.text for a in argv]
    for s in cands:
        if len(s) > 4096 or "\n" in s:
            continue
        before = len(FINDINGS)
        w = Word()
        w.text = s
        judge_word(w, ctx, verb)
        if len(FINDINGS) > before:
            return
    # a shell command carried inside the code (os.system, subprocess with a string)
    if re.search(r"system|subprocess|popen|exec|spawn|`", code):
        for s in strs:
            if s and re.search(r"\s", s):
                scan(s, ctx.child(), depth=1)


def interp_args(words):
    # For python/node/perl/ruby: (inline code or None, script word or None, argv after it, is -m)
    code, script, argv, k = None, None, [], 0
    while k < len(words):
        t = words[k].text
        if code is None and script is None:
            if t in ("-c", "-e", "-E", "--eval", "-p", "--print") and k + 1 < len(words):
                code = words[k + 1].text
                k += 2
                continue
            if re.match(r"-[A-Za-z]*[ceE]\Z", t) and k + 1 < len(words) and not t.startswith("--"):
                code = words[k + 1].text
                k += 2
                continue
            if t == "-m":
                return None, None, words[k + 1:], True
            if t == "-":
                script = "-"
                k += 1
                continue
            if t.startswith("-"):
                if t in ("-W", "-X", "-r", "--require", "-I") and k + 1 < len(words):
                    k += 1
                k += 1
                continue
            script = words[k]
            k += 1
            continue
        argv.append(words[k])
        k += 1
    return code, script, argv, False


def run_statement(words, redirs, ctx, stdin_body, piped_text, depth):
    # judge one simple command; words is a list of Word, redirs a list of (op, fd, Word)
    for op, fd, tw in redirs:
        if op in (">", ">>", ">|", "<>") or (op == ">&" and fd == "&"):
            if op == ">&" and re.match(r"-?\d*-?\Z", tw.text):
                continue
            judge_word(tw, ctx, "a redirection")
    for w in words:
        for sub in w.subs:
            scan(sub, ctx.child(), depth + 1)
    for op, fd, tw in redirs:
        for sub in tw.subs:
            scan(sub, ctx.child(), depth + 1)
    # strip assignments, wrappers and their options
    k, assigns, env_assigns = 0, [], []
    while k < len(words):
        t = words[k].text
        if re.match(r"[A-Za-z_]\w*\+?=", t) and not words[k].raw.startswith(("'", '"')):
            assigns.append(words[k])
            k += 1
            continue
        perl_run = perl_timeout_skip([w.text for w in words[k:]]) if "perl" in t.lower() else None
        if perl_run is not None:                    # perl -e 'alarm 30; exec @ARGV' CMD ARGS
            if perl_run[1]:                         # one word with a shell character: /bin/sh -c
                scan(" ".join(w.text for w in words[k + perl_run[0]:]), ctx, depth + 1)
                return
            k += perl_run[0]
            continue
        name = os.path.basename(t)
        if name in WRAPPERS:
            k += 1
            while k < len(words) and words[k].text.startswith("-") and len(words[k].text) > 1:
                opt = words[k].text
                k += 1
                if opt == "--":
                    break
                if opt.startswith("--"):
                    if "=" not in opt and any(l.startswith(opt[2:]) for l in WRAPPER_LONG_TAKES.get(name, ())):
                        k += 1
                    continue
                for j, c in enumerate(opt[1:]):
                    if c in WRAPPER_TAKES.get(name, ""):
                        if j == len(opt) - 2:
                            k += 1
                        break
            if name in ("timeout", "gtimeout") and k < len(words):
                k += 1          # the duration
            continue
        if name == "env":
            k += 1
            while k < len(words) and (words[k].text.startswith("-") or re.match(r"[A-Za-z_]\w*=", words[k].text)):
                opt, split = words[k].text, None
                if opt in ("-S", "--split-string") and k + 1 < len(words):
                    split, k = words[k + 1].text, k + 1
                elif opt.startswith("--split-string="):
                    split = opt.split("=", 1)[1]
                elif re.fullmatch(r"-[A-Za-z]*S.*", opt):
                    split = opt[opt.index("S") + 1:]
                    if not split and k + 1 < len(words):
                        split, k = words[k + 1].text, k + 1
                if split is not None:
                    # env splits this string into the command it runs, ahead of any words after it.
                    scan(" ".join([split] + [shlex.quote(w.text) for w in words[k + 1:]]), ctx, depth + 1)
                    return
                if opt in ("-u", "--unset", "-C", "--chdir", "-P") and k + 1 < len(words):
                    k += 1
                elif "=" in opt and not opt.startswith("-"):
                    env_assigns.append(words[k])
                k += 1
            continue
        break
    rest = words[k:]
    if not rest:
        for a in assigns:
            n, v = a.text.split("=", 1)
            if a.subs and re.match(r"\s*(command\s+)?(/usr/bin/)?mktemp\b", a.subs[0]):
                ctx.env[n] = os.path.join(MKTEMP_BASE, n)
                continue
            val = var_value(v, ctx.env) if not a.subs else None
            if val is None:
                ctx.env.pop(n, None)
            else:
                ctx.env[n] = val
        return
    head = rest[0]
    if "$" in head.text and not head.subs:
        # a command word held in a variable this command set: judge the command it names
        hv = var_value(head.text, ctx.env)
        if hv and not re.search(r"\s", hv):
            head = Word()
            head.text = head.raw = hv
            rest = [head] + rest[1:]
    verb = os.path.basename(head.text)
    args = rest[1:]

    if verb in ("export", "declare", "typeset", "local", "readonly"):
        for a in args:
            if "=" in a.text and not a.text.startswith("-"):
                n, v = a.text.split("=", 1)
                val = var_value(v, ctx.env) if not a.subs else None
                if a.subs and re.match(r"\s*(command\s+)?(/usr/bin/)?mktemp\b", a.subs[0]):
                    ctx.env[n] = os.path.join(MKTEMP_BASE, n)
                elif val is None:
                    ctx.env.pop(n, None)
                else:
                    ctx.env[n] = val
        return
    if verb in ("cd", "pushd"):
        ops = [a for a in args if not a.text.startswith("-") or a.text == "-"]
        if not ops:
            ctx.cwds = [HOME] if verb == "cd" else ctx.cwds
            return
        d = ops[0]
        if d.subs and re.match(r"\s*(command\s+)?(/usr/bin/)?mktemp\b", d.subs[0]):
            ctx.cwds = [MKTEMP_BASE]
            return
        v = var_value(d.text, ctx.env)
        if v is None or v == "-":
            ctx.cwds = []       # unknown: relative targets fall back to their visible text
            return
        new = [os.path.normpath(v)] if v.startswith("/") else [os.path.normpath(os.path.join(c, v)) for c in ctx.cwds or [SESSION_CWD]]
        ctx.pending_cd = new
        return
    if verb == "popd":
        ctx.cwds = []
        return

    if verb == "tee":
        for a in args:
            if not a.text.startswith("-"):
                judge_word(a, ctx, "tee")
        if stdin_body is not None:
            for a in args:
                if not a.text.startswith("-"):
                    for p in resolve(a, ctx):
                        ctx.written[p] = stdin_body
        return
    if verb in ("cat",) and stdin_body is not None:
        for op, fd, tw in redirs:
            if op in (">", ">>", ">|"):
                for p in resolve(tw, ctx):
                    ctx.written[p] = stdin_body
        return
    if verb in ("sed", "gsed"):
        # a protected name in the script is prose unless a w/W command or s///w flag writes it,
        # or an e command runs it; with -i the file operands are written too
        for script in sed_scripts(args):
            wfiles, cmds = sed_wfiles(script)
            for f in wfiles:
                judge_word(f, ctx, "sed w")
            for c in cmds:
                scan(c, ctx.child(), depth + 1)
        if any(re.match(r"-[A-Za-z]*i|--in-place", a.text) for a in args):
            for f in sed_files(args):
                judge_word(f, ctx, "sed -i")
        return
    if verb in ("perl", "ruby") and any(re.match(r"-[a-zA-Z0-9]*i", a.text) and not a.text.startswith("--") for a in args):
        files, code_seen, skip = [], False, False
        for a in args:
            if skip:
                skip = False
            elif a.text.startswith("-"):
                if re.match(r"-[a-zA-Z0-9]*[eE]\Z", a.text):
                    skip = code_seen = True
            elif not code_seen:
                code_seen = True
            else:
                files.append(a)
        for f in files:
            judge_word(f, ctx, verb + " -i")
        return
    if verb in COPIERS:
        judge_copy(verb, args, ctx)
        return
    if verb == "dd":
        for a in args:
            if a.text.startswith("of="):
                w = Word()
                w.text = a.text[3:]
                judge_word(w, ctx, "dd of=")
        return
    if verb == "truncate":
        for a in operands(args, {"-s", "--size", "-r", "--reference"}):
            judge_word(a, ctx, "truncate")
        return
    if verb in ("curl", "wget"):
        flags = ("-o", "--output") if verb == "curl" else ("-O", "--output-document")
        for k2, a in enumerate(args):
            if a.text in flags and k2 + 1 < len(args):
                judge_word(args[k2 + 1], ctx, verb)
            elif a.text.startswith(flags[1] + "="):
                w = Word()
                w.text = a.text.split("=", 1)[1]
                judge_word(w, ctx, verb)
        return
    if verb in ("tar", "gtar", "bsdtar", "unzip", "ditto"):
        dest = None
        for k2, a in enumerate(args):
            if a.text in ("-C", "--directory", "-d") and k2 + 1 < len(args):
                dest = args[k2 + 1]
            elif a.text.startswith("--directory="):
                dest = Word()
                dest.text = a.text.split("=", 1)[1]
        extracting = verb == "unzip" or any(re.match(r"-?[A-Za-z]*x", a.text) or a.text == "--extract" for a in args[:2])
        if dest is not None and extracting:
            for p in resolve(dest, ctx):
                r = judge_abs(p)
                if r and r[0][0] == "CONTROL":
                    note(r, verb + " (extracting into it)")
        return
    if verb == "xargs":
        k2 = 0
        while k2 < len(args) and args[k2].text.startswith("-"):
            if args[k2].text in ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a") and k2 + 1 < len(args):
                k2 += 1
            k2 += 1
        run_statement(args[k2:], [], ctx, None, None, depth + 1)
        return
    if verb == "find":
        k2 = 0
        while k2 < len(args):
            if args[k2].text in ("-exec", "-execdir", "-ok", "-okdir"):
                j = k2 + 1
                while j < len(args) and args[j].text not in (";", "+"):
                    j += 1
                run_statement(args[k2 + 1:j], [], ctx, None, None, depth + 1)
                k2 = j
            k2 += 1
        return
    if verb == "git":
        # git -c, --config-env, GIT_CONFIG_* and GIT_EDITOR-style variables name a program for this git
        # command to run: judge what that program does. git config, which stores one for every later
        # git command in a control file (.git/config, ~/.gitconfig), is a write to that file.
        env = dict(ctx.env)
        for a in assigns + env_assigns:
            n, v = a.text.split("=", 1)
            env[n.rstrip("+")] = v
        progs = [(env[n], n) for n in GIT_PROGRAM_ENV if env.get(n)]
        for n in sorted(env):
            m = re.match(r"GIT_CONFIG_KEY_(\d+)\Z", n)
            if m:
                progs.append((env.get("GIT_CONFIG_VALUE_" + m.group(1), ""), env[n]))
        dirs, gitdir, k2 = [], env.get("GIT_DIR"), 0
        while k2 < len(args):
            t = args[k2].text
            if t in ("-c", "--config-env") and k2 + 1 < len(args):
                key, _, val = args[k2 + 1].text.partition("=")
                progs.append((val if t == "-c" else env.get(val, ""), key))
                k2 += 2
                continue
            if t.startswith("--config-env="):
                key, _, val = t.split("=", 1)[1].partition("=")
                progs.append((env.get(val, ""), key))
            elif t in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") and k2 + 1 < len(args):
                if t == "-C":
                    dirs.append(args[k2 + 1].text)
                elif t == "--git-dir":
                    gitdir = args[k2 + 1].text
                k2 += 2
                continue
            elif t.startswith("--git-dir="):
                gitdir = t.split("=", 1)[1]
            elif not t.startswith("-"):
                break
            k2 += 1
        for val, key in progs:
            if key in GIT_PROGRAM_ENV:
                scan(val, ctx.child(), depth + 1)
            elif val and git_program_key(key, val):
                scan(val.strip().lstrip("!"), ctx.child(), depth + 1)
        if k2 < len(args) and args[k2].text in ("clone", "init"):
            # clone -c stores its settings in the new repo's .git/config; --template copies in its hooks
            takes = {"-o", "--origin", "-b", "--branch", "-u", "--upload-pack", "--reference", "--reference-if-able",
                     "--separate-git-dir", "--depth", "--shallow-since", "--shallow-exclude", "-j", "--jobs",
                     "--filter", "--server-option", "--bundle-uri", "--ref-format", "--object-format",
                     "-c", "--config", "--template", "--revision"}
            pos, bad, j = [], [], k2 + 1
            while j < len(args):
                t = args[j].text
                val = None
                if t in takes and j + 1 < len(args):
                    val, j = args[j + 1].text, j + 1
                elif t.startswith("--") and "=" in t:
                    t, val = t.split("=", 1)
                elif t.startswith("-c") and len(t) > 2:
                    t, val = "-c", t[2:]
                elif not t.startswith("-"):
                    pos.append(t)
                if val is not None:
                    if t in ("-c", "--config"):
                        key, _, v = val.partition("=")
                        if git_program_key(key, v) and not git_plain_program(key, v):
                            bad.append("git %s -c (stores %s in the new repo)" % (args[k2].text, key))
                    elif t == "--template":
                        bad.append("git %s --template (copies its hooks into .git/hooks)" % args[k2].text)
                    elif t in ("-u", "--upload-pack"):
                        scan(val, ctx.child(), depth + 1)
                j += 1
            if bad:
                if args[k2].text == "clone":
                    dest = pos[1] if len(pos) > 1 else (re.sub(r"\.git\Z", "", pos[0].rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]) if pos else "")
                else:
                    dest = pos[0] if pos else ""
                for d in dirs[::-1]:
                    if dest.startswith(("/", "~", "$")):
                        break
                    dest = d.rstrip("/") + "/" + dest if dest else d
                for what in bad:
                    judge_word((dest.rstrip("/") + "/" if dest else "") + (".git/hooks" if "--template" in what else ".git/config"), ctx, what)
        if k2 < len(args) and args[k2].text == "config":
            setting = git_config_write(args[k2 + 1:])
            if setting and git_program_key(setting[0], setting[1]) and not git_plain_program(setting[0], setting[1]):
                key, _, scope, fil = setting
                what = "git config (sets %s, which names a program or hooks folder git runs)" % key
                before = len(FINDINGS)
                if fil is not None:
                    judge_word(fil, ctx, what)
                    for p in resolve(fil, ctx):
                        if len(FINDINGS) == before and "/.git/" in p and os.path.basename(p).startswith("config"):
                            judge_word(p[:p.rindex("/.git/")] + "/.git/config", ctx, what)
                elif scope == "system":
                    FINDINGS.append(("CONTROL", "the system-wide git config", "/etc/gitconfig", what))
                elif scope == "global":
                    judge_word(env.get("GIT_CONFIG_GLOBAL") or "~/.gitconfig", ctx, what)
                    if len(FINDINGS) == before and not env.get("GIT_CONFIG_GLOBAL"):
                        judge_word("~/.config/git/config", ctx, what)
                elif gitdir:
                    judge_word(gitdir.rstrip("/") + "/config", ctx, what)
                else:
                    path = ""
                    for d in dirs:
                        path = d if d.startswith(("/", "~", "$")) or not path else path.rstrip("/") + "/" + d
                    judge_word((path.rstrip("/") + "/" if path else "") + ".git/config", ctx, what)
        return
    if verb in SHELLS or verb in ("eval", "source", "."):
        if verb == "eval":
            scan(" ".join(a.text for a in args), ctx, depth + 1)
            return
        c = None
        for k2, a in enumerate(args):
            if re.match(r"-[A-Za-z]*c[A-Za-z]*\Z", a.text) and k2 + 1 < len(args):
                c = args[k2 + 1].text
                break
        if c is not None:
            scan(c, ctx.child(), depth + 1)
            return
        ops = [a for a in args if not a.text.startswith("-")]
        if ops and verb not in ("fish",):
            for p in resolve(ops[0], ctx):
                if p in ctx.written:
                    scan(ctx.written[p], ctx.child(), depth + 1)
            return
        if stdin_body is not None:
            scan(stdin_body, ctx.child(), depth + 1)
        if piped_text:
            for t in piped_text:
                scan(t, ctx.child(), depth + 1)
        return
    if verb.startswith("./") or head.text.startswith(("./", "/")) and not os.path.basename(head.text) in COPIERS:
        for p in resolve(head, ctx):
            if p in ctx.written:
                scan(ctx.written[p], ctx.child(), depth + 1)
    lang = ("python" if PYTHONS.match(verb) else "node" if verb in ("node", "nodejs", "deno", "bun")
            else "perl" if verb == "perl" else "ruby" if verb == "ruby" else None)
    if lang:
        code, script, argv, is_mod = interp_args(args)
        if is_mod:
            # python -m <module>: a module this command wrote is run by name
            if argv and lang == "python":
                for p in resolve(argv[0].text.replace(".", "/") + ".py", ctx):
                    if p in ctx.written and p not in RAN:
                        RAN.add(p)
                        judge_code(lang, ctx.written[p], argv[1:], ctx, verb + " -m " + argv[0].text)
            return
        if code is not None:
            judge_code(lang, code, argv, ctx, verb + " inline code")
            return
        if script == "-" or (script is None and stdin_body is not None):
            if stdin_body is not None:
                judge_code(lang, stdin_body, argv, ctx, verb + " code on stdin")
            return
        if script is not None:
            body = None
            for p in resolve(script, ctx):
                body = ctx.written.get(p, body)
            if body is not None:
                judge_code(lang, body, argv, ctx, verb + " " + script.text)
                return
            # a script we cannot see, handed a control file as an argument
            for a in argv:
                if a.text.startswith("-") and "=" not in a.text:
                    continue
                w = a
                if "=" in a.text and a.text.startswith("-"):
                    w = Word()
                    w.text = a.text.split("=", 1)[1]
                if plain_script_word(w.text, ctx):
                    continue
                before = len(FINDINGS)
                judge_word(w, ctx, verb + " " + os.path.basename(script.text))
                if len(FINDINGS) > before and FINDINGS[-1][0] != "CONTROL":
                    FINDINGS.pop()
        return


def scan(text, ctx, depth=0):
    if depth > 8 or not text:
        return
    text = here_uncommented(text)
    docs, _, doubt = here_documents(text)
    lists, programs = here_more(text, docs, doubt)
    for rows in lists + ([programs] if programs else []):
        alone = ctx.child()
        for row in rows:
            scan(row, alone, depth + 1)
    shell, bodies = split_heredocs(text)
    try:
        toks = tokenize(shell)
    except ValueError:
        # The shell runs the complete lines before it reaches a broken one, so judge line by line.
        for row in shell.split("\n") if "\n" in shell else ():
            scan(row, ctx, depth + 1)
        return
    body_iter = iter(bodies)
    stmt_words, redirs, stdin_body = [], [], None
    pipe_text, last_op = None, None
    prev_printed = []

    def flush(op):
        nonlocal stmt_words, redirs, stdin_body, pipe_text, prev_printed
        feed = pipe_text
        if stmt_words or redirs:
            run_statement(stmt_words, redirs, ctx, stdin_body, feed, depth)
        if getattr(ctx, "pending_cd", None) is not None:
            new = ctx.pending_cd
            ctx.pending_cd = None
            # after && the cd is certain; after ; or a newline it is certain only when the folder
            # exists and can be entered, since otherwise a failed cd leaves the old folder in place
            if op == "&&" or all(x.startswith(MKTEMP_BASE) or (os.path.isdir(x) and os.access(x, os.X_OK)) for x in new):
                ctx.cwds = new
            else:
                ctx.cwds = list(dict.fromkeys((ctx.cwds or [SESSION_CWD]) + new))
        if op in ("|", "|&"):
            printed = [w.text for w in stmt_words[1:]] if stmt_words else []
            if stdin_body is not None:
                printed.append(stdin_body)
            if stmt_words and INTERPRETER.match(os.path.basename(stmt_words[0].text)):
                # code piped into a shell: what it prints is in its string literals
                for src in list(printed):
                    printed += [a or b for a, b in STR_LIT.findall(src) if re.search(r"\s", a or b)]
            pipe_text = printed
        else:
            pipe_text = None
        stmt_words, redirs, stdin_body = [], [], None

    k, saved = 0, []
    while k < len(toks):
        t = toks[k]
        if t[0] == "OP":
            flush(t[1])
            if t[1] == "(":
                saved.append(list(ctx.cwds))     # a subshell's cd does not outlive it
            elif t[1] == ")" and saved:
                ctx.cwds = saved.pop()
            k += 1
            continue
        if t[0] == "R":
            op, fd = t[1], t[2]
            if op in ("<<", "<<-"):
                k += 2   # the delimiter word
                try:
                    body, quoted = next(body_iter)
                except StopIteration:
                    body = None
                stdin_body = body
                continue
            if op == "<<<":
                if k + 1 < len(toks) and toks[k + 1][0] == "W":
                    stdin_body = toks[k + 1][1].text
                    for sub in toks[k + 1][1].subs:
                        scan(sub, ctx.child(), depth + 1)
                k += 2
                continue
            if k + 1 < len(toks) and toks[k + 1][0] == "W":
                redirs.append((op, fd, toks[k + 1][1]))
                k += 2
                continue
            k += 1
            continue
        w = t[1]
        if w.text == "\0procsub":
            for sub in w.subs:
                scan(sub, ctx.child(), depth + 1)
        else:
            stmt_words.append(w)
        k += 1
    flush(None)


# ---------------------------------------------------------------- dispatch
override = None
m = re.match(r"^\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|\"([^\"]*)\"|(\S+))\s+", cmd)
if m:
    override = next((g for g in m.groups() if g is not None), "").strip()
    cmd = cmd[m.end():]
try:
    ctx = Ctx([SESSION_CWD], {})
    ctx.pending_cd = None
    scan(cmd, ctx)
except RecursionError:
    allow()
except Exception:           # a defect in the reader must never break ordinary work, or undo what it found
    pass

if not FINDINGS:
    allow()

seen, uniq = set(), []
for cls, why, p, verb in FINDINGS:
    if (cls, p) not in seen:
        seen.add((cls, p))
        uniq.append((cls, why, p, verb))

has_control = any(c == "CONTROL" for c, _, _, _ in uniq)
if override and not UNATTENDED and not has_control:
    try:
        logdir = (os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
                  or os.path.expanduser("~/.local/state/claude-safety"))
        os.makedirs(logdir, exist_ok=True)
        subj = re.sub(r"(?i)((?:token|key|secret|pass(?:word)?|auth[a-z]*)[=: ]+)\S+", r"\1<redacted>", cmd)[:200]
        with open(os.path.join(logdir, "ledger.jsonl"), "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "guard": "config-guard",
                                "action": "override", "class": "/".join(sorted({c for c, _, _, _ in uniq})),
                                "reason": override[:300], "subject": subj}) + "\n")
    except Exception:
        pass
    allow()

verbs = sorted({v for _, _, _, v in uniq})
block([(c, w, p) for c, w, p, _ in uniq], "this command (" + ", ".join(verbs[:3]) + ")",
      override_refused=bool(override and UNATTENDED), override_control=bool(override and has_control))
PY
