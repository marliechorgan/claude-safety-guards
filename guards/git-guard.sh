#!/bin/bash
# git-guard.sh: PreToolUse(Bash) guard against git commands that destroy work.
#
# Uncommitted changes, untracked files and stashes exist nowhere else, and a force push can
# erase commits other people pushed. An agent "cleaning up" a repository reaches for exactly
# these commands, and each one is a single line that cannot be undone.
#
# Blocks:
#   reset-hard           git reset --hard (and its abbreviations such as --har)
#   clean-force          git clean with -f in any spelling (-fd, -xdf, --force), or with
#                        clean.requireForce turned off; a dry run (-n) is allowed
#   discard-worktree     git checkout . / checkout -- . / checkout -f, git restore . on the
#                        working tree, git switch --discard-changes or -f, git checkout-index
#                        -a -f, git read-tree --reset -u; and the same reached file by file or
#                        through a patch (see "Every changed file" below)
#   stash-drop           git stash drop, git stash clear
#   force-push           git push --force, -f, a +refspec or --mirror
#                        (--force-with-lease is allowed)
#   force-push-lease     git push --force-with-lease, only when the safety config sets
#                        allow_force_with_lease to false
#   branch-force-delete  git branch -D, or --delete with --force
#   branch-reset         git checkout -B, git switch -C / --force-create, git branch -f
#                        onto a branch that exists (or that the guard cannot show is new): the
#                        branch's own commits are cut loose
#   ref-delete           git update-ref -d
#   history-rewrite      git filter-branch, git filter-repo
# It sees through git -C <dir>, -c key=val (including aliases defined with -c or
# GIT_CONFIG_* variables), env prefixes, sudo/env/xargs wrappers (-I{}, -I %, -i, --replace,
# -J %), chains, pipes, subshells, sh -c and eval, and dequotes words the way the shell does, so
# git "re"set --hard is still reset --hard. A command handed to a shell on stdin is judged too:
# echo/printf/cat <<< text piped into sh or bash, and bash <<< 'text'. So is the string literal
# inside a one-liner that runs a shell command (python -c, perl -e, ruby -e, node -e, php -r). Everything else is allowed: status, diff,
# commit, pull, fetch, a plain push, checkout of a branch, restore --staged.
#
# Contract (CONTRACT.md): exit 0 allows, exit 2 blocks with a message on stderr. A command
# it cannot parse is allowed. CLAUDE_GUARD_OVERRIDE='reason' lets one command through when
# a person is present; it is refused when CLAUDE_SAFETY_UNATTENDED=1.
HOOK_INPUT="$(cat)"
SAFETY_CFG_LIB="$(cd "$(dirname "$0")/../lib" 2>/dev/null && pwd)/safety-config.py"
export SAFETY_CFG_LIB
# The payload goes on fd 3 so a large command never hits the argument-size limit.
python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import functools, os, re, shlex, sys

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
        "BLOCKED by git-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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
    "xargs": {"-I", "-J", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-R", "-S", "--max-args", "--max-procs",
              "--delimiter", "--arg-file", "--max-lines", "--max-chars", "--process-slot-var"},
    "npx": {"-p", "--package"},
    "bunx": set(), "pnpx": set(),
}
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


# ---- Every changed file ----
# Discarding edits to files that are named is allowed (docs/limits.md). A list git itself makes of
# everything uncommitted names nobody's choice, so it counts as the whole tree, like `.`; and the
# whole uncommitted diff, reversed and applied, is that same discard. Three stand-in words carry
# those through pipes, $( ), <( ), loops and xargs. A list or diff limited to a path, a commit or a
# kind of change, or passed through a filter such as grep or head, gets no stand-in: it is narrower
# than everything, and allowed.
CHANGED = "$__changed"                           # the names of all the changed files
PATCH, UNPATCH = "$__patch", "$__unpatch"        # the whole uncommitted diff; the same made with -R


def git_sub(words):
    """(subcommand, its arguments) of a git command, else ("", [])."""
    i = 1
    if not words or not is_git(words[0]):
        return "", []
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in GIT_OPTS_WITH_ARG else 1
    return (words[i].lower(), words[i + 1:]) if i < len(words) else ("", [])


def git_output(words):
    """The stand-in for what a git command prints, or None when it is not everything uncommitted."""
    sub, args = git_sub(words)
    before, after = split_dashdash(args)
    opts = [a for a in before if a.startswith("-")]
    # a bare number is the 2 of 2>/dev/null, which the shell takes as part of the redirection
    named = [a for a in before if not a.startswith("-") and a not in ("HEAD", "@") and not a.isdigit()]
    kinds = [a.partition("=")[2] for a in opts if a.startswith("--diff-filter=")]
    if not all(is_whole(a, "") for a in named) or after and not any(is_whole(a, "") for a in after) or \
            any(a.startswith(("-S", "-G", "--output")) for a in opts) or \
            any(re.search("[A-Z]", k) and "M" not in k for k in kinds):
        return None
    if sub == "rev-parse":                       # the top folder is the whole tree, as . is
        return CHANGED if "--show-toplevel" in opts else None
    if sub == "ls-tree":                         # every tracked file
        return CHANGED if "--name-only" in opts and any(a == "-r" or short_has(a, "r") for a in opts) else None
    if sub in ("diff", "diff-files", "diff-index"):
        if "--name-only" in opts or "--name-status" in opts or "--numstat" in opts:
            return CHANGED
        if "--cached" in opts or "--staged" in opts:
            return None                          # the working tree still holds what is staged
        return UNPATCH if "-R" in opts else PATCH
    if sub == "ls-files":
        other = any(a in ("--deleted", "--others", "--unmerged", "--killed", "--ignored") or
                    any(short_has(a, c) for c in "douki") for a in opts)
        return CHANGED if not other or any(a == "--modified" or short_has(a, "m") for a in opts) else None
    return CHANGED if sub == "status" else None


def keeps_every_name(name, args):
    """True for a pipe stage that reorders or trims a list of names and drops none of them."""
    if name == "sed":
        return len(args) == 1 and args[0].startswith("s")
    if name in ("awk", "gawk"):
        return len(args) == 1 and re.fullmatch(r"\s*\{\s*print\b[^{}]*\}\s*", args[0]) is not None
    return name in ("sort", "uniq", "tr", "cut", "tac", "paste")


NESTED = [0]


def stand_in(text):
    """The stand-in for what the command inside $( ) or <( ) prints, or None. An error here, or
    nesting more than 8 deep, means None: it must not stop the rest of the command being judged."""
    if "git" not in text.lower() or NESTED[0] >= 8:
        return None
    NESTED[0] += 1
    try:
        chain, parts = [], segments(text)
        for k, (seg, sep, here, _to) in enumerate(parts):
            chain = (chain if sep in ("|", "|&") else []) + [(unwrap(seg)[1], here)]
            if k + 1 == len(parts) or parts[k + 1][1] not in ("|", "|&"):
                for t in produced_by(chain):
                    if t in (CHANGED, PATCH, UNPATCH):
                        return t
    except Exception:
        pass
    finally:
        NESTED[0] -= 1
    return None


def undoes_everything(words, texts):
    """True for git apply or patch given the whole uncommitted diff so as to undo it."""
    sub, args = git_sub(words)
    if sub != "apply":
        if os.path.basename(words[0]) not in ("patch", "gpatch"):
            return False
        args = words[1:]
        if any(a.startswith("-d") or a.startswith("--di") for a in args):
            return False                         # patch -d DIR: another folder
    if any(a.startswith(("--check", "--stat", "--numstat", "--summary", "--cached", "--dry-run", "--include",
                         "--exclude", "--directory", "--output")) for a in args):
        return False                             # writes nothing here, or only part of it
    back = any(long_is(a, "--reverse", "--rev") or short_has(a, "R") for a in args)
    return (PATCH if back else UNPATCH) in texts + args


def restored_over_itself(words, to):
    """X when the command is git show REV:X > X, which is git checkout REV -- X."""
    sub, args = git_sub(words)

    def plain(x):
        x = re.sub(r"\$\{(\w+)\}", r"$\1", x)
        return x[2:] if x.startswith("./") else x
    if sub in ("show", "cat-file") and to:
        return next((to[-1] for a in args if ":" in a and plain(a.partition(":")[2]) == plain(to[-1])), None)
    return None


@functools.lru_cache(maxsize=None)               # stand_in lifts an inner command that is lifted again later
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
        elif text.startswith("$(", i) or (not dq and text.startswith("<(", i)):
            depth, j = 1, i + 2
            end = here_close(text, i + 2)
            if end:                 # a quoted ) does not close it
                depth, j = 0, end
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
            inner = text[i + 2:j - 1]
            what = stand_in(inner)
            if c == "<" and not what:    # sh <(cmd) is read by commands()
                out.append(c)
                i += 1
                continue
            extra.append(inner)
            out.append(what or "$__sub")
            i = j
        elif c == "`" and text.find("`", i + 1) > 0:
            run, i = here_tick(text, i + 1)
            extra.append(run)
            out.append(stand_in(run) or "$__sub")
        else:
            out.append(c)
            i += 1
    return "".join(out) + "".join(" ; " + lift(e) for e in extra)


def unheredoc(cmd):
    """Drop heredoc bodies (text, not commands) unless the line feeds them to a shell."""
    out, pos = [], 0
    for at, stop, _, start, end, after, nested in here_documents(cmd)[0]:
        line_at, line_end = cmd.rfind("\n", 0, at) + 1, cmd.find("\n", at)
        names = [os.path.basename(w) for w in re.split(r"[\s|;&()]+", cmd[line_at:line_end])]
        body = cmd[start:end].rstrip("\n")
        if any(n in SHELLS for n in names):
            out.append(cmd[pos:start])
            pos = after
            out.append("" if nested else body + "\n")       # here_more() gives a nested one
            continue
        interp = next((n for n in names if n.startswith(INTERPRETERS)), None)
        if interp and body and line_at >= pos:
            # python3 <<'EOF' ... EOF reads like python3 -c '...'
            flag = "-r" if interp.startswith("php") else "-c" if interp.startswith("python") else "-e"
            head = cmd[line_at:at] + cmd[stop:line_end]
            out.append(cmd[pos:line_at])
            out.append(re.sub(r"\s-(\s|$)", " ", head).rstrip() + " " + flag + " " + shlex.quote(body) + "\n")
            pos = after
            continue
        out.append(cmd[pos:start])
        pos = after
    return "".join(out) + cmd[pos:]


def segments(cmd):
    cmd = here_uncommented(cmd)
    docs, _, doubt = here_documents(cmd)
    out = text_segments(cmd)
    lists, programs = here_more(cmd, docs, doubt)
    for extra in [row for x in lists for row in x] + programs:
        out += text_segments(extra)
    return out


def text_segments(cmd):
    """Split a command line into simple commands, dequoted like the shell would. Yields
    (words, separator before it, here-string words given to it, files its output replaces)."""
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
    seg, skip, sep, here, to, op = [], False, "", [], [], ""
    for tok in lex:
        if skip:
            skip = False
            if tok != "<(":                     # sh < <(cmd): the substitution, not a file
                if op in (">", ">|"):
                    to.append(tok)
                elif op == "<<<" or tok in (CHANGED, PATCH, UNPATCH):
                    here.append(tok)
                continue
        if tok and all(c in "();<>|&" for c in tok):
            if any(c in "();|" for c in tok) or tok in ("&", "&&"):
                if seg:
                    yield seg, sep, here, to
                seg, here, to = [], [], []
                sep = tok
            else:
                skip, op = True, tok  # a redirection and its target
            continue
        seg.append(tok)
    if seg:
        yield seg, sep, here, to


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


def c_unescape(text):
    """The backslash escapes that printf and echo -e decode; an unknown one stays as written."""
    simple = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
              "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}

    def one(m):
        e = m.group(1)
        if e[0] in "xu":
            ch = chr(int(e[1:], 16))
        elif e[0] in "01234567":
            ch = chr(int(e, 8) & 0xFF)
        elif e in simple:
            ch = simple[e]
        else:
            return m.group(0)
        return "\n" if ch == "\x00" else ch
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", one, text, flags=re.S)


def echo_output(name, args):
    """The text `echo ARGS` or `printf ARGS` writes, or None when it cannot be known (an
    unsupported printf conversion)."""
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


def stage_text(words, here):
    """The text a pipeline stage writes, when its own words say what it is: echo, printf, and
    cat <<< 'text'; or a stand-in for git's output. None otherwise."""
    if not words:
        return None
    name = os.path.basename(words[0])
    if name in ("echo", "printf"):
        return echo_output(name, words[1:])
    if name == "cat" and here:
        return " ".join(here) + "\n"
    return git_output(words)


def reads_program_from_stdin(words):
    """A shell with no -c script and no script file reads its program from stdin (sh, bash -s,
    bash -, bash /dev/stdin). sh -n only checks the syntax. A bare number is the 2 of 2>&1."""
    args = [a for a in words[1:] if not a.isdigit()]
    if any(a == "-c" or re.fullmatch(r"-[a-z]*c[a-z]*", a) for a in args):
        return False
    if any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in args):
        return False
    if "-s" in args:
        return True
    skip, positional = False, []
    for a in args:
        if skip:
            skip = False
        elif re.fullmatch(r"[-+][A-Za-z]*[oO]", a) or a in ("--rcfile", "--init-file"):
            skip = True
        elif a == "-" or not a.startswith(("-", "+")):
            positional.append(a)
    return all(x in ("-", "/dev/stdin", "/dev/fd/0") for x in positional)


def produced_by(chain):
    """The text the nearest stage before this one writes, looking through tee and a bare cat, and for
    a list of changed files through a stage that drops none of them."""
    saved = trimmed = False
    for words, here in reversed(chain):
        text = stage_text(words, here)
        if text is not None:
            # git diff | tee FILE | git apply -R: the work is kept in FILE
            lost = saved and text in (PATCH, UNPATCH) or trimmed and text != CHANGED
            return [] if lost else [text]
        name = os.path.basename(words[0]) if words else ""
        if keeps_every_name(name, words[1:]):
            trimmed = True
            continue
        saved = saved or name == "tee" and any(not a.startswith(("-", "/dev/")) for a in words[1:])
        if name == "tee" or (name == "cat" and all(a.startswith("-") or a == "-" for a in words[1:])):
            continue
        break
    return []


# Calls that run a shell command from inside another language. The command is the string
# literal(s) in the call.
EXEC_CALLS = ("os.system(", "os.popen(", "subprocess.call(", "subprocess.run(", "subprocess.popen(",
              "subprocess.check_call(", "subprocess.check_output(", "commands.getoutput(",
              "commands.getstatusoutput(", ".exec(", ".execsync(", ".spawn(", ".spawnsync(",
              ".execfile(", ".execfilesync(", "system(", "shell_exec(", "passthru(", "proc_open(",
              "popen(", "exec(", "execsync(", "execfile(", "execfilesync(", "spawn(", "spawnsync(",
              "capture2(", "capture2e(", "capture3(", "popen2(", "popen2e(", "popen3(",
              "os.execv(", "os.execvp(", "os.execl(", "os.execlp(")
INTERPRETERS = ("python", "perl", "ruby", "node", "php")
LITERAL = r"""(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""


def string_literals(text):
    # The value each literal holds: \\ is one backslash and \' or \" its quote, in every
    # language read here, so os.system('\\git stash clear') runs `\git`, which the shell reads as git.
    return [re.sub(r"\\([\\'\"])", r"\1", m[1:-1]) for m in re.findall(LITERAL, text)]


def paren_arg(text, open_at):
    """The text between the parenthesis at open_at and its partner, quotes respected."""
    depth, quote, i = 0, None, open_at
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1:i]
        i += 1
    return None


def interpreter_scripts(name, args):
    """The program text of python -c, perl -e/-E, ruby -e, node -e/-p/--eval, php -r."""
    flags = "c" if name.startswith("python") else "eE" if name.startswith("perl") else \
        "e" if name.startswith("ruby") else "ep" if name.startswith("node") else "r"
    glued = "MmIiFxdD" if name.startswith("perl") else "rIC" if name.startswith("ruby") else \
        "mWX" if name.startswith("python") else "r" if name.startswith("node") else ""
    scripts, i = [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("--"):
            key, eq, val = a[2:].partition("=")
            if key in ("eval", "print") and name.startswith("node") or key == "eval" and name.startswith("ruby"):
                scripts.append(val if eq else (args[i] if i < len(args) else ""))
                i += 0 if eq else 1
            continue
        if not (a.startswith("-") and len(a) > 1):
            break  # the program is a file; a later -c or -e belongs to it
        for k, ch in enumerate(a[1:]):
            rest = a[k + 2:]
            if ch in flags:
                scripts.append(rest or (args[i] if i < len(args) else ""))
                i += 0 if rest else 1
                break
            if ch in glued:
                if not rest and ch in "WXrIC" and i < len(args):
                    i += 1
                break
            if not ch.isalpha():
                break
    return scripts


# What a script imports under another name: from os import system as s; import subprocess as sp;
# const {execSync: run} = require('child_process'); import {exec} from 'child_process'.
ALIAS_EXEC = {"os": ("system", "popen"),
              "subprocess": ("run", "call", "popen", "check_call", "check_output", "getoutput", "getstatusoutput"),
              "commands": ("getoutput", "getstatusoutput"),
              "child_process": ("exec", "execsync", "execfile", "execfilesync", "spawn", "spawnsync")}


def alias_markers(text):
    """Call markers for the exec functions the script imported (lowercase, as script_commands matches them)."""
    out = []

    def one(mod, name, alias):
        if name.lower() in ALIAS_EXEC.get(mod.lower().replace("node:", ""), ()):
            out.append(alias.lower() + "(")

    def whole(mod, alias):
        out.extend(alias.lower() + "." + n + "(" for n in ALIAS_EXEC.get(mod.lower().replace("node:", ""), ()))
    for m in re.finditer(r"\bfrom\s+([\w.]+)\s+import\s+\(?([^\n);]*)", text):
        for part in m.group(2).split(","):
            w = part.split()
            if w == ["*"]:                      # from subprocess import *
                out.extend(n + "(" for n in ALIAS_EXEC.get(m.group(1).lower(), ()))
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
    return out


def first_argument(arg):
    """A call's arguments up to the first comma outside quotes and brackets."""
    depth, quote, i = 0, None, 0
    while i < len(arg):
        c = arg[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            return arg[:i]
        i += 1
    return arg


def script_commands(name, script):
    """The shell commands a one-liner would run, read from the string literals in each call
    that runs one. Three readings of the literals: space-separated, joined, and as an argument
    list. Not followed: a command built at run time from non-literal pieces."""
    script = re.sub(r"__import__\(\s*(['\"])([\w.]+)\1\s*\)", r"\2", script)
    out = []

    def add(lits):
        if lits:
            out.append(" ".join(lits))
            out.append("".join(lits))
            if len(lits) > 1:
                out.append(" ".join(shlex.quote(x) for x in lits))

    def held(arg):  # os.system(c), run(args, shell=True): c stands for the value the script gave it
        var = first_argument(arg).strip()
        if re.fullmatch(r"[$@]?\w+", var):
            vals = re.findall(r"(?<![\w$@])%s\s*=\s*(%s(?:\s*[+.]\s*%s)*|\[[^\]]*\]|\([^)]*\))"
                              % (re.escape(var), LITERAL, LITERAL), script)
            if vals:
                return " ".join(vals)
        return arg
    squeezed = re.sub(r"\s+", "", script).lower()
    # find each call with the whitespace inside its name ignored
    index = [i for i, c in enumerate(script) if not c.isspace()]
    for marker in EXEC_CALLS + tuple(alias_markers(script)):
        at = squeezed.find(marker)
        while at >= 0:
            before = script[index[at] - 1] if index[at] else " "
            arg = None if marker[0].isalnum() and (before.isalnum() or before == "_") \
                else paren_arg(script, index[at + len(marker) - 1])
            if arg is not None:
                add(string_literals(held(arg)) + quote_likes(held(arg)))
            at = squeezed.find(marker, at + 1)
    # system "cmd", exec $cmd, spawn q(cmd): perl and ruby call without parentheses
    for m in re.finditer(r"\b(?:system|exec|spawn|shell_exec|passthru|popen)[ \t]+(?=\S)", script):
        end = m.end()
        while end < len(script) and script[end] not in ";\n":
            end += 1
        rest = script[m.end():end]
        held_rest = held(rest) if re.fullmatch(r"[$@]?\w+\s*", rest) else rest
        add(string_literals(held_rest) + quote_likes(held_rest))
    for m in re.finditer(r"(?:\bqx|%x)\s*([({\[<|!/])", script):
        close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(m.group(1), m.group(1))
        end = script.find(close, m.end())
        if end > 0:
            out.append(script[m.end():end])
    if name.startswith(("perl", "ruby", "php")):
        out += re.findall(r"`([^`]+)`", script)
    return out


def quote_likes(text):
    """q(...), qq(...), %q(...) bodies, and the words of qw(...) and %w[...] (perl, ruby)."""
    found = []
    for m in re.finditer(r"(?<![\w$@.])(qq|qw|q|%[qQwW])\s*([({\[<|!/])", text):
        close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(m.group(2), m.group(2))
        end = text.find(close, m.end())
        if end > 0:
            body = text[m.end():end]
            found += body.split() if m.group(1).lower().endswith("w") else [body]
    return found


def xargs_parts(seg):
    """(placeholder or None, command words, NUL-separated) when seg is [wrappers] xargs [options] CMD..."""
    at = next((j for j, w in enumerate(seg[:12]) if os.path.basename(w) == "xargs"), None)
    if at is None or unwrap(seg[:at])[1]:
        return None
    rest, repl, null = list(seg[at + 1:]), None, False
    while rest and rest[0].startswith("-") and rest[0] != "-":
        opt = rest.pop(0)
        if opt == "--":
            break
        if opt.startswith("--"):
            key, eq, val = opt[2:].partition("=")
            if key and "null".startswith(key):
                null = True
            if len(key) >= 3 and "replace".startswith(key):
                repl = val or "{}"
            elif not eq and key and any(l.startswith(key) for l in (
                    "arg-file", "delimiter", "max-args", "max-chars", "max-lines", "max-procs",
                    "process-slot-var")) and rest:
                rest.pop(0)
            continue
        for k, ch in enumerate(opt[1:]):
            tail = opt[k + 2:]
            if ch == "0":
                null = True
            if ch in "IJ":
                repl = tail or (rest.pop(0) if rest else None)
                break
            if ch == "i":
                repl = tail or "{}"
                break
            if ch in "aEdLnPsRS":
                if not tail and rest:
                    rest.pop(0)
                break
            if ch in "le":
                break
    return repl, rest, null


def xargs_runs(parts, texts):
    """The commands xargs would run for echo/printf text: one per item with a placeholder, one
    with all the items after the command without."""
    repl, cmd, null = parts
    runs = []
    for text in texts:
        if repl:
            raw = text.split("\0") if null else text.split("\n")
            items = [x.strip("\n") if null else x.strip() for x in raw]
            runs += [[w.replace(repl, item) for w in cmd] for item in items if item]
        elif null:
            items = [x.strip("\n") for x in text.split("\0") if x.strip("\n")]
            runs += [cmd + items] if items else []
        else:
            try:
                items = shlex.split(text.replace("\0", "\n"))
            except ValueError:
                items = text.split()
            runs += [cmd + items] if items else []
    return runs[:16]


def commands(cmd, depth=0):
    """Yield (assignments, words) for every simple command, following sh -c, eval, a command
    handed to a shell on stdin, the shell command inside an interpreter one-liner, xargs fed by
    echo or printf, and find -exec."""
    chain, prev = [], []  # earlier stages of this pipeline; the words of the segment before
    known = {}            # X=python3; $X -c '...': the name a variable set earlier stands for
    parts_of = segments(cmd)
    fed_loop = any(seg[-1] == "done" and CHANGED in here for seg, _sep, here, _to in parts_of)
    for seg, sep, here, to in parts_of:
        env, words = unwrap(seg)
        if not words:
            if env:
                known.update(env)
                yield env, []
            continue
        if words[0] in ("export", "declare", "typeset", "readonly", "local") and \
                all(ASSIGN.match(w) or w.startswith("-") for w in words[1:]):
            # export X=python3: an assignment that later words read, as X=python3 is
            assigned = dict(w.partition("=")[::2] for w in words[1:] if ASSIGN.match(w))
            known.update(assigned)
            yield assigned, []
            continue
        piped = chain if sep in ("|", "|&") else []
        chain, before = piped + [(words, here)], prev
        prev = words
        head = expand_known(words[:1], known) if words[0].startswith("$") else words[:1]
        name = os.path.basename(head[0]) if head else ""
        texts = [t.strip() for t in here + produced_by(piped)]
        if name in ("read", "mapfile", "readarray") and (fed_loop or CHANGED in texts):
            yield {w: CHANGED for w in words[1:] if not w.startswith("-")}, []   # ... | while read -r f
        if undoes_everything(words, texts):
            yield {}, ["git", "checkout", "--", "."]
        if restored_over_itself(words, to):
            yield {}, ["git", "checkout", "--", restored_over_itself(words, to)]
        if CHANGED in texts and any(a == "--stdin" or a.startswith("--pathspec-from-file") for a in words):
            yield env, words + [CHANGED]
        if head and head != words[:1]:
            words = head + words[1:]    # $X -c '...' with X=bash reads as bash -c '...'
        if depth < 4:
            parts = xargs_parts(seg)
            if parts and parts[1]:
                texts = produced_by(piped)
                for run in xargs_runs(parts, texts):
                    yield from commands(" ".join(shlex.quote(w) for w in run), depth + 1)
        if depth < 4 and sep == "<(" and (os.path.basename(before[0]) in SHELLS or
                                          os.path.basename(before[0]) in ("source", ".") if before else False):
            text = stage_text(words, here)       # bash <(echo 'cmd')
            if text is not None:
                yield from commands(text.replace("\0", "\n"), depth + 1)
        if depth < 4 and name in SHELLS:
            for j in range(1, len(words) - 1):
                w = words[j]
                if w == "-c" or (re.fullmatch(r"-[a-z]*c[a-z]*", w) is not None):
                    yield from commands(words[j + 1], depth + 1)
                    break
            else:
                if reads_program_from_stdin(words):
                    texts = [" ".join(here)] if here else produced_by(piped)
                    for text in texts:
                        yield from commands(text.replace("\0", "\n"), depth + 1)
        elif depth < 4 and name == "eval":
            yield from commands(" ".join(words[1:]), depth + 1)
            continue
        elif depth < 4 and name.startswith(INTERPRETERS):
            scripts = interpreter_scripts(name, words[1:])
            if not scripts and all(a == "-" or a.startswith("-") for a in words[1:]):
                # a program on stdin: python3 -, ruby, node
                scripts = [" ".join(here)] if here else [t.replace("\0", "\n") for t in produced_by(piped)]
            for script in scripts:
                for inner in script_commands(name, script):
                    yield from commands(inner, depth + 1)
        elif depth < 4 and name == "find":
            for j, w in enumerate(words):
                if w in ("-exec", "-execdir", "-ok", "-okdir"):
                    run = [x.replace("{}", "x") for x in words[j + 1:] if x not in (";", "+")]
                    if run:
                        yield from commands(" ".join(shlex.quote(x) for x in run), depth + 1)
        yield env, words


GIT_OPTS_WITH_ARG = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
WHOLE_TREE = {".", "*", "**", ":", ":/", ":/*", ":/.", ":(top)", ":(top).", ":(top)*", ":(glob)*", ":(glob)**"}

SAVE_FIRST = "commit or stash the work first (`git stash push -u -m 'before cleanup'`)"
MESSAGES = {
    "reset-hard": ("`git reset --hard` throws away every uncommitted change in the working tree and index.",
                   SAVE_FIRST + ", then reset; or use `git reset --keep`, which refuses to overwrite "
                   "uncommitted changes."),
    "clean-force": ("`git clean -f` deletes untracked files, and git has no copy to bring them back from.",
                    "run `git clean -n` to list what would go, then " + SAVE_FIRST + ", or remove the "
                    "specific files by name."),
    "discard-worktree": ("this overwrites the uncommitted changes in every file with the committed version.",
                         SAVE_FIRST + ", or restore the specific files you mean by name (a list git makes of "
                         "every changed file is not naming them)."),
    "stash-drop": ("this deletes stashed work, which is often the only copy of it.",
                   "leave the stash in place; inspect it with `git stash show -p`, or use it with "
                   "`git stash apply`."),
    "force-push": ("a force push replaces the remote branch and can discard commits someone else pushed.",
                   "use `git push --force-with-lease`, which refuses if the remote moved since you last "
                   "fetched; " + SAVE_FIRST + " if local work is involved."),
    "force-push-lease": ("even with a lease, a force push replaces the remote branch's history, and this machine's safety config blocks it (allow_force_with_lease is false).",
                         "push to a new branch name instead, or ask the user to run the push themselves."),
    "branch-force-delete": ("this deletes the branch even when its commits are merged nowhere else.",
                            "use `git branch -d`, which refuses to delete unmerged work, or merge or push the "
                            "branch first."),
    "branch-reset": ("this points an existing branch somewhere else, so commits only that branch held are "
                     "cut loose.",
                     "create a new branch with `git checkout -b NAME` or `git switch -c NAME`, which refuse "
                     "if NAME exists; to move an existing branch, merge or push its commits first."),
    "ref-delete": ("`git update-ref -d` deletes a ref directly, skipping every safety check.",
                   "use `git branch -d` or `git tag -d` after confirming the commits are reachable elsewhere."),
    "history-rewrite": ("this rewrites commits across the history; the old commits survive only in reflogs "
                        "and backups.",
                        "ask the user first. They can run it themselves on a fresh clone, after the work is "
                        "committed and pushed."),
}


def short_has(arg, letter):
    """True when a short-option cluster such as -fdx contains the letter."""
    return re.fullmatch(r"-[A-Za-z0-9]+", arg) is not None and letter in arg[1:]


_LEASE_OK = []


def lease_ok():
    """False only when the safety config sets allow_force_with_lease to false (CONTRACT.md). A config
    that cannot be read leaves the default, which allows it."""
    if not _LEASE_OK:
        ok = True
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("safety_config", os.environ.get("SAFETY_CFG_LIB") or "")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            v = mod.load().get("allow_force_with_lease", True)
            ok = not (v is False or str(v).strip().lower() in ("false", "0", "no", "off"))
        except Exception:
            ok = True
        _LEASE_OK.append(ok)
    return _LEASE_OK[0]


def long_is(arg, full, shortest):
    """True for a long option or git's accepted unambiguous abbreviation of it (--har for --hard)."""
    name = arg.split("=", 1)[0]
    return len(name) >= len(shortest) and full.startswith(name)


def is_whole(path, cwd):
    p = path.strip()
    if p.endswith(CHANGED):
        return True
    while p.startswith("./") and len(p) > 2:
        p = p[2:]
    p = p.rstrip("/") or "/"
    if p in WHOLE_TREE or p == "./":
        return True
    return bool(cwd) and p.startswith("/") and os.path.normpath(p) == os.path.normpath(cwd)


def split_dashdash(args):
    if "--" in args:
        i = args.index("--")
        return args[:i], args[i + 1:]
    return args, []


def branch_reset_target(sub, args):
    """The branch name a create-or-reset form would overwrite (None when it is not a plain word),
    or False when the command is not one: checkout -B NAME, switch -C NAME / --force-create NAME,
    branch -f NAME."""
    before, _ = split_dashdash(args)
    if sub in ("checkout", "switch"):
        letter, long_name = ("B", None) if sub == "checkout" else ("C", "--force-create")
        takes = "bBU" if sub == "checkout" else "cC"   # short options that take a value
        for k, a in enumerate(before):
            if long_name and (a == long_name or a.startswith(long_name + "=")):
                val = a.partition("=")[2] if "=" in a else (before[k + 1] if k + 1 < len(before) else "")
                return val or None
            if a.startswith("-") and not a.startswith("--"):
                for at in range(1, len(a)):
                    if a[at] == letter:
                        val = a[at + 1:] or (before[k + 1] if k + 1 < len(before) else "")
                        return val or None
                    if a[at] in takes or not a[at].isalpha():
                        break       # -bName: the rest of the word is -b's value
        return False
    if sub == "branch":
        opts = [a for a in before if a.startswith("-")]
        pos = [a for a in before if not a.startswith("-")]
        if any(a in ("--delete", "--list", "--show-current", "--edit-description") or
               (short_has(a, "d") or short_has(a, "D") or short_has(a, "l")) for a in opts):
            return False
        force = any(a == "--force" or short_has(a, "f") for a in opts)
        # A forced rename or copy (-M, -C) is left alone: `git branch -M main` is the everyday rename.
        move = any(a in ("--move", "--copy") or short_has(a, "m") or short_has(a, "c") or
                   short_has(a, "M") or short_has(a, "C") for a in opts)
        if pos and force and not move:
            return pos[0]
        return False
    return False


def branch_exists(name, config, cwd):
    """True or False when the repository at cwd shows whether refs/heads/NAME exists; None when
    it cannot be told (no repository found, a name decided at run time, git -C or --git-dir)."""
    if not name or not cwd or config.get("__elsewhere") or not re.fullmatch(r"[\w./-]+", name) \
            or ".." in name:
        return None
    d = os.path.abspath(cwd)
    while True:
        dot = os.path.join(d, ".git")
        if os.path.exists(dot):
            break
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
    try:
        if os.path.isfile(dot):
            with open(dot, encoding="utf-8") as fh:
                m = re.match(r"gitdir:\s*(.+)", fh.read().strip())
            if not m:
                return None
            dot = os.path.normpath(os.path.join(d, m.group(1)))
            common = os.path.join(dot, "commondir")
            if os.path.isfile(common):
                with open(common, encoding="utf-8") as fh:
                    dot = os.path.normpath(os.path.join(dot, fh.read().strip()))
        if os.path.exists(os.path.join(dot, "refs", "heads", name)):
            return True
        packed = os.path.join(dot, "packed-refs")
        if os.path.isfile(packed):
            with open(packed, encoding="utf-8", errors="replace") as fh:
                if any(line.rstrip("\n").endswith(" refs/heads/" + name) for line in fh):
                    return True
        return False if os.path.isdir(os.path.join(dot, "refs", "heads")) else None
    except OSError:
        return None


def judge(sub, args, config, cwd):
    """Return the class of a destructive git subcommand, or None."""
    opts = [a for a in args if a.startswith("-")]
    before, after = split_dashdash(args)
    paths = after + [a for a in before if not a.startswith("-")]
    interactive = any(a in ("-p", "--patch") or short_has(a, "p") for a in before)

    if sub == "reset" and any(long_is(a, "--hard", "--ha") for a in opts):
        return "reset-hard"
    if sub == "clean":
        dry = any(a == "--dry-run" or short_has(a, "n") for a in opts)
        force = any(long_is(a, "--force", "--f") or short_has(a, "f") for a in opts) or \
            config.get("clean.requireforce", "").lower() in ("false", "no", "off", "0")
        if force and not dry:
            return "clean-force"
    if sub == "checkout":
        if any(a == "--force" or short_has(a, "f") for a in before):
            return "discard-worktree"
        if not interactive and any(is_whole(p, cwd) for p in paths):
            return "discard-worktree"
    if sub == "restore" and not interactive and any(is_whole(p, cwd) for p in paths):
        staged = any(a == "--staged" or short_has(a, "S") for a in before)
        worktree = any(a == "--worktree" or short_has(a, "W") for a in before)
        if worktree or not staged:
            return "discard-worktree"
    if sub == "switch" and any(a in ("--discard-changes", "--force") or short_has(a, "f") for a in before):
        return "discard-worktree"
    if sub == "checkout-index" and not any(a.startswith("--prefix") for a in opts):
        if any(a == "--force" or short_has(a, "f") for a in opts) and \
                (any(a == "--all" or short_has(a, "a") for a in opts) or any(is_whole(p, cwd) for p in paths)):
            return "discard-worktree"
    if sub == "read-tree" and "--reset" in opts and any(short_has(a, "u") for a in opts):
        return "discard-worktree"
    if sub == "stash":
        pos = [a for a in args if not a.startswith("-")]
        if pos[:1] in (["drop"], ["clear"]):
            return "stash-drop"
    if sub == "push":
        if any(a == "--force" or a == "--mirror" or short_has(a, "f") for a in before):
            return "force-push"
        if any(a.startswith("+") for a in before if not a.startswith("-")):
            return "force-push"
        if any(long_is(a, "--force-with-lease", "--force-w") for a in before) and not lease_ok():
            return "force-push-lease"
    if sub == "branch":
        delete = any(a == "--delete" or short_has(a, "d") for a in opts)
        force = any(a == "--force" or short_has(a, "f") for a in opts)
        if any(short_has(a, "D") for a in opts) or (delete and force):
            return "branch-force-delete"
    target = branch_reset_target(sub, args)
    if target is not False and branch_exists(target, config, cwd) is not False:
        return "branch-reset"
    if sub == "update-ref" and any(a == "-d" or short_has(a, "d") for a in opts):
        return "ref-delete"
    if sub in ("filter-branch", "filter-repo"):
        return "history-rewrite"
    return None


def is_git(word):
    import fnmatch
    name = os.path.basename(word).lower()
    return name == "git" or (any(c in name for c in "*?[") and fnmatch.fnmatchcase("git", name))


def judge_git(env, words, cwd, depth=0, moved=False):
    """Parse git's own options (-C, -c, env config), expand -c aliases, then judge."""
    config = {}
    try:
        for n in range(int(env.get("GIT_CONFIG_COUNT", "0") or 0)):
            config[env.get("GIT_CONFIG_KEY_%d" % n, "").lower()] = env.get("GIT_CONFIG_VALUE_%d" % n, "")
    except ValueError:
        pass
    for m in re.finditer(r"'([^'=]+)'='([^']*)'|'([^'=]+)=([^']*)'", env.get("GIT_CONFIG_PARAMETERS", "")):
        config[(m.group(1) or m.group(3)).lower()] = m.group(2) if m.group(1) else m.group(4)
    if moved or any(env.get(k) for k in ("GIT_DIR", "GIT_WORK_TREE")):
        config["__elsewhere"] = "1"
    i = 1
    while i < len(words):
        w = words[i]
        if w in GIT_OPTS_WITH_ARG:
            if w == "-c" and i + 1 < len(words):
                k, _, v = words[i + 1].partition("=")
                config[k.lower()] = v
            elif w in ("-C", "--git-dir", "--work-tree"):
                config["__elsewhere"] = "1"     # another repository: its branches are not read
            i += 2
        elif w.startswith(("--git-dir=", "--work-tree=")):
            config["__elsewhere"] = "1"
            i += 1
        elif w.startswith("-"):
            i += 1
        else:
            break
    if i >= len(words):
        return None
    sub, args = words[i].lower(), words[i + 1:]
    if sub.startswith("$"):
        # Decided at run time: judge it as each verb it could be. Only reset takes --hard.
        for verb in ("reset", "clean", "checkout", "restore", "switch", "stash", "push", "branch", "update-ref"):
            cls = judge(verb, args, config, cwd)
            if cls:
                return cls
        return None
    alias = config.get("alias." + sub)
    if alias is not None and depth < 3:
        if alias.startswith("!"):
            hit = find(alias[1:], cwd, depth + 1)
            return hit[0] if hit else None
        return judge_git(env, words[:i] + shlex.split(alias) + args, cwd, depth + 1, moved)
    return judge(sub, args, config, cwd)


def picks(words):
    """True for a test that compares a name from the list with a pattern or another value, so the
    command picks among the names. Comparing with nothing, or with itself, picks nothing."""
    for k, w in enumerate(words):
        if w in ("=", "==", "!=", "=~") and 0 < k < len(words) - 1:
            a, b = words[k - 1], words[k + 1]
            if (CHANGED in a) != (CHANGED in b) and (a if CHANGED in b else b) not in ("", '""', "''"):
                return True
    return False


def expand_known(words, known):
    """Fill in variables this command set earlier. A word that is only a variable is split, as the
    shell splits it (G="git reset"; $G --hard)."""
    out = []
    for w in words:
        new = re.sub(r"\$(?:\{([A-Za-z_]\w*)(?:\[[@*]\])?\}|([A-Za-z_]\w*))",
                     lambda m: known.get(m.group(1) or m.group(2), m.group(0)), w)
        if new != w and re.fullmatch(r"\$\{?\w+\}?", w):
            out.extend(new.split())
        else:
            out.append(new)
    return out


def find(cmd, cwd="", depth=0):
    known, moved = {}, False     # moved: a cd earlier, so cwd is no longer where git runs
    for env, words in commands(cmd):
        if not words:
            known.update(env)
            continue
        words = expand_known(words, known)
        if not words:
            continue
        name = os.path.basename(words[0]).lower()
        if name == "for" and len(words) > 1:     # for f in LIST: f stands for everything, or is forgotten
            known.pop(words[1], None)
            known.update({words[1]: w for w in words[3:] if is_whole(w, cwd)})
        elif name == "case" and any(CHANGED in w for w in words[1:2]) or picks(words):
            known = {k: v for k, v in known.items() if v != CHANGED}   # the loop picks among the names
        if name in ("cd", "pushd", "popd"):
            moved = True
        if name in ("git-filter-repo", "git-filter-branch"):
            cls = "history-rewrite"
        elif is_git(words[0]) or words[0].startswith("$"):
            cls = judge_git(env, words, cwd, depth, moved)
        else:
            cls = None
        if cls:
            what, instead = MESSAGES[cls]
            return cls, what, instead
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
        sys.stderr.write("BLOCKED by git-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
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


sys.exit(run("git-guard", find))
PY
