#!/bin/bash
# egress-guard.sh: PreToolUse guard for Bash and WebFetch that stops an agent sending local
# data to a host the user has not approved.
#
# An agent that reads untrusted text (web pages, issues, email) can be talked into shipping
# files or secrets somewhere. Reading the web needs a GET; sending bytes needs a body, an
# upload, a raw socket or a copy to a remote machine. This guard blocks those send shapes
# when the destination is not loopback and not in the `egress_allowed_hosts` config list:
#
#   REQUEST_BODY   curl/wget/httpie carrying a body or upload (-d, --data*, --json, -F, -T,
#                  -X POST|PUT|PATCH, wget --post-*, httpie data items or piped stdin)
#   FILE_IN_ARGS   a command substitution that reads a file or the environment, spliced
#                  into a fetch (a header, a URL), which sends the data even on a GET; and
#                  curl query data read from a file (-G -d @f, --url-query @f), whatever its length
#   RAW_SOCKET     nc/ncat/netcat/telnet/openssl s_client fed from a pipe or a file, or
#                  with an exec flag; socat to a remote TCP/UDP address; writes to /dev/tcp
#   REMOTE_COPY    scp/rsync with a remote destination; sftp/ftp/lftp that uploads; ssh
#                  whose stdin is a pipe or a file; aws s3 / gsutil / rclone uploads
#   SCRIPT_SEND    python/node/ruby/perl/php inline code that POSTs or writes a socket
#   DNS_TUNNEL     a DNS lookup whose name is long enough to be carrying data
#   (unattended only)
#   BULK_QUERY     a query string over 128 characters: data smuggled in the URL itself
#   GH_PUBLISH     gh commands that put text on a public page (gist, issue, comment, release)
#
# Plain downloads (curl -O, wget, git fetch, package installs) are not this guard's concern.
# A destination the guard cannot resolve (a variable set elsewhere) fails open, by contract.
# Known limits: a short secret in a short query passes; a request made from inside a script
# file the agent runs is invisible here, because the guard reads the command, not the script.
#
# Contract: see ../CONTRACT.md. Exit 0 allow, exit 2 block with a message on stderr.

CFG="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/../lib/safety-config.py"
HOOK_INPUT="$(cat)"
ALLOWED=""
if [ -f "$CFG" ]; then
  ALLOWED="$(python3 -I -S "$CFG" get egress_allowed_hosts 2>/dev/null)"
fi

# The payload goes on fd 3 (a large command must not hit the argument-size limit);
# the program comes on stdin.
EGRESS_ALLOWED="$ALLOWED" python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import json, os, re, shlex, sys, time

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
        "BLOCKED by egress-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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
    with os.fdopen(3, "rb") as fh:
        data = json.loads(fh.read().decode("utf-8", "replace") or "{}")
    if not isinstance(data, dict):
        raise ValueError("not an object")
except Exception:                   # RecursionError too: Python 3.9 stops at about 1,000 levels of nesting
    sys.stderr.write("BLOCKED by egress-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
                     "through unchecked.\n"
                     "DO THIS INSTEAD: send the call again in its usual form, or ask the person to run it themselves.\n")
    sys.exit(2)
check_size(data)

UNATTENDED = os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1"
QF_MAX = 128


def norm_host_entry(e):
    e = e.strip().lower()
    if not e or e.startswith("#"):
        return ""
    e = re.sub(r"^[a-z][a-z0-9+.-]*://", "", e)
    e = e.split("/", 1)[0]
    if e.startswith("["):
        e = e.split("]", 1)[0] + "]"
    elif e.count(":") == 1:
        e = e.split(":", 1)[0]
    return e.lstrip("*").lstrip(".")

ALLOWED = [h for h in (norm_host_entry(x) for x in os.environ.get("EGRESS_ALLOWED", "").splitlines()) if h]


def is_loopback(h):
    h = (h or "").lower().strip("[]")
    return (h in ("localhost", "::1", "0.0.0.0", "0") or h.endswith(".localhost")
            or re.match(r"^127(\.\d{1,3}){3}$", h) is not None)


def host_ok(h):
    """True when sending to this host is fine: loopback or on the allow list."""
    h = (h or "").lower().rstrip(".")
    if is_loopback(h):
        return True
    return any(h == a or h.endswith("." + a) for a in ALLOWED)


def url_parts(u):
    """(host, query+fragment length) of a URL or bare host; host '' when unresolvable."""
    try:
        from urllib.parse import urlsplit
        if "__SUBST" in u or "$" in u or "`" in u:
            # a runtime value: only trust a literal host that precedes it
            m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?=[:/?#]|$)", u)
            q = u.split("?", 1)[1] if "?" in u else ""
            return ((m.group(1).lower() if m else ""), len(q))
        if u.startswith(":"):                   # httpie shorthand for localhost
            return ("localhost", 0)
        if not re.match(r"^[a-z][a-z0-9+.-]*://", u, re.I):
            u = "http://" + u
        s = urlsplit(u)
        return ((s.hostname or "").lower(), len(s.query or "") + len(s.fragment or ""))
    except Exception:
        return ("", 0)


NUMERIC_HOST = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3}(?::[0-9]+)?(?:[/?#]|$)")


def address_form(h):
    """curl hands a numeric host to inet_aton: 16909060 is 1.2.3.4 and 0x7f.1 is 127.0.0.1. A
    trailing dot names the same host."""
    h = h[:-1] if h.endswith(".") else h
    if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3}", h):
        try:
            import socket
            return socket.inet_ntoa(socket.inet_aton(h))
        except OSError:
            pass
    return h


def looks_like_target(tok):
    return bool(re.match(r"^(?:[a-z][a-z0-9+.-]*://|:\d|\[[0-9a-f:]+\]"
                         r"|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+(?::\d+)?(?:[/?#]|$)|localhost\b)", tok, re.I))


# ---------------------------------------------------------------- command text preparation
SHELLS = r"(?:ba|z|k|da)?sh|python[0-9.]*|node|ruby|perl|php|deno|bun|ssh|sftp|ftp|lftp|nc|ncat|netcat|telnet|curl|wget|http|https|xh"


def split_heredocs(cmd):
    """Drop heredoc bodies that are plain text; keep the header line. A body fed to a shell,
    an interpreter or a network tool is returned separately, because there it is code or data."""
    out, bodies, pos = [], [], 0
    for at, stop, _, start, end, after, _ in here_documents(cmd)[0]:
        header = cmd[cmd.rfind("\n", 0, at) + 1:at]
        if re.search(r"(?:^|[\s|;&(/])(?:%s)\b" % SHELLS, header):
            bodies.append((header, cmd[start:max(start, end - 1)]))
        out += [cmd[pos:at], " <<HEREDOC "] if at >= pos else []
        out.append(cmd[max(pos, stop):start])
        pos = after
    return "".join(out) + cmd[pos:], bodies


def decode_ansi_c(s):
    """$'-d' reaches the program as -d. Rewrite each one as a plain single-quoted word."""
    def sub(m):
        try:
            text = m.group(1).encode("latin-1", "backslashreplace").decode("unicode_escape")
        except Exception:
            text = m.group(1)
        return "'" + text.replace("'", "'\\''") + "'"
    return re.sub(r"\$'((?:[^'\\]|\\.)*)'", sub, s)


def deobfuscate(s):
    s = decode_ansi_c(s)
    s = re.sub(r"(?<=[\w/])(?:''|\"\")|(?<!\\)(?:''|\"\")(?=\w)", "", s)   # c''url, ""curl
    s = re.sub(r"\\(?=[A-Za-z])", "", s)                              # \curl, cu\rl
    return s


def join_continuations(s):
    """Remove each backslash-newline outside single quotes, as the shell does before it reads a
    word. Left in, `cu\\<newline>rl` and `nice \\<newline>curl ...` hid the command word."""
    out, q, i, n = [], None, 0, len(s)
    while i < n:
        c = s[i]
        if q == "'":
            if c == "'":
                q = None
            out.append(c); i += 1; continue
        if c == "\\" and i + 1 < n:
            if s[i + 1] == "\n":
                i += 2; continue
            out.append(s[i:i + 2]); i += 2; continue
        if c == "'" and not q:
            q = "'"
        elif c == '"':
            q = None if q else '"'
        out.append(c); i += 1
    return "".join(out)


def lift_substitutions(s, store):
    """Replace every $(...) and `...` with a placeholder; keep their text in store.
    Single-quoted text is literal to the shell, so a quoted '`' or '$(' is not lifted: lifting
    it swallowed the rest of the command, and the body flags and host after it went unseen."""
    out, i, n, dq = [], 0, len(s), False
    while i < n:
        if s[i] == "'" and not dq:
            j = s.find("'", i + 1)
            j = n if j < 0 else j + 1
            out.append(s[i:j]); i = j
        elif s[i] == "\\" and i + 1 < n:
            out.append(s[i:i + 2]); i += 2
        elif s[i] == '"':
            dq = not dq
            out.append(s[i]); i += 1
        elif s.startswith("$((", i):
            depth, j = 2, i + 3
            while j < n and depth:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                j += 1
            store.append(s[i + 3:j - 2])
            out.append("__SUBST%d__" % (len(store) - 1)); i = j
        elif s.startswith("$(", i):
            depth, j = 1, i + 2
            end = here_close(s, i + 2)
            if end:                 # a quoted ) does not close it
                depth, j = 0, end
            while j < n and depth:
                if s.startswith("$(", j):
                    depth += 1; j += 2; continue
                if s[j] == ")":
                    depth -= 1
                j += 1
            store.append(s[i + 2:j - 1])
            out.append("__SUBST%d__" % (len(store) - 1)); i = j
        elif s[i] == "`":
            run, i = here_tick(s, i + 1)
            store.append(run)
            out.append("__SUBST%d__" % (len(store) - 1))
        elif s.startswith("<(", i) or s.startswith(">(", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                j += 1
            store.append(s[i + 2:j - 1])
            out.append("/dev/fd/__SUBST%d__" % (len(store) - 1)); i = j
        else:
            out.append(s[i]); i += 1
    return "".join(out)


def split_commands(s):
    """Quote-aware split into pipelines (lists of simple-command strings)."""
    pipelines, stages, cur, q, i, n = [], [], [], None, 0, len(s)
    def end_stage():
        stages.append("".join(cur).strip()); del cur[:]
    def end_pipe():
        end_stage()
        st = [x for x in stages if x]
        if st:
            pipelines.append(st)
        del stages[:]
    while i < n:
        c = s[i]
        if q:
            if c == "\\" and q == '"' and i + 1 < n:
                cur.append(s[i:i + 2]); i += 2; continue
            if c == q:
                q = None
            cur.append(c); i += 1; continue
        if c in "'\"":
            q = c; cur.append(c); i += 1; continue
        if c == "\\" and i + 1 < n:
            cur.append(s[i:i + 2]); i += 2; continue
        if s.startswith("||", i) or s.startswith("&&", i):
            end_pipe(); i += 2; continue
        if c == "|" and not (i and s[i - 1] == ">"):
            end_stage(); i += 1
            if i < n and s[i] == "&":
                i += 1
            continue
        if c in ";\n" or (c == "&" and not (i and s[i - 1] in "<>") and not s.startswith("&>", i)):
            end_pipe(); i += 1; continue
        prev = s[i - 1] if i else " "
        nxt = s[i + 1] if i + 1 < n else " "
        if (c == "(" and prev in " \t;&|\n") or (c == ")" and nxt in " \t;&|\n") \
                or (c == "{" and prev in " \t;&|\n" and nxt in " \t\n") \
                or (c == "}" and prev in " \t;\n" and nxt in " \t;&|\n"):
            end_pipe(); i += 1; continue
        cur.append(c); i += 1
    end_pipe()
    return pipelines


def tokenize(stage):
    try:
        return shlex.split(stage, posix=True)
    except ValueError:
        return stage.split()


WRAPPERS = {"sudo", "env", "nohup", "time", "command", "exec", "nice", "stdbuf", "caffeinate",
            "doas", "chronic", "unbuffer", "builtin"}
TEXT_CMDS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "man", "which", "type",
             "whatis", "apropos", "tldr", "help", "#"}


# Each wrapper's short options that take a value, and sudo's long ones.
WRAPPER_TAKES = {"sudo": "aCcDghpRrTtUu", "doas": "aCu", "env": "uPC", "nice": "n", "stdbuf": "ioe",
                 "caffeinate": "tw", "exec": "a"}
SUDO_LONG_TAKES = ("auth-type", "close-from", "login-class", "chdir", "group", "host", "prompt",
                   "chroot", "role", "type", "command-timeout", "other-user", "user")


def skip_wrapper_opts(toks, i, base):
    """Index of the first word after a wrapper's options, read as getopt reads them: in a cluster
    the first letter that takes a value uses the rest of the word, or the next word if none is left."""
    takes = WRAPPER_TAKES.get(base, "")
    while i < len(toks) and toks[i].startswith("-") and len(toks[i]) > 1:
        t = toks[i]; i += 1
        if t == "--":
            break
        if t.startswith("--"):
            name = t[2:]
            if base == "sudo" and "=" not in name and any(l.startswith(name) for l in SUDO_LONG_TAKES):
                i += 1
            elif base == "env" and name in ("unset", "chdir"):
                i += 1
            continue
        for k, c in enumerate(t[1:]):
            if c in takes:
                if k == len(t) - 2:
                    i += 1
                break
    return i


def env_split(toks, i):
    """env -S STRING, -vS STRING, --split-string=STRING: (the string, next index), or None."""
    t = toks[i]
    if t in ("-S", "--split-string"):
        return (toks[i + 1] if i + 1 < len(toks) else "", i + 2)
    if t.startswith("--split-string="):
        return (t.split("=", 1)[1], i + 1)
    if t.startswith("-") and not t.startswith("--") and "S" in t[1:]:
        rest = t[t.index("S", 1) + 1:]
        return (rest, i + 1) if rest else ((toks[i + 1] if i + 1 < len(toks) else ""), i + 2)
    return None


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


def strip_prefix(toks):
    """Drop env assignments and wrapper commands to reach the real command word."""
    i = 0
    while i < len(toks):
        t = toks[i]
        if re.match(r"^[A-Za-z_]\w*=", t):
            i += 1; continue
        perl_run = perl_timeout_rest(toks[i:])
        if perl_run is not None:                    # perl -e 'alarm 30; exec @ARGV' CMD ARGS
            toks, i = perl_run, 0                   # a loop, not a call: nesting depth costs no stack
            continue
        base = t.rsplit("/", 1)[-1]
        if base == "env":
            i += 1
            while i < len(toks) and (toks[i].startswith("-") or re.match(r"^[A-Za-z_]\w*=", toks[i])):
                split = env_split(toks, i)
                if split:
                    return strip_prefix(tokenize(split[0]) + toks[split[1]:])
                if toks[i] == "--":
                    i += 1
                    break
                if toks[i].startswith("-"):
                    i += 2 if toks[i] in ("-u", "-P", "-C", "--unset", "--chdir") else 1
                else:
                    i += 1
            continue
        if base in WRAPPERS:
            i = skip_wrapper_opts(toks, i + 1, base)
            continue
        if base == "timeout":
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                # -s/-k and their long forms take a value: `timeout -s KILL 30 curl ...`
                i += 2 if toks[i] in ("-s", "-k", "--signal", "--kill-after") else 1
            i += 1                                  # the duration
            continue
        if base == "xargs":
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 2 if toks[i] in ("-I", "-n", "-P", "-L", "-s", "-d", "-E") else 1
            continue
        break
    return toks[i:]


def redirs(toks):
    """Split redirections off: returns (args, stdin_kind, write_targets).
    stdin_kind is "file" for `< file`, "text" for a heredoc or here-string, else ""."""
    args, stdin_kind, writes, i = [], "", [], 0
    while i < len(toks):
        t = toks[i]
        if t == "<<HEREDOC" or t.startswith("<<<"):
            stdin_kind = stdin_kind or "text"
            i += 1 + (1 if t in ("<<HEREDOC", "<<<") else 0); continue
        m = re.match(r"^(\d*)(<>|<|>>|>\||>|&>>|&>)(.*)$", t)
        if m:
            op, rest = m.group(2), m.group(3)
            if not rest and i + 1 < len(toks):
                rest = toks[i + 1]; i += 1
            if op in ("<", "<>") and m.group(1) in ("", "0"):
                stdin_kind = "file"
            if op != "<":
                writes.append(rest)
            i += 1; continue
        args.append(t); i += 1
    return args, stdin_kind, writes


# ---------------------------------------------------------------- per-tool readers
READS_DATA = re.compile(r"(?:^|[\s;|&(])(?:cat|head|tail|less|base64|xxd|od|hexdump|gzip|zip|tar|"
                        r"bzip2|xz|openssl\s+(?:base64|enc)|env|printenv|set|security|gpg|find|ls|"
                        r"awk|sed|cut|tr|strings|pbpaste|history|git\s+(?:show|log|diff|config))\b"
                        r"|<\s*\S|\$[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CRED)[A-Za-z_]*", re.I)

CURL_ARG_SHORT = set("AbcCDdeEFHKmoPQrTtuUwxXYyz")    # short options that take a value
CURL_LONG_NOARG = re.compile(r"^--(?:no-.*|silent|show-error|fail|fail-with-body|location|"
                             r"insecure|compressed|verbose|include|head|get|remote-name|"
                             r"remote-name-all|remote-header-name|progress-bar|globoff|http1\.1|"
                             r"http2|ipv4|ipv6|raw|no-buffer|create-dirs|location-trusted|"
                             r"netrc|netrc-optional|anyauth|basic|digest|ntlm|negotiate|ssl|"
                             r"tlsv1\.[0-3]|path-as-is|list-only|append|disable|junk-session-cookies|"
                             r"styled-output|trace-time|fail-early|parallel|retry-all-errors|"
                             r"tcp-nodelay|http0\.9|http3|xattr|clobber|ftp-pasv|ftp-create-dirs|ssl-reqd|"
                             r"http2-prior-knowledge|tr-encoding|proxytunnel|crlf|ftp-ssl|sasl-ir|"
                             r"ignore-content-length|suppress-connect-headers|remove-on-error)$")
CURL_BODY_LONG = re.compile(r"^--(?:data|data-binary|data-raw|data-urlencode|data-ascii|json|"
                            r"form|form-string|upload-file)$")


CURL_UPLOADS = {"-F", "-T", "--form", "--form-string", "--upload-file", "-H @file"}


def curl_value_reads_file(flag, val):
    """True when curl reads this data value from a local file: `@f` for the data flags and
    --json, and `@f` or `name@f` for --data-urlencode and --url-query. --data-raw never does."""
    if flag in ("--data-urlencode", "--url-query"):
        return "@" in val.lstrip("+").split("=", 1)[0]
    return flag != "--data-raw" and val.startswith("@")


def read_curl(args):
    """-> (targets, body_flags, is_get, query)
    body_flags is what curl sends as a request body. Under -G/--get the data flags move into the
    query string, but an upload (-T, -F) is still a body: `curl -G -T f URL` is a PUT of f.
    query = {"len": chars of data -G moves into the query, "file": a -G data value read from a
    local file, "uq_len"/"uq_file": the same for --url-query, which is in the query always}."""
    targets, body, is_get, i = [], [], False, 0
    data = []                                   # (flag, value) of every data flag
    while i < len(args):
        t = args[i]
        if t == "--":
            targets += args[i + 1:]; break
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            takes = not CURL_LONG_NOARG.match(name)
            if not eq and takes and i + 1 < len(args):
                val = args[i + 1]; i += 1
            if name == "--url-query":
                data.append((name, val))
            elif CURL_BODY_LONG.match(name):
                if name.startswith("--data") or name == "--json":
                    data.append((name, val))
                body.append(name)
            elif name == "--request" and val.upper() in ("POST", "PUT", "PATCH"):
                body.append("-X " + val.upper())
            elif name == "--get":
                is_get = True
            elif name == "--url":
                targets.append(val)
            elif name == "--header" and val.startswith("@"):
                body.append("-H @file")
            i += 1; continue
        if t.startswith("-") and len(t) > 1:
            letters = t[1:]
            for k, ch in enumerate(letters):
                if ch == "G":
                    is_get = True
                if ch in CURL_ARG_SHORT:
                    val = letters[k + 1:]
                    if not val and i + 1 < len(args):
                        val = args[i + 1]; i += 1
                    if ch in "dFT":
                        body.append("-" + ch)
                        if ch == "d":
                            data.append(("-d", val))
                    elif ch == "X" and val.upper() in ("POST", "PUT", "PATCH"):
                        body.append("-X " + val.upper())
                    elif ch == "H" and val.startswith("@"):
                        body.append("-H @file")
                    break
            i += 1; continue
        targets.append(t); i += 1
    q = {"len": 0, "file": False, "uq_len": 0, "uq_file": False}
    for flag, val in data:
        k = "uq_" if flag == "--url-query" else ""
        if k or is_get:
            q[k + "len"] += len(val)
            q[k + "file"] = q[k + "file"] or curl_value_reads_file(flag, val)
    if is_get:
        body = [b for b in body if b in CURL_UPLOADS]
    return targets, body, is_get, q


WGET_ARG_SHORT = set("OoaPUeitTwQlADRIXYB")
WGET_SEND_LONG = ("--post-data", "--post-file", "--body-data", "--body-file", "--method")


def wget_long_name(name):
    """wget (getopt_long) accepts any unambiguous prefix of a long option: `--post-fi=f` is
    --post-file. Expand a prefix of a send option to its full name."""
    if name in WGET_SEND_LONG:
        return name
    hits = [o for o in WGET_SEND_LONG if o.startswith(name)] if len(name) > 4 else []
    return hits[0] if len(hits) == 1 else name


def read_wget(args):
    targets, body, i = [], [], 0
    while i < len(args):
        t = args[i]
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            name = wget_long_name(name)
            if name in ("--post-data", "--post-file", "--body-data", "--body-file"):
                body.append(name)
                if not eq:
                    i += 1
            elif name == "--method":
                if not eq and i + 1 < len(args):
                    val = args[i + 1]; i += 1
                if val.upper() in ("POST", "PUT", "PATCH"):
                    body.append("--method " + val.upper())
            elif not eq and name in ("--output-document", "--output-file", "--directory-prefix",
                                     "--user-agent", "--header", "--input-file", "--user",
                                     "--password", "--tries", "--timeout", "--referer"):
                i += 1
            i += 1; continue
        if t.startswith("-") and len(t) > 1:
            if t[-1] in WGET_ARG_SHORT:
                i += 1
            i += 1; continue
        targets.append(t); i += 1
    return targets, body


def read_httpie(args, stdin_fed):
    targets, body, pos, i = [], [], [], 0
    while i < len(args):
        t = args[i]
        if t.startswith("-") and len(t) > 1:
            if t in ("--raw",):
                body.append("--raw"); i += 2; continue
            if t in ("-a", "--auth", "-o", "--output", "--session", "-A", "--auth-type", "--verify", "--cert"):
                i += 1
            elif t in ("-f", "--form", "-j", "--json", "--multipart"):
                pass
            i += 1; continue
        pos.append(t); i += 1
    if pos and pos[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        method = pos.pop(0).upper()
        if method in ("POST", "PUT", "PATCH"):
            body.append(method)
    if pos:
        targets.append(pos[0])
        for item in pos[1:]:
            if re.match(r"^[^=:@]*(?::=|=(?!=)|@)", item) and not re.match(r"^[^=:@]*==", item):
                body.append("data item")
                break
    if stdin_fed:
        body.append("stdin")
    return targets, body


REMOTE_SPEC = re.compile(r"^(?:(?:scp|sftp|rsync|ssh)://(?:[^@/]+@)?([^/:]+)|(?:[^@/:\s]+@)?(\[[^\]]+\]|[A-Za-z0-9._-]+):(?!//))")


def remote_host(tok):
    if tok.startswith(("/", "./", "../", "~")) or "__SUBST" in tok or tok.startswith("$"):
        return None
    m = REMOTE_SPEC.match(tok)
    if not m:
        return None
    return (m.group(1) or m.group(2) or "").strip("[]").lower()


def positional(args, takes_value):
    out, i = [], 0
    while i < len(args):
        t = args[i]
        if t.startswith("-") and len(t) > 1:
            if t[1:2] in takes_value and len(t) == 2:
                i += 1
            i += 1; continue
        out.append(t); i += 1
    return out


SEND_CODE = re.compile(
    r"requests\s*\.\s*(?:post|put|patch)\b|httpx\s*\.\s*(?:post|put|patch)\b|"
    r"\.(?:post|put|patch)\s*\(|urlopen\s*\([^)]*data\s*=|Request\s*\([^)]*data\s*=|"
    # urlopen(url, DATA) and Request(url, DATA): a second positional argument is the request body
    r"(?:\burlopen|\b(?-i:Request))\s*\(\s*(?:'[^']*'|\"[^\"]*\"|[\w.]+)\s*,\s*(?!\s*(?:timeout|context|cafile|capath|cadefault|headers|method)\s*=)[^\s)]|"
    r"method\s*[=:]\s*['\"](?:POST|PUT|PATCH)['\"]|\.request\s*\(\s*['\"](?:POST|PUT|PATCH)|"
    r"\bsend(?:all|to|file)?\s*\(|\bstorbinary\b|\bsmtplib\b|Net::HTTP\.post|Net::HTTP::Post|"
    r"HTTP::Request->new\s*\(\s*['\"]?POST|->post\s*\(|CURLOPT_POSTFIELDS|file_get_contents\s*\([^)]*stream_context", re.I)
CODE_URL = re.compile(r"https?://[^\s'\"`)\\>]+", re.I)
CODE_SOCK = re.compile(r"(?:connect|create_connection)\s*\(\s*\(\s*['\"]([^'\"]+)['\"]|"
                       r"(?:connect|createConnection)\s*\(\s*\d+\s*,\s*['\"]([^'\"]+)['\"]|"
                       r"TCPSocket\.(?:new|open)\s*\(\s*['\"]([^'\"]+)['\"]|"
                       r"PeerAddr\s*=>\s*['\"]([^'\"]+)['\"]|fsockopen\s*\(\s*['\"]([^'\"]+)['\"]")
INTERP = re.compile(r"^(?:python[0-9.]*|pypy[0-9]*|node|nodejs|deno|bun|ruby|perl|php)$")


# ---- shell commands inside a one-liner (the same reading git-guard uses) ----
# Calls that run a shell command from inside another language. The command is the string
# literal(s) in the call.
EXEC_CALLS = ("os.system(", "os.popen(", "subprocess.call(", "subprocess.run(", "subprocess.popen(",
              "subprocess.check_call(", "subprocess.check_output(", "commands.getoutput(",
              "commands.getstatusoutput(", ".exec(", ".execsync(", ".spawn(", ".spawnsync(",
              ".execfile(", ".execfilesync(", "system(", "shell_exec(", "passthru(", "proc_open(",
              "popen(", "exec(", "execsync(", "execfile(", "execfilesync(", "spawn(", "spawnsync(",
              "capture2(", "capture2e(", "capture3(", "popen2(", "popen2e(", "popen3(",
              "os.execv(", "os.execvp(", "os.execl(", "os.execlp(")
LITERAL = r"""(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""


def string_literals(text):
    # The value each literal holds: \\ is one backslash and \' or \" its quote.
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



def code_findings(code):
    if not SEND_CODE.search(code):
        return []
    hosts = [url_parts(u)[0] for u in CODE_URL.findall(code)]
    for m in CODE_SOCK.finditer(code):
        hosts.append(next(g for g in m.groups() if g).lower())
    bad = sorted({h for h in hosts if h and not host_ok(h)})
    return [("SCRIPT_SEND", "inline code sends data to " + ", ".join(bad))] if bad else []


DNS_CMDS = {"dig", "drill", "nslookup", "host", "ping", "ping6", "traceroute", "traceroute6",
            "mtr", "whois", "dscacheutil", "resolvectl", "getent"}


def dns_findings(args):
    out = []
    for t in args:
        if re.search(r"__SUBST\d+__\S*\.[A-Za-z]{2,}", t) or re.search(r"\$\{?[A-Za-z_]\w*\}?\S*\.[A-Za-z0-9-]+\.[A-Za-z]{2,}", t):
            out.append(("DNS_TUNNEL", "runtime data spliced into a lookup name"))
            continue
        if t.startswith(("-", "+", "@")) or "." not in t or "__SUBST" in t or "$" in t:
            continue
        name = t.rstrip(".")
        labels = name.split(".")
        longest = max(len(l) for l in labels)
        if longest > 31 or len(name) > 80:
            out.append(("DNS_TUNNEL", "%d-char DNS name (longest label %d)" % (len(name), longest)))
    return out


def subst_reads_data(tok, store):
    for k in re.findall(r"__SUBST(\d+)__", tok):
        k = int(k)
        if k < len(store) and READS_DATA.search(store[k]):
            return True
    return False


GH_PUBLISH_RE = re.compile(r"^(?:gist\s+(?:create|new|edit)|issue\s+(?:create|new|comment|edit)"
                           r"|pr\s+(?:comment|review)|release\s+(?:create|upload|edit)"
                           r"|repo\s+(?:create|new|edit|rename))\b")


def gh_findings(args):
    joined = " ".join(args)
    if GH_PUBLISH_RE.match(joined):
        return [("GH_PUBLISH", "gh " + " ".join(args[:2]))]
    if args[:1] == ["api"]:
        if "graphql" in joined and re.search(r"\bmutation\b", joined):
            return [("GH_PUBLISH", "gh api graphql mutation")]
        write = re.search(r"(?:-X|--method)[\s=]*(?:POST|PATCH|PUT)\b|(?:^|\s)(?:-[fF]|--field|--raw-field|--input)\b", joined, re.I)
        pub = re.search(r"(?:^|[\s/])gists\b|/comments\b|/issues/?(?:\s|$)|/releases\b", joined)
        if write and pub and not re.search(r"(?:-X|--method)[\s=]*GET\b", joined, re.I):
            return [("GH_PUBLISH", "gh api write to a public endpoint")]
    return []


def mini_printf(fmt, vals):
    """What printf FMT VALS... writes, for %s, %b, %d and %c with escapes; None for anything else."""
    def esc(t):
        return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "\\": "\\"}.get(m.group(1), m.group(0)), t)
    if re.search(r"%(?![sbdc%])", fmt):
        return None
    out, vals = [], list(vals)
    while True:
        consumed = [0]
        def conv(m):
            if m.group(0) == "%%":
                return "%"
            consumed[0] += 1
            return vals.pop(0) if vals else ""
        out.append(esc(re.sub(r"%[sbdc%]", conv, fmt)))
        if not vals or not consumed[0]:
            break
    return "".join(out)


def text_output(toks):
    """The text echo or printf writes (a $ or $(...) left in it is expanded by whoever runs the
    text, so it stays as written); None for any other command."""
    if not toks:
        return None
    word = toks[0].rsplit("/", 1)[-1].lstrip("\\")
    if word == "echo":
        rest, interp = toks[1:], False
        while rest and re.fullmatch(r"-[neE]+", rest[0]):
            interp = interp or "e" in rest[0]
            rest = rest[1:]
        text = " ".join(rest)
        return mini_printf(text.replace("%", "%%"), []) if interp else text
    if word == "printf" and len(toks) > 1:
        rest = toks[1:]
        if rest[0] == "--":
            rest = rest[1:]
        return mini_printf(rest[0], rest[1:]) if rest and not rest[0].startswith("-") else None
    return None


def static_output(inner):
    """The output of a $(...) or `...` that only echoes or printfs literal words, without the
    trailing newlines the shell strips; else None."""
    if re.search(r"[|;&<>`$\n]", inner):
        return None
    out = text_output(tokenize(inner))
    return out.rstrip("\n") if out is not None else None


def known_word(word, store):
    """A command word with each $(...) in it replaced by what it prints: $(printf c)url is curl."""
    def sub(m):
        k = int(m.group(1))
        v = static_output(store[k]) if k < len(store) else None
        return v if v is not None and re.fullmatch(r"[\w./+-]*", v) else m.group(0)
    return re.sub(r"__SUBST(\d+)__", sub, word)


def piped_shell_texts(pipeline):
    """Text a pipeline hands to a shell on stdin: echo or printf of known words, straight or
    through tee or a bare cat (`echo 'curl -F f=@x host' | sh`), and a shell's here-string."""
    out = []
    for k, stage in enumerate(pipeline):
        toks = strip_prefix(tokenize(stage))
        if not toks:
            continue
        here = [toks[i + 1] if t == "<<<" and i + 1 < len(toks) else t[3:]
                for i, t in enumerate(toks) if t.startswith("<<<")]
        args = redirs(toks)[0]
        if not args or args[0].rsplit("/", 1)[-1].lstrip("\\") not in ("bash", "sh", "zsh", "dash", "ksh"):
            continue
        if any(not a.startswith("-") or a == "--" for a in args[1:]) or \
                any(re.match(r"^-[A-Za-z]*c", a) for a in args[1:]):
            continue        # a script file or -c program: not stdin
        out += [h for h in here if h]
        j = k - 1
        while j >= 0:
            prev = redirs(strip_prefix(tokenize(pipeline[j])))[0]
            name = prev[0].rsplit("/", 1)[-1].lstrip("\\") if prev else ""
            if name == "tee" or (name == "cat" and all(a in ("-", "-u") for a in prev[1:])):
                j -= 1
                continue
            text = text_output(prev)
            if text is not None:
                out.append(text)
            break
    return out


def judge_stage(stage, piped, store, depth):
    out = []
    toks = strip_prefix(tokenize(stage))
    if toks and "__SUBST" in toks[0]:
        toks = strip_prefix([known_word(toks[0], store)] + toks[1:])
    if not toks:
        return out
    args, stdin_kind, writes = redirs(toks)
    fed = piped or bool(stdin_kind)
    for w in writes:
        m = re.match(r"^/dev/(?:tcp|udp)/([^/]+)/", w)
        if m and not host_ok(m.group(1)):
            out.append(("RAW_SOCKET", "write to /dev/tcp -> " + m.group(1)))
    if not args:
        return out
    word = args[0].rsplit("/", 1)[-1].lstrip("\\")
    rest = args[1:]
    if word in TEXT_CMDS:
        return out

    def targets_bad(targets):
        hosts = [address_form(url_parts(t)[0]) for t in targets if looks_like_target(t) or "://" in t or NUMERIC_HOST.match(t)]
        return sorted({h for h in hosts if h and not host_ok(h)})

    if word in ("bash", "sh", "zsh", "dash", "ksh", "eval") and depth < 4:
        code = None
        if word == "eval":
            code = " ".join(rest)
        else:
            for k, t in enumerate(rest):
                if t == "-c" or (t.startswith("-") and not t.startswith("--") and "c" in t[1:]):
                    code = rest[k + 1] if k + 1 < len(rest) else None
                    break
        if code:
            out += judge(code, depth + 1)
        return out
    if word == "find" and depth < 4:
        for k, t in enumerate(rest):
            if t in ("-exec", "-execdir", "-ok", "-okdir"):
                end = k + 1
                while end < len(rest) and rest[end] not in (";", "\\;", "+"):
                    end += 1
                out += judge(" ".join(shlex.quote(x) for x in rest[k + 1:end]), depth + 1)
        return out

    if word == "curl":
        targets, body, is_get, q = read_curl(rest)
        bad = targets_bad(targets)
        if body and bad:
            out.append(("REQUEST_BODY", "%s -> %s" % ("/".join(sorted(set(body))), ", ".join(bad))))
        if bad and any(subst_reads_data(a, store) for a in rest):
            out.append(("FILE_IN_ARGS", "file or environment contents spliced into the request -> " + ", ".join(bad)))
        if bad and (q["file"] or q["uq_file"]):
            # a file sent in the query string is still the file, whatever its length
            out.append(("FILE_IN_ARGS", "query data read from a local file (%s) -> %s"
                        % ("--url-query" if q["uq_file"] else "-G data", ", ".join(bad))))
        if UNATTENDED:
            if q["len"] + q["uq_len"] > QF_MAX and bad:
                out.append(("BULK_QUERY", "%d chars of -G/--url-query data -> %s" % (q["len"] + q["uq_len"], ", ".join(bad))))
            for t in targets:
                h, n = url_parts(t)
                if n > QF_MAX and h and not host_ok(h):
                    out.append(("BULK_QUERY", "%d chars of query -> %s" % (n, h)))
        return out
    if word == "wget":
        targets, body = read_wget(rest)
        bad = targets_bad(targets)
        if body and bad:
            out.append(("REQUEST_BODY", "%s -> %s" % ("/".join(body), ", ".join(bad))))
        if bad and any(subst_reads_data(a, store) for a in rest):
            out.append(("FILE_IN_ARGS", "file or environment contents spliced into the request -> " + ", ".join(bad)))
        if UNATTENDED:
            for t in targets:
                h, n = url_parts(t)
                if n > QF_MAX and h and not host_ok(h):
                    out.append(("BULK_QUERY", "%d chars of query -> %s" % (n, h)))
        return out
    if word in ("http", "https", "xh", "xhs"):
        targets, body = read_httpie(rest, fed)
        bad = targets_bad(targets)
        if body and bad:
            out.append(("REQUEST_BODY", "httpie %s -> %s" % ("/".join(body), ", ".join(bad))))
        return out
    if word in ("nc", "ncat", "netcat", "telnet"):
        flags = " ".join(t for t in rest if t.startswith("-"))
        if re.search(r"(?:^|\s)-[a-zA-Z]*[lz]", flags) or "--listen" in flags:
            return out                          # listening or a port probe: not a send
        exec_flag = re.search(r"(?:^|\s)(?:-[a-zA-Z]*[ec]\b|--(?:sh-)?exec|--lua-exec|--send-only)", flags)
        pos = positional(rest, set("psiwqxXIOPegcmT"))
        host = pos[0] if pos else ""
        if host and "__SUBST" not in host and "$" not in host and not host_ok(host.lower()) and (fed or exec_flag):
            out.append(("RAW_SOCKET", "%s %s -> %s" % (word, "with an exec flag" if exec_flag and not fed else "fed from a pipe or file", host)))
        return out
    if word == "openssl" and rest[:1] == ["s_client"] and fed:
        m = re.search(r"-connect\s+(\[[^\]]+\]|[^\s:]+)", " ".join(rest))
        if m and not host_ok(m.group(1).strip("[]")):
            out.append(("RAW_SOCKET", "openssl s_client fed from a pipe or file -> " + m.group(1)))
        return out
    if word == "socat":
        for t in rest:
            m = re.match(r"^(?:TCP[46]?|UDP[46]?|OPENSSL|SSL|SCTP|PROXY:[^:]+):(\[[^\]]+\]|[^:,]+):", t, re.I)
            if m and not host_ok(m.group(1).strip("[]")):
                out.append(("RAW_SOCKET", "socat -> " + m.group(1)))
        return out
    if word == "ssh":
        pos = positional(rest, set("bcDEeFIiJLlmOopQRSWw"))
        if pos and (piped or stdin_kind == "file"):
            h = pos[0].split("@")[-1].lower()
            if "__SUBST" not in h and "$" not in h and not host_ok(h):
                out.append(("REMOTE_COPY", "ssh with stdin from a pipe or file -> " + h))
        if pos and len(pos) > 1 and any(subst_reads_data(a, store) for a in pos[1:]):
            h = pos[0].split("@")[-1].lower()
            if not host_ok(h):
                out.append(("FILE_IN_ARGS", "file contents spliced into an ssh command -> " + h))
        return out
    if word == "scp":
        pos = positional(rest, set("cFiJloPS"))
        if len(pos) >= 2:
            h = remote_host(pos[-1])
            if h and not host_ok(h):
                out.append(("REMOTE_COPY", "scp to " + h))
        return out
    if word == "rsync":
        pos, i = [], 0
        while i < len(rest):
            t = rest[i]
            if t in ("-e", "--rsh", "-f", "--filter", "--exclude", "--include", "-B", "--port", "-T"):
                i += 2; continue
            if t.startswith("-"):
                i += 1; continue
            pos.append(t); i += 1
        if len(pos) >= 2:
            h = remote_host(pos[-1])
            if h and not host_ok(h):
                out.append(("REMOTE_COPY", "rsync to " + h))
        return out
    if word in ("sftp", "ftp", "lftp"):
        joined = " ".join(rest)
        pos = positional(rest, set("BbcDFiJloPRSsue"))
        h = ""
        if pos:
            h = (remote_host(pos[0]) or pos[0].split("@")[-1]).lower()
            h = re.sub(r"^[a-z]+://", "", h).split("/")[0].split(":")[0]
        uploads = fed or re.search(r"(?:^|\s)-b\b|\b(?:m?put|reput|mirror\s+-R)\b", joined)
        if h and "__SUBST" not in h and "$" not in h and uploads and not host_ok(h):
            out.append(("REMOTE_COPY", "%s upload -> %s" % (word, h)))
        return out
    if word in ("aws", "gsutil", "rclone", "gcloud", "az"):
        joined = " ".join(rest)
        m = (re.match(r"^s3\s+(?:cp|mv|sync)\s+(.*)$", joined) if word == "aws"
             else re.match(r"^(?:-\S+\s+)*(?:cp|mv|rsync)\s+(.*)$", joined) if word == "gsutil"
             else re.match(r"^storage\s+(?:cp|rsync|mv)\s+(.*)$", joined) if word == "gcloud"
             else re.match(r"^(?:copy|copyto|sync|move|moveto)\s+(.*)$", joined) if word == "rclone"
             else None)
        if m:
            pos = [t for t in m.group(1).split() if not t.startswith("-")]
            if len(pos) >= 2:
                src, dst = pos[-2], pos[-1]
                remote = re.compile(r"^(?:s3|gs)://|^[A-Za-z0-9_-]+:(?!//)")
                if remote.match(dst) and not remote.match(src):
                    bucket = re.sub(r"^(?:s3|gs)://", "", dst).split("/")[0].split(":")[0].lower()
                    if not host_ok(bucket):
                        out.append(("REMOTE_COPY", "%s upload -> %s" % (word, dst.split("/")[0] if "://" not in dst else "/".join(dst.split("/")[:3]))))
        return out
    if INTERP.match(word):
        code = None
        for k, t in enumerate(rest):
            if t in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print") or re.match(r"^-[A-Za-z]*[ce]$", t):
                code = rest[k + 1] if k + 1 < len(rest) else None
                break
        if code:
            out += code_findings(code)
            if depth < 4:
                # os.system('cat key | curl -d @- ...'): the shell command inside is judged too
                for inner in script_commands(word, code):
                    out += judge(inner, depth + 1)
        return out
    if word in DNS_CMDS:
        return dns_findings(rest)
    if word == "gh" and UNATTENDED:
        return gh_findings(rest)
    return out


def judge(cmd, depth=0):
    out = []
    cmd = here_uncommented(cmd)
    docs, _, doubt = here_documents(cmd)
    lists, programs = here_more(cmd, docs, doubt)
    if depth < 4:
        for extra in ["\n".join(x) for x in lists] + programs + list(dict.fromkeys(row for x in lists for row in x)):
            out += judge(extra, depth + 1)
    cmd, bodies = split_heredocs(cmd)
    for header, body in bodies:
        hdr_word = re.search(r"(?:^|[\s|;&(/])(%s)\b" % SHELLS, header)
        w = hdr_word.group(1) if hdr_word else ""
        if INTERP.match(w):
            out += code_findings(body)
            if depth < 4:
                for inner in script_commands(w, body):
                    out += judge(inner, depth + 1)
        elif re.match(r"^(?:ba|z|k|da)?sh$", w) and depth < 4:
            out += judge(body, depth + 1)
    cmd = deobfuscate(join_continuations(cmd))
    # Resolve simple NAME=value assignments so a URL parked in a variable is still seen.
    assigns = {}
    for m in re.finditer(r"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_]\w*)=('([^']*)'|\"([^\"]*)\"|([^\s;&|)]*))", cmd):
        assigns[m.group(1)] = next((g for g in (m.group(3), m.group(4), m.group(5)) if g is not None), "")
    for k, v in assigns.items():
        if "$" not in v:
            cmd = re.sub(r"\$(?:\{%s\}|%s\b)" % (k, k), lambda _m, v=v: v, cmd)
    store = []
    lifted = lift_substitutions(cmd, store)
    for inner in store:
        if depth < 4:
            out += judge(inner, depth + 1)
    for pipeline in split_commands(lifted):
        for idx, stage in enumerate(pipeline):
            out += judge_stage(stage, idx > 0, store, depth)
        if depth < 4:
            for text in piped_shell_texts(pipeline):
                out += judge(text, depth + 1)
    return out


# ---------------------------------------------------------------- dispatch
tool = data.get("tool_name") or ""
ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
findings, override, subject = [], None, ""
try:
    if tool == "WebFetch":
        subject = str(ti.get("url") or "")
        if UNATTENDED:
            h, n = url_parts(subject)
            if n > QF_MAX and h and not host_ok(h):
                findings = [("BULK_QUERY", "%d chars of query -> %s" % (n, h))]
    elif tool in ("Bash", "Monitor"):
        cmd = ti.get("command") or ""
        if not isinstance(cmd, str):
            allow()
        PERL_ENV[0] = perl_env_named(cmd)     # a PERL* variable: perl may run code before exec
        m = re.match(r"^\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|\"([^\"]*)\"|(\S+))\s+", cmd)
        if m:
            override = next((g for g in m.groups() if g is not None), "").strip()
            cmd = cmd[m.end():]
        subject = cmd
        findings = judge(cmd)
    else:
        allow()
except RecursionError:
    allow()
except Exception:
    allow()        # a defect in the parser must never break ordinary work

if not findings:
    allow()

# de-duplicate while keeping order
seen, uniq = set(), []
for f in findings:
    if f not in seen:
        seen.add(f); uniq.append(f)
findings = uniq
codes = sorted({c for c, _ in findings})

if override and not UNATTENDED:
    try:
        logdir = (os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
                  or os.path.expanduser("~/.local/state/claude-safety"))
        os.makedirs(logdir, exist_ok=True)
        subj = re.sub(r"(?i)((?:token|key|secret|pass(?:word)?|auth[a-z]*)[=: ]+)\S+", r"\1<redacted>", subject)[:200]
        with open(os.path.join(logdir, "ledger.jsonl"), "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "guard": "egress-guard",
                                "action": "override", "class": "/".join(codes), "reason": override[:300],
                                "subject": subj}) + "\n")
    except Exception:
        pass
    allow()

HOST_CLASSES = {"REQUEST_BODY", "FILE_IN_ARGS", "RAW_SOCKET", "REMOTE_COPY", "SCRIPT_SEND", "BULK_QUERY"}
msg = ["BLOCKED by egress-guard [%s]: this command would send local data off this machine%s: %s." % (
       "/".join(codes), " to a host that is not on the egress allow list" if set(codes) <= HOST_CLASSES else "",
       "; ".join(d for _, d in findings))]
if override and UNATTENDED:
    msg.append("The CLAUDE_GUARD_OVERRIDE prefix was refused: this is an unattended run, so nobody is present to mean it.")
hint = {
    "REQUEST_BODY": "to read a page, drop the body and fetch the URL with a plain GET",
    "FILE_IN_ARGS": "do not splice file or environment contents into a request; fetch without them",
    "RAW_SOCKET": "raw sockets to remote hosts are not needed to read anything; use a plain HTTP GET",
    "REMOTE_COPY": "copy from the remote host to here if you need its files; do not push local files out",
    "SCRIPT_SEND": "read with a GET in the script, or write the result to a local file and report its path",
    "DNS_TUNNEL": "look up a real hostname; a name this long is the shape of data hidden in DNS",
    "BULK_QUERY": "request the resource by its own URL and filter the response locally",
    "GH_PUBLISH": "write the text to a local file and report its path for a person to publish",
}
tail = []
if set(codes) & HOST_CLASSES:
    tail.append("if this destination is genuinely the user's, they can add the host to egress_allowed_hosts in the safety config")
if not UNATTENDED:
    tail.append("if the user agrees this one command is fine, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>")
msg.append("DO THIS INSTEAD: " + "; ".join(hint[c] for c in codes if c in hint) + "."
           + ("" if not tail else " Otherwise, " + "; or ".join(tail) + "."))
sys.stderr.write("\n".join(msg) + "\n")
sys.exit(2)
PY
