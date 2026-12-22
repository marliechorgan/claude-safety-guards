#!/bin/bash
# remote-data-guard.sh: PreToolUse(Bash) guard against destroying cloud resources and wiping databases.
#
# A file deleted by mistake can often be rebuilt. A terminated server, a dropped table or a destroyed
# stack usually cannot, and the command that does it looks like any other. This guard names the effect,
# not the spelling: an irreversible delete, terminate, destroy, purge or wipe of a remote resource, or of
# a whole database, table, bucket, cluster, queue, volume, project or DNS zone. It reads each tool's own
# grammar (the verb, the object, where the command points) after wrappers, shells and variables.
#
# Blocks:
#   CLOUD-DELETE   aws, gcloud, gsutil, bq, az, doctl, flyctl, vercel, heroku, railway, supabase,
#                  wrangler, netlify, firebase, gh repo delete, kubectl, helm and others
#   INFRA-DESTROY  terraform, tofu, terragrunt, pulumi, cdk, serverless, sam, sst
#   DATABASE-WIPE  DROP, TRUNCATE and DELETE with no WHERE through psql, mysql, sqlite3 and others; dropdb;
#                  redis FLUSHALL; mongosh dropDatabase; prisma, rails, django and other resets
#   VOLUME-WIPE    docker volume rm and prune, compose down -v, system prune --volumes
#   API-DELETE     curl, wget, httpie and gh api deletes sent to a cloud provider's API, GraphQL included
#
# Where a database command points decides the verdict:
#   on this machine   (a loopback address, a unix socket, a server inside a local container, a local
#                     emulator, a kind or minikube context): allowed
#   somewhere else    blocked
#   not shown         (no address, or one held in a variable the command does not set: an environment
#                     variable or a config file can point anywhere): blocked, unless the database has a
#                     throwaway name such as shop_test. The message says how to name a local server.
# Lists, plans, dry runs, one named object, one row and one pod are allowed. docs/limits.md has the rest.
#
# Settings (CONTRACT.md): remote_delete_guard false switches this guard off; remote_delete_allowed lists
# targets that may be deleted.
#
# Credit. The list of commands worth stopping was drawn up with the help of two projects' rules:
#   shellfirm (https://github.com/kaplanelad/shellfirm), Copyright 2022 Elad Kaplan, Apache License 2.0:
#     the check files for aws, azure, gcp, kubernetes, terraform, database, psql, mysql, mongodb, redis,
#     docker, github, heroku, flyio, vercel and netlify, read 21 December 2026. Its regular expressions are
#     not copied. CHANGES: which commands count was re-expressed as the tables and parsers below, narrowed
#     to irreversible deletes, and judged by where the command points.
#   cc-safety-net rulebooks (https://github.com/cc-safety-net/rulebooks), Copyright (c) 2026 J Liew, MIT:
#     the aws, gcloud, azure and terraform rulebooks, for their command paths and safe previews.
# Both licences are in guards/THIRD-PARTY-LICENSES.txt. This file is MIT.
#
# Contract (CONTRACT.md): exit 0 allows, exit 2 blocks with a message on stderr. A command it cannot
# parse is allowed. CLAUDE_GUARD_OVERRIDE='reason' lets one command through when a person is present;
# it is refused when CLAUDE_SAFETY_UNATTENDED=1.
RDG_CFG="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/../lib/safety-config.py"
export RDG_CFG
HOOK_INPUT="$(cat)"
# The payload goes on fd 3 so a large command never hits the argument-size limit.
python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import fnmatch, json, os, re, shlex, subprocess, sys, tempfile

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
        "BLOCKED by remote-data-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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


# ---------------------------------------------------------------- a small shell reader
# Adapted from credential-guard.sh: words keep their text, quoting and command substitutions.
OPS = ("&&", "||", ";;", "|&", ";", "&", "|", "\n", "(", ")")
REDIR = re.compile(r"(\d*|&)(>>|>\||>&|>|<<<|<<-|<<|<>|<&|<)")


class Word(object):
    __slots__ = ("text", "subs", "quoted")

    def __init__(self, text=""):
        self.text, self.subs, self.quoted = text, [], False


def close_of(s, i):
    """Index just past the ) that closes a $( whose body starts at i; ValueError when there is none."""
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
            depth += (ch == "(") - (ch == ")")
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("open substitution")


def find_or_raise(s, ch, i):
    j = s.find(ch, i)
    if j < 0:
        raise ValueError("open quote")
    return j


def substitution(s, i, w):
    """Read $(...) or `...` at i into w; the index after it, or None when there is none at i."""
    if s.startswith("$(", i):
        k = close_of(s, i + 2)
        w.subs.append(s[i + 2:k - 1])
    elif s[i] == "`":
        k = find_or_raise(s, "`", i + 1) + 1
        w.subs.append(s[i + 1:k - 1])
    else:
        return None
    w.text += s[i:k]
    return k


def ansi_c(body):
    try:
        return body.encode("latin-1", "backslashreplace").decode("unicode_escape")
    except Exception:
        return body


def tokenize(s):
    """[("W", Word) | ("OP", op) | ("R", redirect, fd)]; ValueError when the text cannot be split."""
    toks, i, n = [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch in " \t\r":
            i += 1
            continue
        if s.startswith("\\\n", i):
            i += 2
            continue
        if ch == "#" and (i == 0 or s[i - 1] in " \t\n;&|()"):
            while i < n and s[i] != "\n":
                i += 1
            continue
        if s.startswith(("<(", ">("), i):
            k = close_of(s, i + 2)
            w = Word("/dev/fd/63")
            w.subs.append(s[i + 2:k - 1])
            toks.append(("W", w))
            i = k
            continue
        m = REDIR.match(s, i)
        if m:
            toks.append(("R", m.group(2), m.group(1)))
            i = m.end()
            continue
        op = next((o for o in OPS if s.startswith(o, i)), None)
        if op:
            toks.append(("OP", op))
            i += len(op)
            continue
        w = Word()
        while i < n and s[i] not in " \t\r\n;&|()<>":
            ch = s[i]
            if ch == "\\":
                if s[i + 1:i + 2] != "\n":
                    w.text += s[i + 1:i + 2]
                i += 2
            elif ch == "'":
                k = find_or_raise(s, "'", i + 1)
                w.text += s[i + 1:k]
                w.quoted = True
                i = k + 1
            elif s.startswith("$'", i):
                k = i + 2
                while k < n and s[k] != "'":
                    k += 2 if s[k] == "\\" else 1
                if k >= n:
                    raise ValueError("open quote")
                w.text += ansi_c(s[i + 2:k])
                w.quoted = True
                i = k + 1
            elif ch == '"' or s.startswith('$"', i):
                i += 1 if ch == '"' else 2
                w.quoted = True
                while i < n and s[i] != '"':
                    if s[i] == "\\" and i + 1 < n:
                        if s[i + 1] != "\n":
                            w.text += s[i + 1] if s[i + 1] in '$`"\\' else s[i:i + 2]
                        i += 2
                        continue
                    k = substitution(s, i, w)
                    if k is None:
                        w.text += s[i]
                        k = i + 1
                    i = k
                if i >= n:
                    raise ValueError("open quote")
                i += 1
            else:
                k = substitution(s, i, w)
                if k is None:
                    w.text += ch
                    k = i + 1
                i = k
        toks.append(("W", w))
    return toks


HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)\\?([A-Za-z_][\w.-]*)\2")


def split_heredocs(s):
    """(shell text without heredoc bodies, bodies in order). A body with no end line is read as text for the
    command and is left in the shell text too, since what looked like a heredoc may not have been one."""
    out, bodies, rows, k = [], [], s.split("\n"), 0
    while k < len(rows):
        line = rows[k]
        out.append(line)
        k += 1
        for m in HEREDOC.finditer(line):
            e = k
            while e < len(rows) and (rows[e].lstrip("\t") if m.group(1) else rows[e]) != m.group(3):
                e += 1
            bodies.append("\n".join(rows[k:e]))
            if e < len(rows):
                k = e + 1
    return "\n".join(out), bodies


VAR = re.compile(r"\$\{(\w+)(?::?-([^{}]*))?\}|\$(\w+)")
VALUE_CAP = 65536                      # characters one word may take in from its variables: past it a value is unknown
EXPAND_LEFT = [64 * MAX_COMMAND]       # characters all expansions in one command may take in


def resolve(text, env):
    """text with the variables this command set filled in; any other $NAME stays as written."""
    if "$" not in text:
        return text
    room = [VALUE_CAP]

    def sub(m):
        name = m.group(1) or m.group(3)
        val = env.get(name)
        if val is None or len(val) > room[0]:
            return m.group(0)
        room[0] -= len(val)
        EXPAND_LEFT[0] -= len(val)
        if EXPAND_LEFT[0] < 0:
            too_complex("its variables expand to more text than this guard reads")
        return val
    return VAR.sub(sub, text)


def unknown(text):
    return "$" in text or "`" in text


# ---------------------------------------------------------------- where a command points
LOCAL, UNKNOWN, REMOTE = "local", "unknown", "remote"
LOOPBACK = re.compile(r"(127(\.\d{1,3}){1,3}|localhost|[\w.-]+\.localhost|::1|0\.0\.0\.0|0:0:0:0:0:0:0:1"
                      r"|host\.docker\.internal)\.?", re.I)
THROWAWAY = {"test", "tests", "testing", "tmp", "temp", "scratch", "sandbox", "ci", "e2e", "throwaway", "disposable"}
DEV = {"dev", "development", "local"}
LIVE = {"prod", "production", "live", "main", "master", "staging", "primary"}
LOCAL_CONTEXT = re.compile(r"kind-.+|k3d-.+|minikube|docker-desktop|docker-for-desktop|rancher-desktop"
                           r"|colima(-.+)?|orbstack|microk8s")


def throwaway(name, dev=False):
    """True when a name says it is disposable: shop_test, ci-1234. A name that also says prod does not."""
    parts = set(re.split(r"[^a-z0-9]+", name.lower()))
    return bool(parts & (THROWAWAY | DEV if dev else THROWAWAY)) and not parts & LIVE


def host_loc(host):
    """Where one host name is. An empty or unresolved one is unknown."""
    host = host.strip()
    if not host or unknown(host):
        return UNKNOWN
    if host.startswith(("/", "@/")):
        return LOCAL                    # a unix socket
    if host.startswith("["):
        host = host[1:].split("]")[0]
    elif host.count(":") == 1:
        host = host.split(":")[0]
    return LOCAL if LOOPBACK.fullmatch(host) else REMOTE


def merge(locs):
    """One place from several: local only when every address given is local."""
    locs = list(locs)
    if REMOTE in locs:
        return REMOTE
    return LOCAL if locs and UNKNOWN not in locs else UNKNOWN


URL = re.compile(r"(?:jdbc:)?([a-z][a-z0-9+.-]*)://([^/?#]*)([^?#]*)(?:\?([^#]*))?", re.I | re.S)


def url_parts(url):
    """(place, host, database name) of a URL, or None when the text is not one."""
    if re.match(r"(file:|sqlite3?:(//)?)", url, re.I):
        return LOCAL, "", ""
    m = URL.match(url)
    if not m:
        return None
    net = m.group(2).rsplit("@", 1)[-1]
    hosts = [h for h in net.split(",") if h]
    hosts += re.findall(r"(?:^|&)host(?:addr)?=([^&]*)", (m.group(4) or "").replace("%2F", "/").replace("%2f", "/"))
    return merge(host_loc(h) for h in hosts), ",".join(hosts), m.group(3).strip("/").split("/")[0]


# ---------------------------------------------------------------- findings
class Ctx(object):
    """What the command has said so far: variables, folder, cluster, and where its commands run."""

    def __init__(self, cwd, env=None, where="", feed=None):
        self.cwd, self.env, self.where, self.feed = cwd, dict(env or {}), where, feed
        self.kube, self.tunnel, self.plans, self.dbhint = None, False, set(), ""

    def child(self, where=None):
        c = Ctx(self.cwd, self.env, self.where if where is None or self.where == REMOTE else where, self.feed)
        c.kube, c.tunnel, c.plans, c.dbhint = self.kube, self.tunnel, self.plans, self.dbhint
        return c

    def place(self, loc):
        """Adjust an address for where the command runs: localhost on another machine is not local, a
        server inside a local container is, and a forwarded local port can lead anywhere."""
        if self.where == REMOTE:
            return REMOTE
        if loc == LOCAL and self.tunnel:
            return UNKNOWN
        if loc == UNKNOWN and self.where == "container":
            return LOCAL
        return loc


FINDINGS = []     # (class, what it does, targets, scopes, advice)
CLOUD, INFRA, DATABASE, VOLUME, API = "CLOUD-DELETE", "INFRA-DESTROY", "DATABASE-WIPE", "VOLUME-WIPE", "API-DELETE"
LIST_FIRST = "show the person what it would delete (a list, a plan or a dry run is allowed) and"


def add(cls, what, targets=(), scopes=(), advice=LIST_FIRST):
    FINDINGS.append((cls, what, [t for t in targets if t], ["%s=%s" % (k, v) for k, v in scopes if v and not unknown(v)], advice))


def parse(args, takes, longs=()):
    """getopt-style reading: ([(option, value or None)], operands). takes: options that use the next word.
    longs: long options to complete from an unambiguous start (--comm for --command)."""
    opts, rest, i = [], [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            rest += args[i:]
            break
        if len(a) < 2 or a[0] != "-":
            rest.append(a)
            continue
        name, eq, val = a.partition("=")
        if a.startswith("--") or name in takes or not longs:
            if longs and a.startswith("--") and name not in longs:
                hits = [x for x in longs if x.startswith(name)]
                name = hits[0] if len(hits) == 1 else name
            if eq:
                opts.append((name, val))
            elif name in takes and i < len(args):
                opts.append((name, args[i]))
                i += 1
            else:
                opts.append((name, None))
            continue
        for j, c in enumerate(a[1:], 1):          # a cluster of short options: -tAc 'SQL', -hlocalhost
            if "-" + c in takes:
                val = a[j + 1:]
                if not val and i < len(args):
                    val, i = args[i], i + 1
                opts.append(("-" + c, val))
                break
            opts.append(("-" + c, None))
    return opts, rest


def values(opts, *names):
    return [v for k, v in opts if k in names and v is not None]


def scope(opts, *names):
    """The value of an option that says which account a command acts on; '' when two values disagree."""
    vals = set(values(opts, *names))
    return vals.pop() if len(vals) == 1 else ""


def has(opts, *names):
    return any(k in names for k, _ in opts)


def switched(args, on, off=()):
    """True when the last of a flag's spellings turns it on (--dry-run=client; not --dry-run=none)."""
    state = False
    for a in args:
        name, eq, val = a.partition("=")
        if name in on:
            state = val.lower() not in ("none", "false", "0", "f") if eq else True
        elif name in off:
            state = False
    return state


def asks_help(args):
    return "--help" in args or "-help" in args or args[:1] == ["help"] or args[-1:] == ["help"]


# ---------------------------------------------------------------- SQL
SQL_NOISE = re.compile(r"--[^\n]*|/\*(?!!).*?\*/|'(?:[^']|'')*'", re.S)
SQL_NOISE_ESC = re.compile(r"--[^\n]*|/\*(?!!).*?\*/|'(?:[^'\\]|\\.|'')*'", re.S)
SQL_NAME = r"[\w.\"`\[\]$-]+"
DROP_SQL = re.compile(r"DROP (DATABASE|SCHEMA|TABLE|KEYSPACE|TABLESPACE|COLUMNFAMILY|OWNED BY) (?:IF EXISTS )?(.+)", re.I)
TRUNCATE_SQL = re.compile(r"TRUNCATE (?:TABLE )?(?:IF EXISTS )?(?:ONLY )?(%s(?: ?, ?%s)*)(?: |$)" % (SQL_NAME, SQL_NAME), re.I)
DELETE_SQL = re.compile(r"DELETE FROM (?:ONLY )?(%s)(.*)" % SQL_NAME, re.I)
NARROWS = re.compile(r"\b(WHERE|LIMIT|USING|JOIN)\b", re.I)
ALWAYS = re.compile(r"\bWHERE \(?(1 ?= ?1|TRUE|1)\)?(?= ?(;|\)|RETURNING|$))", re.I)
DO_SQL = re.compile(r"\b(DROP\s+(?:TABLE|SCHEMA|DATABASE|OWNED)|TRUNCATE)\s+(%s)" % SQL_NAME, re.I)
TXN = re.compile(r"(BEGIN|START TRANSACTION|COMMIT|END|ROLLBACK)\b(?! TO\b)", re.I)


def sql_wipes(text, rollback=True):
    """[(what, database names or [])] for each statement that drops or empties a whole table or database."""
    out, seen = [], set()
    for noise in (SQL_NOISE, SQL_NOISE_ESC) if "\\'" in text else (SQL_NOISE,):
        blocks = re.findall(r"\bDO\s+(?:LANGUAGE\s+\w+\s+)?\$(\w*)\$(.*?)\$\1\$", text, re.S | re.I)
        plain = re.sub(r"\$(\w*)\$.*?\$\1\$", "''", text, flags=re.S)
        plain = noise.sub(lambda m: "''" if m.group(0)[0] == "'" else " ", plain)
        plain = re.sub(r"/\*!\d*|\*/", " ", plain)
        found, open_txn, temp = [], None, set()
        for _, body in blocks:
            found += [("`%s %s`" % (" ".join(v.upper().split()), n), []) for v, n in DO_SQL.findall(noise.sub("''", body))]
        for raw in re.split(r";|^\s*GO\s*$", plain, flags=re.M | re.I):
            st = " ".join(l for l in raw.split("\n") if not l.lstrip().startswith(("\\", ".")))
            st = " ".join(st.split()).lstrip("( ")
            m = TXN.match(st)
            if m:
                word = m.group(1).upper()
                if word in ("BEGIN", "START TRANSACTION"):
                    open_txn = len(found)
                    st = st[m.end():].lstrip()          # BEGIN and a statement with no ; between
                elif word == "ROLLBACK" and open_txn is not None and rollback:
                    del found[open_txn:]
                    open_txn = None
                else:
                    open_txn = None
            m = re.match(r"CREATE (?:GLOBAL |LOCAL )?TEMP(?:ORARY)? TABLE (?:IF NOT EXISTS )?(%s)" % SQL_NAME, st, re.I)
            if m:
                temp.add(m.group(1).lower())
            m = re.match(r"EXPLAIN (?:\([^)]*\bANALY[SZ]E\b[^)]*\)|ANALY[SZ]E)(?: VERBOSE)? ", st, re.I)
            if m:
                st = st[m.end():]
            m = DROP_SQL.match(st)
            if m:
                kind = m.group(1).upper()
                names = [x.strip(' "`[]') for x in re.sub(r" (CASCADE|RESTRICT|WITH|PURGE)\b.*", "", m.group(2), flags=re.I).split(",")]
                if kind != "TABLE" or not all(x.lower() in temp for x in names):
                    found.append(("`DROP %s %s`" % (kind, ", ".join(names)[:80]), names if kind == "DATABASE" else []))
                continue
            m = TRUNCATE_SQL.match(st)
            if m:
                found.append(("`TRUNCATE %s`" % m.group(1)[:80], []))
                continue
            for m in DELETE_SQL.finditer(st) if re.match(r"(DELETE|WITH) ", st, re.I) else ():
                tail = m.group(2).split(")")[0] if st[:1] in "Ww" else m.group(2)
                if not NARROWS.search(tail) or ALWAYS.search(tail):
                    found.append(("`DELETE FROM %s` with no WHERE" % m.group(1)[:80], []))
        for f in found:
            if f[0] not in seen:
                seen.add(f[0])
                out.append(f)
    return out


def judge_db(ctx, tool, loc, host, names, wipes, advice, scopes=()):
    """Findings for wipes sent to one server. names: the databases the command connects to."""
    loc = ctx.place(loc)
    if loc == LOCAL:
        return
    for what, own in wipes:
        dbs = own or names
        if loc == UNKNOWN and dbs and all(throwaway(d, dev=True) for d in dbs):
            continue
        where = "on another machine" if loc == REMOTE else "on a server the command does not name"
        add(DATABASE, "%s through `%s` %s" % (what, tool, where), dbs, [("host", host), ("database", dbs[0] if len(dbs) == 1 else "")] + list(scopes),
            advice if loc == UNKNOWN else "take a backup, and")


# SQL clients: options that use the next word, then the options that carry host, database and SQL.
PSQL_LONG = ("--command", "--dbname", "--file", "--host", "--port", "--username", "--variable", "--set", "--output", "--log-file",
             "--field-separator", "--record-separator", "--pset", "--table-attr")
MYSQL_LONG = ("--host", "--port", "--user", "--database", "--execute", "--socket", "--protocol", "--delimiter", "--init-command",
              "--default-character-set", "--defaults-file", "--ssl-mode")
SQL_CLIENTS = {
    "psql": ("-c -d -f -h -p -U -v -o -L -F -R -T -P", PSQL_LONG, "-h --host", "-d --dbname", "-c --command", "PGHOST PGHOSTADDR", "PGDATABASE"),
    "mysql": ("-h -P -u -D -e -S", MYSQL_LONG, "-h --host -S --socket", "-D --database", "-e --execute --init-command", "MYSQL_HOST", ""),
    "sqlcmd": ("-S -d -Q -q -U -P -i -o -v", ("--server", "--database-name", "--query", "--initial-query"), "-S --server", "-d --database-name", "-Q -q --query --initial-query", "SQLCMDSERVER", "SQLCMDDBNAME"),
    "clickhouse-client": ("-h -d -q -u --host --port --database --query --user --password --queries-file", (), "-h --host", "-d --database", "-q --query", "CLICKHOUSE_HOST", ""),
    "cqlsh": ("-e -f -u -p -k", ("--execute", "--file", "--username", "--password", "--keyspace"), "", "-k --keyspace", "-e --execute", "CQLSH_HOST", ""),
    "cockroach": ("-e -d -u -p", ("--execute", "--url", "--host", "--database", "--user", "--port"), "--host", "-d --database", "-e --execute", "COCKROACH_HOST", ""),
}
SQL_CLIENTS["pgcli"] = SQL_CLIENTS["psql"]
SQL_CLIENTS["mariadb"] = SQL_CLIENTS["mycli"] = SQL_CLIENTS["mysql"]
NAME_IT = "if this is a database on this machine, say so in the command: "
NAME_PG = NAME_IT + "`-h localhost`. If it is not, take a backup, and"


def do_sql_client(name, args, ctx, feed):
    takes, longs, host_o, db_o, sql_o, host_env, db_env = SQL_CLIENTS[name]
    opts, ops = parse(args, set(takes.split()) | set(longs), longs)
    locs, hosts, dbs = [], values(opts, *host_o.split()), values(opts, *db_o.split())
    if name == "cockroach":
        if ops[:1] != ["sql"]:
            return
        ops, dbs = ops[1:], dbs + values(opts, "--url")
    if name == "cqlsh":
        hosts, ops = ops[:1], []
    if not hosts:
        hosts = [ctx.env[k] for k in host_env.split() if k in ctx.env]
    names = []
    for d in dbs + ops[:1] + ([ctx.env[db_env]] if db_env in ctx.env and not dbs + ops else []):
        u = url_parts(d)
        if u:
            locs.append(u[0])
            hosts += [u[1]] if u[0] != LOCAL else []
            names.append(u[2])
        elif "=" in d:                                      # host=... dbname=...
            pairs = dict(p.split("=", 1) for p in d.split() if "=" in p)
            locs.append(host_loc(pairs.get("host", pairs.get("hostaddr", ""))))
            names.append(pairs.get("dbname", ""))
        elif unknown(d):
            locs.append(UNKNOWN)
            names.append(d)
        else:
            names.append(d)
    locs += [host_loc(h[4:] if h.startswith("tcp:") else h) for h in hosts]
    wipes, mysql = [], SQL_CLIENTS[name] is SQL_CLIENTS["mysql"]
    for text in values(opts, *sql_o.split()) or ([feed] if feed else []):
        found = sql_wipes(text, rollback=not mysql)
        wipes += found
        for to, more in re.findall(r"^\s*(?:\\c(?:onnect)?|USE)\s+([^\s;]+)([^\n;]*)", text, re.M | re.I):    # moves to another database
            names.append(to.strip("\"`'"))
            locs += [UNKNOWN] if more.strip() or "://" in to or "=" in to else []
        if mysql:                                               # DROP TABLE shop.orders names a database
            names += [q for what, _ in found for q in re.findall(r"([\w$-]+)[`\"]?\.[`\"]?[\w$-]+", what)]
    judge_db(ctx, name, merge(locs), hosts[-1] if hosts else "", [n for n in names if n], wipes, NAME_PG)


def do_file_db(name, args, ctx, feed):
    """sqlite3 and duckdb: the database is a file. Inside delete_allowed_roots (the session folder
    and temp) it is ordinary work, the line command-guard draws for deletes."""
    ops = [a for a in args if not a.startswith("-") or a == "-"]
    path, texts = (ops[0] if ops else ""), ops[1:] + ([feed] if feed else [])
    wipes = [w for t in texts for w in sql_wipes(t)]
    if not wipes:
        return
    if ctx.where == REMOTE or path.startswith("md:"):
        loc = REMOTE
    elif unknown(path):
        loc = UNKNOWN
    else:
        full = os.path.normpath(os.path.join(ctx.cwd or "/", os.path.expanduser(path.replace("file:", "", 1))))
        roots = setting("delete_allowed_roots") or [SESSION_CWD, "/tmp", "/private/tmp", os.environ.get("TMPDIR") or tempfile.gettempdir()]
        inside = any(full == r or full.startswith(r.rstrip("/") + "/") for r in map(os.path.normpath, filter(None, roots)))
        loc = LOCAL if not path or path.startswith(":memory:") or inside else UNKNOWN
        path = path if unknown(path) else full
    if loc != LOCAL:
        base = os.path.basename(path)
        if not (loc == UNKNOWN and throwaway(base, dev=True)):
            for what, _ in wipes:
                add(DATABASE, "%s in %s, a database file outside the session folder" % (what, path), [path], (), "copy the file first, and")


def do_pg_admin(name, args, ctx, feed):
    if name == "mysqladmin":
        opts, ops = parse(args, set("-h -P -u -S --host --port --user --socket".split()), MYSQL_LONG)
        if "drop" not in ops:
            return
        ops = ops[ops.index("drop") + 1:]
    else:
        opts, ops = parse(args, set("-h -p -U --host --port --username --maintenance-db".split()),
                          ("--host", "--port", "--username", "--maintenance-db", "--if-exists", "--force"))
        if has(opts, "--help", "--version"):
            return
    hosts = values(opts, "-h", "--host", "-S", "--socket") or [ctx.env[k] for k in ("PGHOST", "MYSQL_HOST") if k in ctx.env]
    urls = [url_parts(v) for v in values(opts, "--maintenance-db")]
    locs = [host_loc(h) for h in hosts] + [u[0] for u in urls if u]
    if ops:
        judge_db(ctx, name, merge(locs), hosts[-1] if hosts else "", ops[:1], [("dropping the database %s" % ops[0], ops[:1])], NAME_PG)


REDIS_TAKES = set("-h -p -s -a -u -r -i -n -d -D -t -X --user --pass --pattern --sni --cacert --cert --key --count --type".split())


def do_redis(name, args, ctx, feed):
    opts, i = [], 0
    while i < len(args) and args[i].startswith("-") and len(args[i]) > 1:    # options end at the command word
        opts.append((args[i], args[i + 1] if args[i] in REDIS_TAKES and i + 1 < len(args) else None))
        i += 2 if args[i] in REDIS_TAKES else 1
    cmd = args[i:]
    urls = [url_parts(u) or (UNKNOWN, "", "") for u in values(opts, "-u")]
    hosts = values(opts, "-h", "-s")
    loc = merge([host_loc(h) for h in hosts] + [u[0] for u in urls])
    lines = [cmd] if cmd else [l.split() for l in (feed or "").split("\n")]
    wipes = []
    for l in lines:
        word = l[0].lower() if l else ""
        if word in ("flushall", "flushdb"):
            wipes.append(("`%s`, which empties the store," % word.upper(), []))
        elif word in ("eval", "eval_ro") and re.search(r"flush(all|db)", " ".join(l), re.I):
            wipes.append(("a script that empties the store", []))
        elif word in ("del", "unlink") and ctx.feed == "every-key":
            wipes.append(("deleting every key", []))
    host = (hosts + [u[1] for u in urls] + [""])[0]
    judge_db(ctx, name, loc, host, [], wipes, NAME_IT + "`-h 127.0.0.1`. If it is not, show the person what it holds, and")


def lists_every_redis_key(name, args):
    low = [a.lower() for a in args]
    if name not in ("redis-cli", "valkey-cli", "keydb-cli"):
        return False
    pats = [low[i + 1] for i, a in enumerate(low[:-1]) if a in ("keys", "--pattern")]
    return bool(pats or "--scan" in low) and all(p == "*" for p in pats)


MONGO_JS = (
    (re.compile(r"\.\s*dropDatabase\s*\("), "dropping the database"),
    (re.compile(r"\.\s*drop\s*\(\s*(\{[^}]*\}\s*)?\)"), "dropping a collection"),
    (re.compile(r"\.\s*(deleteMany|remove)\s*\(\s*(\{\s*\}\s*)?[,)]"), "deleting every document in a collection"),
    (re.compile(r"\.\s*(runCommand|adminCommand)\s*\(\s*\{\s*['\"]?(dropDatabase|drop)['\"]?\s*:"), "dropping a database or collection"),
)


def do_mongo(name, args, ctx, feed):
    opts, ops = parse(args, set("--eval --host --port -u -p --username --password --authenticationDatabase --file -f --apiVersion".split()))
    dbs, locs, names, hosts = [o for o in ops if not o.endswith(".js")][:1], [], [], values(opts, "--host")
    for d in dbs:
        u = url_parts(d)
        if u:
            locs.append(u[0])
            hosts.append(u[1])
            names.append(u[2])
        elif "/" in d or ":" in d:
            hosts.append(d.split("/")[0])
            names.append(d.split("/", 1)[-1])
        else:
            locs += [UNKNOWN] if unknown(d) else []
            names.append(d)
    locs += [host_loc(h) for h in hosts]
    js = "\n".join(values(opts, "--eval") or [feed or ""])
    names += re.findall(r"\b(?:getSiblingDB|getDB)\s*\(\s*['\"]([^'\"]*)", js) + re.findall(r"^\s*use\s+([\w-]+)", js, re.M)
    wipes = [(what, []) for rx, what in MONGO_JS if rx.search(js)]
    judge_db(ctx, name, merge(locs), hosts[-1] if hosts else "", [n for n in names if n], wipes,
             NAME_IT + "`mongosh mongodb://localhost/NAME`. If it is not, take a backup, and")


# ---------------------------------------------------------------- frameworks and migration tools
# "env": it has named environments and starts in development, so it is refused only when the command names
# another one or a server elsewhere. "url": it acts on whatever server its settings name.
FRAMEWORKS = (
    (("prisma",), r"migrate reset\b|db push\b.* --force-reset\b", "url"),
    (("rails", "rake"), r"(?:.* )?db:(drop|reset|purge|truncate_all|migrate:reset|schema:load|seed:replant)\b", "env"),
    (("artisan",), r"migrate:(fresh|reset|refresh)\b|db:wipe\b", "env"),
    (("manage.py", "django-admin", "django-admin.py"), r"(flush|reset_db|reset_schema)\b", "url"),
    (("mix",), r"ecto\.(drop|reset)\b", "env"),
    (("sequelize", "sequelize-cli"), r"db:(drop|migrate:undo:all)\b", "env"),
    (("knex",), r"migrate:rollback\b.* --all\b", "env"),
    (("typeorm", "typeorm-ts-node-commonjs", "typeorm-ts-node-esm"), r"schema:drop\b", "url"),
    (("console",), r"doctrine:(database|schema):drop\b.* (--force|-f)\b", "env"),
    (("flyway",), r"(.* )?clean\b", "url"),
    (("liquibase",), r"(.* )?(drop-all|dropAll)\b", "url"),
    (("dbmate",), r"(.* )?drop\b", "url"),
    (("goose",), r"(.* )?(reset|down-to 0)\b", "url"),
    (("migrate",), r"(.* )?-(database|path|source)\b.* drop\b", "url"),
    (("sqlx", "diesel"), r"database (drop|reset)\b", "url"),
    (("alembic",), r"(.* )?downgrade base\b", "url"),
    (("atlas",), r"schema clean\b", "url"),
    (("dotnet-ef",), r"database drop\b", "url"),
)
FRAMEWORK_OF = {n: (rx, kind) for names, rx, kind in FRAMEWORKS for n in names}
ENV_NAMES = ("RAILS_ENV", "RACK_ENV", "MIX_ENV", "NODE_ENV", "APP_ENV", "DJANGO_SETTINGS_MODULE")
SAFE_ENV = THROWAWAY | DEV


def do_framework(name, args, ctx):
    rx, kind = FRAMEWORK_OF[name]
    ctx = ctx.child()
    ctx.env.update(m.groups() for m in map(ASSIGN.fullmatch, args) if m)        # rails db:drop RAILS_ENV=production
    m = re.match(rx, " ".join(args))
    if not m or asks_help(args) or "--dry-run" in args:
        return
    urls = [url_parts(v.partition("=")[2] if v.startswith("-") else v) for v in args if "://" in v or "sqlite:" in v or "file:" in v]
    urls += [url_parts(v) or (UNKNOWN, "", "") for k, v in ctx.env.items() if k in ("DATABASE_URL", "DATABASE_URI", "DIRECT_URL", "FLYWAY_URL", "GOOSE_DBSTRING")]
    urls = [u for u in urls if u]
    opts = parse(args, set("-e -E --env --environment --settings --database --db --connection".split()))[0]
    modes = values(opts, "-e", "-E", "--env", "--environment", "--settings", "--database", "--connection")
    modes += [ctx.env[k] for k in ENV_NAMES if k in ctx.env] + ([ctx.dbhint] if ctx.dbhint else [])
    modes = [x for x in modes if "://" not in x]
    safe = bool(modes) and all(set(re.split(r"[^a-z0-9]+", x.lower())) & SAFE_ENV for x in modes)
    loc = merge(u[0] for u in urls)
    if loc == UNKNOWN and not urls:
        if kind == "env":
            forced = ctx.env.get("DISABLE_DATABASE_ENVIRONMENT_CHECK") or (name == "artisan" and "--force" in args)
            safe = safe or not (modes or forced)
        if safe:
            loc = LOCAL
    names = [u[2] for u in urls if u[2]]
    advice = ("if this is a database on this machine, say so (`export DATABASE_URL=postgres://localhost/NAME` first in the "
              "same command, or the tool's own test environment). If it is not, take a backup, and")
    judge_db(ctx, name, loc, urls[0][1] if urls else "", names,
             [("`%s %s`, which rebuilds or empties the database," % (name, m.group(0).strip().split(" --")[0][:60]), [])], advice)


# ---------------------------------------------------------------- cloud command lines
def do_aws(args, ctx):
    flags = {"--debug", "--no-paginate", "--no-verify-ssl", "--no-sign-request", "--no-cli-pager", "--no-cli-auto-prompt",
             "--cli-auto-prompt", "--recursive", "--force", "--quiet", "--dryrun", "--dry-run", "--no-dry-run", "--only-show-errors",
             "--skip-final-snapshot", "--no-skip-final-snapshot", "--force-delete-without-recovery", "--delete-automated-backups"}
    takes = {a for a in args if a.startswith("--") and "=" not in a and a not in flags}
    opts, ops = parse(args, takes)
    if len(ops) < 2 and not (ops and ops[0] in ("s3", "s3api")):
        return
    service, op = ops[0], ops[1] if len(ops) > 1 else ""
    if asks_help(ops) or has(opts, "--help", "--generate-cli-skeleton") or switched(args, ("--dry-run", "--dryrun"), ("--no-dry-run",)):
        return
    ends = values(opts, "--endpoint-url") or [v for k, v in ctx.env.items() if k.startswith("AWS_ENDPOINT_URL")]
    if ends and ctx.place(merge((url_parts(e) or (UNKNOWN,))[0] for e in ends)) == LOCAL:
        return
    scopes = [("profile", scope(opts, "--profile") if has(opts, "--profile") else ctx.env.get("AWS_PROFILE", ""))]
    for sql in values(opts, "--sql", "--query-string"):
        judge_db(ctx, "aws " + service, REMOTE, "", values(opts, "--database"), sql_wipes(sql), "", scopes)
    if service == "s3":
        wild = has(opts, "--recursive")
        if op == "rb" or (op == "rm" and wild):
            add(CLOUD, "`aws s3 %s` deletes %s" % (op, "the bucket" if op == "rb" else "every object under"), ops[2:3], scopes)
        return
    if AWS_GONE.match(op) and op not in AWS_SMALL and not (op == "delete-function" and has(opts, "--qualifier")):
        named = [v for k, v in opts if v and k not in ("--profile", "--region", "--output", "--query", "--color", "--cli-input-json")]
        add(CLOUD, "`aws %s %s` deletes for good" % (service, op), named, scopes)


AWS_GONE = re.compile(r"(delete|batch-delete|terminate|destroy|purge)-[a-z0-9-]+$|schedule-key-deletion$|release-(address|hosts)$|deregister-image$")
# One item, a setting of a resource that stays, or credentials being rotated.
AWS_SMALL = set("delete-tags delete-message delete-message-batch delete-item delete-object delete-object-tagging delete-bucket-tagging "
                "delete-function-concurrency delete-provisioned-concurrency-config delete-function-event-invoke-config delete-alias "
                "delete-launch-template-versions delete-lifecycle-policy delete-scaling-policy delete-scheduled-action delete-log-stream "
                "delete-access-key delete-ssh-public-key delete-key-pair delete-change-set delete-session".split())


def do_gcloud(args, ctx):
    # Any --flag may use the next word; a verb it might have used up is still looked for below.
    opts = parse(args, {a for a in args if a.startswith("--") and a not in ("--quiet", "--recursive", "--async", "--force", "--help")})[0]
    words = [a for a in args if not a.startswith("-")]
    known = set(values(opts, "--project", "--account", "--format", "--filter", "--zone", "--region", "--location", "--configuration", "--name", "--description"))
    words = [w for w in words if w not in known]
    while words and words[0] in ("alpha", "beta", "preview"):
        words = words[1:]
    if asks_help(args) or not words:
        return
    if words[:2] == ["compute", "ssh"]:
        for c in values(opts, "--command"):
            scan(c, ctx.child(REMOTE), 2)
        return
    for sql in values(opts, "--sql", "--ddl"):
        judge_db(ctx, "gcloud", REMOTE, "", [], sql_wipes(sql), "")
    project = scope(opts, "--project") if has(opts, "--project") else ctx.env.get("CLOUDSDK_CORE_PROJECT", "")
    if words[:2] == ["storage", "rm"]:
        paths = words[2:]
        if switched(args, ("--recursive", "-r", "-R")) or any(re.search(r"[*?]|^gs://[^/]+/?$", p) for p in paths):
            add(CLOUD, "`gcloud storage rm` deletes every object under", paths)
        return
    k = next((i for i, w in enumerate(words) if i and w in GCLOUD_VERBS), None)
    if not k or words[k] not in GCLOUD_GONE or words[0] in ("config", "components", "auth", "topic") or words[:3] == ["iam", "service-accounts", "keys"]:
        return
    names = words[k + 1:]
    whole = words[0] in ("projects", "storage") or any("projects/" in n for n in names)
    add(CLOUD, "`gcloud %s` deletes for good" % " ".join(words[:k + 1]), names, [] if whole else [("project", project)])


GCLOUD_GONE = {"delete", "destroy", "purge", "bulk-delete"}
GCLOUD_VERBS = GCLOUD_GONE | set("list describe create update deploy run get set add remove start stop reset import export enable "
                                 "disable read write tail ssh scp copy clone resize connect call submit apply diff undelete restore".split())


def do_gsutil(args, ctx):
    opts, ops = parse(args, {"-o", "-h", "-u", "-i"})
    if not ops or ops[0] not in ("rm", "rb"):
        return
    if ops[0] == "rb" or has(opts, "-r", "-R") or any(re.search(r"[*?]", p) for p in ops[1:]):
        add(CLOUD, "`gsutil %s` deletes %s" % (ops[0], "the bucket" if ops[0] == "rb" else "every object under"), ops[1:])


def do_bq(args, ctx):
    opts, ops = parse(args, {"--project_id", "--location", "--format", "--dataset_id"})
    if ops[:1] == ["rm"] and not asks_help(args):
        add(CLOUD, "`bq rm` deletes the dataset or table", ops[1:], [("project", scope(opts, "--project_id"))])
    elif ops[:1] == ["query"] and not has(opts, "--dry_run"):
        judge_db(ctx, "bq query", REMOTE, "", [], [w for t in ops[1:] for w in sql_wipes(t)], "", [("project", scope(opts, "--project_id"))])


AZ_SMALL = re.compile(r"(config|cache|cloud|extension|account|bicep|tag|lock|role assignment|storage (blob|message|entity|file)"
                      r"|(webapp|functionapp) config appsettings) delete$|account clear$")


def do_az(args, ctx):
    opts, ops = parse(args, {a for a in args if a.startswith("-") and "=" not in a and a not in ("--yes", "-y", "--no-wait", "--help", "--dryrun", "--verbose", "--debug")})
    if asks_help(args) or "-h" in args or switched(args, ("--dryrun",)):
        return
    if ops[:1] == ["rest"]:
        if any(v.lower() == "delete" for v in values(opts, "--method", "-m")):
            for u in values(opts, "--url", "--uri", "-u"):
                add(API, "`az rest --method delete` deletes the resource at", [u.split("?")[0]])
        return
    k = next((i for i, w in enumerate(ops) if w in ("delete", "purge", "delete-batch")), None)
    path = " ".join(ops[:(k or 0) + 1])
    if not k or AZ_SMALL.match(path):
        return
    named = [v for n, v in opts if v and n in ("--name", "-n", "--ids", "-s", "--source", "--share-name")]
    ids = any(n == "--ids" for n, _ in opts)
    add(CLOUD, "`az %s` deletes for good" % path, named, [] if ids else [("subscription", scope(opts, "--subscription")), ("group", scope(opts, "--resource-group", "-g"))])


# tool -> the command paths that delete something for good. a|b is a choice; a path of one word counts only as
# the first word. ':' in a command (heroku apps:destroy) is read as a space.
PLATFORMS = {
    "gh": "repo delete, project delete", "glab": "repo|project delete",
    "flyctl": "app|apps destroy, destroy, machine|machines|m destroy|remove|rm, volume|volumes|vol destroy|delete|rm, postgres|pg|mpg|redis|storage|mysql destroy",
    "vercel": "rm|remove, project|projects rm|remove, domains|dns rm|remove, blob delete-store, integration|integration-resource rm|remove, teams rm|remove",
    "heroku": "destroy, apps destroy|delete, pg reset, pg backups delete, addons destroy, pipelines destroy, spaces destroy, kafka topics destroy",
    "railway": "delete, project|projects|service|environment|env|volume|volumes|bucket delete|remove|rm",
    "supabase": "projects delete, branches delete, functions delete",
    "wrangler": "delete, d1 delete, kv namespace delete, kv bulk delete, r2 bucket delete, queues delete|purge, pages project delete, vectorize delete, hyperdrive delete, workflows delete",
    "netlify": "sites delete", "neonctl": "project|projects|branch|branches|databases delete", "pscale": "database|db|branch delete",
    "turso": "db|group|org destroy|delete", "firebase": "projects delete, firestore delete, firestore databases delete, database remove, functions delete, hosting sites delete, hosting disable",
    "doctl": "compute droplet|volume|volume-snapshot|snapshot|image|domain|load-balancer|database|firewall|reserved-ip delete|d|del|rm, databases|database|db delete|d|del|rm, databases db delete, "
             "kubernetes|k8s cluster delete|d|del|rm, apps|app delete|d|del|rm, projects delete|d|del|rm, registry|registries delete, registry repository delete-manifest|delete-tag, serverless namespaces delete, spaces delete, vpcs delete",
    "hcloud": "server|volume|network|load-balancer|image|floating-ip|primary-ip|firewall|zone delete",
    "linode-cli": "linodes|volumes|domains|images|nodebalancers|vpcs delete, lke cluster-delete, databases mysql-delete|postgresql-delete, obj rb",
    "scw": "instance server|volume|snapshot delete|terminate, k8s cluster|pool delete, rdb instance|database delete, object bucket delete",
    "eksctl": "delete cluster|nodegroup|fargateprofile", "eb": "terminate", "copilot": "app|env|svc|job delete",
    "helmfile": "destroy, delete", "argocd": "app delete, cluster rm|remove", "velero": "backup|schedule delete", "flux": "uninstall",
    "vault": "kv destroy, kv metadata delete, secrets disable",
}
IAC = {"cdk": "destroy", "serverless": "remove", "sam": "delete", "sst": "remove", "amplify": "delete, env remove"}
ALIASES = {"fly": "flyctl", "vc": "vercel", "now": "vercel", "ntl": "netlify", "neon": "neonctl", "aws-cdk": "cdk", "sls": "serverless", "k": "kubectl", "oc": "kubectl",
           "opentofu": "tofu", "keydb-cli": "redis-cli", "valkey-cli": "redis-cli", "mongo": "mongosh", "docker-compose": "docker", "podman-compose": "docker",
           "podman": "docker", "nerdctl": "docker", "xh": "http", "https": "http", "xhs": "http", "duckdb": "sqlite3", "clickhouse": "clickhouse-client"}
PLATFORM_TAKES = set("-a --app -s --stage --scope --cwd --config -c --token -t --project --project-ref --profile --region --environment -e --context --stack-name "
                     "--org -o --name --namespace-id --binding --kubeconfig --access-token --team --command --file --confirm -R --repo -n --namespace --cluster".split())
PATHS = {}
for _table, _cls in ((PLATFORMS, CLOUD), (IAC, INFRA)):
    for _tool, _spec in _table.items():
        PATHS[_tool] = (_cls, [[w.split("|") for w in p.split()] for p in _spec.split(", ")])


def do_platform(name, args, ctx, feed):
    opts, ops = parse(args, PLATFORM_TAKES)
    given = ops
    ops = [p for i, o in enumerate(ops) for p in (o.split(":") if i < 3 and re.fullmatch(r"[\w-]+(:[\w-]+)+", o) else [o])]
    if asks_help(args) or ops[:1] == ["help"] or switched(args, ("--dry-run", "--dry")):
        return
    scopes = [(k, scope(opts, *o)) for k, o in (("app", ("-a", "--app")), ("profile", ("--profile",)), ("stage", ("--stage", "-s")),
                                                ("project", ("--project", "--project-ref")), ("environment", ("--environment", "-e")))]
    if name == "heroku" and ops[:1] == ["run"]:
        run_words(given[1:], ctx.child(REMOTE), 2)
        return
    if name == "heroku" and ops[:2] == ["pg", "psql"]:
        texts = values(opts, "-c", "--command") or [feed or ""]
        judge_db(ctx, "heroku pg:psql", REMOTE, "", [], [w for t in texts for w in sql_wipes(t)], "", scopes)
        return
    if name == "flyctl" and ops[:2] == ["ssh", "console"]:
        for i, a in enumerate(args[:-1]):
            if a in ("-C", "--command"):
                scan(args[i + 1], ctx.child(REMOTE), 2)
        return
    if name == "railway" and ops[:1] in (["run"], ["ssh"]):
        run_words(args[args.index(ops[0]) + 1:], ctx.child(REMOTE), 2)       # run uses the project's own variables
        return
    if name == "supabase" and ops[:2] == ["db", "reset"]:
        i = args.index("--db-url") if "--db-url" in args else -1
        urls = [args[i + 1]] if 0 <= i < len(args) - 1 else [a.split("=", 1)[1] for a in args if a.startswith("--db-url=")]
        loc = merge((url_parts(u) or (UNKNOWN,))[0] for u in urls) if urls else LOCAL
        if "--linked" in args or ctx.place(loc) != LOCAL:
            add(DATABASE, "`supabase db reset` rebuilds the linked project's database", (), scopes, "take a backup, and")
        return
    if name == "wrangler" and ops[:2] == ["d1", "execute"]:
        if "--remote" in args:
            judge_db(ctx, "wrangler d1", REMOTE, "", ops[2:3], [w for t in values(opts, "--command") for w in sql_wipes(t)], "")
        return
    if name == "turso" and ops[:2] == ["db", "shell"]:
        judge_db(ctx, "turso", REMOTE, "", ops[2:3], [w for t in ops[3:] + [feed or ""] for w in sql_wipes(t)], "")
        return
    cls, paths = PATHS[name]
    for path in paths:
        for at in range(1 if len(path) == 1 else 3):
            got = ops[at:at + len(path)]
            if len(got) == len(path) and all(g in w for g, w in zip(got, path)):
                add(cls, "`%s %s` deletes for good" % (name, " ".join(got)), ops[at + len(path):] + values(opts, "--name", "--confirm"), scopes)
                return


CLUSTER_WIDE = re.compile(r"(ns|namespaces?|projects?|nodes?|no|pv|persistentvolumes?|crds?|customresourcedefinitions?[\w.]*|clusterrole(binding)?s?|storageclass(es)?|sc)$")
# Kinds a controller replaces, or that hold only settings a manifest rebuilds: one named object is ordinary work.
REPLACED = re.compile(r"(pods?|po|jobs?|cronjobs?|cj|rs|replicasets?|events?|ev|leases?|services?|svc|ing|ingress(es)?|configmaps?|cm|hpa"
                      r"|horizontalpodautoscalers?|pdb|poddisruptionbudgets?|netpol|networkpolic(y|ies)|endpoints|ep)$")


def kube_place(ctx, opts, flag):
    """(place, context name) of the cluster a kubectl or helm command acts on."""
    names = values(opts, flag) or ([ctx.kube] if ctx.kube else [])
    if ctx.where == REMOTE:
        return REMOTE, ""
    if not names or any(unknown(n) for n in names):
        return UNKNOWN, ""
    if all(LOCAL_CONTEXT.fullmatch(n) for n in names):
        return LOCAL, names[0]
    return REMOTE, names[0] if len(set(names)) == 1 else ""


KUBE_TAKES = set("-n --namespace --context --cluster --user --kubeconfig -l --selector -f --filename -o --output -s --server --as --token "
                 "--grace-period --timeout --field-selector -k --kustomize --request-timeout -c --container".split())
KUBE_ADVICE = "if this is a cluster on this machine, say so in the command: `%s`. If it is not, list what it would delete, and"


def do_kubectl(args, ctx):
    cut = args.index("--") if "--" in args else len(args)
    opts, ops = parse(args[:cut], KUBE_TAKES)
    if ops[:2] == ["config", "use-context"] and len(ops) > 2:
        ctx.kube = ops[2]
        return
    loc, context = kube_place(ctx, opts, "--context")
    if ops[:1] == ["exec"]:
        run_words(args[cut + 1:] or ops[2:], ctx.child("container" if loc == LOCAL else REMOTE), 2)
        return
    if ops[:1] == ["port-forward"]:
        ctx.tunnel = ctx.tunnel or loc != LOCAL
        return
    if ops[:1] != ["delete"] or asks_help(args) or "-h" in args or loc == LOCAL or switched(args, ("--dry-run",)):
        return
    files = values(opts, "-f", "--filename", "-k", "--kustomize")
    targets = ops[1:]
    if not targets and not files:
        return
    every = switched(args, ("--all",))
    kinds = [t.split("/")[0] for t in targets if "/" in t] or [k for k in (targets[0].split(",") if targets else [])]
    kinds = [k.split(".")[0].lower() for k in kinds]
    if kinds and not files and not every and all(REPLACED.match(k) for k in kinds):
        return
    wide = any(CLUSTER_WIDE.match(k) for k in kinds) or has(opts, "-A", "--all-namespaces")
    names = [t.split("/", 1)[1] for t in targets if "/" in t] or targets[1:]
    space = scope(opts, "-n", "--namespace")
    if loc == UNKNOWN and (all(throwaway(n) for n in names) if wide and names else not wide and space and throwaway(space)):
        return
    what = "everything in the namespace" if every else ", ".join(kinds) or "what the manifest lists"
    add(CLOUD, "`kubectl delete` deletes %s from a cluster that is not shown to be local" % what, names or files,
        [("context", context)] + ([] if wide else [("namespace", space)]), KUBE_ADVICE % "--context kind-NAME")


def do_helm(args, ctx):
    opts, ops = parse(args, set("-n --namespace --kube-context --kubeconfig --timeout --description --cascade".split()))
    loc, context = kube_place(ctx, opts, "--kube-context")
    if ops[:1] and ops[0] in ("uninstall", "delete", "del", "un") and loc != LOCAL and not asks_help(args) and "-h" not in args \
            and not switched(args, ("--dry-run",)):
        space = scope(opts, "-n", "--namespace")
        if loc == UNKNOWN and (throwaway(space) or (ops[1:] and all(throwaway(n) for n in ops[1:]))):
            return
        add(CLOUD, "`helm uninstall` removes a release from a cluster that is not shown to be local", ops[1:],
            [("context", context), ("namespace", space)], KUBE_ADVICE % "--kube-context kind-NAME")


def do_terraform(name, args, ctx):
    words = [a for a in args if not a.startswith("-")]
    verb = next((w for w in words if w in ("destroy", "apply", "plan", "workspace", "state", "output", "import", "init", "show", "console", "test")), "")
    if name != "terragrunt" and words[:1] != [verb]:
        verb = words[0] if words else ""
    if any(a in ("-help", "--help", "-h") for a in args):
        return
    folder = ctx.cwd
    for i, a in enumerate(args):
        m = re.match(r"(?:-chdir|--(?:terragrunt-)?working-dir)=(.*)", a)
        folder = m.group(1) if m else args[i + 1] if a in ("--terragrunt-working-dir", "--working-dir") and i + 1 < len(args) else folder
    folder = folder if unknown(folder) else os.path.normpath(os.path.join(ctx.cwd or "/", os.path.expanduser(folder)))
    destroy = switched([a.replace("--", "-", 1) if a.startswith("--") else a for a in args], ("-destroy",))
    outs = [a.split("=", 1)[1] for a in args if re.match(r"--?out=", a)] + [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-out", "--out")]
    if verb == "plan" and destroy:
        ctx.plans.update(os.path.basename(o) for o in outs)
        return
    after = words[words.index(verb) + 1:] if verb in words else []
    if verb == "destroy" or (verb == "apply" and (destroy or any(os.path.basename(w) in ctx.plans for w in after))):
        add(INFRA, "`%s` destroys the resources its state holds, for the configuration in" % (name + (" destroy" if verb == "destroy" else " apply")), [folder], (),
            "run `%s plan -destroy` (allowed) to show the person what would go, and" % name)
    elif words[:2] == ["workspace", "delete"] and switched([a.lstrip("-") for a in args], ("force",)):
        add(INFRA, "`%s workspace delete -force` drops the only record of live resources, workspace" % name, words[2:])


def do_pulumi(args, ctx):
    opts, ops = parse(args, set("-s --stack -C --cwd -t --target -m --message --color -p --parallel --config-file".split()))
    stack = scope(opts, "-s", "--stack")
    if asks_help(args) or "-h" in args or "--preview-only" in args:
        return
    if ops[:1] in (["destroy"], ["down"], ["dn"]):
        add(INFRA, "`pulumi destroy` destroys every resource in the stack", [stack], [("stack", stack)], "run `pulumi destroy --preview-only` (allowed) to show the person what would go, and")
    elif ops[:2] == ["stack", "rm"]:
        add(INFRA, "`pulumi stack rm` deletes the stack and its record of live resources", ops[2:] or [stack])


# ---------------------------------------------------------------- containers
DOCKER_TAKES = set("-f --file -p --project-name --profile --env-file --project-directory -H --host -c --context --filter -e --env -w --workdir -u --user "
                   "-v --volume --name --network --entrypoint -t --timeout --index -l --log-level --config --mount".split())


def do_docker(name, args, ctx, feed):
    words = (["compose"] if name.endswith("-compose") else []) + list(args)
    opts, ops = parse(words, DOCKER_TAKES - {"-f", "-v"} if "volume" in words[:4] or "system" in words[:4] else DOCKER_TAKES)
    compose = ops[:1] == ["compose"]
    front = parse(words[:words.index(ops[0])] if ops else words, {"-H", "--host", "-c", "--context"})[0]
    far = values(front, "-H", "--host") + [ctx.env[k] for k in ("DOCKER_HOST",) if k in ctx.env]
    if any(not h.startswith(("unix:", "npipe:")) and (url_parts(h) or (UNKNOWN,))[0] != LOCAL for h in far) \
            or any(not re.fullmatch(r"default|desktop-linux|orbstack|colima(-.+)?|rancher-desktop", c) for c in values(front, "-c", "--context")):
        ctx = ctx.child(REMOTE)
    sub = ops[1:] if compose else ops
    if sub[:1] == ["container"]:
        sub = sub[1:]
    if sub[:1] in (["exec"], ["run"]) and len(sub) > 1:
        # options end at the container's or service's name; what follows runs inside it
        i = words.index(sub[0]) + 1
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in DOCKER_TAKES and not (words[i] == "-t") else 1
        inner = ctx.child("container")
        for v in values(opts, "-e", "--env"):
            inner.env.update([v.split("=", 1)] if "=" in v else [])
        run_words(words[i + 1:], inner, 2, feed)
        return
    if asks_help(words) or switched(words, ("--dry-run",)):
        return
    advice = "leave the volumes in place (the same command without its volumes option). If the data must go, show the person `docker volume ls`, and"
    if compose:
        if "-v" in words[words.index("compose"):] or "--volumes" in words or any(re.fullmatch(r"-[a-z]*v[a-z]*", w) for w in words):
            if sub[:1] in (["down"], ["rm"]):
                marks = [os.path.basename(v) for k, v in opts if k in ("-f", "--file", "-p", "--project-name") and v]
                if any(throwaway(re.sub(r"\.ya?ml$", "", m)) for m in marks) and ctx.where != REMOTE:
                    return
                add(VOLUME, "`docker compose %s -v` deletes the project's volumes, where its databases keep their data" % sub[0], (), [("project", scope(opts, "-p", "--project-name"))], advice)
    elif sub[:2] in (["volume", "rm"], ["volume", "remove"]):
        gone = [n for n in sub[2:] if ctx.where == REMOTE or not (throwaway(n) or re.search(r"(^|[_-])(cache|node[_-]modules)$", n))]
        if gone:
            add(VOLUME, "`docker volume rm` deletes stored data", gone, (), "show the person what the volume holds, and")
    elif sub[:2] == ["volume", "prune"]:
        add(VOLUME, "`docker volume prune` deletes every unused volume on the machine, other projects' included", (), (), "name one volume you made (`docker volume ls` shows them), or")
    elif sub[:2] == ["system", "prune"] and "--volumes" in words:
        add(VOLUME, "`docker system prune --volumes` deletes unused volumes, other projects' included", (), (), advice)


# ---------------------------------------------------------------- HTTP
API_HOSTS = re.compile(r"(.+\.)?(amazonaws\.com|googleapis\.com|management\.azure\.com|api\.digitalocean\.com|api\.cloudflare\.com|api\.heroku\.com|api\.vercel\.com"
                       r"|api\.netlify\.com|api\.supabase\.com|console\.neon\.tech|api\.machines\.dev|api\.fly\.io|backboard\.railway\.(app|com)|api\.linode\.com"
                       r"|api\.hetzner\.cloud|api\.render\.com|cloud\.mongodb\.com|api\.planetscale\.com|api\.turso\.tech|api\.scaleway\.com|api\.vultr\.com|api\.pulumi\.com"
                       r"|app\.terraform\.io|api\.upstash\.com)", re.I)
GQL_GONE = re.compile(r"\b(?:[a-z]\w*(?:Delete|Destroy|Remove|Terminate|Purge|Wipe)|(?:delete|destroy|remove|terminate|purge|wipe)[A-Z]\w*)\s*\(")


def api_delete(ctx, url, tool):
    m = URL.match(url if "://" in url else "http://" + url)
    if not m:
        return
    host, path = m.group(2).rsplit("@", 1)[-1], m.group(3)
    bare = host.split(":")[0]
    if ctx.place(host_loc(host)) in (LOCAL, UNKNOWN) and ctx.where != REMOTE:
        return
    whole = (bare.lower() == "api.github.com" and re.fullmatch(r"/repos/[^/]+/[^/]+/?", path)) \
        or (bare.lower() == "gitlab.com" and re.fullmatch(r"/api/v4/(projects|groups)/[^/]+/?", path)) \
        or (host.endswith((":9200", ":9243")) and re.fullmatch(r"/[^/]+/?", path)) \
        or (API_HOSTS.fullmatch(bare) and not re.search(r"/storage/v1/b/[^/]+/o/|/(dns_records|records)/[^/]+/?$", path))
    if whole:
        add(API, "`%s` sends a delete to %s, for" % (tool, bare), ["%s%s" % (host, path)], [("host", bare)])


def do_http(name, args, ctx):
    if name == "http":
        method = next((a for a in args if re.fullmatch(r"[A-Z]+", a)), "")
        opts, ops = [], [a for a in args if not a.startswith("-") and a != method and "=" not in a.split("://")[0]]
        bodies = [a for a in args if a.startswith("query=")]
    else:
        opts, ops = parse(args, set("-X -d -H -o -u -A -b -c -e -F -m -T -w -x --request --data --data-raw --data-binary --data-ascii --json --header --output --user --method "
                                    "--body-data --url --max-time --connect-timeout --retry --cacert --cert --key --proxy --user-agent --form --write-out --oauth2-bearer".split()),
                          ("--request", "--data", "--data-raw", "--data-binary", "--json", "--header", "--method", "--body-data", "--url", "--output", "--silent", "--fail", "--location"))
        method = ([""] + values(opts, "-X", "--request", "--method"))[-1]
        ops = ops + values(opts, "--url")
        bodies = values(opts, "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--json", "--body-data")
    urls = [o for o in ops if "://" in o or re.match(r"[\w-]+(\.[\w-]+)+(:\d+)?(/|$)", o)]
    for u in urls:
        if method.upper() == "DELETE":
            api_delete(ctx, u, name)
        m = URL.match(u if "://" in u else "http://" + u)
        host = m.group(2).rsplit("@", 1)[-1].split(":")[0] if m else ""
        if m and API_HOSTS.fullmatch(host):
            gone = [g for b in bodies if "mutation" in b for g in GQL_GONE.findall(b)]
            if gone:
                add(API, "`%s` sends the GraphQL mutation %s to" % (name, gone[0].rstrip("( ")), [host], [("host", host)])


def do_gh(args, ctx):
    opts, ops = parse(args, set("-X --method -f -F --field --raw-field -H --header -q --jq -t --template --input --hostname --cache -R --repo".split()), ("--method",))
    method = ([""] + values(opts, "-X", "--method"))[-1]
    path = ops[1].split("?")[0].strip("/") if len(ops) > 1 else ""
    if method.upper() == "DELETE" and re.fullmatch(r"(https://api\.github\.com/)?repos/[^/]+/[^/]+", path):
        add(API, "`gh api -X DELETE` deletes the whole repository", [path.split("repos/")[-1]])


def do_store(name, args, ctx):
    """rclone, s3cmd, s5cmd and mc: object stores by another name."""
    ops = [a for a in args if not a.startswith("-")]
    verb, targets = (ops[0] if ops else ""), ops[1:]
    if "--dry-run" in args or "-n" in args or not targets:
        return
    flat = "".join(a[1:] for a in args if re.fullmatch(r"-[a-zA-Z]+", a))
    deep = "--recursive" in args or "r" in flat
    if name == "rclone":
        gone = verb in ("purge", "delete") and re.match(r"[\w-]+:", targets[-1])
    elif name == "mc":
        gone = verb == "rb" or (verb == "rm" and deep)
    else:
        gone = verb == "rb" or (verb in ("rm", "del") and (deep or "*" in targets[-1]))
    if gone:
        add(CLOUD, "`%s %s` deletes everything under" % (name, verb), targets)


def do_kv(name, args, ctx):
    ops = [a for a in args if not a.startswith("-")]
    if name == "consul" and ops[:2] == ["kv", "delete"] and switched([a.lstrip("-") for a in args], ("recurse",)):
        add(CLOUD, "`consul kv delete -recurse` deletes every key under", ops[2:])


# ---------------------------------------------------------------- running one simple command
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "coproc"}
WRAPPERS = {"sudo": "aCcDghpRrTtUu", "doas": "aCu", "nice": "n", "stdbuf": "ioe", "ionice": "cnp", "timeout": "sk", "gtimeout": "sk", "caffeinate": "tw",
            "exec": "a", "env": "uCP", "command": "", "builtin": "", "nohup": "", "setsid": "", "unbuffer": "", "chronic": "", "watch": "nd", "xargs": "InPLsdEa", "parallel": "jSInNL", "busybox": ""}
LONG_TAKES = {"--user", "--group", "--chdir", "--unset", "--signal", "--kill-after", "--adjustment", "--interval", "--max-args", "--max-procs", "--replace"}
# Tools that run the command after them. The value is how many words of their own follow the name.
LAUNCHERS = {"npx": 0, "bunx": 0, "pnpx": 0, "uvx": 0, "aws-vault": 2, "chamber": 2, "direnv": 2, "doppler": 1, "op": 1, "infisical": 1, "dotenv": 0, "mise": 1, "bundle": 1, "poetry": 1,
             "uv": 1, "pipenv": 1, "pipx": 1, "bun": 0, "pnpm": 0, "yarn": 0, "npm": 0}
LAUNCH_WORDS = {"exec", "run", "dlx", "x"}
ASSIGN = re.compile(r"([A-Za-z_]\w*)\+?=(.*)", re.S)
INTERPRETER = re.compile(r"(python|pypy|perl|ruby|node|nodejs|bun|deno|php)[\d.]*")
LITERAL = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"")


def run_words(words, ctx, depth, feed=None):
    """Judge a command given as a list of plain words (what docker exec, ssh or a wrapper runs)."""
    if words and depth <= 8:
        if len(words) == 1 and re.search(r"\s", words[0]):
            scan(words[0], ctx, depth + 1)
        else:
            judge(list(words), ctx, feed, depth)


def judge(words, ctx, feed, depth):
    local_env = {}
    i = 0
    while i < len(words):
        w = words[i]
        m = ASSIGN.fullmatch(w)
        name = os.path.basename(w)
        if m:
            local_env[m.group(1)] = m.group(2)
            i += 1
        elif w in KEYWORDS:
            i += 1
        elif name in WRAPPERS:
            i += 1
            if name == "command" and words[i:i + 1] and words[i] in ("-v", "-V"):
                return
            while i < len(words) and words[i].startswith("-") and len(words[i]) > 1:
                opt = words[i]
                i += 1
                if opt == "--":
                    break
                if name == "env" and re.match(r"(-[A-Za-z]*S|--split-string)", opt):
                    text = opt.split("=", 1)[1] if opt.startswith("--split-string=") else opt[opt.index("S") + 1:] if opt[1] != "-" else ""
                    if not text and i < len(words):
                        text, i = words[i], i + 1
                    words = words[:i] + shlex.split(text) + words[i:]
                    continue
                if opt.startswith("--"):
                    i += opt in LONG_TAKES
                    continue
                for j, c in enumerate(opt[1:], 1):
                    if c in WRAPPERS[name]:
                        i += j == len(opt) - 1
                        break
            i += name in ("timeout", "gtimeout")
            if name == "xargs" and not any(re.match(r"-[A-Za-z]*I|--replace", o) for o in words[:i]):
                words = words + ["$INPUT"]                              # names that arrive when it runs
        elif name in LAUNCHERS and i + 1 < len(words):
            own, i = LAUNCHERS[name], i + 1
            if own and "--" in words[i:] and name not in ("bundle", "poetry", "uv", "pipenv", "pipx"):
                i = words.index("--", i) + 1
                continue
            i += own
            while i < len(words) and (words[i].startswith("-") or (name in ("npm", "pnpm", "yarn", "bun") and words[i] in LAUNCH_WORDS)):
                if name == "dotenv" and words[i] in ("-e", "-f") and i + 1 < len(words):
                    ctx = ctx.child()
                    ctx.dbhint = os.path.basename(words[i + 1])
                    i += 1
                i += 1 + (words[i] in ("-p", "--package") and name != "npm")
        else:
            rest = perl_timeout_rest(words[i:]) if "perl" in w.lower() else None
            if rest is None:
                break
            words, i = rest, 0
    words = words[i:]
    if not words:
        ctx.env.update(local_env)
        return
    if local_env:
        ctx.feed, outer = None, ctx
        ctx = ctx.child()
        ctx.feed = outer.feed
        ctx.env.update(local_env)
    if unknown(words[0]) or depth > 8:
        return
    dispatch(os.path.basename(words[0]), words[1:], ctx, feed, depth)


def dispatch(raw, args, ctx, feed, depth):
    raw = raw.lower()                       # macOS finds AWS as well as aws
    raw = raw if raw.startswith("@") else raw.split("@")[0]             # npx wrangler@3
    name = ALIASES.get(raw, raw)
    if name in ("export", "declare", "typeset", "local", "readonly"):
        ctx.env.update(m.groups() for m in map(ASSIGN.fullmatch, args) if m)
    elif name in ("cd", "pushd"):
        to = next((a for a in args if not a.startswith("-")), "")
        ctx.cwd = to if unknown(to) else os.path.normpath(os.path.join(ctx.cwd or "/", os.path.expanduser(to or "~")))
    elif name == "eval":
        scan(" ".join(args), ctx, depth + 1)
    elif name in SHELLS:
        code = next((args[k + 1] for k, a in enumerate(args[:-1]) if re.fullmatch(r"-[a-zA-Z]*c", a)), None)
        if code is not None or feed is not None:
            scan(code if code is not None else feed, ctx.child(), depth + 1)
    elif name == "ssh" or name == "autossh":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            ctx.tunnel = ctx.tunnel or re.match(r"-[A-Za-z]*[LD]", args[i]) is not None
            i += 2 if re.fullmatch(r"-[A-Za-z]*[BbcDEeFIiJLlmOopQRSWw]", args[i]) else 1
        if args[i + 1:]:
            scan(" ".join(args[i + 1:]), ctx.child(REMOTE), depth + 1, feed)     # ssh joins its words into one shell line
        elif feed:
            scan(feed, ctx.child(REMOTE), depth + 1)
    elif name in ("cloud_sql_proxy", "cloud-sql-proxy"):
        ctx.tunnel = True
    elif name in ("kubectx", "kctx") and args[:1]:
        ctx.kube = args[0]
    elif name == "find":
        for k, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                run_words([w for w in args[k + 1:] if w not in (";", "+")], ctx, depth + 1)
    elif name == "minikube" and args[:1] == ["kubectl"]:
        pass                                                            # its own cluster, on this machine
    elif name == "microk8s":
        pass
    elif name in ("php", "python", "python3") and args[:1] and os.path.basename(args[0]) in FRAMEWORK_OF:
        do_framework(os.path.basename(args[0]), args[1:], ctx)
    elif name == "dotnet" and args[:1] == ["ef"]:
        do_framework("dotnet-ef", args[1:], ctx)
    elif re.fullmatch(r"python[\d.]*", name) and args[:2] == ["-m", "django"]:
        do_framework("django-admin", args[2:], ctx)
    elif INTERPRETER.fullmatch(name):
        do_code(args, feed, ctx, depth)
    elif name in FRAMEWORK_OF:
        do_framework(name, args, ctx)
    elif name in SQL_CLIENTS:
        do_sql_client(name, args[1:] if raw == "clickhouse" and args[:1] == ["client"] else args, ctx, feed)
    elif name == "sqlite3":
        do_file_db(raw, args, ctx, feed)
    elif name in ("dropdb", "mysqladmin"):
        do_pg_admin(name, args, ctx, feed)
    elif name == "redis-cli":
        do_redis(raw, args, ctx, feed)
    elif name == "mongosh":
        do_mongo(raw, args, ctx, feed)
    elif name == "aws":
        do_aws(args, ctx)
    elif name in ("terraform", "tofu", "terragrunt"):
        do_terraform(name, args, ctx)
    elif name == "docker":
        do_docker(raw, args, ctx, feed)
    elif name in ("curl", "wget", "http"):
        do_http(name, args, ctx)
    elif name in ("rclone", "s3cmd", "s5cmd", "mc"):
        do_store(name, args, ctx)
    elif name in PLAIN:
        PLAIN[name](args, ctx)
    if name == "gh" or (name in PATHS and name not in PLAIN):
        do_platform(name, args, ctx, feed)


PLAIN = {"gcloud": do_gcloud, "gsutil": do_gsutil, "bq": do_bq, "az": do_az, "kubectl": do_kubectl, "helm": do_helm, "pulumi": do_pulumi, "gh": do_gh,
         "consul": lambda args, ctx: do_kv("consul", args, ctx)}


def do_code(args, feed, ctx, depth):
    """A -c or -e program: judge each string literal, and each list of literals, as the command it may run.
    A printed command counts only when the program also calls something that runs one."""
    code = next((args[k + 1] for k, a in enumerate(args[:-1]) if a in ("-c", "-e", "-r", "--eval", "-ne", "-le")), feed)
    if not code or depth > 6 or not re.search(r"system|popen|subprocess|exec|spawn|`|shell|passthru|proc_open|run\(|qx", code, re.I):
        return
    for m in list(LITERAL.finditer(code))[:64]:
        text = m.group(1) if m.group(1) is not None else m.group(2)
        if re.search(r"\s", text):
            scan(text, ctx.child(), depth + 2)
    for m in list(re.finditer(r"[\[(]([^\[\]()]*)[\])]", code))[:64]:
        words = [a or b for a, b in LITERAL.findall(m.group(1))]
        if len(words) > 1:
            run_words(words, ctx.child(), depth + 2)


def printed_by(name, args, feed):
    """What a stage of a pipe prints, when that can be read from the command: echo, printf, cat, tee."""
    if name == "echo":
        while args and re.fullmatch(r"-[neE]+", args[0]):
            args = args[1:]
        return " ".join(args).replace("\\n", "\n")
    if name == "printf" and args:
        args = args[1:] if args[0] == "--" else args
        text, rest = args[0] if args else "", args[1:]
        for v in rest:
            text = re.sub(r"%[sbq]", lambda m: v, text, count=1) if re.search(r"%[sbq]", text) else text + "\n" + v
        return text.replace("\\n", "\n")
    if name in ("cat", "tee") and all(a.startswith("-") or name == "tee" for a in args):
        return feed
    return None


def statement(words, ctx, feed, depth):
    """Expand one simple command's words, judge it, and return what it prints (or None)."""
    texts = []
    for w in words:
        for sub in w.subs:
            scan(sub, ctx.child(), depth + 1)
        text = resolve(w.text, ctx.env)
        if text != w.text and not w.quoted and re.search(r"\s", text):
            texts += text.split()
        else:
            texts.append(text)
    if not texts:
        return None
    before = len(FINDINGS)
    judge(texts, ctx, feed, depth)
    if len(FINDINGS) > before:
        return None
    k = 0
    while k < len(texts) and (texts[k] in KEYWORDS or ASSIGN.fullmatch(texts[k])):
        k += 1
    name = os.path.basename(texts[k]) if k < len(texts) else ""
    ctx.feed = "every-key" if lists_every_redis_key(name, texts[k + 1:]) else None
    return printed_by(name, texts[k + 1:], feed)


def scan(text, ctx, depth=0, feed=None):
    """Judge every simple command in a piece of shell text; return what it prints, as far as that can be read."""
    if depth > 8 or not text:
        return None
    shell, bodies = split_heredocs(text)
    try:
        toks = tokenize(shell)
    except ValueError:
        # bash runs the complete lines before it reaches a broken one, so judge line by line
        rows = shell.split("\n")
        if len(rows) > 1:
            for row in rows:
                scan(row, ctx, depth + 1)
        return None
    bodies, words, stdin, feed, stack, printed, k = iter(bodies), [], None, feed, [], [], 0
    toks.append(("OP", "\n"))
    while k < len(toks):
        t = toks[k]
        k += 1
        if t[0] == "W":
            words.append(t[1])
        elif t[0] == "R":
            target = toks[k][1] if toks[k][0] == "W" else None
            k += target is not None
            if t[1] in ("<<", "<<-"):
                stdin = next(bodies, None)
                stdin = resolve(stdin, ctx.env) if stdin else stdin
                scan_subs(stdin, ctx, depth)
            elif t[1] == "<<<" and target is not None:
                stdin = resolve(target.text, ctx.env)
            for sub in target.subs if target is not None else ():
                got = scan(sub, ctx.child(), depth + 1)
                stdin = got if t[1] == "<" else stdin                   # psql < <(echo ...)
        else:
            out = statement(words, ctx, stdin if stdin is not None else feed, depth) if words else None
            piped = t[1] in ("|", "|&")
            if not piped:
                ctx.feed = None
                printed += [out] if out else []
            if t[1] == ")" and stack:
                ctx.cwd, ctx.kube, outer = stack.pop()   # a subshell's cd does not outlive it
                feed, printed = "\n".join(printed) or None, outer
            elif words or not piped:
                feed = out if piped else None
            words, stdin = [], None
            if t[1] == "(":
                stack.append((ctx.cwd, ctx.kube, printed))
                printed = []
    return "\n".join(printed) or None


def scan_subs(text, ctx, depth):
    """Commands inside $(...) in a heredoc body run too."""
    i = (text or "").find("$(")
    while i >= 0 and depth < 6:
        try:
            k = close_of(text, i + 2)
        except ValueError:
            return
        scan(text[i + 2:k - 1], ctx.child(), depth + 1)
        i = text.find("$(", k)


# ---------------------------------------------------------------- settings and the verdict
def setting(key):
    """A setting's lines through lib/safety-config.py, or None when it cannot be read (the default holds)."""
    try:
        p = subprocess.run([sys.executable, "-I", "-S", os.environ.get("RDG_CFG") or "", "get", key, SESSION_CWD],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
        return p.stdout.decode("utf-8", "replace").split("\n")[:-1] if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def matches(value, patterns):
    return any(fnmatch.fnmatchcase(value, p) or (p.startswith("/") and value.startswith(p.rstrip("/") + "/")) for p in patterns)


def permitted(finding, patterns):
    """True when a scope of the command (its profile, project, context, host ...) or every target is listed."""
    _, _, targets, scopes, _ = finding
    return any(matches(s, patterns) for s in scopes) or (bool(targets) and all(matches(t, patterns) for t in targets))


def shown(text):
    """A target as the message prints it: one line, short, with no password from a URL."""
    return re.sub(r"(://)[^/@\s]*@", r"\1", " ".join(text.split()))[:120]


def find(cmd, cwd):
    global SESSION_CWD
    SESSION_CWD = cwd or "/"
    scan(cmd, Ctx(SESSION_CWD))
    if not FINDINGS or (setting("remote_delete_guard") or ["True"])[0] in ("False", "0"):
        return None
    allowed = [p for p in setting("remote_delete_allowed") or [] if p]
    left = [f for f in FINDINGS if not permitted(f, allowed)]
    if not left:
        return None
    cls, what, targets, _, advice = left[0]
    named = "" if cls == DATABASE or not targets else " " + ", ".join(shown(t) for t in targets[:4]) + (", ..." if len(targets) > 4 else "")
    return (cls, "%s%s. That cannot be undone from here." % (shown_what(what), named),
            "%s ask them to run this command themselves.%s If this target is one agents may delete, they can add it to "
            "remote_delete_allowed in their settings." % (advice, "" if os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1" else
            " If they explicitly agree to this one command, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>."))


def shown_what(what):
    return re.sub(r"(://)[^/@\s]*@", r"\1", " ".join(what.split()))[:300]


SESSION_CWD = "/"
OVERRIDE = re.compile(r"""\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|"([^"]*)"|([^\s;&|]+))\s+\S""")


def log_override(guard, cls, reason, data):
    import time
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
    try:
        data = json.loads(os.fdopen(3, "rb").read().decode("utf-8", "replace") or "{}")
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except Exception:               # RecursionError too: Python 3.9 stops at about 1,000 levels of nesting
        sys.stderr.write("BLOCKED by remote-data-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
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


sys.exit(run("remote-data-guard", find))
PY
