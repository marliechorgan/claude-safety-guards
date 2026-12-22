#!/bin/bash
# credential-guard.sh: PreToolUse guard for Bash, Monitor, Read and Grep that stops an agent reading
# private keys and cloud credentials, and printing .env files.
#
# The other guards stop an agent writing, deleting or sending secret files. This one covers the read side:
# the effect it prevents is a secret entering the agent's context, or for a key or cloud credential also a
# copy or an archive.
#
#   PRIVATE-KEY        ~/.ssh (everything except config, config.d, known_hosts, authorized_keys,
#                      allowed_signers, environment, rc and *.pub) and ~/.gnupg private keys
#   CLOUD-CREDENTIALS  ~/.aws/credentials, sso and cli caches; ~/.azure tokens; ~/.config/gcloud
#                      credentials and tokens; ~/.oci (except config.d and *.pub)
#   CREDENTIAL-FILE    any other folder/name entry a user adds to the credential_paths setting
#   SECRET-FILE        an entry with no folder: a file of that name anywhere. By default .env and .env.*,
#                      except the templates .env*.example, .sample, .template and .dist, and .env.test
#
# "Read" means a command whose job is to put file contents on stdout, into a copy or into an archive:
# cat head tail less bat strings xxd od base64 gzip cut sort diff dd ..., grep rg ag ack, sed awk jq yq,
# cp install rsync ditto scp ln (a hard link is a copy), tar/zip/7z/pax create, curl/wget uploads
# (-d @f, -F f=@f, -T f), a < redirect and find -exec with one of those. Reading the folder itself
# (cp -r ~/.ssh, tar -C ~ -cf - .ssh) counts too.
# Commands that use a key without showing it (ssh -i, scp -i, ssh-add, ssh-keygen, git, chmod, ls,
# stat, source) are not reads, and neither are grep -c/-q/-l, which print no line of the file.
#
# A SECRET-FILE is refused only when its values would be shown, because loading one is ordinary work.
# Allowed: source .env, --env-file, KEY=$(grep ^KEY= .env | cut -d= -f2-), export $(... .env ...), a copy,
# output sent to a file, a pipeline that ends in something other than a text filter (| shasum, | docker ...),
# and commands that print the names alone (cut -d= -f1, grep -o '^[A-Z_]*=', sed 's/=.*/=x/', awk -F= '{print $1}').
#
# Judged on the RESOLVED path: ~, $HOME, variables set earlier in the command, cd, tar -C, quoting, braces,
# symlinks on disk, second names given earlier in the same command by ln, cp, mv or > (SECRET-FILE copies),
# wrappers (sudo, env, timeout, ...), sh -c, eval, $(...), find -exec, xargs, and a shell command written out
# in the call that runs it in python -c, perl -e, ruby -e, node -e, php -r or awk code (system, subprocess, backticks).
# A path that cannot be resolved is allowed unless its visible tail names a protected file under the
# home folder ($X/.ssh/id_rsa), or a protected file name ($X/.env).
# The Read tool's file and the Grep tool's path and glob (when it shows lines) are judged the same way.
#
# The protected files come from the credential_paths setting (see CONTRACT.md). Each entry is a file
# pattern `folder/name`: a read of the folder itself, or of anything whose first name below the folder
# matches `name`, is blocked (the home folder and folders above it are never protected as a whole).
# An entry starting with ! exempts a name in that folder: it matches the first name below the folder,
# and an extension pattern (*.pub) also matches a file's own name at any depth. An empty list switches
# the guard off.
#
# Not caught: docs/limits.md, "Reading credentials", has the list.
#
# The shell reader (tokenizer, heredocs, wrapper stripping, scan loop) is copied from config-guard.sh.
# Contract (CONTRACT.md): exit 0 allows, exit 2 blocks with a message on stderr. A command it cannot
# parse is allowed. CLAUDE_GUARD_OVERRIDE='reason' lets one command through when a person is present;
# it is refused when CLAUDE_SAFETY_UNATTENDED=1.

CFG="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/../lib/safety-config.py"
[ -f "$CFG" ] || CFG="${CLAUDE_SAFETY_LIB:-}/safety-config.py"
HOOK_INPUT="$(cat)"
CWD_HINT="$(printf '%s' "$HOOK_INPUT" | python3 -I -S -c 'import sys,json
try:
    d=json.load(sys.stdin); c=d.get("cwd") if isinstance(d,dict) else ""
    sys.stdout.write(c if isinstance(c,str) else "")
except Exception:
    pass' 2>/dev/null)"
[ -n "$CWD_HINT" ] || CWD_HINT="$PWD"
CRED_PATHS=""
CRED_SET=0
if [ -f "$CFG" ]; then
  CRED_PATHS="$(python3 -I -S "$CFG" get credential_paths "$CWD_HINT" 2>/dev/null)" && CRED_SET=1
fi
# The setting was read and is empty: the guard is switched off.
if [ "$CRED_SET" = 1 ] && [ -z "$CRED_PATHS" ]; then
  exit 0
fi

# Only a command that is easily misread is judged once more in pieces (lib/extras.py). Any other runs as it always has.
JUDGE=-
case "$HOOK_INPUT" in
  *'<<'* | *'$('* | *'`'* | *'${'* | *'<('* | *'>('* | *'#'* | *'\u'* | *[\'\"\\][\<\>\;\&\|\(\)]*) JUDGE="$(dirname "$0")/../lib/extras.py" ;;
esac
DIGITS='["'\''\][0-9]+[<>]'                       # a quoted 2> or 10>: a glob cannot say "any number of digits"
[[ $HOOK_INPUT =~ $DIGITS ]] && JUDGE="$(dirname "$0")/../lib/extras.py"
if [ "$JUDGE" != - ] && [ "$(tail -n 1 "$JUDGE" 2>/dev/null)" != "# guard-end" ]; then
  echo "BLOCKED by credential-guard [library-incomplete]: the safety plugin's library 'extras.py' is missing, empty or cut off, so this command cannot be judged and is refused." >&2
  echo "DO THIS INSTEAD: stop and tell the user: the guards' files need repair (reinstall or update the plugin)." >&2
  exit 2
fi
CG_PATHS="$CRED_PATHS" CG_PATHS_SET="$CRED_SET" python3 -I -S "$JUDGE" "$0" 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
import ast, fnmatch, json, os, re, shlex, sys, tempfile, time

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
        "BLOCKED by credential-guard [TOO_COMPLEX]: %s, so it cannot be checked within the hook's time limit "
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
    sys.stderr.write("BLOCKED by credential-guard [UNREADABLE]: this tool call could not be read, so it is refused rather than let "
                     "through unchecked.\n"
                     "DO THIS INSTEAD: send the call again in its usual form, or ask the person to run it themselves.\n")
    sys.exit(2)
check_size(data)

TOOL = data.get("tool_name") or ""
if TOOL not in ("Bash", "Monitor", "Read", "Grep"):
    allow()
SHELL_TOOL = TOOL in ("Bash", "Monitor")
ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
cmd = (ti.get("command") or "") if SHELL_TOOL else ""
if SHELL_TOOL and (not isinstance(cmd, str) or not cmd.strip()):
    allow()
PERL_ENV[0] = perl_env_named(cmd)     # a PERL* variable: perl may run code before exec

UNATTENDED = os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1"
HOME = os.path.expanduser("~")
HOMES = [HOME] + ([os.path.realpath(HOME)] if os.path.realpath(HOME) != HOME else [])
SESSION_CWD = data.get("cwd") if isinstance(data.get("cwd"), str) and data.get("cwd") else os.getcwd()
SESSION_CWD = os.path.normpath(os.path.expanduser(SESSION_CWD))
MKTEMP_BASE = os.path.join(os.path.realpath(tempfile.gettempdir()), "cred-guard-mktemp")
GLOBCH = re.compile(r"[*?\[]")


def fold(p):
    return p.lower()


# ---------------------------------------------------------------- what is a credential file
PRIV, CLOUD, OTHER, SECRET = "PRIVATE-KEY", "CLOUD-CREDENTIALS", "CREDENTIAL-FILE", "SECRET-FILE"
UNREAD = "UNREADABLE-COMMAND"      # the reader failed on a text that names one of them
# Used only when lib/safety-config.py cannot be read; keep in step with its credential_paths default.
DEFAULT_PATHS = [
    "~/.ssh/*", "!~/.ssh/config", "!~/.ssh/config.d", "!~/.ssh/*known_hosts*", "!~/.ssh/authorized_keys",
    "!~/.ssh/allowed_signers", "!~/.ssh/environment", "!~/.ssh/rc", "!~/.ssh/*.pub",
    "~/.gnupg/private-keys-v1.d", "~/.gnupg/private-keys*", "~/.gnupg/secring*", "~/.gnupg/*.key",
    "~/.aws/credentials", "~/.aws/sso", "~/.aws/cli",
    "~/.azure/accessTokens.json", "~/.azure/msal_token_cache*", "~/.azure/service_principal_entries.json",
    "~/.config/gcloud/credentials.db", "~/.config/gcloud/access_tokens.db",
    "~/.config/gcloud/application_default_credentials.json", "~/.config/gcloud/legacy_credentials",
    "~/.oci/*", "!~/.oci/config.d", "!~/.oci/*.pub",
    ".env", ".env.*", "!.env*.example", "!.env*.sample", "!.env*.template", "!.env*.dist", "!.env.test",
]
CLASS_OF = {".ssh": PRIV, ".gnupg": PRIV, ".aws": CLOUD, ".azure": CLOUD, ".config/gcloud": CLOUD, ".oci": CLOUD}


def entries():
    if os.environ.get("CG_PATHS_SET") == "1":
        return [x.strip() for x in (os.environ.get("CG_PATHS") or "").splitlines() if x.strip()]
    return DEFAULT_PATHS


def under_home(p):
    # p relative to the home folder ("" for the home folder itself), or None when it is not below it
    pf = fold(p).rstrip("/")
    for h in HOMES:
        hf = fold(h).rstrip("/")
        if pf == hf:
            return ""
        if pf.startswith(hf + "/"):
            return pf[len(hf) + 1:]
    return None


NAMED = ([], [])      # entries with no folder: (file names protected in any folder, exempt names)


def build_stores():
    # {folder: [folder spellings (folded parts), positive names, exempt names, class, folder itself protected]}
    stores = {}
    for e in entries():
        neg = e.startswith("!")
        if "/" not in e and e.strip("!~"):
            NAMED[neg].append(fold(e[neg:]))
            continue
        p = os.path.expanduser(e[1:] if neg else e)
        if not p.startswith("/"):
            continue                  # only names, absolute and ~/ entries are understood
        p = os.path.normpath(p)
        folder, name = os.path.dirname(p), os.path.basename(p)
        if not name or folder == p:
            continue
        key = fold(folder)
        if key not in stores:
            rel = under_home(folder)
            spell = [folder] + ([os.path.join(h, rel) for h in HOMES[1:]] if rel is not None else [])
            whole = rel is not None and rel != "" or (rel is None and not any(
                fold(h).startswith(key.rstrip("/") + "/") for h in HOMES))
            cls = CLASS_OF.get(rel, OTHER) if rel else OTHER
            stores[key] = [[tuple(fold(s).strip("/").split("/")) for s in spell], [], [], cls, whole]
        stores[key][2 if neg else 1].append(fold(name))
    return [s for s in stores.values() if s[1]]


STORES = build_stores()
if not STORES and not NAMED[0]:
    allow()


def name_match(part, pats):
    # part may itself hold glob characters (the guard judges the word as written): a wildcard part
    # matches a protected name when the name fits the wildcard.
    for pl in pats:
        if fnmatch.fnmatch(part, pl) or (GLOBCH.search(part) and fnmatch.fnmatch(pl.replace("*", "x"), part)):
            return True
    return False


def store_hit(path):
    parts = tuple(x for x in fold(os.path.normpath(path)).split("/") if x)
    for spells, pos, neg, cls, whole in STORES:
        for fp in spells:
            n = len(fp)
            if len(parts) < n or not all(fnmatch.fnmatch(parts[i], fp[i]) for i in range(n)):
                continue
            rest = parts[n:]
            if not rest:
                if whole:
                    return cls
                continue
            # an exempt name counts only when the word itself fits it; a wildcard such as * or id_* does not.
            # It is matched against the first name below the folder; an extension (*.pub) against the file's own name.
            if any(fnmatch.fnmatch(rest[0], g) or (g.startswith("*.") and fnmatch.fnmatch(rest[-1], g)) for g in neg):
                continue
            if name_match(rest[0], pos):
                return cls
    return None


def variants(path):
    out = [os.path.normpath(path)]
    try:
        rp = os.path.realpath(path)
        if rp not in out:
            out.append(rp)
    except Exception:
        pass
    return out


def named_hit(path):
    # a file protected by its name alone. Never a folder of that name (a virtualenv called .env), and a
    # wildcard matches a dot file only when it starts with a dot, as in the shell.
    names = [fold(os.path.basename(v)) for v in variants(path)]
    if any(fnmatch.fnmatch(names[-1], g) for g in NAMED[1]) or os.path.isdir(path):
        return None
    return any(name_match(n, [g]) for n in names if n for g in NAMED[0] if n[0] == "." or g[0] != ".")


def classify_read(path):
    # (class, what) for one absolute path that a command reads, or None
    for v in variants(path):
        r = store_hit(v)
        if r:
            return r, v
    if named_hit(path):
        return SECRET, path
    return None


NOWHERE = "/folder-not-known"      # stands for a current folder that cannot be worked out


def tail_hit(text):
    # an operand with an unresolved expansion: judge the visible tail after the last one, as if under home
    m = re.split(r"\$\{[^}]*\}|\$\w+|\$\([^()]*\)|`[^`]*`|\$\(|`", text)
    tail = m[-1].lstrip(")") if m else text
    if not tail or tail == text:
        return None
    t = tail.strip("\"'").lstrip("/")
    if not t:
        return None
    r = store_hit(os.path.join(HOME, t))
    if not r and tail.startswith("/") and named_hit(os.path.join(NOWHERE, t)):
        r = SECRET
    if r:
        return r, "..." + "/" + t
    return None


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


class Unsplit(ValueError):
    """The text cannot be split into words: an open quote, $( or backtick. Not a fault of the reader."""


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
                raise Unsplit("open process substitution")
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
                    raise Unsplit("open quote")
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
                    raise Unsplit("open quote")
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
                            raise Unsplit("open substitution")
                        w.subs.append(s[j + 2:k - 1])
                        w.text += s[j:k]
                        j = k
                        continue
                    if s[j] == "`":
                        k = s.find("`", j + 1)
                        if k < 0:
                            raise Unsplit("open backtick")
                        w.subs.append(s[j + 1:k])
                        w.text += s[j:k + 1]
                        j = k + 1
                        continue
                    w.text += s[j]
                    j += 1
                if j >= n:
                    raise Unsplit("open quote")
                w.quoted = True
                i = j + 1
                continue
            if s.startswith("$(", i):
                k = read_subst(s, i + 2, "(", ")")
                if k < 0:
                    raise Unsplit("open substitution")
                w.subs.append(s[i + 2:k - 1])
                w.text += s[i:k]
                i = k
                continue
            if ch == "`":
                k = s.find("`", i + 1)
                if k < 0:
                    raise Unsplit("open backtick")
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
    out, bodies, lines_ = [], [], s.split("\n")
    k = 0
    while k < len(lines_):
        line = lines_[k]
        out.append(line)
        k += 1
        pend = []
        for m in re.finditer(r"<<(-?)[ \t]*(['\"]?)\\?([A-Za-z_][\w.-]*)\2", line):
            if line[m.start():m.start() + 3] == "<<<":
                continue
            pend.append((m.group(1) == "-", m.group(3), bool(m.group(2))))
        for strip, delim, quoted in pend:
            body = []
            while k < len(lines_):
                b = lines_[k]
                k += 1
                if (b.lstrip("\t") if strip else b) == delim:
                    break
                body.append(b)
            bodies.append(("\n".join(body), quoted))
    return "\n".join(out), bodies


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
INTERPRETER = re.compile(r"(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|perl|ruby)\Z")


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
    def __init__(self, cwds, env, written=None, links=None, used=False):
        self.cwds = list(cwds)
        self.env = dict(env)
        self.written = {} if written is None else written   # file written from a heredoc body -> body
        self.links = {} if links is None else links         # a file's second name, given in this command -> its first names
        self.used = used                                    # inside a $(...) whose text is used, not printed
        self.trace = False                                  # after set -x or set -v: what a sourced file sets is printed
        self.pending_cd = None

    def child(self, used=False):
        # a subshell: sees the parent's cwd and variables, and its cd does not leak back
        c = Ctx(self.cwds, self.env, self.written, self.links, self.used or used)
        c.trace = self.trace
        return c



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


STR_LIT = re.compile(r"'([^'\n]*)'|\"([^\"\n]*)\"")


# ---------------------------------------------------------------- what counts as a credential read
FINDINGS = []


def add(cls, why, verb):
    # lib/extras.py sets PIECE while it judges a piece by itself. Whether a .env value is shown or only used depends on what stood
    # around it, KEY=$(grep ...), so the whole command and its whole lines decide that. A key is refused in a piece as well.
    if not (cls == SECRET and globals().get("PIECE")):
        FINDINGS.append((cls, why, verb))


def brace_expand(t, limit=32):
    m = re.search(r"\{([^{}]*,[^{}]*)\}", t)
    if not m or limit <= 0:
        return [t]
    out = []
    for alt in m.group(1).split(","):
        out += brace_expand(t[:m.start()] + alt + t[m.end():], limit // 2)
    return out[:limit]


def paths_of(text, ctx):
    if not text or text.startswith("\0"):
        return []
    v = var_value(text, ctx.env)
    if v is None:
        return []
    if v.startswith("/"):
        return [os.path.normpath(v)]
    return [os.path.normpath(os.path.join(c, v)) for c in (ctx.cwds or [])]


def word(text):
    w = Word()
    w.text = w.raw = text
    return w


def places(text, ctx):
    # as paths_of, but a relative name in an unknown folder is placed in NOWHERE instead of nowhere at all
    ps = paths_of(text, ctx)
    v = None if ps or ctx.cwds else var_value(text, ctx.env)
    return ps or ([os.path.normpath(os.path.join(NOWHERE, v))] if v else [])


def link_key(p):
    try:
        return fold(os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p)))
    except (OSError, ValueError):               # a name no file can have, such as half a Unicode pair
        return fold(p)


def other_names(path, ctx):
    # The path, and what it names by way of the second names this command gave. A name is resolved when it is given (do_link), so one step
    # is enough; the others are for symbolic links made before the ones they point to.
    out = step = [path]
    for _ in range(8 if ctx.links else 0):
        found = []
        for p in step:
            k = link_key(p)
            for link, firsts in ctx.links.items():
                if k == link or k.startswith(link + "/") or (GLOBCH.search(k) and fnmatch.fnmatch(link, k)):
                    rest = p[len(p) - len(k) + len(link):] if k.startswith(link + "/") else ""
                    for f in firsts:
                        f = os.path.normpath(f + rest)
                        if f not in out and f not in found and len(out) + len(found) < 32:
                            found.append(f)
        if not found:
            break
        out, step = out + found, found
    return out


def classify_linked(path, ctx):
    # classify_read of a path, and of what it names once the second names are followed
    return next((r for r in map(classify_read, other_names(path, ctx)) if r), None)


def leads_somewhere(path):
    # Whether a name for this path could lead to a protected file: the path is one, or is above a protected folder. A wildcard may stand
    # for any name, so only the folders before it count.
    if classify_read(path):
        return True
    for v in variants(path):
        parts = [x for x in fold(v).split("/") if x]
        parts = parts[:next((n for n, x in enumerate(parts) if GLOBCH.search(x)), len(parts))]
        if any(len(parts) <= len(fp) and all(map(fnmatch.fnmatch, parts, fp)) for s in STORES for fp in s[0]):
            return True
    return False


def give_name(link, firsts, ctx, sym=False):
    # Remember a second name, resolved now: a chain of moves cannot grow, and a name that cannot lead to a protected file is not kept. A
    # symbolic link (or a copy of one) is kept in any case, for what it points to may be made later.
    known = list(dict.fromkeys(x for f in firsts for x in other_names(f, ctx)))
    keep = [x for x in known if leads_somewhere(x)] or (known if sym or len(known) > len(set(firsts)) else [])
    if keep and len(ctx.links) < 256:
        here = ctx.links.setdefault(link_key(link), [])
        here += [x for x in keep if x not in here][:16 - len(here)]


def judge_word(w, ctx, verb, copying=False):
    # one operand word that the command reads (copying: into a file or an archive, not onto the screen)
    text = w.text if isinstance(w, Word) else w
    if not text or text.startswith("\0") or text == "-":
        return
    for t in brace_expand(text):
        found = [r for r in (classify_linked(p, ctx) for p in places(t, ctx)) if r]
        if not found and not ctx.cwds and var_value(t, ctx.env):
            r = classify_read(os.path.normpath(os.path.join(HOME, var_value(t, ctx.env))))          # .ssh/id_rsa after cd "$X"
            found = [r] if r else []
        r = found[0] if found else tail_hit(t) if not paths_of(t, ctx) else None
        if not r and not ctx.cwds and var_value(t, ctx.env):
            r = tail_hit("$X/" + "/".join([p for p in var_value(t, ctx.env).split("/") if p not in ("", ".", "..")][-2:]))      # sub/.ssh/id_rsa, wherever that is
        if r and not (r[0] == SECRET and (copying or ctx.used)):
            add(r[0], r[1], verb)


def do_link(verb, args, ctx):
    # ln, cp and mv give a file a second name: remember it, so a later read of that name is judged as a
    # read of the first. A hard link to a key is a copy no later command could recognise, so it is judged here.
    sym = verb in ("ln", "gln") and any(a.text == "--symbolic" or re.match(r"-[A-Za-z]*s", a.text) for a in args)
    tdir = None
    for k2, a in enumerate(args):
        if a.text in ("-t", "--target-directory") and k2 + 1 < len(args):
            tdir = args[k2 + 1].text
        elif a.text.startswith("--target-directory="):
            tdir = a.text.split("=", 1)[1]
    ops = operands(args, {"-t", "--target-directory", "-S", "--suffix"})
    if tdir is None:
        tdir = ops.pop().text if len(ops) > 1 else "."
        into = len(ops) != 1 or tdir.endswith("/")
    else:
        into = True
    dv = var_value(tdir, ctx.env)
    for src in ops:
        if verb in ("ln", "gln", "link") and not sym:
            judge_word(src, ctx, verb, copying=True)
        v = var_value(src.text, ctx.env)
        if not v or not dv:
            continue
        for c in ctx.cwds or [NOWHERE]:       # both names are taken in the same folder, whichever of the possible ones it is
            d = os.path.normpath(os.path.join(c, dv))
            link = os.path.join(d, os.path.basename(v.rstrip("/"))) if into or os.path.isdir(d) else d
            # a symbolic link's relative target starts from the folder the link is in
            give_name(link, [os.path.normpath(os.path.join(os.path.dirname(link) if sym else c, v))], ctx, sym)


def root_paths(words, ctx):
    out = []
    for w in words:
        out += paths_of(w.text, ctx)
    return out or list(ctx.cwds or [])


CAT_LIKE = {"cat", "tac", "head", "tail", "less", "more", "most", "bat", "batcat", "nl", "strings", "xxd", "hexdump",
            "od", "base64", "b64encode", "uuencode", "cut", "sort", "uniq", "paste", "column", "fold", "fmt", "rev",
            "plutil", "diff", "cmp", "vimdiff", "pr", "expand", "unexpand", "tee_", "gzip", "bzip2", "xz", "zstd",
            "iconv", "shuf", "gshuf", "comm", "join", "look", "zcat", "gzcat", "zless", "zmore", "bzcat", "xzcat", "zstdcat", "colrm", "col", "tsort", "ptx", "hd"}
VALOPTS = {"head": {"-n", "-c", "--lines", "--bytes"}, "tail": {"-n", "-c", "--lines", "--bytes"},
           "cut": {"-d", "-f", "-c", "-b"}, "sort": {"-k", "-t", "-o", "-S", "-T"}, "strings": {"-n", "-t", "-e"},
           "xxd": {"-l", "-s", "-c", "-g", "-o"}, "hexdump": {"-n", "-s", "-e", "-f"},
           "od": {"-N", "-j", "-t", "-A", "-w"}, "column": {"-s", "-c", "-o"}, "fold": {"-w"},
           "iconv": {"-f", "-t", "-o"}, "shuf": {"-n", "-o", "-i"}, "join": {"-1", "-2", "-t", "-o", "-a", "-v", "-e", "-j"},
           "less": {"-p", "-P"}, "nl": {"-b", "-n", "-w", "-s", "-v", "-i", "-d", "-f", "-h", "-l"},
           "pr": {"-l", "-w", "-h", "-o"}, "base64": {"-b", "-o", "-w"}}
GREPS = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"}
GREP_VAL = {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--regexp", "--file", "--max-count", "--include",
            "--exclude", "--exclude-dir", "--context", "--after-context", "--before-context", "-g", "--glob",
            "-t", "--type", "-T", "--type-not", "--max-depth"}
SCRIPTERS = {"sed", "gsed", "awk", "gawk", "mawk", "jq", "yq"}
FILTERS = CAT_LIKE | GREPS | SCRIPTERS | {"tr", "tee", "dd", "iconv"}      # pass what they read on to stdout
PRINTERS = {"echo", "printf", "print"}
# These print an argument they are given, or a part of it.
ARG_PRINTERS = PRINTERS | {"basename", "dirname", "expr", "seq", "figlet", "banner", "cowsay", "yes", "realpath", "readlink"}
COPY_READERS = {"cp", "gcp", "install", "ginstall", "rsync", "ditto", "scp"}
COPY_VAL = {"cp": {"-t", "--target-directory", "-S", "--suffix"}, "scp": {"-i", "-F", "-o", "-P", "-l", "-c", "-J", "-S", "-D"},
            "rsync": {"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--backup-dir", "--exclude-from",
                      "--include-from", "--log-file", "-M", "--rsync-path", "--port", "--partial-dir", "-T"},
            "install": {"-m", "-o", "-g", "-S", "-t", "--target-directory"}, "ditto": {}}


# One piece of a pattern that matches names only, and a grep -o pattern made of them: ^[A-Z_]+=, ^(A|B)=, ^A_[A-Z]*\|^B_[A-Z]*, ^[^#=]+
ATOM = r"(?:\[[\w-]+\]|\[\^[^\]\[\\]*=[^\]\[\\]*\]|\\[ws+?]|[\w*+?# ])"
NAME = r"\^(?:%s|\\?\((?:%s|\\?\|)*\\?\))*(?:=|\(\?==\))?" % (ATOM, ATOM)
NAME_PATTERN = re.compile(NAME + r"(?:\\?\|" + NAME + r")*\Z")
GREP_ONLY = re.compile(r"-(?:[oEnhHiwxaPFGRsINe]|r)+|--(?:only-matching|(?:extended|basic|perl)-regexp|fixed-strings|ignore-case|no-filename|with-filename|line-number|"
                       r"no-messages|recursive|text|word-regexp|colou?r|colou?r=\w+|regexp|(?:regexp|include|exclude|exclude-dir|glob)=.*)|--?", re.S)
# A sed script whose first act on each line is to drop or replace everything after the first =. In a plain expression + ( ) are
# characters of the text, so there are two of them. Under -n one more is certain: it prints only the lines where the name was found.
MASK = r"(?:/[^/]*/d\s*[;\n]\s*)*s([/|#,:])(?:%s)(?:(?!\1)[^\\&\n])*\1[gp]*\s*(?:[;\n](?!\s*[rRwWe]\b)|\Z)"
SED_MASK = {True: re.compile(MASK % r"=\.[*+]\$?\1|\(=\)\.[*+]\$?\1\\1|\^?\(\[\^=\][*+](?:\)=|=\))\.\*\$?\1\\1"),
            False: re.compile(MASK % r"=\.\*\$?\1|\\\(=\\\)\.\*\$?\1\\1|\^?\\\(\[\^=\]\*(?:\\\)=|=\\\))\.\*\$?\1\\1")}
SED_NAMES = re.compile(r"s([/|#,:])\^\\?\(" + ATOM + r"+=?\\?\)=?\.\*\$?\1\\1(?:(?!\1)[^\\&\n])*\1p\s*\Z")


def plain_names(pattern):
    # A grep -o pattern of whole words written out (API_KEY, (API|DB)_KEY=): it can print only what the command says itself. Each word needs
    # three characters, for a list of single letters would spell a value.
    if not re.fullmatch(r"(?:\\?[(|)]|[\w-]|\\b|=(?=\\?[|)]|\Z))+", pattern):
        return False
    long_ = lambda s: bool(re.search(r"[\w-]{3}", s))
    p = re.sub(r"\\b|=", "", pattern).replace("\\", "")
    outer = re.sub(r"\([^()]*\)", lambda m: "+" * 3 if all(map(long_, m.group()[1:-1].split("|"))) else "/", p)
    return all(long_(x) or "+++" in x for x in outer.split("|"))


def short_options(ts, takes, flags):
    # [(letter, value or "")] of a command's options, read as getopt does: -sd: is -s and -d with the value ":". None when one is not known.
    long_ = {"--delimiter": "d", "--fields": "f", "--only-delimited": "s", "--expression": "e", "--quiet": "n", "--silent": "n", "--regexp-extended": "E"}
    out, k = [], 0
    while k < len(ts):
        x = ts[k]
        k += 1
        if x == "--":
            break
        if x.startswith("--"):
            name, eq, val = x.partition("=")
            if name not in long_ or long_[name] not in takes + flags:
                return None
            if long_[name] in takes and not eq:
                val, k = (ts[k] if k < len(ts) else ""), k + 1
            out.append((long_[name], val))
        elif len(x) > 1 and x[0] == "-":
            for n, c in enumerate(x[1:], 2):
                if c in takes:
                    val = x[n:]
                    if not val:
                        val, k = (ts[k] if k < len(ts) else ""), k + 1
                    out.append((c, val))
                    break
                if c not in flags:
                    return None
                out.append((c, ""))
    return out


def hides_values(verb, args):
    # True when the output cannot hold a value from NAME=value lines: a count, a yes or no, or the names alone.
    # (A value that runs over several lines still shows its later lines: docs/limits.md.)
    ts = [a.text for a in args]
    line = " " + " ".join(ts) + " "
    if verb in GREPS:
        quiet, only, pats = grep_parts(verb, args)[:3]
        # -A, -v, --passthru and the like print whole lines all the same, so every option has to be a known one
        known = all(GREP_ONLY.fullmatch(t) and not (verb in ("rg", "ag", "ack") and re.match(r"-\w*r", t)) for t in ts if t.startswith("-") and t not in pats)
        return quiet or bool(only and known and pats and all(NAME_PATTERN.match(p) or plain_names(p) for p in pats))
    if verb in ("head", "ghead", "tail", "gtail"):
        o = short_options(ts, "nc", "qv")
        return o is not None and [v for k, v in o if k in "nc"] == ["0"]
    if verb == "cut":                           # one -d and one -f: with two, the last would count
        o = short_options(ts, "dfcb", "sn")
        return o is not None and sorted(k for k, _ in o if k in "dfcb") == ["d", "f"] and dict(o)["d"] == "=" and dict(o)["f"] == "1"
    if verb in ("sed", "gsed"):
        o = short_options(ts, "ef", "nErus")
        if o is None or sum(k == "e" for k, _ in o) > 1 or any(k == "f" for k, _ in o):
            return False                        # a second script would count as well
        script = next((ts[k + 1] for k, t in enumerate(ts[:-1]) if t in ("-e", "--expression")), None)
        script = script or next((t for t in ts if not t.startswith("-")), "")
        return bool(SED_MASK[any(k in "Er" for k, _ in o)].match(script) or any(k == "n" for k, _ in o) and SED_NAMES.match(script))
    if verb.endswith("awk"):
        prog = next((t for t in ts if "{" in t), "")
        # its length, and a yes or no about it, are not the value
        for v in re.findall(r"\b([A-Za-z_]\w*)\s*=\s*substr\(\$\d+, ?1, ?1\)\s*;", prog):       # q=substr($2,1,1), used in comparisons alone
            left = re.sub(r"\b%s\s*=\s*substr\(\$\d+, ?1, ?1\)\s*;|\b%s\s*[!=]=\s*\"(?:[^\"\\]|\\.)*\"" % (v, v), "", prog)
            prog = prog if re.search(r"\b%s\b" % v, left) else left
        rest = re.sub(r"length\(\$\d+\)|(?:\$\d+|substr\(\$\d+, ?1, ?1\))\s*[!=]=\s*\"(?:[^\"\\]|\\.)*\"|\$\d+\s*!?~\s*/(?:[^/\\]|\\.)*/", "", prog)
        if len(re.findall(r" -F| --f| -v| --a| -f", line)) != 1 or re.search(r"\bFS\b|\bsplit\b|\bRS\b", line):
            return False                        # another separator would count instead
        return bool(re.search(r" -F ?= ", line) and re.fullmatch(r"[^{}]*\{[^{}]*\}\s*", rest)
                    and set(re.findall(r"\$\w*", rest)) == {"$1"} and not re.search(r"\bprint\s*(?:[;}]|\Z)|\bgetline\b|\bsystem\b", rest))
    return False


def passes_on(verb, args):
    # True when the command writes what it reads to stdout
    if verb == "xargs":
        k = 0
        while k < len(args) and args[k].text.startswith("-"):
            t = args[k].text
            if t in ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-R", "-S"):
                k += 1
            elif not re.fullmatch(r"-0|-r|-x|--null|--no-run-if-empty|-[InPLsdERS].+", t):
                return True                     # -t and -p print the command, and one that is not known may
            k += 1
        name = os.path.basename(args[k].text) if k < len(args) else "echo"
        return name in ARG_PRINTERS or name in FILTERS or name in SHELLS or name in WRAPPERS or name in ("env", "sudo", "time", "nohup", "test", "xargs") or bool(INTERPRETER.match(name)) or "$" in name
    return verb in FILTERS


def drop_secret(start, end):
    # findings about a file whose values turned out not to be shown; returns their paths
    gone = [f[1] for f in FINDINGS[start:end] if f[0] == SECRET]
    FINDINGS[start:end] = [f for f in FINDINGS[start:end] if f[0] != SECRET]
    return gone


def grep_parts(verb, args):
    # -> (prints no line, -o, patterns, file words, include globs)
    # grep -q/-c/-l (and rg's -q/-c/-l) print no line of the file, so they are not reads
    short_quiet = "qcl" if verb in ("rg", "ag", "ack") else "qclL"
    explicit, quiet, only, globs = False, False, False, []
    ops, pats, k = [], [], 0
    while k < len(args):
        t = args[k].text
        if t == "--":
            ops += args[k + 1:]
            break
        if t in ("-e", "--regexp", "-f", "--file") and k + 1 < len(args):
            explicit = True
            pats.append(args[k + 1].text)
            k += 2
            continue
        if t.startswith(("--regexp=", "--file=")):
            explicit = True
            pats.append(t.split("=", 1)[1])
            k += 1
            continue
        if t in GREP_VAL and k + 1 < len(args):
            if t in ("--include", "-g", "--glob"):
                globs.append(args[k + 1].text)
            k += 2
            continue
        if t.startswith("--"):
            only = only or t == "--only-matching"
            if t.startswith(("--include=", "--glob=")):
                globs.append(t.split("=", 1)[1])
            if t in ("--quiet", "--silent", "--count", "--files-with-matches") or (
                    verb not in ("rg", "ag", "ack") and t == "--files-without-match"):
                quiet = True
            k += 1
            continue
        if t.startswith("-") and len(t) > 1 and not args[k].quoted:
            letters = t[1:]
            cut = next((n for n, c in enumerate(letters) if c in "efmABCdD"), None)      # the rest of the word belongs to this letter
            if cut is not None and letters[cut] in "ef":
                explicit = True
                rest, letters = letters[cut + 1:], letters[:cut]
                only, quiet = only or "o" in letters, quiet or any(c in short_quiet for c in letters)
                if rest:
                    pats.append(rest)
                    k += 1
                else:
                    pats += [args[k + 1].text] if k + 1 < len(args) else []
                    k += 2
                continue
            if cut is not None and cut < len(letters) - 1:
                letters = letters[:cut + 1]
                only, quiet = only or "o" in letters, quiet or any(c in short_quiet for c in letters)
                k += 1
                continue
            only = only or "o" in letters
            if any(c in short_quiet for c in letters):
                quiet = True
            if len(letters) > 1 and letters[-1] in "mABC" and k + 1 < len(args):
                k += 2
                continue
            k += 1
            continue
        ops.append(args[k])
        k += 1
    if not explicit and ops:
        pats, ops = [ops[0].text], ops[1:]       # the first operand is the pattern
    return quiet, only, pats, ops, globs


def do_grep(verb, args, ctx):
    quiet, only, pats, ops, globs = grep_parts(verb, args)
    if quiet:
        return
    for w in ops + [word(g) for g in globs if not g.startswith("!")]:
        judge_word(w, ctx, verb)


def do_script_reader(verb, args, ctx):
    if verb in ("sed", "gsed") and any(re.match(r"-[A-Za-z]*i", a.text) or a.text.startswith("--in-place") for a in args):
        return
    wv = {"-e", "-f", "--expression", "--file", "-F", "-v", "-l", "--line-length", "-i"}
    two = {"--arg", "--argjson"}
    script_given, ops, k = False, [], 0
    while k < len(args):
        t = args[k].text
        if t in two:
            k += 3
            continue
        if t in wv and k + 1 < len(args):
            if t in ("-e", "-f", "--expression", "--file"):
                script_given = True
            k += 2
            continue
        if t == "--":
            ops += args[k + 1:]
            break
        if t.startswith("-") and len(t) > 1 and not args[k].quoted:
            k += 1
            continue
        ops.append(args[k])
        k += 1
    if not script_given:
        ops = ops[1:]
    for w in ops:
        judge_word(w, ctx, verb)


def do_copy(verb, args, ctx):
    wv = COPY_VAL.get(verb, set())
    target_dir = any(a.text in ("-t", "--target-directory") or a.text.startswith("--target-directory=") for a in args)
    ops = operands(args, wv)
    srcs = ops if target_dir else ops[:-1]
    for s in srcs:
        if verb in ("scp", "rsync") and re.match(r"[^/~$.][^/]*:", s.text):
            continue
        judge_word(s, ctx, verb, copying=target_dir or not ops[-1].text.startswith("/dev/"))


def tar_members(args):
    # [(the -C folders in force, operand)] for a tar that creates or adds to an archive, else []
    creating, dirs, take, out = False, [], [], []
    for k, a in enumerate(args):
        t = a.text
        if take:
            if take.pop(0) == "C":
                dirs = dirs + [t]
        elif t.startswith("--"):
            name, eq, val = t.partition("=")
            if name in ("--append", "--update") or (len(name) > 4 and "--create".startswith(name)):
                creating = True
            elif name == "--cd" or (len(name) > 5 and "--directory".startswith(name)):
                dirs, take = (dirs + [val], []) if eq else (dirs, ["C"])
            elif not eq and name in ("--file", "--files-from", "--exclude", "--exclude-from", "--transform",
                                     "--use-compress-program", "--format", "--include"):
                take = ["-"]
        elif k == 0 or (t.startswith("-") and len(t) > 1):
            letters = t.lstrip("-")
            for j, c in enumerate(letters):
                if c in "cru":
                    creating = True
                elif c in "fCTXb":                       # the letters that take a value in every tar; another one's value is judged as a file
                    if not t.startswith("-"):
                        take.append(c)          # tar cfC FILE FOLDER: the values follow in order
                        continue
                    if not letters[j + 1:]:
                        take = [c]
                    elif c == "C":
                        dirs = dirs + [letters[j + 1:]]
                    break
        else:
            out.append((dirs, a))
    return out if creating else []


def tar_operands(args):
    # What a tar that creates an archive packs, by the simpler reading of 0.7.0. It counts as well, so that the reading above only adds.
    first = args[0].text if args else ""
    if not ((re.match(r"-?[A-Za-z]*c", first) and not first.startswith("--")) or any(a.text == "--create" for a in args)):
        return []
    out, skip = [], False
    for k, a in enumerate(args):
        t = a.text
        if skip:
            skip = False
        elif k == 0 and not t.startswith("--"):
            skip = "f" in t
        elif t in ("-f", "--file", "-C", "--directory", "-T", "--files-from", "-X", "--exclude-from", "--exclude"):
            skip = True
        elif not t.startswith("-") or a.quoted:
            out.append(a)
    return out


def do_archive(verb, args, ctx):
    ops = []
    if verb in ("tar", "gtar", "bsdtar"):
        for w in tar_operands(args):
            judge_word(w, ctx, verb, copying=True)
        for dirs, w in tar_members(args):
            at = ctx.child()
            for d in dirs:
                at.cwds = paths_of(d, at)
            judge_word(w, at, verb, copying=True)
        return
    if verb == "pax":
        if any(re.match(r"-[a-z]*w", a.text) for a in args):
            ops = operands(args, {"-f", "-x", "-s", "-b", "-o"})
    else:
        raw = operands(args, {"-x", "-i", "-P", "-p", "-t", "-b", "-n"})
        if verb == "zip" or verb == "gzip":
            ops = raw[1:] if verb == "zip" else raw
        else:
            ops = raw[2:]
    for w in ops:
        judge_word(w, ctx, verb, copying=True)


# A call in another language that hands its text to a shell, still open at the end of the match, and a string literal
# (not find's -exec COMMAND, which a list of example commands may hold)
RUNS_SHELL = re.compile(r"(?i)\b(?!(?<=\s-)exec(?:dir)?\s+[\w./])(?:system|popen\w*|exec\w*|spawn\w*|run|call|check_call|check_output|getoutput|getstatusoutput|"
                        r"shell_exec|passthru)\b[^;)]{0,400}\Z")
CODE_LIT = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`[^`\n]*`|(?:%x|\bqx|%q|\bqq?)\s*[({\[][^)}\]\n]*[)}\]]")
CODE_HOME = re.compile(r"\$ENV\{['\"]?HOME['\"]?\}|#\{(?:Dir\.home|ENV\[['\"]HOME['\"]\])\}")


def do_code(verb, code, ctx, depth):
    # python -c, ruby -e, awk ...: a shell command spelled out in a literal, or an argument list of literals
    code, lits = CODE_HOME.sub("$HOME", code), []
    for m in CODE_LIT.finditer(code):
        t = m.group(0)
        if (RUNS_SHELL.search(code[max(0, m.start() - 420):m.start()]) or t.startswith(("%x", "qx"))
                or (t[0] == "`" and verb.startswith(("ruby", "perl", "php")))
                or (verb.endswith("awk") and re.compile(r"\s*\|\s*getline").match(code, m.end()))):
            lits.append(re.sub(r"\\(['\"])", r"\1", re.sub(r"\A(?:%?\w+\s*)?.|.\Z", "", t, flags=re.S)))
    for k, t in enumerate(lits):
        try:
            if re.search(r"\s", t):
                scan(t, ctx.child(), depth + 1)
            elif os.path.basename(t) in FILTERS | COPY_READERS:
                scan(" ".join(shlex.quote(x) for x in lits[k:k + 16]), ctx.child(), depth + 1)
        except ValueError:
            continue                    # a literal that is not shell text


def do_curl(verb, args, ctx):
    DATA = ("-d", "--data", "--data-binary", "--data-ascii", "--json", "--data-urlencode")
    FILEOPT = ("-T", "--upload-file", "--post-file", "--body-file")
    FORM = ("-F", "--form", "--form-string")
    for a in args:
        if a.text.lower().startswith("file:"):
            judge_word(word(re.sub(r"(?i)^file:(//(localhost)?)?", "", a.text)), ctx, verb)
    for k, a in enumerate(args):
        t, val = a.text, None
        if k + 1 < len(args) and t in DATA + FILEOPT + FORM:
            val = args[k + 1].text
        else:
            m = re.match(r"(--[a-z-]+)=(.*)\Z", t, re.S)
            if m and m.group(1) in DATA + FILEOPT + FORM:
                t, val = m.group(1), m.group(2)
            elif re.match(r"-d@", t):
                t, val = "-d", t[2:]
        if val is None:
            continue
        path = None
        if t in FILEOPT:
            path = val
        elif t in FORM and t != "--form-string":
            m = re.search(r"=[@<]([^;]+)", val) or (re.match(r"@([^;]+)", val))
            path = m.group(1) if m else None
        elif t == "--data-urlencode":
            m = re.match(r"[^=]*@(.+)\Z", val)
            path = m.group(1) if m else None
        elif t in DATA and val.startswith("@"):
            path = val[1:]
        if path and path != "-":
            judge_word(word(path), ctx, verb)


def do_find(args, ctx, depth):
    roots, k = [], 0
    while k < len(args) and args[k].text in ("-H", "-L", "-P", "-X", "-x", "-d", "-s", "-E", "-O1", "-O2"):
        k += 1
    while k < len(args) and not (args[k].text.startswith("-") or args[k].text in ("(", "!", ")")):
        roots.append(args[k])
        k += 1
    execs, names, j = [], [], k
    while j < len(args):
        t = args[j].text
        if t in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename") and j + 1 < len(args):
            if t in ("-name", "-iname") and args[j - 1].text not in ("!", "-not"):
                names.append(args[j + 1].text)
            j += 2
            continue
        if t in ("-exec", "-execdir", "-ok", "-okdir"):
            e = j + 1
            while e < len(args) and args[e].text not in (";", "+"):
                e += 1
            execs.append(args[j + 1:e])
            j = e + 1
            continue
        j += 1
    rps = root_paths(roots, ctx)
    for ex in execs:
        if not ex:
            continue
        ev = os.path.basename(ex[0].text)
        if ev in CAT_LIKE or ev in GREPS or ev in SCRIPTERS or ev in COPY_READERS or ev in ("tar", "zip", "curl", "wget"):
            # the reader runs on every file below the start, so a start inside (or equal to) a protected folder is a read
            for p in rps + [os.path.join(p, n) for p in rps for n in names]:
                r = classify_linked(p, ctx)
                if r and not (r[0] == SECRET and (ctx.used or ev in COPY_READERS or hides_values(ev, ex[1:]))):
                    add(r[0], r[1], "find -exec " + ev)
        run_statement(ex, [], ctx, None, None, depth + 1)


def judge_command(verb, args, ctx, stdin_body, depth):
    if verb in ("export", "declare", "typeset", "local", "readonly"):
        for a in args:
            if "=" in a.text and not a.text.startswith("-"):
                n, v = a.text.split("=", 1)
                val = var_value(v, ctx.env) if not a.subs else None
                if val is None:
                    ctx.env.pop(n, None)
                else:
                    ctx.env[n] = val
        return
    if verb in ("cd", "pushd"):
        ops = [a for a in args if not a.text.startswith("-") or a.text == "-"]
        if not ops:
            ctx.cwds = [HOME] if verb == "cd" else ctx.cwds
            return
        v = var_value(ops[0].text, ctx.env)
        if v is None or v == "-":
            ctx.cwds = []
            return
        ctx.pending_cd = [os.path.normpath(v)] if v.startswith("/") else [
            os.path.normpath(os.path.join(c, v)) for c in (ctx.cwds or [SESSION_CWD])]
        return
    if verb == "set":
        for k2, a in enumerate(args):
            m = re.fullmatch(r"([-+])([A-Za-z]*)", a.text)
            if m and (re.search("[xv]", m.group(2)) or m.group(2).endswith("o") and [x.text for x in args[k2 + 1:k2 + 2]] in (["xtrace"], ["verbose"])):
                ctx.trace = m.group(1) == "-"
        return
    if verb in ("source", "."):
        for a in args[:1] if ctx.trace else ():
            judge_word(a, ctx, verb)
        return
    if verb == "popd":
        ctx.cwds = []
        return
    if verb in SHELLS or verb == "eval":
        if verb == "eval":
            scan(" ".join(a.text for a in args), ctx, depth + 1)
            return
        c = None
        for k2, a in enumerate(args):
            if re.match(r"-[A-Za-z]*c[A-Za-z]*\Z", a.text) and k2 + 1 < len(args):
                c = args[k2 + 1].text
                break
        if c is None and any(re.fullmatch(r"-[A-Za-z]*[xv][A-Za-z]*", a.text) for a in args):
            for w in operands(args, {"-o", "-O"})[:1]:
                judge_word(w, ctx, verb)        # sh -x .env
        if c is not None:
            scan(c, ctx.child(), depth + 1)
        elif stdin_body is not None:
            scan(stdin_body, ctx.child(), depth + 1)
        return
    if INTERPRETER.match(verb) or verb == "php":
        for k2, a in enumerate(args):
            m = re.match(r"-[A-Za-z0-9]*[ceEpr]\Z|--(?:eval|print)\Z", a.text)
            glued = None if m else re.match(r"(?:--eval=|-[A-Za-z]{0,3}?[ceEr])(.+)", a.text, re.S)
            if glued or (m and k2 + 1 < len(args)):
                do_code(verb, glued.group(1) if glued else args[k2 + 1].text, ctx, depth)
        if stdin_body is not None:
            do_code(verb, stdin_body, ctx, depth)
        return
    if verb in ("ln", "gln", "link", "cp", "gcp", "mv", "gmv"):
        do_link(verb, args, ctx)
    if verb == "dd":
        for a in args:
            if a.text.startswith("if="):
                judge_word(word(a.text[3:]), ctx, verb, copying=any(
                    x.text.startswith("of=") and not x.text.startswith("of=/dev/") for x in args))
        return
    if verb == "xargs":
        k2 = 0
        while k2 < len(args) and args[k2].text.startswith("-"):
            if args[k2].text in ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a") and k2 + 1 < len(args):
                k2 += 1
            k2 += 1
        if k2 < len(args):
            run_statement(args[k2:], [], ctx, None, None, depth + 1)
        return
    if verb in CAT_LIKE:
        file_opts = {"-i", "--input"} if verb == "base64" else set()
        wv = VALOPTS.get(verb, set())
        for k2, a in enumerate(args):
            if a.text in file_opts and k2 + 1 < len(args):
                judge_word(args[k2 + 1], ctx, verb)
        for w in operands(args, wv | file_opts):
            judge_word(w, ctx, verb)
        return
    if verb in GREPS:
        do_grep(verb, args, ctx)
        return
    if verb in SCRIPTERS:
        if verb.endswith("awk"):
            for a in args:
                do_code(verb, a.text, ctx, depth)
        do_script_reader(verb, args, ctx)
        return
    if verb in COPY_READERS:
        do_copy(verb, args, ctx)
        return
    if verb in ("tar", "gtar", "bsdtar", "zip", "7z", "7za", "7zr", "pax"):
        do_archive(verb, args, ctx)
        return
    if verb in ("curl", "wget"):
        do_curl(verb, args, ctx)
        return
    if verb == "find":
        do_find(args, ctx, depth)
        return


def head_name(words):
    # the command a statement runs, by a quick look past assignments and wrappers ("" when there is none)
    return next((b for b in (os.path.basename(w.text) for w in words)
                 if b != "env" and b not in WRAPPERS and not re.match(r"[A-Za-z_]\w*\+?=", b)), "")


def prints_value(head, words, w, sub):
    # Whether the text of $(sub) in the word w is itself printed: an argument of echo or the like, also in the code that sh -c is given.
    # What code in another language does with it is not read.
    if head in ARG_PRINTERS:
        return True
    if head not in SHELLS or not any(re.fullmatch(r"-[A-Za-z]*c", x.text) for x in words):
        return False
    try:
        toks = tokenize(w.text.replace("$(" + sub + ")", "THEVALUE").replace("`" + sub + "`", "THEVALUE"))
    except ValueError:
        return False
    here = []
    for tok in toks + [("OP", ";")]:
        if tok[0] == "W":
            here.append(tok[1])
        elif tok[0] == "OP":
            if head_name(here) in ARG_PRINTERS and any("THEVALUE" in x.text for x in here[1:]):
                return True
            here = []
    return False


LAST = []      # the last command run_statement judged: [verb, args]


def run_statement(words, redirs, ctx, stdin_body, piped_text, depth):
    head0 = head_name(words)
    for w in words:
        for sub in w.subs:
            scan(sub, ctx.child(used=not prints_value(head0, words, w, sub)), depth + 1)
    for op, fd, tw in redirs:
        for sub in tw.subs:
            scan(sub, ctx.child(used=bool(head0) and head0 not in FILTERS), depth + 1)
    for op, fd, tw in redirs:
        if op == "<" and fd in ("", "0"):
            # a loop or a program that takes a .env on stdin loads it; cat < .env shows it
            judge_word(tw, ctx, "a < redirect", copying=bool(head0) and head0 not in FILTERS and head0 != "xargs")
    k, assigns = 0, []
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
                k += 1
            continue
        break
    rest = words[k:]
    if not rest:
        for a in assigns:
            n, v = a.text.split("=", 1)
            n = n.rstrip("+")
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
            head = word(hv)
            rest = [head] + rest[1:]
    judge_command(os.path.basename(head.text), rest[1:], ctx, stdin_body, depth)
    LAST[:] = [os.path.basename(head.text), rest[1:]]



def scan(text, ctx, depth=0):
    # bash runs the complete lines of a text before it reaches a broken one, so a text that cannot be split is read line by line. An inner
    # text (bash -c, eval, one for a shell's stdin) that cannot be read does not keep the outer one from being read, when it is the command itself that is judged.
    try:
        scan_text(text, ctx, depth)
    except Unsplit:
        if "\n" in text.strip() and "<<" not in text and not globals().get("FURTHER"):
            scan_lines(text, ctx, depth)            # lib/extras.py has read the lines of a text with a here-document
        elif not depth or globals().get("FURTHER"):
            raise                                   # lib/extras.py has to notice that a text was not read to its end


def scan_lines(text, ctx, depth):
    # Lines are joined until they can be split, so that a quoted text over several lines stays one. A line that never can is left out,
    # and those after it are read all the same: where a quote is open, this reader and the shell could disagree.
    rows, k = text.split("\n"), 0
    while k < len(rows):
        for n in range(k + 1, min(len(rows), k + 40) + 1):
            chunk = "\n".join(rows[k:n])
            try:
                tokenize(split_heredocs(chunk)[0])
            except Unsplit:
                continue
            try:
                scan_text(chunk, ctx, depth)
            except Unsplit:
                pass                                # an inner text of it
            k = n
            break
        else:
            k += 1


def scan_text(text, ctx, depth=0):
    if depth > 8 or not text:
        return
    shell, bodies = split_heredocs(text)
    toks = tokenize(shell)
    body_iter = iter(bodies)
    stmt_words, redirs, stdin_body = [], [], None
    pipe_text, last_op = None, None
    prev_printed = []
    pipe_start = len(FINDINGS)          # the first finding of the pipeline being read

    def flush(op):
        nonlocal stmt_words, redirs, stdin_body, pipe_text, prev_printed, pipe_start
        feed = pipe_text
        if stmt_words or redirs:
            before = len(FINDINGS)
            LAST[:] = []
            run_statement(stmt_words, redirs, ctx, stdin_body, feed, depth)
            # A SECRET-FILE counts only when its values reach the screen: not when this stage prints no value,
            # nor when it takes the stage before it as input for something that is not a text filter.
            into = [tw.text for o, fd, tw in redirs if o in (">", ">>", ">|") and fd in ("", "1", "&")
                    and (tw.text == "/dev/null" or not tw.text.startswith("/dev/"))]
            if into:
                gone = drop_secret(pipe_start, len(FINDINGS))
                for p in places(into[-1], ctx):
                    give_name(p, [g for g in gone if g.startswith("/")], ctx)
                if LAST and LAST[0] == "tee" and any(re.match(r"/dev/(?!null)", a.text) for a in LAST[1]):
                    FINDINGS[pipe_start:pipe_start] = [(SECRET, g, "tee") for g in gone]
                    pipe_start = len(FINDINGS)
            elif LAST and not hides_values(*LAST) and any(o == ">&" and fd in ("", "1") and tw.text == "2" for o, fd, tw in redirs):
                pipe_start = len(FINDINGS)
            elif LAST and LAST[0] == "tee" and any(re.match(r"/dev/(?!null)", a.text) for a in LAST[1]):
                pipe_start = len(FINDINGS)
            elif LAST and hides_values(*LAST):
                drop_secret(pipe_start, len(FINDINGS))
            elif LAST and feed is not None and not passes_on(*LAST):
                drop_secret(pipe_start, before)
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
            pipe_start = len(FINDINGS)
        stmt_words, redirs, stdin_body = [], [], None

    k, saved = 0, []
    while k < len(toks):
        t = toks[k]
        if t[0] == "OP":
            flush(t[1])
            if t[1] == "(":
                saved.append((list(ctx.cwds), len(FINDINGS)))     # a subshell's cd does not outlive it
            elif t[1] == ")" and saved:
                ctx.cwds, pipe_start = saved.pop()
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
                        scan(sub, ctx.child(used=head_name(stmt_words) not in FILTERS), depth + 1)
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
                scan(sub, ctx.child(used=head_name(stmt_words) in ("source", ".")), depth + 1)
        else:
            stmt_words.append(w)
        k += 1
    flush(None)


# ---------------------------------------------------------------- dispatch
HINTS = {
    UNREAD: "split it into single commands, each with its quotes closed and without unusual characters, so that the one that names the "
            "file can be judged by itself",
    PRIV: "never print or copy a private key; to check or use a key, ssh/ssh-add/ssh-keygen -l -f <key> work without showing it, "
          "and the .pub file can be read freely",
    CLOUD: "do not read cloud credential files; use the provider CLI with the configured profile (aws s3 ls, aws sts get-caller-identity) "
           "so the secret is used without entering the conversation",
    SECRET: "the names alone can be listed (grep -oE '^[A-Za-z_0-9]+=' FILE), or every value hidden (sed 's/=.*/=x/' FILE), a template such as .env.example can be read, and the "
            "values can be used without showing them (set -a; . ./.env; set +a, or KEY=$(grep '^KEY=' FILE | cut -d= -f2-))",
    OTHER: "do not read or copy this file, which the credential_paths setting protects; run the tool that uses it, "
           "or ask the user for the one value you need",
}


def block(findings, override_refused=False):
    classes = sorted({c for c, _, _ in findings})
    detail = "; ".join("%s (%s)" % (w, v) for _, w, v in findings[:4])
    msg = ["BLOCKED by credential-guard [%s]: this %s would %s: %s." % (
        "/".join(classes), "command" if SHELL_TOOL else TOOL + " call",
        "show the values in a secrets file" if classes == [SECRET] else "read or copy a credential file", detail)]
    if classes == [UNREAD]:
        msg = ["BLOCKED by credential-guard [%s]: this %s names a protected file, and the guard could not read it to its end." % (UNREAD, "command" if SHELL_TOOL else TOOL + " call")]
    if override_refused:
        msg.append("The CLAUDE_GUARD_OVERRIDE prefix was refused: this is an unattended run, so nobody is present to mean it.")
    tail = "; ".join(HINTS[c] for c in classes)
    if not SHELL_TOOL:
        tail += ". If the user wants this one read anyway, ask them to paste the part you need"
    elif not UNATTENDED:
        tail += ". If the user explicitly agrees this one command is fine, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>"
    msg.append("DO THIS INSTEAD: " + tail + ".")
    sys.stderr.write("\n".join(msg) + "\n")
    sys.exit(2)


def judge_file_tool():
    # Read shows its file. Grep shows matching lines only in "content" mode; its glob narrows the path.
    ctx = Ctx([SESSION_CWD], {})
    if TOOL == "Read":
        return judge_path(ti.get("file_path"), ctx)
    if ti.get("output_mode") != "content":
        return
    globs = [g for g in re.split(r"[\s,]+(?![^{]*\})", ti.get("glob") or "") if g and not g.startswith("!")]
    path = ti.get("path") or SESSION_CWD
    for g in globs or [None]:
        for x in brace_expand(g) if g else [None]:
            judge_path(os.path.join(path, x) if x else path, ctx)
    if ti.get("-o") and NAME_PATTERN.match(ti.get("pattern") or ""):
        drop_secret(0, len(FINDINGS))


def judge_path(path, ctx):
    r = classify_read(os.path.normpath(os.path.join(SESSION_CWD, os.path.expanduser(path.strip()))))
    if r:
        add(r[0], r[1], TOOL)


def names_protected(text):
    # The net under the reader, for when it fails: whether the text names a protected file, or the folder of one, in any plain spelling.
    # It uses nothing of the reader, and a word too many costs little here: such a command could not be read at all.
    raw = (os.environ.get("CG_PATHS") or "").splitlines() if os.environ.get("CG_PATHS_SET") == "1" else DEFAULT_PATHS
    raw = [x.strip().lower() for x in raw if x.strip()]
    keep, spare = [x for x in raw if x[0] != "!"], [x[1:].rsplit("/", 1)[-1] for x in raw if x[0] == "!"]
    text = re.sub(r"/(\./)*/*", "/", re.sub(r"[\"'\\]", "", text)).lower()
    words = [w.rstrip("/") for w in re.split(r"[\s;|&<>()`=,:@]+", text)]
    home = os.path.expanduser("~").lower()
    for e in keep:
        folder, _, name = e.rpartition("/")
        folder = re.sub(r"^(~|%s)/?" % re.escape(home), "", folder)
        for w in words:
            last = w.rsplit("/", 1)[-1]
            if not folder:
                hit = last[:1] == name[:1] and fnmatch.fnmatchcase(last, name)
            elif w == folder or w.endswith("/" + folder):
                return True                     # the folder itself
            else:
                at = ("/" + w).rfind("/" + folder + "/")
                last = ("/" + w)[at + len(folder) + 2:].split("/")[0] if at >= 0 else ""
                hit = bool(last) and fnmatch.fnmatchcase(last, name)
            if hit and not any(fnmatch.fnmatchcase(last, s) for s in spare):
                return True
    return False


override = None
m = re.match(r"^\s*CLAUDE_GUARD_OVERRIDE=(?:'([^']*)'|\"([^\"]*)\"|(\S+))\s+", cmd)
if m:
    override = next((g for g in m.groups() if g is not None), "").strip()
    cmd = cmd[m.end():]
try:
    ctx = Ctx([SESSION_CWD], {})
    ctx.pending_cd = None
    if SHELL_TOOL:
        scan(cmd, ctx)
    else:
        judge_file_tool()
except Unsplit:
    if globals().get("FURTHER"):                    # half a command says nothing about whether a value is shown
        FINDINGS[:] = [f for f in FINDINGS if f[0] != SECRET]
    # else: one line that no shell can split either, or a here-document inside $( ), which lib/extras.py reads in pieces
except Exception:
    # The reader itself failed: a name no file can have, a defect. What it had found stands. If that is nothing, a command that names a
    # protected file is refused, and any other goes on: a defect must not break ordinary work. A further text that lib/extras.py judges
    # (FURTHER) can be half a command by nature, so there only what was found counts.
    if not FINDINGS and not globals().get("FURTHER") and names_protected(cmd if SHELL_TOOL else " ".join(str(v) for v in ti.values())):
        FINDINGS.append((UNREAD, "it names a protected file", "not read to its end"))

if not FINDINGS:
    allow()

seen, uniq = set(), []
for cls, why, verb in FINDINGS:
    if (cls, why) not in seen:
        seen.add((cls, why))
        uniq.append((cls, why, verb))

if override and not UNATTENDED:
    try:
        logdir = (os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
                  or os.path.expanduser("~/.local/state/claude-safety"))
        os.makedirs(logdir, exist_ok=True)
        with open(os.path.join(logdir, "ledger.jsonl"), "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "guard": "credential-guard",
                                "action": "override", "class": "/".join(sorted({c for c, _, _ in uniq})),
                                "reason": override[:300]}) + "\n")
    except Exception:
        pass
    allow()
block(uniq, override_refused=bool(override and UNATTENDED))
PY
RC=$?
if [ "$JUDGE" != - ]; then
  # extras.py says 10 when it allows. A 0 is not its answer: a damaged copy can end that way.
  if [ "$RC" = 10 ]; then exit 0; fi
  if [ "$RC" = 0 ]; then
    echo "BLOCKED by credential-guard [library-incomplete]: the safety plugin's library 'extras.py' gave no answer, so this command cannot be judged and is refused." >&2
    echo "DO THIS INSTEAD: stop and tell the user: the guards' files need repair (reinstall or update the plugin)." >&2
    exit 2
  fi
fi
exit "$RC"
