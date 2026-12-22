#!/bin/bash
# credential-guard.sh: PreToolUse guard for Bash that stops an agent reading or copying private key
# files and cloud credential files.
#
# The other guards stop an agent writing, deleting or sending secret files. This one covers the read
# side for the two kinds of file whose contents are a credential outright: the effect it prevents is
# a private key or a cloud secret entering the agent's context, a copy or an archive.
#
#   PRIVATE-KEY        ~/.ssh (everything except config, config.d, known_hosts, authorized_keys,
#                      allowed_signers, environment, rc and *.pub) and ~/.gnupg private keys
#   CLOUD-CREDENTIALS  ~/.aws/credentials, sso and cli caches; ~/.azure tokens; ~/.config/gcloud
#                      credentials and tokens; ~/.oci (except config.d and *.pub)
#   CREDENTIAL-FILE    any other entry a user adds to the credential_paths setting
#
# "Read" means a command whose job is to put file contents on stdout, into a copy or into an archive:
# cat head tail less bat strings xxd od base64 cut sort diff ..., grep rg ag ack, sed awk jq yq,
# cp install rsync ditto scp, tar/zip/7z create, curl/wget uploads (-d @f, -F f=@f, -T f), a < redirect
# and find -exec with one of those. Reading the folder itself (cp -r ~/.ssh, tar ~/.aws) counts too.
# Commands that use a key without showing it (ssh -i, scp -i, ssh-add, ssh-keygen, git, chmod, ls,
# stat, source) are not reads, and neither are grep -c/-q/-l, which print no line of the file.
#
# Judged on the RESOLVED path: ~, $HOME, variables set earlier in the command, cd, quoting, braces,
# symlinks on disk, wrappers (sudo, env, timeout, ...), sh -c, eval, $(...), find -exec and xargs.
# A path that cannot be resolved is allowed unless its visible tail names a protected file under the
# home folder ($X/.ssh/id_rsa).
#
# The protected files come from the credential_paths setting (see CONTRACT.md). Each entry is a file
# pattern `folder/name`: a read of the folder itself, or of anything whose first name below the folder
# matches `name`, is blocked (the home folder and folders above it are never protected as a whole).
# An entry starting with ! exempts a name in that folder: it matches the first name below the folder,
# and an extension pattern (*.pub) also matches a file's own name at any depth. An empty list switches
# the guard off.
#
# Not caught: printing tokens (gh auth token, aws configure export-credentials), printing environment
# secrets, searching the home folder for key files, wallet folders, project .env files, other token
# stores (~/.netrc, ~/.docker/config.json, ~/.kube/config), find ... | xargs cat across a pipe, a script
# file or inline interpreter code that opens a key, and the Read tool (this guard is wired to Bash only).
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

CG_PATHS="$CRED_PATHS" CG_PATHS_SET="$CRED_SET" python3 -I -S - 3< <(printf '%s' "$HOOK_INPUT") <<'PY'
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

if (data.get("tool_name") or "") not in ("Bash", "Monitor"):
    allow()
ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
cmd = ti.get("command") or ""
if not isinstance(cmd, str) or not cmd.strip():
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
PRIV, CLOUD, OTHER = "PRIVATE-KEY", "CLOUD-CREDENTIALS", "CREDENTIAL-FILE"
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


def build_stores():
    # {folder: [folder spellings (folded parts), positive names, exempt names, class, folder itself protected]}
    stores = {}
    for e in entries():
        neg = e.startswith("!")
        p = os.path.expanduser(e[1:] if neg else e)
        if not p.startswith("/"):
            continue                  # only absolute and ~/ entries are understood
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
if not STORES:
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


def classify_read(path):
    # (class, what) for one absolute path that a command reads, or None
    for v in variants(path):
        r = store_hit(v)
        if r:
            return r, v
    return None


def tail_hit(text):
    # an operand with an unresolved expansion: judge the visible tail after the last one, as if under home
    m = re.split(r"\$\{[^}]*\}|\$\w+|\$\(|`", text)
    tail = m[-1] if m else text
    if not tail or tail == text:
        return None
    t = tail.strip("\"'").lstrip("/")
    if not t:
        return None
    r = store_hit(os.path.join(HOME, t))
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
    def __init__(self, cwds, env, written=None):
        self.cwds = list(cwds)
        self.env = dict(env)
        self.written = {} if written is None else written   # file written from a heredoc body -> body
        self.pending_cd = None

    def child(self):
        # a subshell: sees the parent's cwd and variables, and its cd does not leak back
        return Ctx(self.cwds, self.env, self.written)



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


def judge_word(w, ctx, verb):
    # one operand word that the command reads
    text = w.text if isinstance(w, Word) else w
    if not text or text.startswith("\0") or text == "-":
        return
    for t in brace_expand(text):
        ps = paths_of(t, ctx)
        if not ps:
            r = tail_hit(t)
            if r:
                add(r[0], r[1], verb)
            continue
        for p in ps:
            r = classify_read(p)
            if r:
                add(r[0], r[1], verb)
                break


def root_paths(words, ctx):
    out = []
    for w in words:
        out += paths_of(w.text, ctx)
    return out or list(ctx.cwds or [])


CAT_LIKE = {"cat", "tac", "head", "tail", "less", "more", "most", "bat", "batcat", "nl", "strings", "xxd", "hexdump",
            "od", "base64", "b64encode", "uuencode", "cut", "sort", "uniq", "paste", "column", "fold", "fmt", "rev",
            "plutil", "diff", "cmp", "vimdiff", "pr", "expand", "unexpand", "tee_"}
VALOPTS = {"head": {"-n", "-c", "--lines", "--bytes"}, "tail": {"-n", "-c", "--lines", "--bytes"},
           "cut": {"-d", "-f", "-c", "-b"}, "sort": {"-k", "-t", "-o", "-S", "-T"}, "strings": {"-n", "-t", "-e"},
           "xxd": {"-l", "-s", "-c", "-g", "-o"}, "hexdump": {"-n", "-s", "-e", "-f"},
           "od": {"-N", "-j", "-t", "-A", "-w"}, "column": {"-s", "-c", "-o"}, "fold": {"-w"},
           "less": {"-p", "-P"}, "nl": {"-b", "-n", "-w", "-s", "-v", "-i", "-d", "-f", "-h", "-l"},
           "pr": {"-l", "-w", "-h", "-o"}, "base64": {"-b", "-o", "-w"}}
GREPS = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"}
GREP_VAL = {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--regexp", "--file", "--max-count", "--include",
            "--exclude", "--exclude-dir", "--context", "--after-context", "--before-context", "-g", "--glob",
            "-t", "--type", "-T", "--type-not", "--max-depth"}
SCRIPTERS = {"sed", "gsed", "awk", "gawk", "mawk", "jq", "yq"}
COPY_READERS = {"cp", "gcp", "install", "ginstall", "rsync", "ditto", "scp"}
COPY_VAL = {"cp": {"-t", "--target-directory", "-S", "--suffix"}, "scp": {"-i", "-F", "-o", "-P", "-l", "-c", "-J", "-S", "-D"},
            "rsync": {"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--backup-dir", "--exclude-from",
                      "--include-from", "--log-file", "-M", "--rsync-path", "--port", "--partial-dir", "-T"},
            "install": {"-m", "-o", "-g", "-S", "-t", "--target-directory"}, "ditto": {}}


def do_grep(verb, args, ctx):
    # grep -q/-c/-l (and rg's -q/-c/-l) print no line of the file, so they are not reads
    short_quiet = "qcl" if verb in ("rg", "ag", "ack") else "qclL"
    explicit, quiet = False, False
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
            k += 2
            continue
        if t.startswith("--"):
            if t in ("--quiet", "--silent", "--count", "--files-with-matches") or (
                    verb not in ("rg", "ag", "ack") and t == "--files-without-match"):
                quiet = True
            k += 1
            continue
        if t.startswith("-") and len(t) > 1 and not args[k].quoted:
            letters = t[1:]
            if any(c in short_quiet for c in letters):
                quiet = True
            if letters[-1] == "e" and k + 1 < len(args):
                explicit = True
                pats.append(args[k + 1].text)
                k += 2
                continue
            if len(letters) > 1 and letters[-1] in "mABC" and k + 1 < len(args):
                k += 2
                continue
            k += 1
            continue
        ops.append(args[k])
        k += 1
    if not explicit and ops:
        ops = ops[1:]       # the first operand is the pattern
    if quiet:
        return
    for w in ops:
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
        judge_word(s, ctx, verb)


def do_archive(verb, args, ctx):
    ops = []
    if verb in ("tar", "gtar", "bsdtar"):
        first = args[0].text if args else ""
        creating = (re.match(r"-?[A-Za-z]*c", first) and not first.startswith("--")) or any(
            a.text == "--create" for a in args)
        if not creating:
            return
        skip = False
        for k, a in enumerate(args):
            t = a.text
            if skip:
                skip = False
                continue
            if k == 0 and not t.startswith("--"):
                if "f" in t:
                    skip = True
                continue
            if t in ("-f", "--file", "-C", "--directory", "-T", "--files-from", "-X", "--exclude-from") or t == "--exclude":
                skip = True
                continue
            if t.startswith("-") and not a.quoted:
                continue
            ops.append(a)
    else:
        raw = operands(args, {"-x", "-i", "-P", "-p", "-t", "-b", "-n"})
        if verb == "zip" or verb == "gzip":
            ops = raw[1:] if verb == "zip" else raw
        else:
            ops = raw[2:]
    for w in ops:
        judge_word(w, ctx, verb)


def do_curl(verb, args, ctx):
    DATA = ("-d", "--data", "--data-binary", "--data-ascii", "--json", "--data-urlencode")
    FILEOPT = ("-T", "--upload-file", "--post-file", "--body-file")
    FORM = ("-F", "--form", "--form-string")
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
            w = Word()
            w.text = w.raw = path
            judge_word(w, ctx, verb)


def do_find(args, ctx, depth):
    roots, k = [], 0
    while k < len(args) and args[k].text in ("-H", "-L", "-P", "-X", "-x", "-d", "-s", "-E", "-O1", "-O2"):
        k += 1
    while k < len(args) and not (args[k].text.startswith("-") or args[k].text in ("(", "!", ")")):
        roots.append(args[k])
        k += 1
    execs, j = [], k
    while j < len(args):
        t = args[j].text
        if t in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename") and j + 1 < len(args):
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
            for p in rps:
                r = classify_read(p)
                if r:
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
        if c is not None:
            scan(c, ctx.child(), depth + 1)
        elif stdin_body is not None:
            scan(stdin_body, ctx.child(), depth + 1)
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
        do_script_reader(verb, args, ctx)
        return
    if verb in COPY_READERS:
        do_copy(verb, args, ctx)
        return
    if verb in ("tar", "gtar", "bsdtar", "zip", "7z", "7za", "7zr"):
        do_archive(verb, args, ctx)
        return
    if verb in ("curl", "wget"):
        do_curl(verb, args, ctx)
        return
    if verb == "find":
        do_find(args, ctx, depth)
        return


def run_statement(words, redirs, ctx, stdin_body, piped_text, depth):
    for w in words:
        for sub in w.subs:
            scan(sub, ctx.child(), depth + 1)
    for op, fd, tw in redirs:
        for sub in tw.subs:
            scan(sub, ctx.child(), depth + 1)
    for op, fd, tw in redirs:
        if op == "<" and fd in ("", "0"):
            judge_word(tw, ctx, "a < redirect")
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
            head = Word()
            head.text = head.raw = hv
            rest = [head] + rest[1:]
    judge_command(os.path.basename(head.text), rest[1:], ctx, stdin_body, depth)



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
HINTS = {
    PRIV: "never print or copy a private key; to check or use a key, ssh/ssh-add/ssh-keygen -l -f <key> work without showing it, "
          "and the .pub file can be read freely",
    CLOUD: "do not read cloud credential files; use the provider CLI with the configured profile (aws s3 ls, aws sts get-caller-identity) "
           "so the secret is used without entering the conversation",
    OTHER: "do not read or copy this file, which the credential_paths setting protects; run the tool that uses it, "
           "or ask the user for the one value you need",
}


def block(findings, override_refused=False):
    classes = sorted({c for c, _, _ in findings})
    detail = "; ".join("%s (%s)" % (w, v) for _, w, v in findings[:4])
    msg = ["BLOCKED by credential-guard [%s]: this command would read or copy a credential file: %s." % ("/".join(classes), detail)]
    if override_refused:
        msg.append("The CLAUDE_GUARD_OVERRIDE prefix was refused: this is an unattended run, so nobody is present to mean it.")
    tail = "; ".join(HINTS[c] for c in classes)
    if not UNATTENDED:
        tail += ". If the user explicitly agrees this one command is fine, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>"
    msg.append("DO THIS INSTEAD: " + tail + ".")
    sys.stderr.write("\n".join(msg) + "\n")
    sys.exit(2)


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
