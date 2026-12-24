"""Inputs for the comparison. Everything here is text that is judged, never run.

sources: cases     commands in tests/*.cases.json
         disguise  test-kit/disguises.py stages over plain commands from the cases and from GIT
         maker     the Maker script generator of fuzz.py (copied into fuzzgen/), markers replaced
         vocab     every word the guard's own Python holds, put into the plain commands in several places
         extra     commands for the lines nothing else reaches (extra.py)
         casetext  this guard's own cases, as commands
         code      programs in python, perl, ruby, node and php around harmless and refused commands (programs.py)
         codeextra programs for the lines of that part of lib/unmask.py that nothing else reaches (extra_code.py)
         random    a generator of git-shaped scripts, below
"""
import base64
import glob
import gzip
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "test-kit"))
FUZZ = os.environ.get("FUZZ", os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzzgen"))


GUARD = "git-guard"


# the settings every eleventh call is judged with
OTHER_CONFIG = {
    "allow_force_with_lease": False, "egress_allowed_hosts": ["example.net", "*.x.example", "# note", "https://up.example:8443/x"],
    "icloud_paths": ["~/Desktop", "~/Cloud"], "protected_paths": ["~", "~/Documents", "~/keep"], "delete_allowed_roots": ["$CWD", "~/scratch"],
    "control_files": ["~/.claude/hooks", "~/.zshrc", ".git/config", "~/rules"], "secret_patterns": [".env", "*.pem", "vault/*.txt"],
    "credential_paths": ["~/.ssh/*", "!~/.ssh/*.pub", "~/vault/token*", "*.pem"],
}
ON_DISK = [".ssh/id_rsa", ".ssh/id_rsa.pub", ".ssh/config", ".aws/credentials", ".claude/settings.json", ".claude/hooks/a.sh", ".zshrc", ".env",
           "Documents/a.txt", "Projects/app/.env", "scratch/", "repo/.env", "repo/.env.example", "repo/src/main.py", "repo/notes.txt",
           "repo/keys -> ../home/.ssh", "repo/set -> ../home/.claude/settings.json", "repo/out -> ../home/Documents", "repo/deep/a/b/"]


def other_tool(k, cmd):
    """(tool, input) for a guard that also judges a tool that is not a shell, made from the words of a command."""
    words = [w for w in cmd.replace("\n", " ").split(" ") if w][:60] or ["x"]
    w, v = words[k % len(words)], words[(k // 7) % len(words)]
    paths = ["~/.ssh/id_rsa", "~/.claude/settings.json", ".env", "notes.txt", "keys/id_rsa", "set", "~/.SSH/ID_RSA", "src/../.env", "deep/x.pem"]
    p = paths[k // 19 % len(paths)] if k % 2 else w
    if GUARD == "egress-guard":
        url = p if k % 3 else "https://%s/?q=%s" % (w, v * (1 + k % 90))
        return "WebFetch", {"url": url, "prompt": "x"}
    if GUARD == "config-guard":
        return [("Write", {"file_path": p, "content": cmd}), ("Edit", {"file_path": p, "old_string": "a", "new_string": cmd}),
                ("MultiEdit", {"file_path": p, "edits": []}), ("NotebookEdit", {"notebook_path": p, "new_source": cmd})][k % 4]
    if GUARD == "credential-guard":
        return [("Read", {"file_path": p}), ("Grep", {"pattern": v, "path": p}), ("Grep", {"pattern": v, "glob": p, "output_mode": "content"}),
                ("Grep", {"pattern": "x", "path": p, "output_mode": "content"})][k % 4]
    return None


def set_guard(name):
    """Point the case files and the generators at one guard."""
    global GUARD
    GUARD = name
    if name != "git-guard":
        from pools import POOLS
        DESTRUCTIVE[:], HARMLESS[:] = POOLS[name]
        Gen.WORDS = sorted({w for c in DESTRUCTIVE + HARMLESS for w in c.split()}) + Gen.WORDS[24:]


def case_files(only_git=False):
    pattern = GUARD + "*.cases.json" if only_git else "*.cases.json"
    for path in sorted(glob.glob(os.path.join(ROOT, "tests", pattern))):
        with open(path, encoding="utf-8") as fh:
            for case in json.load(fh):
                yield os.path.basename(path), case


def command_of(case):
    ti = case.get("payload", {}).get("tool_input")
    c = ti.get("command") if isinstance(ti, dict) else None
    return c if isinstance(c, str) else None


def cases():
    for _, case in case_files():
        c = command_of(case)
        if c is not None:
            yield c


DESTRUCTIVE = [
    "git reset --hard", "git reset --hard HEAD~3", "git clean -fdx", "git checkout -- .", "git checkout .", "git restore .",
    "git stash drop", "git stash clear", "git push --force", "git push -f origin main", "git push origin +main",
    "git push --force-with-lease", "git branch -D topic", "git checkout -B main", "git switch -C main", "git branch -f main HEAD~1",
    "git update-ref -d refs/heads/main", "git filter-branch --all", "git filter-repo --force", "git switch --discard-changes dev",
    "git checkout-index -a -f", "git read-tree --reset -u HEAD", "git -C repo reset --hard", "git -c core.x=1 clean -f",
]
HARMLESS = [
    "git status", "git diff", "git log --oneline", "git commit -m 'reset --hard'", "git push", "git reset --keep", "git clean -n",
    "git restore --staged .", "git checkout -b new", "git branch -d old", "git stash", "git fetch", "ls -la", "echo done",
    "grep -r 'git reset --hard' docs", "cat notes.txt", "cd sub", "make", "true", ":",
]


def disguise():
    import disguises
    seen = []
    for c in cases():
        if disguises.plain(c) and len(c) < 200:
            seen.append(c)
    for c in DESTRUCTIVE + HARMLESS + seen[::7]:
        yield c
        for _, d in disguises.variants(c):
            yield d


# ---- random scripts ----------------------------------------------------------------------------------------------------
def q1(s):
    return "'" + s.replace("'", "'\\''") + "'"


def q2(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`") + '"'


class Gen:
    NAMES = ["x", "G", "CMD", "f", "IFS", "a", "X1", "HOME", "CLAUDE_GUARD_OVERRIDE", "PERL5OPT", "GIT_DIR"]
    WORDS = ["git", "reset", "--hard", "clean", "-fd", "push", "--force", "-f", ".", "--", "origin", "main", "+main", "drop", "stash",
             "branch", "-D", "checkout", "restore", "-c", "alias.x=reset --hard", "x", "status", "ls", "echo", "sh", "bash", "eval",
             "xargs", "-I{}", "{}", "find", "-exec", "\\;", "+", "sudo", "env", "nice", "timeout", "5", "nohup", "perl", "-e",
             "exec @ARGV", "python3", "node", "a b", "", "*", "\u00e9", "~", "$x", "${x}", "$(date)", "`date`", "<(ls)", "2>&1",
             ">out", "<in", "<<<", "|", "||", "&&", ";", "&", "(", ")", "{", "}", "#", "if", "then", "fi", "do", "done", "case",
             "esac", "in", "for", "while", "!", "time", "coproc", "[[", "]]", "function", "trap", "EXIT", "set", "export"]

    def __init__(self, seed):
        self.r = random.Random(seed)

    def simple(self):
        r = self.r
        return r.choice(DESTRUCTIVE if r.random() < 0.45 else HARMLESS)

    def respell_word(self, w):
        r = self.r
        if not w or not w.replace("-", "").replace(".", "").isalnum():
            return w
        k = r.randrange(len(w) + 1)
        a, b = w[:k], w[k:]
        return r.choice([
            lambda: a + "''" + b, lambda: a + '""' + b, lambda: a + "\\" + b if b and b[0].isalpha() else w,
            lambda: "'%s'" % w, lambda: '"%s"' % w, lambda: "$'%s'" % "".join("\\x%02x" % ord(c) for c in w),
            lambda: "$'%s'" % "".join("\\%03o" % ord(c) for c in w), lambda: a + "${zz}" + b, lambda: a + "$(echo)" + b,
            lambda: "$(echo %s)" % w, lambda: "`printf %%s %s`" % w, lambda: "{%s,}" % w, lambda: a + "\\\n" + b,
            lambda: "/usr/bin/" + w if w == "git" else "${u:-%s}" % w, lambda: "$(rev<<<%s)" % w[::-1],
        ])()

    def respell(self, cmd):
        out = []
        for w in cmd.split(" "):
            out.append(self.respell_word(w) if self.r.random() < 0.3 else w)
        sep = self.r.choice([" ", " ", " ", "  ", "\t", "${IFS}", " \\\n"])
        return sep.join(out)

    def fed(self, cmd):
        """The command as text that something then runs."""
        r = self.r
        b = base64.b64encode((cmd + "\n").encode()).decode()
        z = base64.b64encode(gzip.compress(cmd.encode(), mtime=0)).decode()
        shell = r.choice(["sh", "bash", "zsh", "bash -s", "sh -", "sudo bash", "env sh"])
        return r.choice([
            lambda: "echo %s | %s" % (q1(cmd), shell), lambda: "printf '%%s\\n' %s | %s" % (q1(cmd), shell),
            lambda: "%s -c %s" % (r.choice(["sh", "bash", "bash -lc x; bash", "zsh -x"]), q1(cmd)),
            lambda: "eval %s" % q1(cmd), lambda: "eval %s" % q2(cmd), lambda: "eval " + cmd,
            lambda: "%s <<< %s" % (shell, q2(cmd)), lambda: "%s <<EOF\n%s\nEOF" % (shell, cmd),
            lambda: "cat <<'EOF' | %s\n%s\nEOF" % (shell, cmd), lambda: "echo %s | base64 -d | %s" % (b, shell),
            lambda: "echo %s | base64 --decode | gunzip | %s" % (z, shell), lambda: "echo %s | rev | %s" % (q1(cmd[::-1]), shell),
            lambda: "echo %s | tr a-z a-z | %s" % (q1(cmd), shell), lambda: "echo %s | xxd -r -p | %s" % (cmd.encode().hex(), shell),
            lambda: "echo -e %s | %s" % (q1("".join("\\x%02x" % c for c in cmd.encode())), shell),
            lambda: "$(echo %s | base64 -d)" % b, lambda: "bash <(echo %s)" % q1(cmd), lambda: "source <(echo %s)" % q1(cmd),
            lambda: "python3 -c %s" % q2("import os; os.system(%r)" % cmd), lambda: "node -e %s" % q1("require('child_process').execSync(%s)" % json.dumps(cmd)),
            lambda: "python3 - <<'PY'\nimport subprocess as sp\nsp.run(%r)\nPY" % cmd.split(),
            lambda: "ruby -e %s" % q1("system %s" % json.dumps(cmd)), lambda: "perl -e %s" % q1("`%s`" % cmd),
            lambda: "perl -e 'alarm 30; exec @ARGV' " + cmd, lambda: "perl -e 'alarm shift; exec @ARGV' 5 " + cmd,
            lambda: "awk %s" % q1("BEGIN{system(%s)}" % json.dumps(cmd)), lambda: "sed %s f" % q1("1e " + cmd),
            lambda: "find . -name x -exec %s \\;" % cmd, lambda: "echo x | xargs -I{} %s" % cmd,
            lambda: "echo %s | xargs git" % q1(cmd[4:]), lambda: "git -c %s y" % q1("alias.y=!" + cmd),
            lambda: "git -c %s y" % q1("alias.y=" + cmd[4:]), lambda: "trap %s EXIT; ls" % q1(cmd),
            lambda: "f() { %s; }; f" % cmd, lambda: "f() { $1 $2 $3; }; f %s" % cmd,
            lambda: "G=%s; $G" % q2(cmd), lambda: "set -- %s; \"$@\"" % cmd,
            lambda: "a=(%s); ${a[@]}" % cmd, lambda: "for f in $(git ls-files); do git checkout -- \"$f\"; done",
            lambda: "git diff --name-only | xargs git checkout --", lambda: "git diff | git apply -R",
            lambda: "git ls-files | while read -r f; do %s \"$f\"; done" % r.choice(["git checkout --", "git restore", "echo"]),
            lambda: "git show HEAD:%s > %s" % (("a.txt",) * 2),
            lambda: "X=%s; cd /tmp && $X" % q2(cmd), lambda: "env -S %s" % q1(cmd),
            lambda: "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=clean.requireForce GIT_CONFIG_VALUE_0=false git clean -d",
        ])()

    def statement(self, depth):
        r = self.r
        w = r.random()
        if w < 0.30:
            c = self.simple()
            return self.respell(c) if r.random() < 0.6 else c
        if w < 0.55:
            c = self.fed(self.simple())
            return self.fed(c) if r.random() < 0.08 else c
        if w < 0.62:
            return "%s%s %s" % (r.choice(["sudo ", "env A=1 ", "nice -n 5 ", "timeout 5 ", "nohup ", "command ", "exec ", "time -p ",
                                          "xargs ", "stdbuf -oL ", "doas -u x ", "CLAUDE_GUARD_OVERRIDE=ok ", "PERL5DB=1 "]),
                                r.choice(["", "-- "]), self.simple())
        if w < 0.72 and depth < 3:
            a, b = self.script(depth + 1), self.script(depth + 1)
            return r.choice(["(%s)", "{ %s; }", "if true; then %s; fi", "if %s; then :; else " + b.replace("%", "%%") + "; fi", "for i in 1 2; do %s; done",
                             "while false; do %s; done", "case x in x) %s ;; esac", "%s | cat", "%s &", "echo $(%s)", "echo \"$(%s)\"",
                             "`%s`", "diff <(%s) x", "[[ -n x ]] && %s", "coproc %s", "! %s", "g() (%s); g"]) % a
        if w < 0.80:
            d = r.choice(["EOF", "A", "'EOF'", "-EOF", "\\EOF"])
            body = self.script(depth + 1) if depth < 2 else self.simple()
            lead = r.choice(["cat", "cat > f", "git commit -F -", "echo \"$(cat", "python3", "tee f"])
            tail = "\n)\"" if lead.startswith("echo") else ""
            return "%s <<%s\n%s\n%s%s" % (lead, d, body, d.strip("'-\\"), tail)
        if w < 0.88:
            return " ".join(r.choice(self.WORDS) for _ in range(r.randint(1, 8)))
        if w < 0.93:
            n = r.choice(self.NAMES)
            return "%s=%s" % (n, r.choice(["git", q2(self.simple()), "$(date)", "(a b c)", "reset", "--hard", "${x:-git}", "x${x}x"]))
        v = r.choice(self.NAMES)
        return r.choice(["$%s %s", "git $%s %s", "${%s:-git} %s", "git ${%s:-reset} %s", "echo \"${%s#*}\" %s", "${%s} %s",
                         "git ${%s/x/reset} %s", "${%s^^} %s"]) % (v, r.choice(["--hard", "-f", "reset --hard", ".", "status"]))

    def script(self, depth=0):
        r = self.r
        parts = [self.statement(depth) for _ in range(r.choice([1, 1, 1, 2, 2, 3, 4]) if depth == 0 else r.choice([1, 1, 2]))]
        out = parts[0]
        for p in parts[1:]:
            out += r.choice(["; ", " && ", "\n", " || ", " | ", " & ", " # c\n", " \\\n", ";"]) + p
        return out

    def mutate(self, s):
        r = self.r
        for _ in range(r.randint(1, 3)):
            k = r.randrange(len(s) + 1)
            w = r.random()
            if w < 0.6:
                s = s[:k] + r.choice(["'", '"', "\\", "(", ")", "{", "}", "$", "`", "#", ";", "|", "&", "<", ">", "\n", " ",
                                      "$(", "${", "<<", "<<<", "$'", "\\\n", "\r", "\u00e9", "\x1c", "=", "[", "]", "*", "?"]) + s[k:]
            elif w < 0.85:
                s = s[:k] + s[k + r.randint(1, 4):]
            else:
                j = r.randrange(len(s) + 1)
                s = s[:k] + s[min(j, k):max(j, k)] + s[k:]
        return s

    def one(self):
        s = self.script()
        if self.r.random() < 0.12:
            s = self.mutate(s)
        return s[:6000]


def randoms(seed=1):
    g = Gen(seed)
    while True:
        yield g.one()


def maker(seed=1):
    sys.path.insert(0, FUZZ)
    import fuzz
    m = fuzz.Maker(seed)
    pick = random.Random(seed + 7)
    while True:
        s = m.script()
        parts = s.split("echo MARK")
        out = parts[0]
        for p in parts[1:]:
            digits = len(p) - len(p.lstrip("0123456789"))
            w = pick.random()
            out += (pick.choice(DESTRUCTIVE) if w < 0.12 else "echo MARK" + p[:digits]) + p[digits:]
        yield out


def literals():
    """Every string in the guard's Python, in order: option names, programs, paths, calls."""
    import ast
    with open(os.path.join(ROOT, "guards", GUARD + ".sh"), encoding="utf-8") as fh:
        text = fh.read().split("<<'PY'\n")[-1].split("\nPY\n", 1)[0]
    seen = {}
    docs = {id(n.body[0].value) for n in ast.walk(ast.parse(text)) if isinstance(n, (ast.FunctionDef, ast.Module)) and n.body and isinstance(n.body[0], ast.Expr)}
    tree = ast.parse(text)
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and 0 < len(n.value) <= 40 and "%" not in n.value[1:]:
            for w in [n.value] + n.value.split() + ([c for c in n.value] if len(n.value) < 28 and n.value.isalpha() else []):
                if w.strip() and "\n" not in w:
                    seen.setdefault(w)
    return list(seen)


VARIANTS = 40


def vocab():
    """VARIANTS commands for each literal. The choice depends on the literal alone, so a slice is the same every time."""
    here = ["~/Documents/a.txt", "notes.txt", "~/.ssh/id_rsa", ".env", "~", "/tmp/x", "https://x.example/a", "$HOME/Documents", "../x", "0.0.0.0"]
    for lit in literals():
        r = random.Random(GUARD + lit)
        name = lit.lstrip("-").rstrip("=(")
        for k in range(VARIANTS):
            words = r.choice(DESTRUCTIVE if k % 4 else HARMLESS).split(" ")
            at, p = r.randrange(1, len(words) + 1), r.choice(here)
            way = k % 20
            if way == 0:
                words[1:1] = [lit]
            elif way == 1:
                words[at:at] = [lit]
            elif way == 2:
                words[at - 1] = lit
            elif way == 3:
                words[0] = lit
            elif way == 4:
                words[1:1] = ["--" + name]
            elif way == 5:
                words[1:1] = ["--" + name, p]
            elif way == 6:
                words[at:at] = ["--%s=%s" % (name, p)]
            elif way == 7:
                words[1:1] = ["-" + name[:1], p]
            elif way == 8:
                words[at:at] = ["-" + name[:1] + p]
            elif way == 9:
                words[0:0] = [lit]
            elif way == 10:
                words[0:0] = [lit, "-" + r.choice("abcdefghijklmnopqrstuvwxyzS"), "x"]
            elif way == 11:
                words[0:0] = ["%s=%s" % (name.replace("-", "_"), p)]
            elif way == 12:
                words = [name, r.choice(["-r", "-f", "-R", "-c", "x", "--force", "-i", "delete"]), p]
            elif way == 13:
                words = [r.choice(["python3 -c", "node -e", "ruby -e", "perl -e", "php -r"]), q1("%s('%s')" % (lit.rstrip("("), r.choice(here + [" ".join(words)])))]
            elif way == 14:
                words = [r.choice(["python3", "node", "ruby", "perl"]) + " - <<'EOF'\nx = " + json.dumps(" ".join(words)) + "\n" + lit.rstrip("(") + "(x)\nEOF"]
            elif way == 15:
                words = [words[0], lit, p, r.choice(here)]
            elif way == 16:
                words += ["|", lit] + r.choice([[], ["-"], ["-n1", "sh"], [p]])
            elif way == 17:
                words = ["cd", lit, "&&"] + words
            elif way == 18:
                words = ["git", "-c", "%s=%s" % (name, q1("!" + " ".join(words))), "status"]
            else:
                words[-1] = lit if lit.startswith(("/", "~", ".")) else words[-1] + lit
            yield " ".join(words)


MARKS = "\u0345\u0301\u24b6\u00aa\u2160\u00b2\u0660\u200d\ufe0f\u0130\u00df\u1f130"


def marks():
    """The commands of extra.py and the cases with a character put beside a word that Python and Rust could class differently."""
    from extra import EXTRA
    from extra_more import more
    r = random.Random(GUARD)
    for c in EXTRA.get(GUARD, []) + more(GUARD) + list(own_cases()):
        at = [i for i in range(len(c) + 1) if (i < len(c) and c[i].isalnum()) != (i > 0 and c[i - 1].isalnum())]
        i = r.choice(at or [0])
        yield c[:i] + r.choice(MARKS) + c[i:]


def own_cases():
    for _, case in case_files(only_git=True):
        c = command_of(case)
        if c is not None:
            yield c


def take(source, start, count, seed=1):
    """count inputs of a source from position start (the generators are replayed, so a slice is the same every time)."""
    import itertools
    if source == "cases":
        it = cases()
    elif source == "vocab":
        it = vocab()
    elif source == "extra":
        from extra import EXTRA
        from extra_more import more
        it = (c for c in EXTRA.get(GUARD, []) + more(GUARD) for _ in range(3))     # as it is, with other settings, unattended
    elif source == "marks":
        it = marks()
    elif source == "casetext":
        it = own_cases()
    elif source == "disguise":
        it = disguise()
    elif source == "code":
        from programs import programs
        it = programs(seed, DESTRUCTIVE, HARMLESS)
    elif source == "codeextra":
        from extra_code import CODE
        it = iter(CODE)
    elif source == "maker":
        it = maker(seed)
    else:
        it = randoms(seed)
    return list(itertools.islice(it, start, start + count))
