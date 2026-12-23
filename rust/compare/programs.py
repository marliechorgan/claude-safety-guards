"""Programs in python, perl, ruby, node and php that hand commands to a shell, for the source "code" of inputs.py.
Text only: it is judged, never run. Half are written shapes with a command put in, half come from a small grammar; a third of
all are then cut, and have characters swapped or put in."""
import json
import random

# Each shape: @ is the line, \\n in the text is a line break written as \n. No shape needs a quote in the line.
PY = [
    ("double quotes", 'import os\nos.system("echo one\\n@\\necho two")'),
    ("single quotes", "import os\nos.system('echo one\\n@\\necho two')"),
    ("triple double", 'import os\nos.system("""echo one\n@\necho two""")'),
    ("triple single", "import os\nos.system('''\necho one\n@\n''')"),
    ("raw triple", 'import os\nos.system(r"""echo one\n@\n""")'),
    ("f, no hole", 'import os\nos.system(f"echo one\\n@")'),
    ("f, known hole", 'import os\nw = "one"\nos.system(f"echo {w}\\n@\\necho {w}")'),
    ("f, unknown hole", 'import os, sys\nos.system(f"""echo {sys.argv[1]}\n@\n""")'),
    ("bytes", 'import subprocess\nsubprocess.run(b"echo one\\n@", shell=True)'),
    ("adjacent", 'import os\nos.system("echo one\\n"\n          "@\\n"\n          "echo two")'),
    ("plus", 'import os\nos.system("echo one" + "\\n" + "@")'),
    ("plus unknown", 'import os, sys\nos.system("echo " + sys.argv[1] + "\\n@\\n")'),
    ("format", 'import os\nos.system("echo {}\\n@\\necho {b}".format("one", b="two"))'),
    ("percent", 'import os\nos.system("echo %s\\n@\\necho %d" % ("one", 2))'),
    ("variable", 'import os\nc = "echo one\\n@"\nos.system(c)'),
    ("variable, triple, popen", 'import os\ncmd = """\necho one\n@\n"""\nprint(os.popen(cmd).read())'),
    ("variable grown", 'import os\nc = "echo one"\nc += "\\n@"\nos.system(c)'),
    ("two values", 'import os, sys\nif len(sys.argv) > 1:\n    c = "echo one\\n@"\nelse:\n    c = "echo two"\nos.system(c)'),
    ("run", 'import subprocess\nsubprocess.run("echo one\\n@", shell=True, check=True)'),
    ("call", 'import subprocess\nsubprocess.call("echo one\\n@", shell=True)'),
    ("check_output", 'import subprocess\nprint(subprocess.check_output("""echo one\n@""", shell=True).decode())'),
    ("Popen", 'from subprocess import Popen, PIPE\np = Popen("echo one\\n@", shell=True, stdout=PIPE)\np.wait()'),
    ("import as", 'import subprocess as sp\nsp.run("echo one\\n@", shell=True)'),
    ("from import as", 'from os import system as go\ngo("echo one\\n@")'),
    ("args=", 'import subprocess\nsubprocess.run(args="echo one\\n@", shell=True)'),
    ("list, bash -c", 'import subprocess\nsubprocess.run(["bash", "-c", "echo one\\n@"])'),
    ("list variable", 'import subprocess\nargs = ["bash", "-lc", """echo one\n@"""]\nsubprocess.run(args, check=True)'),
    ("input", 'import subprocess\nsubprocess.run(["bash"], input="echo one\\n@\\n", text=True)'),
    ("dedent", 'import subprocess, textwrap\nsubprocess.run(textwrap.dedent("""\n    echo one\n    @\n    """), shell=True)'),
    ("join", 'import os\nos.system("\\n".join(["echo one", "@", "echo two"]))'),
    ("loop", 'import os\nfor c in ["echo zero", "echo one\\n@"]:\n    os.system(c)'),
    ("__import__", '__import__("os").system("echo one\\n@")'),
    ("open quote before", 'import os\nos.system("echo it\'s\\n@\\necho two")'),
    ("open quote after", 'import os\nos.system("echo one\\n@\\necho it\'s")'),
    ("here-document inside", 'import os\nos.system("cat <<A\\nit\'s\\nA\\n@\\necho two")'),
    ("escaped quotes", 'import os\nos.system("echo \\"one\\"\\n@\\necho \\\'two\\\'")'),
    ("hex line break", 'import os\nos.system("echo one\\x0a@")'),
    ("bash inside", 'import os\nos.system("echo one\\nbash -c \'echo two\\n@\'")'),
]
NODE = [
    ("node, require", 'const {execSync} = require("child_process");\nexecSync("echo one\\n@");'),
    ("node, template", "const cp = require('child_process');\ncp.execSync(`echo one\n@\necho two`, {stdio: 'inherit'});"),
    ("node, exec with a callback", "const {exec} = require('child_process');\nexec('echo one\\n@', (e, out) => { console.log(out); });"),
    ("node, spawn bash -c", "const {spawn} = require('node:child_process');\nspawn('bash', ['-c', 'echo one\\n@']);"),
    ("node, plus and const", "const {execSync: go} = require('child_process');\nconst c = 'echo one\\n' + '@';\ngo(c);"),
    ("node, inline require", "require('child_process').execSync('echo one\\n@')"),
    ("node, import", "import { execSync } from 'node:child_process';\nconst w = 'one';\nexecSync(`echo ${w}\n@`);"),
]
RUBY = [("ruby, system", 'system("echo one\\n@")'), ("ruby, no brackets", 'system "echo one\\n@"'), ("ruby, backticks", "puts `echo one\n@`"),
        ("ruby, here-document", "system(<<~CMD)\n  echo one\n  @\nCMD\nputs 1"), ("ruby, %x", "%x(echo one\n@)"), ("ruby, sh -c", 'system("sh", "-c", "echo one\\n@")'),
        ("ruby, variable", 'c = "echo one\\n@"\nsystem(c)')]
PERL = [("perl, system", 'system("echo one\\n@");'), ("perl, variable", 'my $c = "echo one\\n@";\nsystem($c);'), ("perl, dot", 'system("echo one" . "\\n" . "@") == 0 or die;'),
        ("perl, qx", "print qx{echo one\n@};"), ("perl, sh -c", 'system("sh", "-c", "echo one\\n@");'), ("perl, q", "system(q(echo one\n@));")]
PHP = [("php, shell_exec", 'echo shell_exec("echo one\\n@");'), ("php, passthru", "passthru('echo one\n@');"), ("php, variable", '$c = "echo one\\n" . "@";\nexec($c, $out);')]
OPTION = {"python": ["python3 -c ", "python -Ic ", "python3 -W ignore -c ", "python3 -u -X dev -c "], "node": ["node -e ", "node --eval=", "node -p ", "node -r fs --eval "],
          "ruby": ["ruby -e ", "ruby -rjson -e ", "ruby -ne "], "perl": ["perl -e ", "perl -wE ", "perl -MPOSIX -e ", "perl -we"],
          "php": ["php -r ", "php --run ", "php -d x=1 -r "]}
NAME = {"python": ["python3 -", "python", "python3.12 -", "/usr/bin/python3 -u -", "pythonw"], "node": ["node", "node -", "nodejs"], "ruby": ["ruby", "ruby -w -"],
        "perl": ["perl", "perl -w -"], "php": ["php", "php -d a=1"]}
SHAPES = {"python": PY, "node": NODE, "ruby": RUBY, "perl": PERL, "php": PHP}
CHARS = ["'", '"', "\\", "(", ")", "{", "}", "$", "`", "#", ";", "|", "<", ">", "\n", " ", "${", "#{", "<<", "'''", '"""', "\\\n", "\r\n", "\u00e9", "\x1c", "=", "[", "]",
         ",", ".", "+", "%", "/", "@", ":", "\\x", "\\u{", "\\0", "%s", "{}", "f'", "r\"", "/*", "//", "=>", "::", "q(", "\u00b2", "\u0663", "\u0301", "\n=begin\n", "\n__END__\n", "HOME"]


def sq(t):
    return "'" + t.replace("'", "'\\''") + "'"


class Programs:
    def __init__(self, seed, bad, good):
        self.r = random.Random("code%s" % seed)
        self.bad, self.good = bad, good

    def line(self):
        return self.r.choice(self.bad if self.r.random() < 0.5 else self.good)

    def pick(self, *a):
        return self.r.choice(a)

    # ---- strings and expressions
    def raw(self):
        """What a string says."""
        r = self.r
        rows = [r.choice([self.line, self.line, lambda: "echo one", lambda: "cd /tmp", lambda: "echo it's", lambda: "a \"b\" $c", lambda: "ls $HOME/x", lambda: "bash -c 'ls\npwd'",
                          lambda: "", lambda: "cat <<A\nx\nA"])() for _ in range(r.choice([1, 1, 2, 2, 3]))]
        return "\n".join(rows)

    def hole(self, lang, depth):
        n = self.var(lang)
        name = n.lstrip("$@")
        odd = self.pick("x.y", "a[0]", "os.environ['HOME']", "f(1)", "", "w!r", " c ", "{1}", "'}'", "x:>3")
        if lang == "python":
            return "{%s}" % self.pick(n, n, odd)
        if lang == "node":
            return "${%s}" % self.pick(n, n, odd, "process.env.HOME", "`a${1}`")
        if lang == "ruby":
            return "#{%s}" % self.pick(n, n, odd, "Dir.home", "ENV['HOME']")
        if lang == "perl":
            return self.pick("$" + name, "${%s}" % name, "$ENV{HOME}", "$ENV{'HOME'}", "@{[1]}", "$ENV{PATH}", "$$", "$1")
        return self.pick("$" + name, "${%s}" % name, "{$%s}" % name, "$ENV", "{$a['b']}")

    def string(self, lang, depth=0):
        r = self.r
        t = self.raw()
        q = self.pick("'", '"', '"')
        full = lang in ("python", "node") or q == '"'
        body = ""
        for c in t:
            if c == "\n":
                body += self.pick("\\n", "\\n", "\\x0a", "\\012", "\\u000a" if lang != "perl" else "\\x{a}") if full else "\n"
            elif c == q or c == "\\":
                body += "\\" + c
            elif r.random() < 0.01 and full:
                body += self.pick("\\x%02x" % ord(c), "\\%03o" % ord(c), "\\u%04x" % ord(c), "\\u{%x}" % ord(c), "\\q" + c, "\\e", "\\U%08x" % ord(c), "\\\n" + c, "\\\r\n" + c, "\\")
            else:
                body += c
        w = r.random()
        if w < 0.3:
            k = r.randrange(len(body) + 1)
            body = body[:k] + self.hole(lang, depth) + body[k:]
        if lang == "python":
            p = self.pick("", "", "f", "f", "r", "b", "u", "rf", "Rb", "F", "x")
            if r.random() < 0.3:
                return p + q * 3 + body.replace("\\n", "\n") + q * 3
            return p + q + body + q
        if lang == "node" and r.random() < 0.4:
            return self.pick("", "", "String.raw") + "`" + body.replace("\\n", "\n") + "`"
        if lang == "perl" and r.random() < 0.3:
            a, b = self.pick("()", "{}", "[]", "<>", "||", "!!", "//", ",,")
            return self.pick("q", "qq", "qq ", "qx", "qw", "q ") + a + body + b
        if lang == "ruby" and r.random() < 0.3:
            a, b = self.pick("()", "{}", "[]")
            return self.pick("%q", "%Q", "%", "%w", "%x", "%W", "%r") + a + body + b
        if lang in ("ruby", "perl", "php") and r.random() < 0.08:
            return "`" + body + "`"
        return q + body + q

    def var(self, lang):
        n = self.pick("c", "cmd", "w", "a", "args", "home", "x1")
        if lang == "perl":
            return self.pick("$", "$", "$", "@") + n
        return "$" + n if lang == "php" else self.pick(n, n, n, "@" + n) if lang == "ruby" else self.pick(n, n, n, "self." + n, n + "_\u00e9")

    def expr(self, lang, depth=0):
        r = self.r
        plus = " . " if lang in ("perl", "php") else " + "
        w = r.random()
        if depth > 3 or w < 0.42:
            return self.string(lang, depth)
        sub = lambda: self.expr(lang, depth + 1)
        if w < 0.56:
            return self.var(lang)
        if w < 0.66:
            return sub() + plus + sub()
        if w < 0.72:
            return self.listed(lang, depth + 1)
        if w < 0.75:
            return self.pick("1", "0x1f", "None", "f(x)", "os.environ['HOME'] + '/x'", "x if y else z", "sys.argv[1]", "-1", "a.b.c", "(%s)" % sub(), "$ENV{HOME}", "Path.home() / 'x'", "{'a': 1}", "Dir.home")
        s = sub()
        if lang == "python":
            return self.pick(s + " % " + sub(), s + " % (" + sub() + ", 3)", s + ".format(" + sub() + ", b=" + sub() + ")", s + ".strip()", "' '.join(" + sub() + ")", s + " " + sub(),
                             "textwrap.dedent(" + s + ")", s + " if x else " + sub(), s + " or " + sub(), s + ".replace(" + sub() + ", " + sub() + ")", s + ".split()", "str(" + s + ")",
                             "'%s {} {b} {0} {{x}} %d %(a)s %%'" + self.pick(" % ", ".format") + "(" + s + ")", "shlex.split(" + s + ")", "os.path.join(" + s + ", 'b')", s + "[0]", s + ".encode()", "lambda: " + s, "[x for x in " + s + "]")
        if lang == "node":
            return self.pick("[" + s + "].join(" + sub() + ")", s + ".replace(/a b/g, 'x')", s + ".replaceAll('a', 'b')", "String(" + s + ")", s + " || " + sub(), "x ? " + s + " : " + sub(), "await " + s, s + ".split(' ')", s + "\n  .trim()", s + "?.x", "(" + s + ")")
        if lang == "ruby":
            return self.pick(s + ".join", s + ".strip", "[" + s + ", 'b'].join(' ')", s + " % [" + sub() + "]", "format(" + s + ", " + sub() + ")", s + " " + sub(), s + ".gsub('a', 'b')", s + " if x", "File.join(" + s + ", 'a')", "sprintf('%<a>s %s', " + s + ")")
        if lang == "perl":
            return self.pick("join(' ', " + s + ", " + sub() + ")", "sprintf(" + s + ", " + sub() + ")", "join(" + s + ", @a)", "(" + s + ", " + sub() + ")", s + " x 3", "$h{a} . " + s, "\\" + s, s + " =~ s/a'b/c/r")
        return self.pick("implode(' ', " + s + ")", "array(" + s + ", " + sub() + ")", "sprintf(" + s + ", " + sub() + ")", "[" + s + "]", s + " ?? " + sub(), "$o->run(" + s + ")", "split(" + s + ")")

    def listed(self, lang, depth=0):
        r = self.r
        first = self.pick(["bash", "-c"], ["sh", "-lc"], ["git", "status"], ["/bin/bash", "-c"], ["python3", "-c"], ["echo"], [])
        items = [json.dumps(w) for w in first] + [self.expr(lang, depth + 1) for _ in range(r.choice([0, 1, 1, 1, 2]))]
        a, b = {"php": "[]", "perl": self.pick("()", "[]")}.get(lang, "[]") if lang != "python" else self.pick("[]", "[]", "()")
        return a + self.pick(", ", ",", ",\n  ").join(items) + self.pick("", "", ",") + b

    # ---- statements
    def call(self, lang):
        r = self.r
        e = lambda: self.pick(self.expr, self.expr, self.expr, self.listed)(lang)
        if lang == "python":
            opt = lambda: "".join(r.sample([", shell=True", ", shell = False", ", check=True", ", input=" + self.string(lang), ", cwd='x'", ", stdout=PIPE", ", shell=False"], r.choice([0, 1, 1, 2])))
            return self.pick(
                lambda: "os.system(%s)" % e(), lambda: "subprocess.%s(%s%s)" % (self.pick("run", "run", "call", "Popen", "check_call", "check_output", "getoutput"), e(), opt()),
                lambda: "sp.run(%s%s)" % (e(), opt()), lambda: "go(%s)" % e(), lambda: "run(%s%s)" % (e(), opt()), lambda: "os.popen(%s).read()" % e(),
                lambda: "os.execvp(%s, %s)" % (self.string(lang), self.listed(lang)), lambda: "os.execl('/bin/sh', 'sh', '-c', %s)" % e(),
                lambda: "os.spawnlp(os.P_WAIT, 'bash', 'bash', '-c', %s)" % e(), lambda: "os.spawnv(os.P_WAIT, %s, %s)" % (self.string(lang), self.listed(lang)),
                lambda: "__import__('os').system(%s)" % e(), lambda: "importlib.import_module('subprocess').run(%s%s)" % (e(), opt()), lambda: "subprocess.run(args=%s%s)" % (e(), opt()),
                lambda: "await asyncio.create_subprocess_exec('bash', '-c', %s, *x)" % e(), lambda: "await asyncio.create_subprocess_shell(%s)" % e(), lambda: "self.run(%s)" % e(),
                lambda: "pty.spawn(%s)" % e(), lambda: "Popen(%s%s).communicate()" % (e(), opt()), lambda: "subprocess.run(%s, **{'shell': True})" % e(), lambda: "os.posix_spawn('/bin/sh', %s, os.environ)" % self.listed(lang))()
        if lang == "node":
            opt = lambda: self.pick("", "", ", {shell: true}", ", {input: %s}" % self.string(lang), ", (e, o) => { console.log(o) }", ", {stdio: 'inherit', shell:false}")
            return self.pick(
                lambda: "execSync(%s%s)" % (e(), opt()), lambda: "cp.exec(%s%s)" % (e(), opt()), lambda: "spawn(%s, %s%s)" % (self.pick("'bash'", "'sh'", "c", self.string(lang)), self.listed(lang), opt()),
                lambda: "require('child_process').%s(%s%s)" % (self.pick("execSync", "exec", "spawnSync", "execFile"), e(), opt()), lambda: "go(%s)" % e(), lambda: "exec(%s%s)" % (e(), opt()),
                lambda: "x.execSync(%s)" % e(), lambda: "this.execSync(%s)" % e(), lambda: "spawnSync('bash', ['-c', %s]%s)" % (e(), opt()), lambda: "/a'b/.exec(%s)" % e(), lambda: "execFileSync('/bin/sh', ['-c', %s])" % e())()
        if lang == "ruby":
            return self.pick(lambda: "system(%s)" % e(), lambda: "system %s" % e(), lambda: "system %s, %s" % (e(), e()), lambda: "exec('sh', '-c', %s)" % e(), lambda: "puts `%s`" % self.raw().replace("`", ""),
                             lambda: "spawn(%s)" % e(), lambda: "IO.popen(%s).read" % e(), lambda: "Open3.capture2(%s, stdin_data: %s)" % (e(), self.string(lang)), lambda: "Open3.capture3 'bash', stdin_data: %s" % self.string(lang),
                             lambda: "Kernel.system(%s) or abort" % e(), lambda: "system({'A' => 'b'}, %s)" % e(), lambda: "%%x{%s}" % self.raw(), lambda: "db.exec(%s)" % e(), lambda: "system(<<~%s)\n  %s\nCMD\nputs 1" % (self.pick("CMD", "'CMD'", "`CMD`", '"CMD"'), self.raw()),
                             lambda: "system %s if x" % e(), lambda: "x = %s / 2; system(%s)" % (self.var(lang), e()), lambda: "system [%s, 'x'], '-c', %s" % (self.string(lang), e()))()
        if lang == "perl":
            return self.pick(lambda: "system(%s)" % e(), lambda: "system %s" % e(), lambda: "exec 'sh', '-c', %s" % e(), lambda: "print `%s`" % self.raw().replace("`", ""), lambda: "my @o = qx{%s}" % self.raw(),
                             lambda: "CORE::system(%s)" % e(), lambda: "system(%s) == 0 or die 'x'" % e(), lambda: "system { 'sh' } %s" % self.listed(lang), lambda: "$db->exec(%s)" % e(), lambda: "s/a'b/c/; system(%s)" % e(),
                             lambda: "tr/a-z/A-Z/; exec(%s)" % e(), lambda: "system(<<%s);\n%s\nEOT\nprint 1" % (self.pick("EOT", "'EOT'", '"EOT"', "~EOT"), self.raw()), lambda: "x::system(%s)" % e(), lambda: "sub system { %s }" % e(), lambda: "exec qw(%s)" % self.line(), lambda: "exec qw[bash -c], %s" % e())()
        return self.pick(lambda: "%s(%s)" % (self.pick("system", "exec", "shell_exec", "passthru", "popen", "proc_open"), e()), lambda: "echo `%s`" % self.raw().replace("`", ""), lambda: "pcntl_exec('/bin/sh', %s)" % self.listed(lang),
                         lambda: "$db->exec(%s)" % e(), lambda: "Foo::system(%s)" % e(), lambda: "exec(%s, $out, $rc)" % e(), lambda: "function system() { %s; }" % e(), lambda: "passthru(<<<%s\n%s\nEOT);" % (self.pick("EOT", "'EOT'", '"EOT"'), self.raw()))()

    def first(self, lang):
        r = self.r
        rows = {"python": ["import os", "import os, subprocess", "import subprocess as sp", "from os import system as go", "from subprocess import (run,\n  Popen as P, PIPE)", "from os import *", "import sys; import asyncio, pty",
                           "from textwrap import dedent", "import os.path", "from . import x", "from subprocess import run; import re"],
                "node": ["const {execSync} = require('child_process')", "const cp = require('child_process')", "import { exec, spawn as go } from 'node:child_process'", "const {execSync: go, exec} = require(\"child_process\");",
                         "const run = require('child_process').exec", "import * as cp from 'child_process'", "import cp, { spawn } from 'child_process'", "const {\n  exec,\n  spawn: go,\n} = await import('child_process')",
                         "const go = promisify(require('child_process').exec)", "const go = util.promisify(exec)", "const go = cp.exec", "let a = 'child_process'", "export * from 'child_process'"],
                "ruby": ["require 'open3'", "# it's", "=begin\nsystem('x')\n=end"], "perl": ["use strict;", "#!/usr/bin/perl", "=pod\n\nsystem('x')\n\n=cut", "my @a = (1, 2);", "$#a;", "use POSIX qw(setsid);"],
                "php": ["<?php", "<?php // it's", "<?php /* it's */", "<?php # x'", "<?php #[Attr]"]}[lang]
        return r.sample(rows, r.choice([1, 1, 2, 3 if lang != "php" else 1]))

    def statement(self, lang, depth=0):
        r = self.r
        w = r.random()
        v = self.var(lang)
        if w < 0.45:
            return self.call(lang)
        if w < 0.70:
            lead = {"perl": self.pick("my ", "our ", ""), "node": self.pick("const ", "let ", "")}.get(lang, "")
            hint = self.pick(": str", ": Optional[str]", "", "", "") if lang == "python" else ""
            return "%s%s%s = %s" % (lead, v, hint, self.expr(lang))
        if w < 0.78:
            return "%s %s %s" % (v, ".=" if lang in ("perl", "php") else self.pick("+=", "+=", "<<") if lang == "ruby" else "+=", self.expr(lang))
        if w < 0.83:
            return {"perl": "push(%s, %s)", "php": "%s[] = %s", "node": "%s.push(%s)", "ruby": "%s.push(%s)"}.get(lang, self.pick("%s.append(%s)", "%s.extend(%s)")) % (v, self.expr(lang))
        if w < 0.93 and depth < 2:
            body = self.statement(lang, depth + 1)
            e = self.listed(lang)
            if lang == "python":
                return self.pick("for %s in %s:\n    %s" % (v, e, body.replace("\n", "\n    ")), "for %s in (%s, 'ls\\npwd'): %s" % (v, self.string(lang), body), "if x:\n    %s\nelse:\n    %s" % (body, self.statement(lang, 2)), "def f(c=%s):\n    %s" % (self.string(lang), body))
            if lang == "node":
                return self.pick("for (const %s of %s) { %s }" % (v, e, body), "if (a / b > 1) { %s }" % body, "function run(c) { %s }" % body, "x.forEach((c) => { %s })" % body)
            if lang == "ruby":
                return self.pick("for %s in %s do\n%s\nend" % (v, e, body), "%s.each do |c|\n%s\nend" % (e, body), "%s unless x" % body, "def run(c)\n%s\nend" % body)
            if lang == "perl":
                return self.pick("for my %s (%s) { %s }" % (v, self.string(lang) + ", " + self.string(lang), body), "foreach (%s) { %s }" % (self.string(lang), body), "%s unless $x" % body, "sub run { %s }" % body, "if ($x =~ /a'b/) { %s }" % body)
            return self.pick("foreach (%s as %s) { %s }" % (e, v, body), "if ($x) { %s }" % body)
        return self.pick("# it's a note", "x = 1", "print(%s)" % self.expr(lang), "y = a / b", "// it's", "/* a ' b */", "", "\\\n", "z = {'a': %s}" % self.string(lang), "return %s" % self.expr(lang), "home = " + self.expr(lang), "if x == 'a' and y != \"b\": pass")

    def made(self, lang):
        r = self.r
        sep = lambda: "\n" if lang == "python" else self.pick(";\n", ";\n", "\n", "; ")
        out = ""
        for s in self.first(lang) + [self.statement(lang) for _ in range(r.choice([1, 2, 2, 3, 4, 6]))]:
            out += s + ("\n" if lang == "php" and s.startswith("<?") else sep())
        if r.random() < 0.05:
            out += ("# " if lang not in ("node", "php") else "// ") + "x" * 2100 + "\n"
        return out if r.random() < 0.8 else out.rstrip("\n;")

    # ---- the command around the program
    def shape(self, lang):
        text = self.r.choice(SHAPES[lang])[1].replace("@", self.line())
        return "<?php\n" + text if lang == "php" else text

    def mutate(self, s):
        r = self.r
        for _ in range(r.choice([1, 1, 2, 3, 5])):
            k, w = r.randrange(len(s) + 1), r.random()
            if w < 0.5:
                s = s[:k] + r.choice(CHARS) + s[k:]
            elif w < 0.75:
                s = s[:k] + s[k + r.randint(1, 5):]
            elif w < 0.85:
                s = s[:k]
            elif len(s) > 2:
                j = r.randrange(len(s) - 1)
                s = s[:j] + s[j + 1] + s[j] + s[j + 2:]
        return s

    def around(self, lang, code):
        r = self.r
        end = self.pick("EOF", "PY", "'EOF'", "'EOF'", "'EOF'", "\\EOF")
        here = "%s <<%s\n%s\n%s" % (r.choice(NAME[lang]), end, code, end.strip("'\\"))
        given = r.choice(OPTION[lang]) + sq(code)
        w = r.random()
        if w < 0.42:
            return here
        if w < 0.68:
            return given
        return self.pick(
            lambda: "x=$(" + here + "\n)\necho \"$x\"", lambda: "x=$(%s); echo $x" % given, lambda: "cat <<'E' | %s\n%s\nE" % (r.choice(NAME[lang]), code), lambda: "bash -c " + sq(here), lambda: "bash -c " + sq(given),
            lambda: "sudo env A=1 " + here, lambda: "nice -n 5 " + given, lambda: here + "\n" + self.line(), lambda: given + " && " + self.line(), lambda: "cat <<'A' && %s\nit's\nA\n%s\nEOF" % (r.choice(NAME[lang]) + " <<'EOF'", code),
            lambda: "if true; then\n%s\nfi" % here, lambda: "for i in 1 2; do %s; done" % given, lambda: given + " | sh", lambda: here.rsplit("\n", 1)[0], lambda: r.choice(NAME[lang]) + " <<< " + sq(code), lambda: "%s f.py a" % r.choice(NAME[lang]),
            lambda: given + " extra args", lambda: given + " -e " + sq("x"), lambda: "f() { %s; }; f" % given, lambda: "CLAUDE_GUARD_OVERRIDE=ok " + given, lambda: "PERL5OPT=-w " + given, lambda: self.pick("g''it status; ", "e\\cho x; ") + given,
            lambda: given + "; " + given, lambda: "(cd sub && " + given + ") &", lambda: "cat x | " + given, lambda: "echo %s | %s" % (sq(code), r.choice(NAME[lang])), lambda: "%s -c %s" % (r.choice(NAME["python"]), sq("import os\nos.system(%r)" % given)))()

    def one(self):
        r = self.r
        lang = r.choice(["python", "python", "python", "node", "node", "ruby", "ruby", "perl", "perl", "php"])
        code = self.shape(lang) if r.random() < 0.35 else self.made(lang)
        change = r.random()
        if change < 0.25:
            code = self.mutate(code)
        out = self.around(lang, code)
        if 0.25 <= change < 0.36:
            out = self.mutate(out)
        return out[:20000]


def programs(seed, bad, good):
    g = Programs(seed, bad, good)
    while True:
        yield g.one()
