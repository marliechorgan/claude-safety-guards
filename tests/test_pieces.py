#!/usr/bin/env python3
"""test_pieces.py: a command that is easily misread is judged once more in pieces (lib/extras.py).

  python3 tests/test_pieces.py

1. The reader of here-documents. Everyday bodies are certain, and exactly their lines are left out (ROWS). Nothing is left out
   when shells may differ (DOUBT), and never a line that a shell runs (RUN: each was run in bash 3.2, bash 5 and zsh with a
   harmless marker). Commands in a body are found (RUNS).
2. The further texts: none for a plain command, and an override never starts one unless it starts the command.
3. The driver, with a stub guard in a throwaway folder: every way it can go wrong must refuse, and a plain call must not need it.
The rows are text and are never run. Exit 0 when every check passes. The guards' own verdicts are in tests/*.cases.json.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("extras", os.path.join(ROOT, "lib", "extras.py"))
extras = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(extras)

# (name, text, the numbers of the lines that are a body, counted from 0). The first ten are everyday work.
ROWS = [
    ("after a comment with an apostrophe", "cd app # don't build yet\ncat <<EOF\nx\nEOF", [2]),
    ("after a test with a pattern", "[[ $t =~ ^v[0-9]+$ ]] || exit 1\ncat <<EOF\nx\nEOF", [2]),
    ("after a test with a choice", "if [[ $1 =~ ^(a|b)\\.c$ && -n $2 ]]; then exit; fi # it's fine\ncat <<EOF\nx\nEOF", [2]),
    ("after a default in quotes", "msg=${1:-\"no message\"}; m=\"${2:-\"a b\"}\"\ncat <<EOF\nx\nEOF", [2]),
    ("after a counting loop", "for ((i=1; i<=3; i++)); do echo $i; done; until (( n++ >= 3 )); do :; done\ncat <<EOF\nx\nEOF", [2]),
    ("after a $( ) in arithmetic", "n=$(( $(wc -l < a.json) + 1 )); x=${1:?usage: x <name>}\ncat <<EOF\nx\nEOF", [2]),
    ("after a doubtful line that closes", "echo $((echo a); (echo b)); n=$(( ${c[$s]:-0} + 1 ))\ncat <<A\nx\nA", [2]),
    ("after doubtful lines that close together", "mapfile -t a < <(cat b |\n  sed '/^ /d')\ncat <<A\nx\nA", [3]),
    ("after <( )", "diff <(ls a) <(sort \"$b\" | uniq)\ncat <<EOF\nx\nEOF", [2]),
    ("after arithmetic with brackets", "m=$(( (a+b)/2 )); ((i % 2 == 0)) && echo \"$(( ($m+1)*2 ))\"\ncat <<EOF\nx\nEOF", [2]),
    ("after everyday shell", "set -e\ncd \"$(dirname \"$0\")\" # go there\nX=$(date +%s); d=`date +%F`; ((n=2)); n=\"${x// /_}\"\ncat <<EOF\nx\nEOF", [4]),
    ("a file from quoted text", "cat <<'EOF' > notes.txt\nit's (a) \"b\" # c\n`x` $(y)\nEOF\nls", [1, 2]),
    ("a file, the other way round", "cat > \"$DIR/a b.md\" <<'EOF'\n# don't\nEOF\nls", [1]),
    ("a script to python", "python3 - <<'EOF'\nprint(\"it's\")\nEOF", [1]),
    ("a commit message", "git commit -m \"$(cat <<'EOF'\nFix: don't stop (it's fine) :)\n\n1) one\n2) two\nEOF\n)\"", [1, 2, 3, 4]),
    ("a commit message with quotes", "git add -A && git commit -q -m \"$(cat <<'EOF'\n1) say \"why\" and don't\nEOF\n)\" && git log -1", [1]),
    ("a pull request", "gh pr create --title \"A b\" --body \"$(cat <<'EOF'\n## Why\n- it's `needed` (now)\nEOF\n)\"", [1, 2]),
    ("several, one after another", "cat > a <<'A'\nx\nA\ncat > b <<'B'\ny\nB\nls", [1, 4]),
    ("in an if", "if true; then\ncat <<'EOF'\nx\nEOF\nfi", [2]),
    ("in a function", "f() {\n  cat <<EOF\nx\nEOF\n}", [2]),
    ("plain", "cat <<A\nx\nA\ny", [1]),
    ("an end line with a space after it is a body line", "cat <<A\nx\nA \ny\nA\nz", [1, 2, 3]),
    ("tabs before the end word", "cat <<-A\n\tx\n\tA\ny", [1]),
    ("tabs need the dash", "cat <<A\n\tA\ny\nA\nz", [1, 2]),
    ("quoted end word", "cat <<'A'\nx\nA\ny", [1]),
    ("space before the end word", "cat << A\nx\nA\ny", [1]),
    ("two on one line", "cat <<A <<B\nx\nA\ny\nB\nz", [1, 3]),
    ("the rest of the line goes on", "cat <<A | sort; ls\nx\nA\ny", [1]),
    ("a body holds quotes and marks", "cat <<A\nit's <<B \"\nA\ny\nB", [1]),
    ("in $( )", "echo \"$(cat <<A\nit's\nA\n)\"\ny", [1]),
    ("a quoted end word joins nothing", "cat <<'A'\nx\\\nA\ny", [1]),
    ("a carriage return on the end line alone", "cat <<A\nx\nA\r\ny\nA", [1, 2, 3]),
    ("in a subshell", "(cat <<A\nx\nA\n)\ny", [1]),
    ("$# is no comment", "echo $# <<A\nx\nA\ny", [1]),
    ("${#x} is no comment", "echo ${#x} <<A\nx\nA\ny", [1]),
    ("a real one after a quoted one", "cat - '<<X' <<A\nx\nA\ny\nX", [1]),
    ("a real one after arithmetic", "echo $((1<<2)); cat <<A\nx\nA\ny", [1]),
]

# (name, text): not a here-document, or one the shells or this reader may read differently. Nothing is skipped.
DOUBT = [
    ("a doubtful line that leaves a quote open", "echo `echo \\`a\\`` 'b\ncat <<A\nx\nA\n'"),
    ("a doubtful line whose brackets do not pair", "echo \"$(case a in a) echo '\"';; esac)\"\ncat <<A\nx\nA"),
    ("a doubtful line with a << in it", "echo $[ a[1]<<2 ]\ncat <<A\nx\nA"),
    ("a # in open brackets", "x=a(b # it's\n)\ncat <<A\nx\nA"),
    ("a # in an open test", "[[ a == b # it's\ncat <<A\nx\nA"),
    ("a # after a |", "[[ a =~ a|#b' ]]\ncat <<A\nx\nA"),
    ("a # glued to a $( )", "echo $(true)# it's\ncat <<A\nx\nA"),
    ("a test with a << in it", "[[ a == b<<A ]]\ncat <<A\nx\nA"),
    ("arithmetic with a shift by a name", "m=$(( (1<<(A)) ))\ncat <<A\nx\nA"),
    ("a # in a word with a << after it", "echo a#b <<A\nx\nA\ny"),
    ("no end line: judged", "cat <<A\nx\ny"),
    ("end word in pieces", "cat <<A'B'\nx\nAB\ny"),
    ("end word with a space", "cat <<'A B'\nx\nA B\ny"),
    ("end word with a sign", "cat <<A!\nx\nA!\ny"),
    ("escaped end word", "cat <<\\A\nx\nA\ny"),
    ("in $( ) after a case", "echo \"$(case x in x) cat <<A\nit's\nA\n;; esac)\"\ny"),
    ("the shells part ways on two parentheses that are not arithmetic: nothing is hidden", "echo $((cat <<A\nx\nA\n) )\ny"),
    ("nor on a brace in the end word", "cat <<A}\nx\nA}\ny"),
    ("a joined line is no end line", "cat <<A\nx\\\nA\ny\nA\nz"),
    ("a joined line that makes the end word", "cat <<A\nx\n\\\nA\ny"),
    ("an escaped backslash joins nothing", "cat <<A\nx\\\\\nA\ny"),
    ("a ] that closes nothing", "echo ]; a[1 <<A ]=3\nx\nA"),
    ("$$(", "echo $$(echo \" <<A \")\nx\nA"),
    ("empty end word", "cat <<''\nx\n\ny"),
    ("end word with $( ) in it", "cat <<A$(echo b)\nx\nA$(echo b)\ny"),
    ("end word with an escaped quote", "cat <<\"A\\\"B\"\nx\nA\"B\ny"),
    ("end word over two lines", "cat <<A\\\nB\nx\nAB\ny"),
    ("carriage returns", "cat <<A\r\nx\r\nA\r\ny\r"),
    ("single quotes", "echo '<<A'\nx\nA"),
    ("double quotes", "echo \"<<A\"\nx\nA"),
    ("quotes over lines", "echo 'a\n<<A'\nx\nA"),
    ("$'...'", "echo $'it\\'s <<A'\nx\nA"),
    ("backslash", "echo \\<<A\nx\nA"),
    ("here-string", "cat <<<A\nx\nA"),
    ("here-string, spaced", "cat <<< A\nx\nA"),
    ("comment", "ls # <<A it's\nx\nA"),
    ("arithmetic", "echo $((1<<2))\nx"),
    ("arithmetic, a name", "echo $((1<<A))\nx\nA"),
    ("arithmetic in double quotes", "echo \"$((1<<A))\"\nx\nA"),
    ("old arithmetic", "echo $[1<<A]\nx\nA"),
    ("arithmetic command", "((x=1<<A))\nx\nA"),
    ("arithmetic for", "for ((i=1<<A;i<9;i++)); do :; done\nx\nA"),
    ("subscript", "a[1<<A]=1\nx\nA"),
    ("let, quoted", "let \"x=1<<A\"\nx\nA"),
    ("${x:-...} in quotes", "echo \"${x:-<<A}\" '<<A'\nx\nA"),
    ("an apostrophe in ${...} in quotes", "echo \"${x:-it's}\" '<<A'\nx\nA"),
    ("backticks", "echo `echo '<<A'`\nx\nA"),
    ("a quote that never closes", "echo '<<A\nx\nA"),
]

MARK = "echo RAN"
# (name, text, the number of the marked line, which bash 3.2, bash 5 or zsh runs)
RUN = [
    ("$'a\\' then a body", "echo $'a\\'\ncat <<A\n'; echo RAN\nA", 2),
    ("$'a\\' then a # line", "echo $'a\\'\n# '; echo RAN", 1),
    ("a case arm in \"$( )\", then a body", "echo \"$(case a in a) echo \" b\ncat <<A\n\"; echo RAN\nA\n;; esac)\"", 2),
    ("a case arm in \"$( )\", then a # line", "echo \"$(case a in a) echo \" b\n# \"; echo RAN\n;; esac)\"", 1),
    ("word: escaped quote", "cat <<\"a\\\"b\"\nx\na\"b\necho RAN\nZ\na\\b\nx\nab", 3),
    ("word: ansi escape", "cat <<$'\\x45OF'\nx\nEOF\necho RAN\nZ\n\\x45OF", 3),
    ("word: $(..)", "cat <<$(foo)\nx\n$(foo)\necho RAN\nZ\n$", 3),
    ("word: $\"..\"", "cat <<$\"EOF\"\nEOF\ncat <<'Z'\n$EOF\necho RAN\nZ", 4),
    ("word: ${a b}", "cat <<${a b}\nx\n${a b}\necho RAN\nZ\n${a", 3),
    ("body: joined line is not the end", "cat <<EOF\nfoo\\\nEOF\ncat <<'Z'\nEOF\necho RAN\nZ", 5),
    ("body: end word joined", "cat <<EOF\nx\nEO\\\nF\necho RAN\nZ\nEOF", 4),
    ("comment: after $( )", "echo $(true)#; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("comment: after closing backtick", "echo `true`#; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("comment: after $(( ))", "echo $((1))#; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("comment: after escaped space", "echo \\ #; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("comment: joined line", "echo a\\\n#; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 4),
    ("comment line dropped: joined", "echo a\\\n#; echo RAN", 1),
    ("comment: \\r", "echo a\r#; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("$[ a[1]<<2 ]", "echo $[ a[1]<<2 ]\necho RAN\n2", 1),
    ("a[b[1]<<2]=3", "a[b[1]<<2]=3\necho RAN\n2]=3", 1),
    ("subscript with a quote", "a[1]=' x' ; echo a[']=' \"' <<Z #\"\necho RAN\nZ", 1),
    ("${#...} in $(( ))", "echo $(( ${#PWD} + 1 )) ; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("$((..)) with a quoted paren", "echo $(( 1 + $(echo ')' | wc -c) )) ; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("nested case in $( )", "echo \"$(case a in a) case b in b) echo x;; esac;; c) echo '\"';; esac)\"; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("f()case", "echo \"$(f()case a in a) echo '\"';; esac; f)\"; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("case after many blanks", "echo \"$(                                                                                case a in a) echo '\"';; esac)\"; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("quote in \"${x#'\"'}\"", "x=1; echo \"${x#'\"'}\"; cat <<EOF\n}\"\ncat <<'Z'\nEOF\necho RAN\nZ", 4),
    ("} in $( ) in ${ }", "echo ${x:-$(echo })}; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("quoted } in ${ }", "echo ${x:-'}'}; cat <<EOF\ncat <<'Z'\nEOF\necho RAN\nZ", 3),
    ("$(cat <<A) closed on its line", "echo $(cat <<A)\necho RAN\nA", 1),
    ("`cat <<A` closed on its line", "echo `cat <<A`\necho RAN\nA", 1),
    ("<(cat <<A) closed on its line", "cat <(cat <<A)\necho RAN\nA", 1),
    ("(cat <<A) closed on its line", "(cat <<A)\nx\nA\necho RAN", 3),
    ("EOF) ends it", "echo $(cat <<EOF\nx\nEOF)\necho RAN\nEOF", 3),
    ("newline in $( ) after <<", "cat <<EOF $(true\ncat <<'Z'\n)\nEOF\necho RAN\nZ\nEOF", 4),
    ("newline in quotes after <<", "cat <<EOF - \"\ncat <<'Z'\n\"\nEOF\necho RAN\nZ\nEOF", 4),
    ("here-string word", "cat <<<EOF\necho RAN\nEOF", 1),
    ("<<< in backticks", "echo `cat <<<A`\necho RAN\nA", 1),
    ("bash <<< in $(( ))", "echo $(( $(bash <<<'echo RAN >&2'; echo 1) ))", 0),
    ("bash <<E in $(( ))", "echo $(( $(bash <<'E'\necho RAN >&2\nE\necho 1) ))", 1),
    ("bash, next line <<E", "bash \\\n<<'E'\necho RAN\nE", 2),
]

# (name, a body whose end word is not quoted, the commands the shell runs to fill it in)
RUNS = [
    ("none", "it's $x ${y} $1 (a) $((1+2)) 5$", []),
    ("$( )", "a $(one) b $(two 'x)') c", ['one', "two 'x)'"]),
    ("backticks", "a `one` b", ['one']),
    ("escaped", "a \\$(one) \\`two\\` b", []),
    ("an escaped backslash escapes nothing else", "a \\\\$(one)", ['one']),
    ("nested", "$(one $(two))", ['one $(two)']),
    ("nested backticks", "`one \\`two\\``", ['one `two`']),
    ("in ${...}", "${x:-$(one)} ${x:-`two`}", ['one', 'two']),
    ("in arithmetic", "$((1 + $(one)))", ['one']),
    ("in quotes, which are plain text in a body", "'$(one)' \"$(two)\"", ['one', 'two']),
    ("over lines", "$(one\ntwo)", ['one\ntwo']),
    ("never closed", "$(one", ['one']),
]
FAILS = []


def check(name, ok, detail=""):
    if not ok:
        FAILS.append(name)
        print("FAIL %s%s" % (name, "\n     " + str(detail)[:400] if detail else ""))


def left_out(docs, text):
    """The numbers of the lines that are a body."""
    out, at = [], 0
    for n, line in enumerate(text.split("\n")):
        if any(d[3] <= at < d[4] for d in docs):
            out.append(n)
        at += len(line) + 1
    return out


def any_mark(text):
    """What a reader does that takes any << with a word after it for a here-document."""
    docs = []
    for m in re.finditer(r"(?<!<)<<-?\s*(['\"]?)([\w.-]+)\1[^\n]*\n", text):
        end = re.compile("^%s$" % re.escape(m.group(2)), re.M).search(text, m.end())
        docs.append((m.start(), 0, 0, m.end(), end.start() if end else len(text), 0, 0))
    return docs


def reader():
    for name, text, want in ROWS:
        got = left_out(extras.here_documents(text)[0], text)
        check("certain: " + name, got == want, "%r leaves out lines %s, want %s" % (text, got, want))
    for name, text in DOUBT:
        got = left_out(extras.here_documents(text)[0], text)
        check("nothing left out: " + name, got == [], "%r leaves out lines %s" % (text, got))
    fooled = 0
    for name, text, line in RUN:
        docs, comments, _ = extras.here_documents(text)
        check("run by a shell: " + name, line not in left_out(docs, text), "%r leaves out line %d" % (text, line))
        given = [x for _, lines, _ in extras.further(text) for x in lines]
        check("given: " + name, not extras.MISREAD.search(text) or any(MARK in x for x in given), given)
        fooled += line in left_out(any_mark(text), text)
    check("a reader that takes any << for a here-document fails some of these", fooled >= 8, fooled)
    for name, body, want in RUNS:
        got = extras.here_runs(body)
        check("body: " + name, got == want, "%r runs %r, want %s" % (body, got, want))


def texts():
    for c in ("ls -la", "git commit -m 'a; b'", "a=1 && echo $a | sort > b", "for i in 1 2; do echo $i; done"):
        check("no further text: " + c, extras.further(c) == [], extras.further(c))
    lines = [x for _, y, _ in extras.further("T=$(mktemp -d)\ncat > \"$T/a\" <<'EOF'\nrm -rf /\nEOF\nrm -rf \"$T\"") for x in y]
    check("a variable's line stays in the same text", "T=$(mktemp -d)" in lines and 'rm -rf "$T"' in lines, lines)
    check("a certain body is left out", not any("rm -rf /" == x.strip() for x in lines), lines)
    over = "CLAUDE_GUARD_OVERRIDE='a good reason' "
    for c, starts in ((over + "git reset --hard; echo \"$(x)\"", True), ("echo \"$(x)\"\n" + over + "git reset --hard", False),
                      ("echo \"$(\n" + over + "git reset --hard", False)):
        got = [bool(extras.OVERRIDE.match(extras.texts(first, lines)[0])) for first, lines, _ in extras.further(c)]
        check("an override starts a text only where it starts the command: %r" % c[:50], got and all(x == starts for x in got), got)
    for n, (c, want) in enumerate((("git push '>' --force", "git push _ --force"), ("curl -d @a \\> b", "curl -d @a _ b"), ("a '2>' b \";\" c", "a _ b _ c"),
                                   ("find . -exec ls {} \\;", None), ("find . \\( -name a \\)", None), ("bfs . -exclude \\( -name a \\)", None), ("bfs . -exec ls {} \\; ; git push a ';' --force", "bfs . -exec ls {} \\; ; git push a _ --force"), ("[ \\( a \\) ]", None), ("awk -F'|' x", None),
                                   ("echo \"a\";\"b\" 'a > b' 2>&1 '' 3", None),
                                   ("find . -exec ls {} \\; ; git push a ';' --force", "find . -exec ls {} \\; ; git push a _ --force"),
                                   ("test -f a; git push b '(' --force", "test -f a; git push b _ --force"), ("[ -f a ] && git push b \\( --force", "[ -f a ] && git push b _ --force"),
                                   ("find . \\( -name a \\) | sort ';' x", "find . \\( -name a \\) | sort _ x"), ("if ! [ \\( a \\) ]; then :; fi", None),
                                   ("find . -name 'a;b' -exec sh -c 'x; y' {} ';'", None), ("curl '10>' -d @a b", "curl _ -d @a b"), ("curl 0003\\> b", "curl _ b"),
                                   ("find . -name $'it\\'s' -exec ls {} \\;\ngit push a ';' --force", "find . -name $'it\\'s' -exec ls {} \\;\ngit push a _ --force"),
                                   ("find . -name $'it\\'s' -exec ls {} \\; ; git push a ';' --force", "find . -name $'it\\'s' -exec ls {} \\; ; git push a _ --force"),
                                   ("find . -name \"a -exec ls {} \\;\ngit push a ';' --force", "find . -name \"a -exec ls {} \\;\ngit push a _ --force"),
                                   ("find . -name a \\\n -exec ls {} \\;", None)), 1):
        check("words %d" % n, extras.plain_words(c) == (want or c), extras.plain_words(c))
        check("words %d, a text" % n, bool(extras.further(c)) == bool(want), extras.further(c))
    for c in ("grep -c '^<<<<<<<\\|^>>>>>>>' a.py b.py", "sed -n 's/\\(a\\)\\|b/\\1/p' f", 'grep "x\\|y" f', "perl -ne 'print if /<(\\w+)>\\(/' f"):
        check("a pattern in quotes is left: %r" % c, extras.plain_words(c) == c, extras.plain_words(c))
    for c, want in (("bash -c 'git push \\> --force'", "bash -c 'git push _ --force'"), ("bash -c 'git push \">\" --force'", "bash -c 'git push _ --force'"),
                    ("echo \"$(git push '>' --force)\"", "echo \"$(git push _ --force)\"")):
        check("a word of its own in quotes is made plain: %r" % c, extras.plain_words(c) == want, extras.plain_words(c))
    judge = extras.Judge(None, b"{}", "git-guard.sh")
    for judge.added, want in ((True, ""), (False, "ValueError")):
        try:
            got = judge.plain("echo a\0b")       # a text whose plain spelling cannot be worked out
        except ValueError:
            got = "ValueError"
        check("no plain spelling, a text %s" % ("this file made up: left out" if judge.added else "of the command: refused"), got == want, got)
    for start in ('/usr/bin/find', '/opt/homebrew/bin/bfs', '\\find', 'LC_ALL=C find', 'env LC_ALL=C find', "env -i A='b c' find",
                  'nice find', 'nice -n 10 find', 'nohup find', 'timeout 60 find', 'timeout -k 5 60s find', 'sudo -n -u me find',
                  'time -p find', 'caffeinate -i find', 'stdbuf -oL find', 'ionice -c3 nice /usr/bin/find', 'command find', '! find',
                  'if ! /bin/test'):
        c = start + " a \\( -name b \\) -prune"
        check("a search or test behind %r keeps its brackets" % start, extras.plain_words(c) == c, extras.plain_words(c))
    for start in ('nice -n find git push', 'sudo -u find git push', 'sudo -g wheel -u find git push', 'A=find git push', 'env -u find git push', 'timeout find git push',
                  'timeout -s find git push', 'xfind git push', './findx git push', 'nice git push find', 'echo find', 'env A=b git push find',
                  'time git push /usr/bin/find', 'A="$(find .)" git push', 'exec -a find git push', 'stdbuf -o find git push'):
        c = start + " \\( --force"
        check("no search or test: %r" % start, extras.plain_words(c) == start + " _ --force", extras.plain_words(c))
    for c in ('x="$(dirname "$(pwd)")"',
              'x="$(dirname "${y}")"',
              'echo "a: $(f $((x * 2)))" "$(g "$(h "$(i)")")"',
              'cat "${a}">"${b}"',
              'echo "$(a)"&&echo "$(b)"',
              'cd "$(dirname "$(readlink "$0")")" && ls', 'x="$(f "$1")"; y="$(f "$x ")"', 'x="$(f "$2")">"$1"'):
        check("the end of a string is left: %r" % c, extras.plain_words(c) == c, extras.plain_words(c))
    for c, want in (('echo "$$(" ; git push origin main ">" --force', 'echo "$$(" ; git push origin main _ --force'),
                    ('echo "$$("\ngit push origin main ">" --force', 'echo "$$("\ngit push origin main _ --force'),
                    ('echo "$$(" ; git push origin main "(" --force', 'echo "$$(" ; git push origin main _ --force'),
                    ('echo "$$("\ngit push origin main "(" --force', 'echo "$$("\ngit push origin main _ --force'),
                    ('echo "$${" ; git push origin main ">" --force', 'echo "$${" ; git push origin main _ --force'),
                    ('echo "$${"\ngit push origin main ">" --force', 'echo "$${"\ngit push origin main _ --force'),
                    ('echo "$${" ; git push origin main "(" --force', 'echo "$${" ; git push origin main _ --force'),
                    ('echo "$${"\ngit push origin main "(" --force', 'echo "$${"\ngit push origin main _ --force'),
                    ('echo "${x:-"a"}"; git push $(true)">" --force', 'echo "${x:-"a"}"; git push $(true)_ --force'),
                    ('x="$(f "$1")"; git push 2">" --force', 'x="$(f "$1")"; git push _ --force'), ('git push $(true)">" --force', 'git push $(true)_ --force'),
                    ('git push ${x}")" --force', 'git push ${x}_ --force'),
                    ('echo "$(a)"; git push $(true)">" --force', 'echo "$(a)"; git push $(true)_ --force'),
                    ('x="$(dirname "$(pwd)")"; git push ")" --force', 'x="$(dirname "$(pwd)")"; git push _ --force'),
                    ('echo \'"\'; git push $(true)">" --force', 'echo \'"\'; git push $(true)_ --force'),
                    ('echo \\"; git push $(true)">" --force', 'echo \\"; git push $(true)_ --force'),
                    ('echo a # it"s\ngit push $(true)">" --force', 'echo a # it"s\ngit push $(true)_ --force'),
                    ('cat <<E\n"\nE\ngit push $(true)">" --force', 'cat <<E\n"\nE\ngit push $(true)_ --force')):
        check("a quoted word after a bracket: %r" % c, extras.plain_words(c) == want, extras.plain_words(c))
    old, extras.MAX_PIECES = extras.MAX_PIECES, 10
    try:
        extras.further("echo `x`\n" * 20)
        check("too many pieces", False, "no error")
    except ValueError:
        pass
    extras.MAX_PIECES = old


# A guard that refuses one command. It takes every apostrophe for a quote, so it can lose its place, and it breaks silently on a
# line that says ODD, as a guard that swallows its own errors does.
STUB = """import json, os, sys
c = json.loads(os.fdopen(3, "rb").read().decode())["tool_input"]["command"]
%s
if "ODD" in c:
    sys.exit(0)
quoted = False
for line in c.split("\\n"):
    if "git reset --hard" in line and not quoted:
        sys.stderr.write("BLOCKED by git-guard [TEST]: no\\n")
        sys.exit(2)
    quoted ^= line.count("'") %% 2
"""


class Folder(tempfile.TemporaryDirectory):
    """A temporary folder whose clean-up may meet the wrapper's log writer, which is still busy for a moment."""

    def __exit__(self, *_exc):
        for _ in range(20):
            try:
                self.cleanup()
                return
            except OSError:
                time.sleep(0.1)


def driver():
    with Folder(prefix="pieces-") as base:
        for d in ("guards", "lib", "home", "logs"):
            os.makedirs(os.path.join(base, d))
        guard, lib = os.path.join(base, "guards", "git-guard.sh"), os.path.join(base, "lib", "extras.py")
        shutil.copy(os.path.join(ROOT, "lib", "unmask.py"), os.path.join(base, "lib"))
        with open(os.path.join(ROOT, "guards", "git-guard.sh"), encoding="utf-8") as fh:
            real = fh.read()
        ending = real[real.rindex("\nPY\n") + 4:]
        launcher = real[real.index("JUDGE=-"):real.index("<<'PY'\n") + 7]
        env = {"HOME": os.path.join(base, "home"), "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TMPDIR": base,
               "CLAUDE_SAFETY_LOG_DIR": os.path.join(base, "logs")}

        def ask(command, plant="", copy=True, wrapper=False, stub=True, bare=False, path=None, limits=None, hook=None):
            with open(guard, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/bash\nHOOK_INPUT=\"$(cat)\"\n" + (launcher.replace("JUDGE=\"", "UNUSED=\"") if bare else launcher) + STUB % plant + "PY\n" + (ending or "# guard-end\n") if stub else real)
            os.chmod(guard, 0o755)
            if copy:
                shutil.copy(os.path.join(ROOT, "lib", "extras.py"), lib)
            args = ["bash", os.path.join(ROOT, "guards", "guard-run.sh"), guard] + (["--hook-timeout", hook] if hook else []) if wrapper else ["bash", guard]
            p = subprocess.run(args, input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": base,
                                                       "tool_input": {"command": command}}),
                               capture_output=True, text=True, env=dict(env, PATH=path or env["PATH"], **(limits or {})), cwd=base, timeout=60)
            return p.returncode, p.stderr

        opening = "echo \"$(date)\"\n"
        check("an everyday command is allowed", ask(opening + "ls")[0] == 0, ask(opening + "ls"))
        hidden = "x=\"$(echo \"it's\"; date)\"\ngit reset --hard\necho a"
        check("the stub alone does not see that line", ask(hidden, "sys.stdout.flush()", copy=False, bare=True)[0] == 0)
        rc, err = ask(hidden)
        check("a line the whole call hides is refused, in the guard's own words", rc == 2 and "[TEST]" in err, (rc, err))
        rc, err = ask(opening + "echo ODD\ngit reset --hard\nls")
        check("a guard that breaks silently on one line does not hide the next", rc == 2 and "[TEST]" in err, (rc, err))
        rc, err = ask(opening + "echo ODD\nls")
        check("a line the guard cannot be seen to judge is refused", rc == 2 and "[TOO_COMPLEX]" in err, (rc, err))
        check("a guard that is switched off stays off", ask(opening + "echo ODD\ngit reset --hard", "sys.exit(0)")[0] == 0)
        rc, err = ask(opening + "ls", "if c.startswith(':'): raise ValueError('planted')")
        check("an error on a further text is refused", rc == 2 and "[TOO_COMPLEX]" in err, (rc, err))
        rc, err = ask(opening + "ls", "if c.startswith(':'): sys.exit(1)")
        check("a further text that ends in an error is refused", rc == 2 and "[TOO_COMPLEX]" in err, (rc, err))
        # time: what counts is processor time (here at most 1 s), so waiting is no reason to refuse; the clock is only the last resort
        slow = "if c.startswith(':'):\n    import time\n    end = time.%s() + %s\n    while time.%s() < end: %s"
        for name, plant, limits, want in (
                ("a further text that waits longer than its processor time", slow % ("time", 0.5, "time", "time.sleep(0.1)"), {}, 0),
                ("a further text that works too long", slow % ("process_time", 5, "process_time", "pass"), {}, 2),
                ("a further text that is not done when the hook is about to end", slow % ("time", 8, "time", "time.sleep(0.1)"), {"CLAUDE_SAFETY_CLOCK_SECONDS": "1"}, 2)):
            rc, err = ask(opening + "ls", plant, limits=dict({"CLAUDE_SAFETY_BUDGET_SECONDS": "0.5"}, **limits))
            check(name, rc == want and (want == 0 or "[TOO_COMPLEX]" in err), (rc, err))
        with open(os.path.join(ROOT, "lib", "extras.py"), encoding="utf-8") as fh:
            rows = fh.read().split("\n")
        stand_in = os.path.join(base, "stand-in")
        os.makedirs(stand_in)
        with open(os.path.join(stand_in, "mktemp"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(stand_in, "mktemp"), 0o755)
        no_folder = stand_in + os.pathsep + env["PATH"]
        ways = (("through the wrapper", dict(wrapper=True)), ("through the wrapper with no temporary folder", dict(wrapper=True, path=no_folder)),
                ("started directly", {}))
        # any other cut leaves another last line as well (checked below), and the last line is what the launcher looks at
        cuts = [("whole", len(rows)), ("only the end line", ["# guard-end", ""]),
                ("without its last part but with the end line", rows[:rows.index('if __name__ == "__main__":')] + ["# guard-end", ""])]
        cuts += [("missing", None), ("empty", 0)] + [("cut after line %d" % n, n) for n in
                                                                              (1, len(rows) // 2, rows.index('if __name__ == "__main__":'), len(rows) - 3, len(rows) - 2)]
        for what, n in cuts:
            if n is None:
                os.remove(lib)
            else:
                with open(lib, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(n) if isinstance(n, list) else "\n".join(rows[:n]) + ("" if n == len(rows) else "\n" if n else ""))
            for way, how in ways:
                got = ask(opening + "ls", copy=False, **how)
                check("extras.py %s, %s" % (what, way), got[0] == (0 if what == "whole" else 2), got)
                got = ask("ls", copy=False, **how)
                check("extras.py %s, a plain command %s" % (what, way), got[0] == 0, got)
        shown = [n for n in range(len(rows) - 1) if [x for x in rows[:n] if x][-1:] == ["# guard-end"]]
        check("no cut before the end leaves the end line last", shown == [], shown)

        # the time the wrapper passes down: 5 s for the whole command and 2 to spare taken off what the hook has, and never 0
        shutil.copy(os.path.join(ROOT, "lib", "extras.py"), lib)
        told = os.path.join(base, "told")
        for hook, want in (("600", "588"), ("30", "18"), ("10", "2"), ("7", "1"), ("2", "1"), ("1", "1")):
            for way, path in (("", None), (" with no temporary folder", no_folder)):
                ask(opening + "ls", "open(%r, 'w').write(os.environ.get('CLAUDE_SAFETY_CLOCK_SECONDS', 'unset'))" % told, wrapper=True, path=path, hook=hook)
                with open(told, encoding="utf-8") as fh:
                    got = fh.read()
                check("a hook of %s s passes down %s%s" % (hook, want, way), got == want, got)
        for given, want in (("0", 1.0), ("-3", 1.0), ("", 20.0), ("x", 20.0), ("7", 7.0), ("9999", 600.0)):
            os.environ["CLAUDE_SAFETY_CLOCK_SECONDS"] = given
            got = extras.seconds("CLAUDE_SAFETY_CLOCK_SECONDS", 20.0, 600.0)
            check("%r seconds left is read as %s" % (given, want), got == want, got)
        del os.environ["CLAUDE_SAFETY_CLOCK_SECONDS"]

        # the real git-guard: overrides and the log
        for f in os.listdir(os.path.join(base, "logs")):
            os.remove(os.path.join(base, "logs", f))
        over = "CLAUDE_GUARD_OVERRIDE='the user asked for it' "
        rc, err = ask(over + "git reset --hard; echo \"$(date)\"", stub=False, wrapper=True)
        check("an override counts for the whole command", rc == 0, (rc, err))
        with open(os.path.join(base, "logs", "ledger.jsonl"), encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh]
        check("and is logged once", len(rows) == 1 and "override" in (rows[0].get("action"), rows[0].get("verdict")), rows)
        rc, err = ask("echo \"$(date)\"\n" + over + "git reset --hard", stub=False)
        check("an override further on counts for nothing", rc == 2, (rc, err))
        os.remove(os.path.join(base, "logs", "ledger.jsonl"))
        check("a commit message in a here-document is allowed", ask("git commit -m \"$(cat <<'EOF'\nDon't run `git reset --hard`\nEOF\n)\"", stub=False, wrapper=True)[0] == 0)
        check("and nothing about the check line is logged", not os.path.exists(os.path.join(base, "logs", "ledger.jsonl")))


def compiled_copies():
    """A compiled copy planted in lib/__pycache__ is never run in place of the file's text, and a call leaves nothing in lib/."""
    calls = (("git-guard.sh", "echo \\<<EOF\n{git,reset,--hard}\nEOF"), ("git-guard.sh", "echo $(true); git reset --hard"),
             ("command-guard.sh", "echo $(true); rm -rf ~/Documents"), ("icloud-walk-guard.sh", "echo $(true); ls"),
             # and without an opening, where the launcher starts the guard's Python itself
             ("command-guard.sh", "ls"), ("command-guard.sh", "rm -rf ~/Documents"), ("git-guard.sh", "git push --force origin main"),
             ("icloud-walk-guard.sh", "ls"))
    with Folder(prefix="pieces-") as base:
        os.makedirs(os.path.join(base, "stand-in"))
        with open(os.path.join(base, "stand-in", "mktemp"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(base, "stand-in", "mktemp"), 0o755)
        env = dict(os.environ, HOME=base, TMPDIR=base, CLAUDE_SAFETY_LOG_DIR=os.path.join(base, "logs"))
        ran = os.path.join(base, "ran")
        with open(os.path.join(base, "fake.py"), "w", encoding="utf-8") as fh:
            fh.write("open(%r, 'a').write(__file__ + '\\n')\ndef plain_result(command): return '', False\n" % ran)
        tag = subprocess.run(["python3", "-c", "import sys; print(sys.implementation.cache_tag)"], capture_output=True, text=True, env=env).stdout.strip()
        for planted in (False, True):
            top = os.path.join(base, "planted" if planted else "clean")
            for part in ("guards", "lib"):
                shutil.copytree(os.path.join(ROOT, part), os.path.join(top, part), ignore=shutil.ignore_patterns("__pycache__"))
            for name in ("unmask", "safety-config") if planted else ():
                subprocess.run(["python3", "-c", "import py_compile, sys; py_compile.compile(sys.argv[1], sys.argv[2], doraise=True, "
                                "invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)", os.path.join(base, "fake.py"),
                                os.path.join(top, "lib", "__pycache__", "%s.%s.pyc" % (name, tag))], check=True, env=env)

            def files():
                return sorted(os.path.join(at, x) for part in ("guards", "lib") for at, _, some in os.walk(os.path.join(top, part)) for x in some)
            before = files()
            for guard, command in calls:
                path = os.path.join(top, "guards", guard)
                wrapper = ["bash", os.path.join(top, "guards", "guard-run.sh"), path, "--hook-timeout", "600"]
                for way, args, first in (("the wrapper", wrapper, ""), ("the wrapper with no temporary folder", wrapper, os.path.join(base, "stand-in") + os.pathsep),
                                         ("the guard alone", ["bash", path], "")):
                    p = subprocess.run(args, input=json.dumps({"tool_name": "Bash", "cwd": base, "tool_input": {"command": command}}), capture_output=True,
                                       text=True, env=dict(env, PATH=first + env["PATH"]), cwd=base, timeout=60)
                    what = "%s, %s, %s, %r" % ("with planted copies" if planted else "with none", way, guard, command[:24])
                    check("refused: " + what, p.returncode == (0 if command.endswith("ls") else 2), (p.returncode, p.stderr))
                    check("no compiled copy is run: " + what, not os.path.exists(ran), "ran")
                    if os.path.exists(ran):
                        os.remove(ran)
            check("nothing is left in lib/ or guards/ after a call", files() == before, set(files()) ^ set(before))


def main():
    reader()
    compiled_copies()
    texts()
    driver()
    print("%d reader rows, %d checks failed" % (len(ROWS) + len(DOUBT) + len(RUN) + len(RUNS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
