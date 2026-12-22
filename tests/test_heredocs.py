#!/usr/bin/env python3
"""test_heredocs.py: which lines are certainly the body of a here-document, so a guard may skip them.

  python3 tests/test_heredocs.py

1. One reader: the block that starts "# Here-documents." is the same text in every Bash guard and in lib/unmask.py.
2. Everyday shapes are certain, and exactly their body lines are skipped (ROWS).
3. A line the shell runs is never skipped, whatever comes before it (RUN). Each of these was run in bash 3.2, bash 5 and
   zsh with a harmless marker; at least one of them runs the marked line.
4. The commands in $( ) and `...` in a body are found (RUNS), and lines after a doubtful << are given one by one.
The rows are text and are never run. Exit 0 when every check passes. The guards' own verdicts on such commands are in
tests/<guard>.gaps.cases.json ("here-document: ...").
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
START = "# Here-documents. A guard skips"
END = "# The perl timeout idiom."

# (name, text, the numbers of the lines that are a body, counted from 0). The first ten are everyday work.
ROWS = [
    ("a file from quoted text", "cat <<'EOF' > notes.txt\nit's (a) \"b\" # c\n`x` $(y)\nEOF\nls", [1, 2]),
    ("a file, the other way round", "cat > \"$DIR/a b.md\" <<'EOF'\n# don't\nEOF\nls", [1]),
    ("a script to python", "python3 - <<'EOF'\nprint(\"it's\")\nEOF", [1]),
    ("a commit message", "git commit -m \"$(cat <<'EOF'\nFix: don't stop (it's fine) :)\n\n1) one\n2) two\nEOF\n)\"", [1, 2, 3, 4]),
    ("a commit message with quotes", "git add -A && git commit -q -m \"$(cat <<'EOF'\n1) say \"why\" and don't\nEOF\n)\" && git log -1", [1]),
    ("a pull request", "gh pr create --title \"A b\" --body \"$(cat <<'EOF'\n## Why\n- it's `needed` (now)\nEOF\n)\"", [1, 2]),
    ("several, one after another", "cat > a <<'A'\nx\nA\ncat > b <<'B'\ny\nB\nls", [1, 4]),
    ("after everyday shell", "set -e\ncd \"$(dirname \"$0\")\" # don't\nX=$(date +%s); Y=${X:-1}; for i in a b; do echo \"$i\"; done\n[ -f a ] && [[ $X == 1 ]]\ncat <<EOF\nx\nEOF", [5]),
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
    ("a # in a word is no comment", "echo a#b <<A\nx\nA\ny", [1]),
    ("$# is no comment", "echo $# <<A\nx\nA\ny", [1]),
    ("${#x} is no comment", "echo ${#x} <<A\nx\nA\ny", [1]),
    ("a real one after a quoted one", "cat - '<<X' <<A\nx\nA\ny\nX", [1]),
    ("a real one after arithmetic", "echo $((1<<2)); cat <<A\nx\nA\ny", [1]),
]

# (name, text): not a here-document, or one the shells or this reader may read differently. Nothing is skipped.
DOUBT = [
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
        print("FAIL %s%s" % (name, "\n     " + str(detail)[:300] if detail else ""))


def reader_text(path):
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    return src[src.index(START):src.index(END)] if src.count(START) == 1 and src.count(END) == 1 else None


def skipped(docs, comments, text):
    """The numbers of the lines a guard may skip: bodies, and lines that are a comment."""
    out, at = [], 0
    for n, line in enumerate(text.split("\n")):
        if any(d[3] <= at < d[4] for d in docs) or at + len(line) - len(line.lstrip()) in comments:
            out.append(n)
        at += len(line) + 1
    return out


def old_way(text):
    """What a reader does that takes any << with a word after it for a here-document."""
    docs = []
    for m in re.finditer(r"(?<!<)<<-?\s*(['\"]?)([\w.-]+)\1[^\n]*\n", text):
        end = re.compile("^%s$" % re.escape(m.group(2)), re.M).search(text, m.end())
        docs.append((m.start(), 0, 0, m.end(), end.start() if end else len(text), 0, 0))
    return docs, (), None


def main():
    blocks = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "guards", "*-guard.sh"))) + [os.path.join(ROOT, "lib", "unmask.py")]:
        with open(path, encoding="utf-8") as fh:
            if "perl_timeout_rest" in fh.read():            # the Bash guards; ingress-guard reads no commands
                blocks[os.path.basename(path)] = reader_text(path)
    ref = blocks.get("command-guard.sh")
    check("seven guards and the library read here-documents", len(blocks) >= 8, sorted(blocks))
    for name, block in blocks.items():
        check("%s holds the reader, the same text as command-guard's" % name, block is not None and block == ref)
    space = {"re": re, "os": os}
    exec(compile(ref or "", "here_documents", "exec"), space)
    read, more = space["here_documents"], space["here_more"]
    for name, text, want in ROWS:
        docs, comments, doubt = read(text)
        got = [n for n in skipped(docs, (), text)]
        check("certain: " + name, got == want, "%r skips lines %s, want %s" % (text, got, want))
    for name, text in DOUBT:
        got = skipped(read(text)[0], (), text)
        check("nothing skipped: " + name, got == [], "%r skips lines %s" % (text, got))
    seen_by_old = 0
    for name, text, line in RUN:
        docs, comments, doubt = read(text)
        check("run by a shell: " + name, line not in skipped(docs, comments, text), "%r skips line %d" % (text, line))
        alone = [row for rows in more(text, docs, doubt)[0] for row in rows]
        check("given by itself: " + name, doubt is None or not re.search("<<[^\0]*\n", text) or any(MARK in row for row in alone), alone)
        seen_by_old += line in skipped(*old_way(text)[:2], text)
    check("the old way of reading fails some of these", seen_by_old >= 8, seen_by_old)
    for name, body, want in RUNS:
        got = space["here_runs"](body)
        check("body: " + name, got == want, "%r runs %r, want %s" % (body, got, want))
    print("%d files, %d rows, %d wrong" % (len(blocks), len(ROWS) + len(DOUBT) + len(RUN) + len(RUNS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
