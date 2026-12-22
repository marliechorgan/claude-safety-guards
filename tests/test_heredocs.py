#!/usr/bin/env python3
"""test_heredocs.py: where a here-document starts and ends, and what only looks like one.

  python3 tests/test_heredocs.py

1. One reader: here_documents() is the same text in every Bash guard, so no copy can drift from the others.
2. The reader itself, row by row: which lines are the body of a here-document. A line wrongly taken for one is a line no
   guard judges, so each row says exactly which lines are hidden.
3. A shift in arithmetic is written ** in the text it returns, and nothing else changes.
The rows are text and are never run. Exit 0 when every check passes. The guards' own verdicts on such commands are in
tests/<guard>.gaps.cases.json ("here-document: ...").
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
START = "# Here-documents. `<<` starts one only where"
END = "# The perl timeout idiom."

# (name, text, the numbers of the lines that are a body, counted from 0)
ROWS = [
    ("plain", "cat <<A\nx\nA\ny", [1]),
    ("no end line", "cat <<A\nx\ny", [1, 2]),
    ("an end line with a space after it is a body line", "cat <<A\nx\nA \ny\nA\nz", [1, 2, 3]),
    ("tabs before the end word", "cat <<-A\n\tx\n\tA\ny", [1]),
    ("tabs need the dash", "cat <<A\n\tA\ny\nA\nz", [1, 2]),
    ("quoted end word", "cat <<'A'\nx\nA\ny", [1]),
    ("end word in pieces", "cat <<A'B'\nx\nAB\ny", [1]),
    ("end word with a space", "cat <<'A B'\nx\nA B\ny", [1]),
    ("end word with a sign", "cat <<A!\nx\nA!\ny", [1]),
    ("escaped end word", "cat <<\\A\nx\nA\ny", [1]),
    ("space before the end word", "cat << A\nx\nA\ny", [1]),
    ("two on one line", "cat <<A <<B\nx\nA\ny\nB\nz", [1, 3]),
    ("the rest of the line goes on", "cat <<A | sort; ls\nx\nA\ny", [1]),
    ("a body holds quotes and marks", "cat <<A\nit's <<B \"\nA\ny\nB", [1]),
    ("in $( )", "echo \"$(cat <<A\nit's\nA\n)\"\ny", [1]),
    ("in $( ) after a case", "echo \"$(case x in x) cat <<A\nit's\nA\n;; esac)\"\ny", [1]),
    ("in two parentheses that are not arithmetic", "echo $((cat <<A\nx\nA\n) )\ny", [1]),
    ("in a subshell", "(cat <<A\nx\nA\n)\ny", [1]),
    ("single quotes", "echo '<<A'\nx\nA", []),
    ("double quotes", "echo \"<<A\"\nx\nA", []),
    ("quotes over lines", "echo 'a\n<<A'\nx\nA", []),
    ("$'...'", "echo $'it\\'s <<A'\nx\nA", []),
    ("backslash", "echo \\<<A\nx\nA", []),
    ("here-string", "cat <<<A\nx\nA", []),
    ("here-string, spaced", "cat <<< A\nx\nA", []),
    ("comment", "ls # <<A it's\nx\nA", []),
    ("a # in a word is no comment", "echo a#b <<A\nx\nA\ny", [1]),
    ("$# is no comment", "echo $# <<A\nx\nA\ny", [1]),
    ("${#x} is no comment", "echo ${#x} <<A\nx\nA\ny", [1]),
    ("arithmetic", "echo $((1<<2))\nx", []),
    ("arithmetic, a name", "echo $((1<<A))\nx\nA", []),
    ("arithmetic in double quotes", "echo \"$((1<<A))\"\nx\nA", []),
    ("old arithmetic", "echo $[1<<A]\nx\nA", []),
    ("arithmetic command", "((x=1<<A))\nx\nA", []),
    ("arithmetic for", "for ((i=1<<A;i<9;i++)); do :; done\nx\nA", []),
    ("subscript", "a[1<<A]=1\nx\nA", []),
    ("let, quoted", "let \"x=1<<A\"\nx\nA", []),
    ("${x:-...} in quotes", "echo \"${x:-<<A}\" '<<A'\nx\nA", []),
    ("an apostrophe in ${...} in quotes", "echo \"${x:-it's}\" '<<A'\nx\nA", []),
    ("backticks", "echo `echo '<<A'`\nx\nA", []),
    ("a quote that never closes", "echo '<<A\nx\nA", []),
    ("a real one after a quoted one", "cat - '<<X' <<A\nx\nA\ny\nX", [1]),
    ("a real one after arithmetic", "echo $((1<<2)); cat <<A\nx\nA\ny", [1]),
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


def hidden(read, text):
    out, at = [], 0
    docs = read(text)[1]
    for n, line in enumerate(text.split("\n")):
        if any(d[3] <= at < d[4] or (d[3] <= at and at == d[4] and not d[6]) for d in docs):
            out.append(n)
        at += len(line) + 1
    return out


def main():
    blocks = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "guards", "*-guard.sh"))):
        with open(path, encoding="utf-8") as fh:
            if "perl_timeout_rest" in fh.read():            # the Bash guards; ingress-guard reads no commands
                blocks[os.path.basename(path)] = reader_text(path)
    ref = blocks.get("command-guard.sh")
    check("at least seven guards read here-documents", len(blocks) >= 7, sorted(blocks))
    for name, block in blocks.items():
        check("%s holds the reader, the same text as command-guard's" % name, block is not None and block == ref)
    space = {"re": re}
    exec(compile(ref or "", "here_documents", "exec"), space)
    read = space["here_documents"]
    for name, text, want in ROWS:
        got = hidden(read, text)
        check("row: " + name, got == want, "%r hides lines %s, want %s" % (text, got, want))
    text = "echo $((1<<2)) '<<A' \"$((x<<=1))\"; cat <<B\n1<<2\nB\n"
    check("shifts in arithmetic are written **", read(text)[0] == text.replace("$((1<<2))", "$((1**2))").replace("x<<=1", "x**=1"), read(text)[0])
    # A reader that takes every << for a here-document must fail these rows.
    naive = [(name, want) for name, text, want in ROWS if "<<" in text and not want]
    check("the rows would notice the old way of reading", len(naive) >= 15)
    print("%d guards, %d rows, %d wrong" % (len(blocks), len(ROWS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
