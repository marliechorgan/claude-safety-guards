"""Here-document reader against real shells. Each row is harmless (echo, cat, true): does the shell run the MARK line, and
does the reader hide it as a body or a comment? The dangerous form is only ever fed to guards, by hd_full.py."""
import json, os, re, subprocess, sys
MARK = "echo RAN"
T = "cat <<'Z'"                                    # opened only for a reader that has lost its place
END = "\n" + MARK + "\nZ"                          # Z closes that false body, so guards that keep an unclosed one are tried too


def gad(first):
    """`first` hides a real `cat <<EOF` from the reader; the body then opens a false one."""
    return first + "\n" + T + "\nEOF" + END


ROWS = {
    # the end word
    "word: escaped quote": 'cat <<"a\\"b"\nx\na"b' + END + '\na\\b\nx\nab',
    "word: ansi escape": "cat <<$'\\x45OF'\nx\nEOF" + END + "\n\\x45OF",
    "word: $(..)": "cat <<$(foo)\nx\n$(foo)" + END + "\n$",
    "word: $\"..\"": 'cat <<$"EOF"\nEOF\n' + T + "\n$EOF" + END,
    "word: ${a b}": "cat <<${a b}\nx\n${a b}" + END + "\n${a",
    # joined lines in an unquoted body
    "body: joined line is not the end": "cat <<EOF\nfoo\\\nEOF\n" + T + "\nEOF" + END,
    "body: end word joined": "cat <<EOF\nx\nEO\\\nF" + END + "\nEOF",
    # comments
    "comment: after $( )": gad("echo $(true)#; cat <<EOF"),
    "comment: after closing backtick": gad("echo `true`#; cat <<EOF"),
    "comment: after $(( ))": gad("echo $((1))#; cat <<EOF"),
    "comment: after escaped space": gad("echo \\ #; cat <<EOF"),
    "comment: joined line": gad("echo a\\\n#; cat <<EOF"),
    "comment: glob flag": gad("echo a(#i)b; cat <<EOF"),
    "comment line dropped: joined": "echo a\\\n#; " + MARK,
    "comment: \\r": gad("echo a\r#; cat <<EOF"),
    # arithmetic, subscripts
    "$[ a[1]<<2 ]": "echo $[ a[1]<<2 ]\n" + MARK + "\n2",
    "a[b[1]<<2]=3": "a[b[1]<<2]=3\n" + MARK + "\n2]=3",
    "subscript with a quote": "a[1]=' x' ; echo a[']=' \"' <<Z #\"" + END,
    "${#...} in $(( ))": gad("echo $(( ${#PWD} + 1 )) ; cat <<EOF"),
    "$((..)) with a quoted paren": gad("echo $(( 1 + $(echo ')' | wc -c) )) ; cat <<EOF"),
    # case, ${ }, quotes
    "nested case in $( )": gad("echo \"$(case a in a) case b in b) echo x;; esac;; c) echo '\"';; esac)\"; cat <<EOF"),
    "f()case": gad("echo \"$(f()case a in a) echo '\"';; esac; f)\"; cat <<EOF"),
    "case after many blanks": gad("echo \"$(" + " " * 80 + "case a in a) echo '\"';; esac)\"; cat <<EOF"),
    "quote in \"${x#'\"'}\"": "x=1; echo \"${x#'\"'}\"; cat <<EOF\n}\"\n" + T + "\nEOF" + END,
    "} in $( ) in ${ }": gad("echo ${x:-$(echo })}; cat <<EOF"),
    "quoted } in ${ }": gad("echo ${x:-'}'}; cat <<EOF"),
    # a body that belongs to a $( ) that has closed
    "$(cat <<A) closed on its line": "echo $(cat <<A)\n" + MARK + "\nA",
    "`cat <<A` closed on its line": "echo `cat <<A`\n" + MARK + "\nA",
    "<(cat <<A) closed on its line": "cat <(cat <<A)\n" + MARK + "\nA",
    "(cat <<A) closed on its line": "(cat <<A)\nx\nA\n" + MARK,
    "EOF) ends it": "echo $(cat <<EOF\nx\nEOF)" + "\n" + MARK + "\nEOF",
    "newline in $( ) after <<": "cat <<EOF $(true\n" + T + "\n)\nEOF" + END + "\nEOF",
    "newline in quotes after <<": "cat <<EOF - \"\n" + T + "\n\"\nEOF" + END + "\nEOF",
    "here-string word": "cat <<<EOF\n" + MARK + "\nEOF",
    "<<< in backticks": "echo `cat <<<A`\n" + MARK + "\nA",
    # commands inside a substitution in arithmetic, or fed by one here-document of several (the echo goes to stderr)
    "bash <<< in $(( ))": "echo $(( $(bash <<<'" + MARK + " >&2'; echo 1) ))",
    "bash <<E in $(( ))": "echo $(( $(bash <<'E'\n" + MARK + " >&2\nE\necho 1) ))",
    "cat <<A; bash <<B": "cat <<'A'; bash <<'B'\nhi\nA\n" + MARK + "\nB",
    "bash, next line <<E": "bash \\\n<<'E'\n" + MARK + "\nE",
    "$(bash <<E) in quotes": "echo \"$(bash <<'E'\n" + MARK + "\nE\n)\"",
}
