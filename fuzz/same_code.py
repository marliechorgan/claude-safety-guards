"""same_code.py ROOT OLD_ROOT: only the guards named in MEANT differ from the last release. The Python in every other guard is the last
release's, byte for byte, and so is lib/unmask.py unless UNMASK says it is meant to change. Exit 1 when that is not so, or when something
named as changed has not: then the list is an old one. MEANT is brought up to date for each release; empty means a release that changes no rule."""
import sys

GUARDS = "command config credential egress git icloud-walk listen-bind".split()
MEANT = {"command", "egress", "git"}      # 0.8.0: a letter whose small form is two characters
UNMASK = True                  # 0.8.0: programs in other languages, base64 with text after its padding

def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def python(path):
    text = read(path)
    assert text.count("<<'PY'\n") >= 1 and "\nPY\n" in text, path
    return text[text.rindex("<<'PY'\n"):text.rindex("\nPY\n")]


def main(new, old):
    bad = 0
    for g in GUARDS:
        f = "/guards/%s-guard.sh" % g
        a, b = python(new + f), python(old + f)
        same = a == b
        ok = same != (g in MEANT) and len(a) > 10000
        bad += not ok
        print("%-12s guard's Python, %6d characters: %s%s" % (g, len(a), "the same" if same else "differs", ", as meant" if ok else ": NOT AS MEANT"))
    same = read(new + "/lib/unmask.py") == read(old + "/lib/unmask.py")
    bad += same == UNMASK
    print("lib/unmask.py: %s%s" % ("the same" if same else "differs", ", as meant" if same != UNMASK else ": NOT AS MEANT"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
