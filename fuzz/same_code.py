"""same_code.py ROOT OLD_ROOT: the Python in all seven guards is the last release's, byte for byte, and so is lib/unmask.py.
Exit 1 when that is not so."""
import sys

GUARDS = "command config credential egress git icloud-walk listen-bind".split()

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
        ok = a == b and len(a) > 10000
        bad += not ok
        print("%-12s guard's Python, %6d characters: %s" % (g, len(a), "the same" if ok else "DIFFERS"))
    ok = read(new + "/lib/unmask.py") == read(old + "/lib/unmask.py")
    bad += not ok
    print("lib/unmask.py: %s" % ("the same" if ok else "DIFFERS"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
