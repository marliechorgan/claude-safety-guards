"""same_code.py ROOT OLD_ROOT: only the guards named in MEANT differ from the last release. The Python in every other guard is the last
release's, byte for byte, and so is lib/unmask.py. Exit 1 when that is not so, or when a guard in MEANT has not changed: then the list is
an old one. MEANT is brought up to date for each release; empty means a release that changes no rule."""
import sys

GUARDS = "command config credential egress git icloud-walk listen-bind".split()
MEANT = {"command", "config", "credential"}      # 0.7.1: moves out of a protected folder, open quotes, reading keys and .env values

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
    ok = read(new + "/lib/unmask.py") == read(old + "/lib/unmask.py")
    bad += not ok
    print("lib/unmask.py: %s" % ("the same" if ok else "DIFFERS"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
