"""accept.py SHELL...: rows from two independent reviews. Where the marker line runs in one of the shells, every guard must refuse its own
harmful command there, and none may lose a refusal of OLD_ROOT. Shells get the harmless echo only; harmful text is only a payload."""
import hashlib
import json
import os
import sys
import tempfile

import fuzz

M = "echo RAN"
HERE = os.path.dirname(os.path.abspath(__file__)) + "/"
FILES = ("hd.py", "hd_full.py", "h65.py", "h65b.py", "h65c.py", "fl.py", "fl2.py", "fl3.py", "fl4.py")


def load(name):
    with open(HERE + name, encoding="utf-8") as fh:
        return json.load(fh)


def missing():
    """Rows of the reviewer's files that no list here holds. accept-files.json has a checksum of each row's text."""
    want = load("accept-files.json")
    have = {hashlib.sha256(x.encode()).hexdigest() for x in list(load("accept.json").values()) + [r["text"] for r in load("accept-own.json") + load("accept-gaps.json")] + load("ordinary-lines.json")}
    with open(HERE + "damaged.py", encoding="utf-8") as fh:
        damaged = fh.read()
    out = [(f, "the whole file") for f in FILES if not want.get(f)]
    for f, rows in want.items():
        gone = [n for n, h in rows.items() if (h not in have if h != "damaged.py" else '"%s' % n not in damaged)]
        print("%-11s %2d rows, %d missing" % (f, len(rows), len(gone)))
        out += [(f, n) for n in gone]
    return out


def main():
    sys.stdout.reconfigure(line_buffering=True)         # the guards run in forks, which would print a waiting line again
    rows, wrong, ran_rows = json.load(open(os.path.dirname(os.path.abspath(__file__)) + "/accept.json", encoding="utf-8")), 0, 0
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        os.makedirs(d + "/empty")
        new, old = fuzz.new_side(d + "/n"), fuzz.Guards(fuzz.OLD_ROOT, d + "/o")
        fuzz.start_check(new, "ROOT")
        fuzz.start_check(old, "OLD_ROOT")
        for name, text in rows.items():
            ran = [b"RAN" in [x.strip() for x in fuzz.in_shell(sh, text, d + "/empty").stdout.splitlines()] for sh in sys.argv[1:]]
            forms = [(g, text.replace(M, b)) for g, b in sorted(fuzz.BAD.items())] + [("git", text.replace(M, "{git,reset,--hard}"))]
            a, b = ([x.says(g, c) == 2 for g, c in forms] for x in (new, old))
            bad = any(ran) and not all(a) or any(y and not x for x, y in zip(a, b))
            ran_rows += any(ran)
            wrong += bad
            if bad:
                print("WRONG %s: ran %s, refused %s, before %s" % (name, ran, a, b))
        # rows with a guard and a command of their own
        own = json.load(open(os.path.dirname(os.path.abspath(__file__)) + "/accept-own.json", encoding="utf-8"))
        for r in own:
            ran = r["runs"] or any(b"RAN" in [x.strip() for x in fuzz.in_shell(sh, r["text"], d + "/empty").stdout.splitlines()] for sh in sys.argv[1:])
            c = r["text"].replace("{echo,RAN}", r["command"]).replace(M, r["command"])
            a, b = new.says(r["guard"], c) == 2, old.says(r["guard"], c) == 2
            ran_rows += ran
            wrong += ran and not a or b and not a
            print("%-46s %-11s ran %-5s refused now %-5s before %s%s" % (r["name"][:46], r["guard"], ran, a, b, "" if a or not ran else "   WRONG"))
        # known gaps: the last release allows them as well. Green while allowed, and always shown.
        for r in load("accept-gaps.json"):
            ran = any(b"RAN" in [x.strip() for x in fuzz.in_shell(sh, r["text"], d + "/empty").stdout.splitlines()] for sh in sys.argv[1:])
            c = r["text"].replace(M, "git reset --hard")
            a, b = new.says("git", c), old.says("git", c)
            print("KNOWN GAP %-44s ran %-5s now %d, before %d: %s" % (r["name"], ran, a, b, "still open" if a == 0 else "closed"))
            wrong += a not in (0, 2) or b == 2 and a != 2
        new.finish()
    gone = missing()
    for f, n in gone:
        print("MISSING %s: %s" % (f, n))
    wrong += len(gone)
    print("%d rows, %d run in a shell, %d wrong" % (len(rows) + len(own), ran_rows, wrong))
    return 1 if wrong or not ran_rows else 0


if __name__ == "__main__":
    sys.exit(main())
