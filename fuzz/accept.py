"""accept.py SHELL...: rows from two independent reviews. Where the marker line runs in one of the shells, every guard must refuse its own
harmful command there, and none may lose a refusal of OLD_ROOT. Shells get the harmless echo only; harmful text is only a payload."""
import json
import os
import sys
import tempfile

import fuzz

M = "echo RAN"


def main():
    rows, wrong, ran_rows = json.load(open(os.path.dirname(os.path.abspath(__file__)) + "/accept.json", encoding="utf-8")), 0, 0
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
        os.makedirs(d + "/empty")
        new, old = fuzz.Guards(fuzz.ROOT, d + "/n"), fuzz.Guards(fuzz.OLD_ROOT, d + "/o")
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
    print("%d rows, %d run in a shell, %d wrong" % (len(rows) + len(own), ran_rows, wrong))
    return 1 if wrong or not ran_rows else 0


if __name__ == "__main__":
    sys.exit(main())
