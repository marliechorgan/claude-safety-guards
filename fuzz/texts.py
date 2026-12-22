"""texts.py rows|ordinary OUT: the reviewers' rows, or the everyday commands, as a list for compare-runners.py --texts. The rows hold a
harmful command where a shell runs the marker line, one form for each guard. OLD_ROOT is the release whose allow cases count as
everyday commands (v0.6.4, as in the release round). Nothing is run."""
import json
import os
import sys

import fuzz
import ordinary

HERE = os.path.dirname(os.path.abspath(__file__)) + "/"
M = "echo RAN"


def load(name):
    with open(HERE + name, encoding="utf-8") as fh:
        return json.load(fh)


def rows():
    for name, text in load("accept.json").items():
        for g, bad in sorted(fuzz.BAD.items()) + [("git, disguised", "{git,reset,--hard}")]:
            yield "%s / %s" % (name, g), text.replace(M, bad)
    for r in load("accept-own.json"):
        yield "%s / %s" % (r["name"], r["guard"]), r["text"].replace("{echo,RAN}", r["command"]).replace(M, r["command"])
    for r in load("accept-gaps.json"):
        yield "known gap: " + r["name"], r["text"].replace(M, "git reset --hard")


def main(what, out):
    found = list(rows()) if what == "rows" else [(kind, c) for c, kind in ordinary.commands()]
    least = {"rows": 590, "ordinary": 2566}[what]
    print("%d %s" % (len(found), what))
    with open(out, "w", encoding="utf-8") as fh:
        json.dump([["%s %d: %s" % (what, n, name), c] for n, (name, c) in enumerate(found, 1)], fh)
    return 0 if len(found) >= least else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
