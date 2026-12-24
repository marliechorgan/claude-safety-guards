#!/usr/bin/env python3
"""budget.py [SHAPE ...]: the work budget for programs in other languages runs out at the same place in Python and in Rust.

Each shape spends work in one way, then a filler brings it to the edge: first in large steps, then a few units at a time. The
Python says where it still reads and where it gives up; the Rust must say the same on both sides. Exit 1 on any difference.
SWARM_BATCH names another Rust program (for a planted fault). Text only: it is judged, never run."""
import sys

import reader
from extra_code import here

LAST = {"python3 -": "import os\nos.system('a\\nb')", "node": "execSync('a\\nb')", "ruby": "system \"a\\nb\"", "perl": "system(\"a\\nb\");", "php": "exec(\"a\\nb\");"}
PADS = {
    "strings": ("python3 -", "''\n" * 40000), "long strings": ("perl", ("'" + "x" * 120 + "';") * 1500), "triple strings": ("python3 -", "''''''\n" * 20000),
    "strings that never close": ("ruby", "x ` y" + "z" * 100000 + "\n\\` \n\\` \n"), "templates": ("node", "`a`;" * 40000), "holes of templates": ("node", "`${a}`;" * 25000),
    "holes": ("ruby", "\"#{a}\"\n" * 20000), "marks in pairs": ("perl", "q();" * 40000), "a mark with no end": ("perl", "q(;" * 60), "marks": ("perl", "m!a!;" * 30000), "here-documents": ("ruby", "<<A\nA\n" * 25000),
    "a here-document with no end": ("ruby", "<<A;" * 40 + "\n" + "xxxxxxxxx\n" * 5000), "texts put together": ("python3 -", "b='" + "x" * 8000 + "'\n" + "c=b+b\n" * 3000), "words": ("python3 -", "b=1\n" * 30000),
    "text by format": ("python3 -", "b='{}'.format('" + "x" * 5000 + "')\n" * 1 + "c='{}{}'.format(b,b)\n" * 6000), "text by percent": ("python3 -", "b='%s'%1\n" * 12000), "a list joined": ("perl", "$b=join('',1);" * 9000),
}


def filled(name, k, m):
    lang, pad = PADS[name]
    if lang == "perl":
        big, small, sep = "$a='' x ", "$b=1;", ";"
    elif lang == "node":
        big, small, sep = "a=''+", "b=1;", ";"
    else:
        big, small, sep = "a=''+", "b=1\n", "\n"
    return here(lang, pad + "\n" + big * k + "1" + sep + small * m + "\n" + LAST[lang])


def shown(k, m):
    """Commands shown at the very end: looking whether they stand there already is paid for by the length."""
    return "\n".join("x=$(python3 -c 'import os; os.system(\"a\\nb%d\")')" % n for n in range(k)) + "\n" + ": x\n" * m


def edge(make, top):
    """The largest size that the Python still reads."""
    lo, hi = 0, top
    if len(make(hi)) < 262144 and reads(make(hi)):
        return hi
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if len(make(mid)) < 262144 and reads(make(mid)) else (lo, mid)
    return lo


def reads(cmd):
    return reader.unmask.plain_status(cmd)[1] != "gave_up"


def main(names):
    rust, bad = reader.Rust(), 0
    for name in names or list(PADS) + ["shown at the end"]:
        make = shown if name == "shown at the end" else lambda k, m, name=name: filled(name, k, m)
        k = edge(lambda k: make(k, 0), 3000)
        m = edge(lambda m: make(k, m), 6000)
        rows = []
        for a, b in ((k, max(0, m - 1)), (k, m), (k, m + 1), (k, m + 2), (k + 1, 0), (max(0, k - 1), 0)):
            cmd = make(a, b)
            py = reader.unmask.plain_status(cmd)
            rs = rust.ask({"mode": "reader", "cmd": cmd})
            same = py == (rs.get("plain"), rs.get("status"))
            bad += not same
            rows.append(py[1] + ("" if same else " BUT RUST " + str(rs.get("status", rs))))
        print("%-28s %4d + %4d, %6d characters: %s" % (name, k, m, len(make(k, m)), ", ".join(rows)), flush=True)
        if "gave_up" not in rows[2] + rows[3]:
            bad += 1
            print("  no edge found: this shape proves nothing")
    print("budget: %d differ" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
