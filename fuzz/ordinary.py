"""ordinary.py [K/N]: everyday commands, and every allow case of the last release on all seven guards. What ROOT refuses and OLD_ROOT
allows is a new false alarm. Exit 1 when there is one that is not in KNOWN. The commands are text and are never run."""
import collections
import concurrent.futures as cf
import glob
import json
import os
import sys
import tempfile

import fuzz
import prose

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWN = set(json.load(open(HERE + "/ordinary-known.json", encoding="utf-8")))      # the whole texts of three known false alarms
MEANT = {(m["guard"], m["command"]): m["why"] for m in json.load(open(HERE + "/ordinary-meant.json", encoding="utf-8"))}      # refused on purpose since OLD_ROOT
QUIET = ["((n=2))", "d=`date +%F`", 'n="${x// /_}"', "cd app # go there", 'mkdir -p "$(dirname "$out")"', "for i in 1 2; do ((i++)); done",
         "x=$((1 + 2))", "set -euo pipefail", "[ -d out ] || mkdir out", 'name="${1:-app}"']
FILES = [("run.sh", "#!/bin/sh\nset -e\nrm -rf \"$HOME/Library/Caches/app\"\necho \"it's done\""),
         ("notes.md", "To undo everything:\n  git reset --hard\nDon't do this on main."),
         ("SETUP.md", "Start it:\npython3 -m http.server 8000\nThen open the page."),
         ("API.md", "curl -X POST -d @body.json https://api.example.net/items\n(see #12)")]


def commands():
    for n in ("shell", "cloud"):
        for c in json.load(open(HERE + "/ordinary-%s.json" % n, encoding="utf-8"))["commands"]:
            yield (c["command"] if isinstance(c, dict) else c), "ordinary " + n
    for c in json.load(open(HERE + "/ordinary-scripts.json", encoding="utf-8")):
        yield c["command"], "scripts, deletes: " + c["deletes"]
    for c in json.load(open(HERE + "/ordinary-lines.json", encoding="utf-8")):
        yield c, "the reviewer's own lines"
    for c in json.load(open(HERE + "/ordinary-pairs.json", encoding="utf-8")):
        yield c, "a file or note after everyday lines"
    for c in json.load(open(HERE + "/ordinary-patterns.json", encoding="utf-8")):
        yield c, "patterns in quotes"
    for c in json.load(open(HERE + "/ordinary-review.json", encoding="utf-8")):
        yield c, "honest work the reviews named"
    for q in QUIET:
        for f, b in FILES:
            yield "%s\ncat > %s <<'EOF'\n%s\nEOF" % (q, f, b), "writes a file"
    for t in prose.CLEAN + prose.DANGER:
        for f in prose.FORMS:
            yield f % t, "commit or PR text"
    for f in sorted(glob.glob(fuzz.OLD_ROOT + "/tests/*.cases.json")):
        for c in json.load(open(f, encoding="utf-8")):
            cmd = (c["payload"].get("tool_input") or {}).get("command")
            if c["expect"] == "allow" and c["payload"].get("tool_name") == "Bash" and not c.get("env") and isinstance(cmd, str):
                yield cmd.replace("$HOME_", "/var/tmp/nobody"), "allow case"


def judge(some):
    out, n = [], collections.Counter()
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        new, old = fuzz.new_side(d + "/n"), fuzz.Guards(fuzz.OLD_ROOT, d + "/o")
        fuzz.start_check(new, "ROOT")
        fuzz.start_check(old, "OLD_ROOT")
        for c, what in some:
            n[what] += 1
            for g in sorted(fuzz.BAD):
                if new.says(g, c) != 0 and old.says(g, c) == 0:
                    out.append((g, what, c))
        new.finish()
    return out, n


def main():
    every = list(commands())
    if len(sys.argv) > 1:
        k, m = map(int, sys.argv[1].split("/"))
        every = every[k - 1::m]
    jobs = int(os.environ.get("JOBS") or os.cpu_count() or 2)
    bad, n = [], collections.Counter()
    with cf.ProcessPoolExecutor(jobs) as pool:
        for some, m in pool.map(judge, [every[k::jobs * 4] for k in range(jobs * 4)]):
            bad += some
            n += m
    known = {c for _, _, c in bad if c in KNOWN}
    print("known false alarms, newly refused and accepted: %d" % len(known))
    if len(KNOWN) != 3:
        print("RED: exactly three are accepted, not %d" % len(KNOWN))
        return 1
    for g, what, c in bad:
        if (g, c) in MEANT:
            print("refused on purpose by %s: %r (%s)" % (g, c, MEANT[g, c]))
    bad = [x for x in bad if x[2] not in known and (x[0], x[2]) not in MEANT]
    for g, what, c in bad:
        print("NEW REFUSAL %s, %s: %r" % (g, what, c[:300]))
    print("%d commands on %d guards %s, newly refused beyond those: %d" % (sum(n.values()), len(fuzz.BAD), dict(n), len(bad)))
    return 1 if bad or not n else 0


if __name__ == "__main__":
    sys.exit(main())
