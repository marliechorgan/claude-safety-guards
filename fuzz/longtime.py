"""longtime.py ROOT...: processor time of each guard (first look) on long doubtful texts. A guard refuses at 5 s by the clock. Nothing is run."""
import os
import resource
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ.setdefault("ROOT", os.path.abspath(sys.argv[1]))
import fuzz  # noqa: E402

LINE = "some words of prose, it's plain (see section 4) and \"quoted\" now and then"
CODE = ["def f(x):", "    return x + 1", "x = {'a': 1, \"b\": [2, 3]}", "if [ -f a ]; then echo \"yes\"; fi", "for i in 1 2 3; do echo $i; done", "# a comment, it's here"]
T = {
    "doubtful, 250 KB of prose": "echo `date`\ncat <<'EOF'\n" + "\n".join("%d %s" % (i, LINE) for i in range(3000)) + "\nEOF\nls",
    "doubtful, 5,000 short lines": "echo `date`\ncat > a.py <<'EOF'\n" + "\n".join(CODE[i % 6] + " " * (i % 3) + "# %d" % i for i in range(5000)) + "\nEOF\nls",
    "doubtful, 500 lines": "echo `date`\ncat > a.py <<'EOF'\n" + "\n".join(CODE[i % 6] for i in range(500)) + "\nEOF\nls",
    "250 KB of Markdown": "cat > notes.md <<'EOF'\n" + "\n".join("%d. Run `make test` before `git push`, it's (much) safer: \"see\" `docs/%d.md`." % (i, i) for i in range(3100)) + "\nEOF\nls",
    "250 KB of script": "\n".join("if [ -f \"$DIR/a%d\" ]; then echo \"it is $(basename \"$DIR/a%d\")\" >> log.txt; fi  # don't stop" % (i, i) for i in range(2500)),
    "100 KB of script": "\n".join("if [ -f \"$DIR/a%d\" ]; then echo \"it is $(basename \"$DIR/a%d\")\" >> log.txt; fi  # don't stop" % (i, i) for i in range(1050)),
    "30 KB of script": "\n".join("if [ -f \"$DIR/a%d\" ]; then echo \"it is $(basename \"$DIR/a%d\")\" >> log.txt; fi  # don't stop" % (i, i) for i in range(315)),
    "certain, 5,000 short lines": "cat > a.py <<'EOF'\n" + "\n".join(CODE[i % 6] for i in range(5000)) + "\nEOF\nls",
}
slow = False
for root in map(os.path.abspath, sys.argv[1:]):
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
        g = fuzz.Guards(root, d + "/g")
        for name, text in T.items():
            row, took = [], []
            for x in sorted(fuzz.BAD):
                began, a = time.perf_counter(), resource.getrusage(resource.RUSAGE_CHILDREN)
                rc = g.once_in_pieces(x, text)
                b = resource.getrusage(resource.RUSAGE_CHILDREN)
                took.append(time.perf_counter() - began if rc != 2 else 9)
                row.append("%s %.2fs (cpu %.2f)%s" % (x, time.perf_counter() - began, b.ru_utime + b.ru_stime - a.ru_utime - a.ru_stime, "" if rc == 0 else " REFUSED" if rc == 2 else " rc %s" % rc))
            late = "" if name.startswith("doubtful") or os.path.basename(root) == "a" or max(took) < 2 else "   TOO SLOW"
            slow = slow or bool(late)
            print("%-10s %-28s %s" % (os.path.basename(root)[:10], name, " | ".join(row) + late), flush=True)
sys.exit(1 if slow else 0)
