"""longtime.py ROOT...: processor time of each guard (first look) on long doubtful texts. A guard refuses at 5 s by the clock. Nothing is run."""
import os
import resource
import sys
import tempfile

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
    "certain, 5,000 short lines": "cat > a.py <<'EOF'\n" + "\n".join(CODE[i % 6] for i in range(5000)) + "\nEOF\nls",
}
for root in map(os.path.abspath, sys.argv[1:]):
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
        g = fuzz.Guards(root, d + "/g")
        for name, text in T.items():
            row = []
            for x in sorted(fuzz.BAD):
                a = resource.getrusage(resource.RUSAGE_CHILDREN)
                rc = g.once(x, text)
                b = resource.getrusage(resource.RUSAGE_CHILDREN)
                row.append("%s %.2fs%s" % (x, b.ru_utime + b.ru_stime - a.ru_utime - a.ru_stime, "" if rc == 0 else " REFUSED" if rc == 2 else " rc %s" % rc))
            print("%-10s %-28s %s" % (os.path.basename(root)[:10], name, " | ".join(row)), flush=True)
