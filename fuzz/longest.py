"""longest.py ROOT: the three longest texts in the ordinary lists and the reviewer's 39 KB of loops, on all seven guards, started as the
hook starts them: the processor time of the call. Exit 1 when one is refused or takes over 5 s, half of what the pieces may take."""
import json
import os
import resource
import subprocess
import sys
import tempfile

import fuzz
import ordinary

LOOP = ("for f in $(ls \"$src/%d\"); do\n  name=\"$(basename \"$f\" .txt)\" # it's the plain name\n  if grep -q 'a b' \"$f\"; then echo "
        "\"${name:-none} %d\" >> \"$out\"; fi\ndone\n")


def main(root):
    texts = sorted({c for c, what in ordinary.commands() if what != "allow case"}, key=len)[-3:] + ["".join(LOOP % (i, i) for i in range(250))]
    most, refused = 0, 0
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        for t in texts:
            for g in sorted(fuzz.BAD):
                a = resource.getrusage(resource.RUSAGE_CHILDREN)
                p = subprocess.run((["python3", "-I", "-S", root + "/guards/judge.py", g + "-guard.sh"] if os.environ.get("JUDGE") == "1" else
                                    ["bash", root + "/guards/guard-run.sh", "%s/guards/%s-guard.sh" % (root, g), "--hook-timeout", "600"]),
                                   input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": d, "tool_input": {"command": t}}), text=True,
                                   capture_output=True, cwd=d, env=dict(os.environ, HOME=d, TMPDIR=d, CLAUDE_SAFETY_LOG_DIR=d + "/logs"))
                b = resource.getrusage(resource.RUSAGE_CHILDREN)
                took = b.ru_utime + b.ru_stime - a.ru_utime - a.ru_stime
                most, refused = max(most, took), refused + (p.returncode != 0)
                print("%6d characters  %-12s %5.2f s of processor time  exit %d  %s" % (len(t), g, took, p.returncode, p.stderr[:100].replace("\n", " ")), flush=True)
    print("longest: %.2f s, refused: %d" % (most, refused))
    return 1 if most > 5 or refused else 0


if __name__ == "__main__":
    sys.exit(main(os.path.abspath(sys.argv[1])))
