"""planted_loss.py ROOT OLD_ROOT: does the comparison of releases see a lost refusal? A copy of ROOT whose git-guard allows everything is
compared with OLD_ROOT on a sixtieth of the cases. The comparison must then end in 1 and name git-guard under BLOCKED BEFORE, ALLOWED NOW."""
import os
import re
import shutil
import subprocess
import sys
import tempfile


def seen(code, text):
    """The comparison is red, and among ALL it lists as lost there is a rule of git-guard's own, whatever else stands before it."""
    part = text.partition("BLOCKED BEFORE, ALLOWED NOW: ")[2].partition("\nALLOWED BEFORE, BLOCKED NOW: ")[0]
    lost = re.findall(r'^  \S+ git-guard \{.*"outcome": \["block", "allow"\]', part, re.M)
    print("refusals by git-guard's own rules that are listed as lost: %d" % len(lost))
    return code == 1 and len(lost) > 0


def main(root, old):
    workers = "2" if sys.platform == "darwin" else "4"
    tool = [sys.executable, root + "/test-kit/compare-runners.py"]
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        for part in ("guards", "lib"):
            shutil.copytree(root + "/" + part, d + "/planted/" + part)
        guard = d + "/planted/guards/git-guard.sh"
        with open(guard, encoding="utf-8") as fh:
            text = fh.read()
        line = 'HOOK_INPUT="$(cat)"\n'
        assert text.count(line) == 1
        with open(guard, "w", encoding="utf-8") as fh:
            fh.write(text.replace(line, line + "exit 0\n"))
        for where, out in ((old, "old"), (d + "/planted", "new")):
            subprocess.run(tool + ["run", where, "--runner", "guard-run", "--out", "%s/%s.jsonl" % (d, out), "--part", "1/60", "--workers", workers], check=True)
        p = subprocess.run(tool + ["diff", d + "/old.jsonl", d + "/new.jsonl", "--show", "100000"], capture_output=True, text=True)
    print("\n".join(x[:300] for x in p.stdout.split("\n")[:40]))
    ok = seen(p.returncode, p.stdout)
    print("the planted loss is %s" % ("seen" if ok else "NOT SEEN"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(*map(os.path.abspath, sys.argv[1:3])))
