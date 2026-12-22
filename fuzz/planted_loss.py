"""planted_loss.py ROOT OLD_ROOT: does the comparison of releases see a lost refusal? A copy of ROOT whose git-guard allows everything is
compared with OLD_ROOT on a sixtieth of the cases. The comparison must then end in 1 and name git-guard under BLOCKED BEFORE, ALLOWED NOW."""
import os
import re
import shutil
import subprocess
import sys
import tempfile


def main(root, old):
    tool = [sys.executable, root + "/test-kit/compare-runners.py"]
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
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
            subprocess.run(tool + ["run", where, "--runner", "guard-run", "--out", "%s/%s.jsonl" % (d, out), "--part", "1/60", "--workers", "4"], check=True)
        p = subprocess.run(tool + ["diff", d + "/old.jsonl", d + "/new.jsonl", "--show", "3"], capture_output=True, text=True)
    lost = re.search(r"^BLOCKED BEFORE, ALLOWED NOW: (\d+)\n(.*)", p.stdout, re.M)
    print(p.stdout[:2500])
    ok = p.returncode == 1 and lost and int(lost.group(1)) > 0 and "git-guard" in lost.group(2)
    print("the planted loss is %s" % ("seen" if ok else "NOT SEEN"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(*map(os.path.abspath, sys.argv[1:3])))
