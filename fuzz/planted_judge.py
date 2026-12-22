"""planted_judge.py ROOT OLD_ROOT: does the comparison see a refusal that judge.py lost? OLD_ROOT's guard-run.sh is compared with ROOT's
judge.py on a sixtieth of the cases, and on one command that two guards refuse: as it is, which must be green, and with a git-guard that
allows everything, which must be red and name git-guard, also where another guard still refuses the call."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile


def lost(text):
    """git-guard's refusals among ALL that are listed as lost."""
    part = text.partition("BLOCKED BEFORE, ALLOWED NOW: ")[2].partition("\nALLOWED BEFORE, BLOCKED NOW: ")[0]
    return re.findall(r'^  \S+ git-guard \{.*"outcome": \["block", "allow"\]', part, re.M)


def main(root, old):
    workers = "2" if sys.platform == "darwin" else "4"
    tool = [sys.executable, root + "/test-kit/compare-runners.py"]
    good = True
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        for part in ("guards", "lib"):
            shutil.copytree(root + "/" + part, d + "/planted/" + part)
        guard = d + "/planted/guards/git-guard.sh"
        with open(guard, encoding="utf-8") as fh:
            text = fh.read()
        at = text.rindex("<<'PY'\n") + 7            # in its Python: judge.py does not run the shell lines
        with open(guard, "w", encoding="utf-8") as fh:
            fh.write(text[:at] + "raise SystemExit(0)\n" + text[at:])
        with open(d + "/two.json", "w", encoding="utf-8") as fh:
            json.dump([["two-guards", "git reset --hard; rm -rf ~/Documents"]], fh)
        for name, which in (("cases", ["--part", "1/60"]), ("two", ["--texts", d + "/two.json"])):
            for where, runner, out in ((old, "guard-run", "old"), (root, "judge", "new"), (d + "/planted", "judge", "planted")):
                subprocess.run(tool + ["run", where, "--runner", runner, "--out", "%s/%s-%s.jsonl" % (d, name, out), "--workers", workers] + which, check=True)
            for out, want in (("new", 0), ("planted", 1)):
                p = subprocess.run(tool + ["diff", "%s/%s-old.jsonl" % (d, name), "%s/%s-%s.jsonl" % (d, name, out), "--show", "100000"],
                                   capture_output=True, text=True)
                n = len(lost(p.stdout))
                ok = p.returncode == want and (n > 0) == (out == "planted")
                good = good and ok
                print("%-6s %-8s exit %d, git-guard's refusals listed as lost: %d   %s" % (name, out, p.returncode, n, "as wanted" if ok else "WRONG"), flush=True)
                if not ok:
                    print("\n".join(x[:300] for x in p.stdout.split("\n")[:40]))
    print("the planted loss is %s" % ("seen" if good else "NOT SEEN, or the comparison is red without it"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(*map(os.path.abspath, sys.argv[1:3])))
