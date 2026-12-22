"""test_plan.py: when guard-run.sh is asked all of the cases on macOS, and when one eighth."""
import shutil
import sys
import tempfile

import plan


def main():
    bad = 0
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
        for n, (what, file, old, new, want) in enumerate((
                ("nothing changed", None, "", "", 1), ("guard-run.sh", "guard-run.sh", "\n", "\n# x\n", 8), ("a launcher line", "git-guard.sh", "\nPY\n", "\nPY\n# x\n", 8),
                ("a guard's Python only", "git-guard.sh", "<<'PY'\n", "<<'PY'\n# x\n", 1), ("judge.py only", "judge.py", "\n", "\n# x\n", 1), ("a new guard", "new-guard.sh", None, "x\n", 8))):
            top = "%s/%d" % (d, n)
            shutil.copytree(plan.ROOT + "/guards", top + "/guards")
            if file:
                path = top + "/guards/" + file
                if old is None:
                    text = new
                else:
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                    at = text.rindex(old) if old.endswith("PY\n") else text.index(old)
                    text = text[:at] + new + text[at + len(old):]
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            parts, changed = plan.main(plan.ROOT, 6, top)
            ok = len(parts) == want and (want == 8 or parts == ["7/8"])
            bad += not ok
            print("%-5s %-24s %s %s" % ("ok" if ok else "WRONG", what, parts, changed))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
