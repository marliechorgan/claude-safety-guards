"""plan.py OLD_ROOT NUMBER: which eighths of the cases guard-run.sh is asked on macOS, as a JSON list for the workflow.

All of them when something that only that way uses has changed since the last release: guard-run.sh itself, or the shell lines around a
guard's Python (judge.py runs the Python alone). Else one eighth, another one each round."""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def shell_part(path):
    """A guard's file without its Python; the whole file where there is none."""
    if not os.path.exists(path):
        return "(not there)"
    with open(path, encoding="utf-8") as fh:
        t = fh.read()
    a, b = t.find("<<'PY'\n"), t.rfind("\nPY\n")
    return t[:a] + t[b:] if 0 <= a < b else t


def main(old, number, root=ROOT):
    files = {os.path.basename(f) for r in (root, old) for f in glob.glob(r + "/guards/*.sh")}
    changed = sorted(f for f in files if shell_part("%s/guards/%s" % (root, f)) != shell_part("%s/guards/%s" % (old, f)))
    return ["%d/8" % k for k in range(1, 9)] if changed else ["%d/8" % (int(number) % 8 + 1)], changed


if __name__ == "__main__":
    parts, changed = main(os.path.abspath(sys.argv[1]), sys.argv[2])
    print(json.dumps(parts))
    print("changed since the last release: %s" % (", ".join(changed) or "nothing that only guard-run.sh uses"), file=sys.stderr)
