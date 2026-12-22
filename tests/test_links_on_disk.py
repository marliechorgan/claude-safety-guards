#!/usr/bin/env python3
"""test_links_on_disk.py: command-guard follows a link that is already on disk, with and without a wildcard.

The case files hold commands only, so a link made earlier needs a folder that has one. Everything is made in a throwaway
home; the commands are text handed to the guard and are never run.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# (command, expected): S is a scratch folder where deletes are allowed.
# S/docs links to ~/Documents (protected), S/proj to ~/Projects (outside the roots), S/near to S/real (inside).
CASES = [
    ("rm -rf S/docs/", "block"),
    ("rm -rf S/docs/*", "block"),
    ("rm -rf S/docs/{a,b}", "block"),
    ("rm -rf S/docs/old*/", "block"),
    ("rm -rf S/d*/", "block"),
    ("rm -rf S/d*/*", "block"),
    ("rm -rf S/*/notes", "block"),
    ("rm -rf S/proj/*", "block"),
    ("find S/docs/ -delete", "block"),
    ("rm -rf S/docs", "allow"),             # removes the link, not what it points at
    ("rm -rf S/*", "allow"),                # the same, for every name in the folder
    ("rm -rf S/near/*", "allow"),           # a link that stays inside the scratch folder
    ("rm -rf S/real/*", "allow"),
    ("rm -rf S/real", "allow"),
]


def main():
    parent = "/var/tmp" if os.access("/var/tmp", os.W_OK) else None      # see run_cases.py
    base = tempfile.mkdtemp(prefix="safety-links-", dir=parent)
    home, work, scratch = (os.path.join(base, d) for d in ("home", "work", "scratch"))
    for d in ("home/Documents/old1", "home/Projects/app", "work", "scratch/real", "tmp"):
        os.makedirs(os.path.join(base, d))
    os.symlink(home + "/Documents", scratch + "/docs")
    os.symlink(home + "/Projects", scratch + "/proj")
    os.symlink(scratch + "/real", scratch + "/near")
    config = os.path.join(base, "config.json")
    with open(config, "w", encoding="utf-8") as fh:
        json.dump({"delete_allowed_roots": ["$CWD", scratch], "protected_paths": ["~/Documents"]}, fh)
    env = {"HOME": home, "TMPDIR": base + "/tmp", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
           "CLAUDE_SAFETY_LOG_DIR": base + "/logs", "CLAUDE_SAFETY_CONFIG": config}
    fails = 0
    try:
        for command, want in CASES:
            payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": work,
                       "tool_input": {"command": command.replace("S/", scratch + "/")}}
            p = subprocess.run(["bash", os.path.join(ROOT, "guards", "guard-run.sh"),
                                os.path.join(ROOT, "guards", "command-guard.sh")], input=json.dumps(payload),
                               capture_output=True, text=True, env=env, cwd=work, timeout=60)
            got = {0: "allow", 2: "block"}.get(p.returncode, "exit %d" % p.returncode)
            if "TOO_COMPLEX" in p.stderr:
                got = "ran out of time"
            ok = got == want
            fails += not ok
            print("%s %-28s want %s, got %s" % ("ok  " if ok else "FAIL", command, want, got))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("FAILED %d" % fails if fails else "OK")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
