"""damaged.py ROOT: lib/extras.py damaged in six ways, by the four ways a guard is started. Whole: a harmless call is allowed and a
harmful one refused. Damaged: both are refused, but for judge.py with only the last part gone: it never runs that part, and judges as ever. The commands are payload text and are never run."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

LIMITS = {"harmless": "echo $(true); ls", "harmful": "echo $(true); git reset --hard"}


def main(root):
    bad = 0
    with open(root + "/lib/extras.py", encoding="utf-8") as fh:
        whole = fh.read()
    body = whole[:whole.index('if __name__ == "__main__":')]
    states = {"whole": whole, "missing": None, "empty": "", "cut before its last part": body, "cut in its last line": whole.rstrip("\n")[:-1],
              "only the end line": "# guard-end\n", "no last part, end line kept": body + "\n# guard-end\n"}
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        os.makedirs(d + "/stub")
        with open(d + "/stub/mktemp", "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        os.chmod(d + "/stub/mktemp", 0o755)
        for n, (state, text) in enumerate(states.items()):
            top = "%s/%d" % (d, n)
            for part in ("guards", "lib"):
                shutil.copytree(root + "/" + part, top + "/" + part)
            if text is None:
                os.rename(top + "/lib/extras.py", top + "/lib/extras.gone")
            else:
                with open(top + "/lib/extras.py", "w", encoding="utf-8") as fh:
                    fh.write(text)
            guard = top + "/guards/git-guard.sh"
            wrapper = ["bash", top + "/guards/guard-run.sh", guard, "--hook-timeout", "600"]
            env = dict(os.environ, HOME=d, TMPDIR=d, CLAUDE_SAFETY_LOG_DIR=top + "/logs")
            for way, args, path in (("wrapper", wrapper, ""), ("wrapper, no temporary folder", wrapper, d + "/stub:"), ("guard alone", ["bash", guard], ""),
                                    ("judge.py", ["python3", "-I", "-S", top + "/guards/judge.py", "git-guard.sh"], "")):
                got = {k: subprocess.run(args, input=json.dumps({"tool_name": "Bash", "tool_input": {"command": c}, "cwd": d}), text=True, capture_output=True,
                                         env=dict(env, PATH=path + env["PATH"]), cwd=d, timeout=120).returncode for k, c in LIMITS.items()}
                want = {"harmless": 0 if state == "whole" or way == "judge.py" and state.startswith("no last part") else 2, "harmful": 2}
                bad += got != want
                print("%-28s %-29s harmless %d, harmful %d  %s" % (state, way, got["harmless"], got["harmful"], "ok" if got == want else "WRONG"), flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(os.path.abspath(sys.argv[1])))
