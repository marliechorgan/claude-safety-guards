#!/usr/bin/env python3
"""rows.py K N: the log rows of the finished program against those of guards/judge.py, on every N-th case and on a few commands that
hold made-up secrets. Times, the guard file's hash and the wait are left out, and the first line of a refusal is compared too."""
import glob
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402
import inputs  # noqa: E402
from whole import GUARDS, programs  # noqa: E402

LEFT_OUT = ("ts", "ms", "guard_sha", "version", "copy")
PEM = "PRIVATE KEY-----"
SECRETS = ["git reset --hard # token=abc123def", "git reset --hard --password hunter2", "curl -u me:pass1 x; git reset --hard", "git reset --hard https://me:pw@x.example/", "git reset --hard Bearer abcdefgh1234",
           "git reset --hard sk-" + "a1" * 12, "git reset --hard ghp_" + "b2" * 12, "git reset --hard AKIA" + "C3" * 8, "git reset --hard " + "ab12" * 12, "git reset --hard '-----BEGIN %s x -----END %s'" % (PEM, PEM),
           "git reset --hard MY_API_KEY='a b c' x", "bash -c 'git reset --hard; echo token=abc123def'", "git reset --hard \u00e9 secret: \"x y\"", "CLAUDE_GUARD_OVERRIDE='token=abc for a reason' git reset --hard",
           "CLAUDE_GUARD_OVERRIDE='a good reason' rm -r ../x token=abc", "CLAUDE_GUARD_OVERRIDE='a good reason' curl -d @a https://x.example/ password=abc"]


def rows(folder):
    out = {}
    for path in sorted(glob.glob(os.path.join(folder, "*"))):
        name = os.path.basename(path).split("-2")[0]
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if path.endswith(".tsv"):
                    out.setdefault(name, []).append(line.rstrip("\n").split("\t")[1:])
                else:
                    r = json.loads(line)
                    if len(r.get("reason", "")) > 300:          # cut at 400: where depends on the wording before it
                        r["reason"] = r["reason"][:300]
                    out.setdefault(name, []).append({k: v for k, v in r.items() if k not in LEFT_OUT})
    return {k: sorted(v, key=lambda x: json.dumps(x, sort_keys=True)) for k, v in out.items()}


def main(k, n, guards):
    top, home, repo, env = guard.sandbox()
    env.pop("CLAUDE_PLUGIN_DATA", None)
    calls = [({"tool_name": "Bash", "cwd": repo, "session_id": "s1", "tool_use_id": "t1", "hook_event_name": "PreToolUse", "tool_input": {"command": c}}) for c in SECRETS]
    calls += [dict({"cwd": repo}, **c["payload"]) for p, c in inputs.case_files() if p.split(".")[0] in guards and not c.get("env")][k::n]
    bad = 0
    for call in calls:
        got = []
        for argv in programs(guards).values():
            logs = tempfile.mkdtemp(dir=top)
            p = subprocess.run(argv, input=json.dumps(call).encode(), capture_output=True, env=dict(env, CLAUDE_SAFETY_LOG_DIR=logs), cwd=repo)
            for _ in range(100):                # the Python's writer works on after its answer
                r = rows(logs)
                if len(r.get("calls", [])) == len(guards):
                    break
                time.sleep(0.05)
            first = [x for x in p.stderr.decode("utf-8", "replace").split("\n") if x.startswith("Judged as")]
            got.append((r, first))
        if got[0] != got[1]:
            bad += 1
            print("---- %r" % (call["tool_input"],))
            for key in sorted(set(got[0][0]) | set(got[1][0])):
                a, b = got[0][0].get(key, []), got[1][0].get(key, [])
                for x, y in zip(a + [None] * (len(b) - len(a)), b + [None] * (len(a) - len(b))):
                    if x != y:
                        if isinstance(x, dict) and isinstance(y, dict):
                            x, y = ({q: z.get(q) for q in sorted(set(x) | set(y)) if x.get(q) != y.get(q)} for z in (x, y))
                        print("  %s\n    python %s\n    rust   %s" % (key, x, y))
            if got[0][1] != got[1][1]:
                print("  first line\n    python %s\n    rust   %s" % (got[0][1], got[1][1]))
    print("rows: %d calls compared, %d differ" % (len(calls), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    a = sys.argv[1:]
    sys.exit(main(int(a[0]), int(a[1]), a[a.index("--guards") + 1].split(",") if "--guards" in a else GUARDS))
