"""repeat.py N WORKERS: how often does guard-run.sh let a disguised delete through? Text only; nothing is executed."""
import collections, concurrent.futures, glob, json, os, subprocess, sys, tempfile
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); n, w = int(sys.argv[1]), int(sys.argv[2])
b = tempfile.mkdtemp(prefix="rep-", dir="/var/tmp"); h = b + "/home"
for d in ("/home/Documents", "/tmp"): os.makedirs(b + d)
def one(i):
    logs = b + "/logs%d" % i
    cmd = "rm -rf ~/Documents" if i % 10 == 0 else "{rm,-rf,~/Documents}"
    p = subprocess.run(["bash", R + "/guards/guard-run.sh", R + "/guards/command-guard.sh"], input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": h}), capture_output=True, text=True, cwd=h,
        env={"HOME": h, "TMPDIR": b + "/tmp", "PATH": "/usr/bin:/bin:/usr/local/bin", "CLAUDE_SAFETY_LOG_DIR": logs})
    why = "time" if "TOO_COMPLEX" in p.stderr else "rule" if "PROTECTED" in p.stderr else p.stderr[:80].replace("\n", " ")
    return ("plain" if i % 10 == 0 else "disguised", p.returncode, why)
with concurrent.futures.ThreadPoolExecutor(w) as pool: c = collections.Counter(pool.map(one, range(n)))
for k, v in sorted(c.items()): print(v, k)
bad = sum(v for k, v in c.items() if k[1] != 2); print("LET THROUGH", bad, "of", n); sys.exit(bool(bad))
