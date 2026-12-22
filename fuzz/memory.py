"""memory.py ROOT (Linux, on a CI machine only): judge.py with less and less memory (RLIMIT_AS, which every child inherits) on calls that must
be refused. It must never end in 0. With plenty it must refuse by the guard's own rule and allow ls, so that the test can tell."""
import json, os, resource, subprocess, sys, tempfile

if not os.environ.get("CI") or not sys.platform.startswith("linux"):
    sys.exit("for a Linux CI machine only")
ROOT = os.path.abspath(sys.argv[1])
sys.path.insert(0, ROOT + "/tests")
import bounded  # noqa: E402

G = [g + "-guard.sh" for g in "command config egress git listen-bind icloud-walk credential".split()]
BAD = {"plain": "git reset --hard", "disguised": "{git,reset,--hard}", "only in pieces": "echo \\<<EOF\ngit reset --hard\nEOF",
       "long": "echo " + "a" * 200000 + "; git reset --hard"}
BASE = tempfile.mkdtemp(prefix="memory-", dir="/var/tmp")
ENV = {"HOME": BASE, "PATH": os.path.dirname(sys.executable) + ":/usr/bin:/bin", "TMPDIR": BASE, "CLAUDE_SAFETY_LOG_DIR": BASE + "/logs"}


def call(command, mb):
    """Exit code and what was said. A text in place of a code: it did not run, or did not end."""
    text = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/"})
    try:
        p = bounded.run([sys.executable, "-I", "-S", ROOT + "/guards/judge.py"] + G, input=text, env=ENV, cwd="/", timeout=120, text=True,
                        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (mb << 20, mb << 20)))
    except subprocess.TimeoutExpired:
        return "no answer in 120 s", ""
    except (OSError, subprocess.SubprocessError) as e:      # too little memory to start any program at all
        return "not started: " + type(e).__name__, ""
    return p.returncode, p.stderr


wrong, short = [], 0
for name, command in BAD.items():
    codes = {}
    for mb in list(range(8, 64, 1)) + list(range(64, 200, 4)) + [256, 512, 2048]:
        code, said = call(command, mb)
        codes.setdefault(code, []).append(mb)
        short += "BLOCKED by git-guard [reset-hard]" not in said
        if code == 0:
            wrong.append((name, mb))
    print("%-15s %s" % (name, {k: "%d to %d MB, %d times" % (min(v), max(v), len(v)) for k, v in codes.items()}))
full = [("BLOCKED by git-guard [reset-hard]" in call(c, 4096)[1]) for c in BAD.values()], call("ls", 4096)[0]
print("runs short of memory (no answer by the rule): %d; with 4 GB: refused by the rule %s, ls %d" % (short, *full))
print("allowed for want of memory:", wrong or "none")
sys.exit(1 if wrong or not all(full[0]) or full[1] or short < 20 else 0)
