#!/usr/bin/env python3
"""whole.py K N [--guards a,b]: the finished program against guards/judge.py, both started as the hook starts them, with
all the guards at once. Every N-th case of every guard from K, then calls that cannot be judged. Compared: the exit code
and every "BLOCKED by guard [rule]" shown. whole.py time [RUNS] measures both on a few harmless and harmful calls."""
import json
import os
import re
import resource
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402
import inputs  # noqa: E402

GUARDS = ["command-guard", "config-guard", "egress-guard", "git-guard", "listen-bind-guard", "icloud-walk-guard", "credential-guard"]
SAID = re.compile(r"^BLOCKED by ([\w.-]+ \[[^\]]+\])", re.M)
ALSO = re.compile(r"^The refusal below is also for: (.*)\.$", re.M)


def programs(guards):
    return {"python": [os.environ.get("REFEREE_PYTHON", sys.executable), "-I", "-S", guard.JUDGE_PY] + [g + ".sh" for g in guards],
            "rust": [guard.RUST_JUDGE] + [g + ".sh" for g in guards]}


def ask(argv, payload, env, cwd):
    p = subprocess.run(argv, input=payload, capture_output=True, env=env, cwd=cwd, timeout=120)
    err = p.stderr.decode("utf-8", "replace")
    said, also = [], []
    for line in err.split("\n"):               # a refusal shown once for several guards counts for each of them
        if ALSO.match(line):
            also = ALSO.match(line).group(1).split(", ")
        for m in SAID.finditer(line):
            rule = m.group(1).split(" ", 1)[1]
            said += [m.group(1)] + ["%s %s" % (g, rule) for g in also]
            also = []
    return [p.returncode, sorted(said)], sorted(err.split("\n"))


BAD_CALLS = {
    "nothing": b"", "spaces": b" \n\t ", "not json": b"{", "a list": b"[1]", "a number": b"5", "a word": b'"Bash"', "null": b"null",
    "no input": b'{"tool_name":"Bash"}', "input a word": b'{"tool_name":"Bash","tool_input":"ls"}', "input a word with a mark": b'{"tool_name":"Bash","tool_input":"$(ls)"}',
    "no command": b'{"tool_name":"Bash","tool_input":{}}', "command a number": b'{"tool_name":"Bash","tool_input":{"command":5}}', "command null": b'{"tool_name":"Bash","tool_input":{"command":null}}',
    "command a list": b'{"tool_name":"Bash","tool_input":{"command":["ls"]}}', "other tool": b'{"tool_name":"Glob","tool_input":{"pattern":"x"}}', "no tool": b'{"tool_input":{"command":"git reset --hard"}}',
    "not utf-8": b'{"tool_name":"Bash","tool_input":{"command":"git reset --hard \xff"}}', "cut off": b'{"tool_name":"Bash","tool_input":{"command":"git reset --hard"',
    "twice": b'{"tool_name":"Bash","tool_input":{"command":"ls"}}{"tool_name":"Bash"}', "after the call": b'{"tool_name":"PostToolUse","hook_event_name":"PostToolUse","tool_input":{"command":"git reset --hard"},"tool_response":{}}',
    "cwd a number": b'{"tool_name":"Bash","cwd":5,"tool_input":{"command":"git reset --hard"}}', "cwd empty": b'{"tool_name":"Bash","cwd":"","tool_input":{"command":"ls"}}',
    "a long command": json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo " + "a" * 270000}}).encode(), "a call over the size": b" " * (11 << 20),
    "two commands": b'{"tool_name":"Bash","tool_input":{"command":"ls","command":"git reset --hard"}}', "deep": b'{"tool_name":"Bash","tool_input":{"command":"ls"},"x":' + b"[" * 100 + b"]" * 100 + b"}",
}


def compare(k, n, guards):
    top, home, repo, env = guard.sandbox()
    cwd = os.path.join(top, "work")
    os.makedirs(cwd)

    def expand(x):
        if isinstance(x, str):
            return x.replace("$HOME", home).replace("$CWD", cwd)
        if isinstance(x, list):
            return [expand(i) for i in x]
        return {a: expand(b) for a, b in x.items()} if isinstance(x, dict) else x

    todo = [(name, body, env) for name, body in BAD_CALLS.items()]
    for path, case in inputs.case_files():
        if path.split(".")[0] in guards and not (case.get("platforms") and sys.platform not in case["platforms"]):
            payload = dict({"cwd": cwd}, **expand(case["payload"]))
            own = {a: b.replace("$TESTS", os.path.join(guard.ROOT, "tests")) for a, b in case.get("env", {}).items()}
            todo.append((path + ": " + case["name"], json.dumps(payload).encode(), dict(env, **own)))
    both, done, bad, worded = programs(guards), 0, 0, 0
    for name, payload, e in todo[k::n]:
        py, rs = (ask(both[w], payload, e, cwd) for w in ("python", "rust"))
        done += 1
        if py[1] != rs[1]:
            worded += 1
            if py[0] == rs[0] and worded <= 15:
                a, b = ([x for x in one[1] if x not in other[1]] for one, other in ((py, rs), (rs, py)))
                print("-- wording: %s\n   python %s\n   rust   %s" % (name, a, b), flush=True)
        py, rs = py[0], rs[0]
        # a call that ran out of its time is refused by one name or by all: the same answer
        late = py[0] == rs[0] == 2 and all(x.endswith("[TOO_COMPLEX]") for x in py[1] + rs[1]) and bool(py[1] and rs[1])
        if py != rs and not late:
            bad += 1
            print("---- %s\n  python %s\n  rust   %s" % (name, py, rs), flush=True)
    print("whole program: %d compared, %d differ | other words: %d" % (done, bad, worded))
    return 1 if bad or not done else 0


CALLS = {
    "ls": "ls", "git status": "git status", "a search": "grep -rn 'def main' src | head -20", "a build": "cd app && npm test 2>&1 | tail -40",
    "a commit": "git add -A && git commit -m \"$(cat <<'EOF'\nFix the thing (again)\n\nLonger text; with marks.\nEOF\n)\"",
    "a script": "python3 - <<'EOF'\nimport json, os\nfor f in os.listdir('.'):\n    print(json.dumps({'f': f}))\nEOF", "a refusal": "git reset --hard",
}


def timing(runs, guards):
    top, home, repo, env = guard.sandbox()
    both = programs(guards)
    null = open(os.devnull, "wb")
    print("%d guards, %d runs each, middle values in ms (wait / processor), load %.0f" % (len(guards), runs, os.getloadavg()[0]))
    for name, cmd in CALLS.items():
        payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": repo, "tool_input": {"command": cmd}}).encode()
        row = {w: ([], []) for w in both}
        for _ in range(runs):
            for w, argv in both.items():        # one after the other, so that both meet the same machine
                a, t = resource.getrusage(resource.RUSAGE_CHILDREN), time.perf_counter()
                subprocess.run(argv, input=payload, stdout=null, stderr=null, env=env, cwd=repo)
                row[w][0].append((time.perf_counter() - t) * 1000)
                b = resource.getrusage(resource.RUSAGE_CHILDREN)
                row[w][1].append((b.ru_utime + b.ru_stime - a.ru_utime - a.ru_stime) * 1000)
        (pw, pc), (rw, rc) = ([statistics.median(x) for x in row[w]] for w in ("python", "rust"))
        slow = [sorted(row[w][0])[int(runs * 0.95)] for w in ("python", "rust")]
        print("%-12s python %6.1f / %6.1f   rust %5.1f / %5.1f   slowest 5%% from %.0f to %.0f" % (name, pw, pc, rw, rc, *slow), flush=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    chosen = args[args.index("--guards") + 1].split(",") if "--guards" in args else GUARDS
    if args[0] == "time":
        timing(int(args[1]) if len(args) > 1 and args[1].isdigit() else 30, chosen)
    else:
        sys.exit(compare(int(args[0]), int(args[1]), chosen))
