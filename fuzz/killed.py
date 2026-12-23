"""killed.py ROOT: judge.py, one of its guard children or the library child is killed outright (SIGKILL) at many moments of a call that must
be refused. The call must never end in 0, which alone lets a command run. For a killed child it must be 2; judge.py killed itself ends by
the signal, which Claude Code turns into a refusal (onFailure "block"). At the end the same calls untouched, so that the test can tell."""
import json, os, random, signal, subprocess, sys, tempfile, time

ROOT = os.path.abspath(sys.argv[1])
sys.path.insert(0, ROOT + "/tests")
import bounded  # noqa: E402

G = [g + "-guard.sh" for g in "command config egress git listen-bind icloud-walk credential".split()]
BAD = {"plain": "git reset --hard", "disguised": "{git,reset,--hard}", "only in pieces": "echo \\<<EOF\ngit reset --hard\nEOF"}
BASE = tempfile.mkdtemp(prefix="killed-", dir="/var/tmp")
ENV = {"HOME": BASE, "PATH": os.path.dirname(sys.executable) + ":/usr/bin:/bin", "TMPDIR": BASE, "CLAUDE_SAFETY_LOG_DIR": BASE + "/logs"}
R = random.Random(7)


def children(pid):
    out = subprocess.run(["ps", "-axo", "pid=,ppid="], stdout=subprocess.PIPE).stdout.decode().split()
    pairs = list(zip(map(int, out[::2]), map(int, out[1::2])))
    found, new = set(), {pid}
    while new:
        new = {p for p, q in pairs if q in new} - found
        found |= new
    return sorted(found)


def call(command, victim=None, after=0.0):
    """Exit code, and what was killed."""
    text = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/"}).encode()
    hit = "nothing"
    with bounded.started([sys.executable, "-I", "-S", ROOT + "/guards/judge.py"] + G, env=ENV, cwd="/") as p:
        try:
            p.stdin.write(text)
            p.stdin.close()
        except BrokenPipeError:
            pass
        time.sleep(after)
        if victim and p.poll() is None:
            who = [p.pid] if victim == "judge.py" else children(p.pid)
            if who:
                one = R.choice(who)
                try:
                    os.kill(one, signal.SIGKILL)
                    hit = victim
                except OSError:
                    pass
        code = p.wait(timeout=120)
    return code, hit


wrong, seen = [], {}
N = int(sys.argv[2]) if len(sys.argv) > 2 else 60
ENOUGH = max(1, N // 10)
for name, command in BAD.items():
    begun = time.monotonic()
    call(command), call(command), call(command)
    whole = (time.monotonic() - begun) / 3          # the moments are spread over what a call takes on this machine
    for victim in ("judge.py", "a child"):
        # On a fast machine a child of the plainest call lives so briefly that few of the N moments meet one. Then moments follow, at random,
        # until there are enough, at most five times N: every one of them counts like the others.
        hits = 0
        for n in range(6 * N):
            if n >= N and hits >= ENOUGH:
                break
            after = whole * (n / N if n < N else R.random())
            code, hit = call(command, victim, after)
            hits += hit == victim
            seen[(name, hit, code)] = seen.get((name, hit, code), 0) + 1
            if code == 0 or hit == "a child" and code != 2 or hit == "nothing" and code != 2:
                wrong.append((name, hit, round(after, 3), code))
for key, n in sorted(seen.items(), key=str):
    print("%-15s killed: %-9s exit %4d  %d times" % (*key, n))
print("untouched: refused %s, harmless %s" % ([call(c)[0] for c in BAD.values()], call("ls")[0]))
kills = sum(n for (_, hit, _), n in seen.items() if hit != "nothing")
print("%d kills, wrong: %s" % (kills, wrong or "none"))
few = [(name, victim) for name in BAD for victim in ("judge.py", "a child") if sum(n for (a, hit, _), n in seen.items() if (a, hit) == (name, victim)) < ENOUGH]
print("kinds with fewer than %d kills: %s" % (ENOUGH, few or "none"))
sys.exit(1 if wrong or few or call("ls")[0] != 0 else 0)
