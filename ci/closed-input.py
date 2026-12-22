"""What ends judge.py with 137 on GitHub's macOS when its input is closed? Bare Python and judge.py variants, 50 times each."""
import collections, glob, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = int(os.environ.get("N", 50))
base = tempfile.mkdtemp(prefix="closed-", dir="/var/tmp")
env = {"HOME": base, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin", "TMPDIR": base, "CLAUDE_SAFETY_LOG_DIR": base + "/logs"}
GUARDS = ["command-guard.sh", "config-guard.sh", "egress-guard.sh", "git-guard.sh", "listen-bind-guard.sh", "icloud-walk-guard.sh", "credential-guard.sh"]


def variant(name, change):
    d = os.path.join(base, name)
    for sub in ("guards", "lib"):
        shutil.copytree(os.path.join(ROOT, sub), os.path.join(d, sub))
    p = os.path.join(d, "guards", "judge.py")
    text = open(p).read()
    new = change(text)
    assert name == "judge" or new != text, name
    open(p, "w").write(new)
    return [p] + GUARDS


def cut(text, a, b):
    i = text.index(a)
    return text[:i] + text[text.index(b, i):]


def once(t, a, b):
    assert t.count(a) == 1, a
    return t.replace(a, b)


START = "CLOSED = set()\nfor _fd"
WHAT = {
    "bare: pass": ["-c", "pass"],
    "bare: sleep": ["-c", "import time; time.sleep(0.3)"],
    "bare: open null, then close it": ["-c", "import os; f = os.open(os.devnull, os.O_RDWR); os.close(f)"],
    "bare: fork": ["-c", "import os; p = os.fork(); os._exit(0) if not p else os.waitpid(p, 0)"],
    "judge": variant("judge", lambda t: t),
    "judge, descriptors not made good": variant("nofix", lambda t: cut(t, "CLOSED = set()\n", "# Three guards import").replace("# Three guards import", "CLOSED = set()\n# Three guards import", 1)),
    "judge, no log writer": variant("nowriter", lambda t: once(t, "def write_rows(rows, seconds):\n", "def write_rows(rows, seconds):\n    return\n\n\ndef _unused(rows, seconds):\n")),
}
real = subprocess.run(["python3", "-c", "import sys; print(sys.executable)"], capture_output=True, text=True, env=env).stdout.strip()
pythons = list(dict.fromkeys(["/usr/bin/python3", real, sys.executable, shutil.which("python3")]))
print(subprocess.run(["sw_vers"], capture_output=True, text=True).stdout, flush=True)
for py in pythons:
    v = subprocess.run([py, "-c", "import sys; print(sys.executable, sys.version.split()[0])"], capture_output=True, text=True, env=env).stdout.strip()
    print("\n== %s -> %s" % (py, v), flush=True)
    print("  descriptors open with input closed:", subprocess.run(
        ["bash", "-c", '"$0" -I -S -c \'import os\nfor f in range(12):\n  try: print(f, oct(os.fstat(f).st_mode), end="; ")\n  except OSError: print(f, "free", end="; ")\' <&-', py], capture_output=True, text=True, env=env).stdout, flush=True)
    for name, args in WHAT.items():
        for how, redir in (("closed", "<&-"), ("/dev/null", "</dev/null")):
            codes, last = collections.Counter(), ""
            t = time.time()
            for _ in range(N if how == "closed" else 10):
                p = subprocess.run(["bash", "-c", '"$0" "$@" ' + redir, py, "-I", "-S"] + args, capture_output=True, text=True, env=env)
                codes[p.returncode] += 1
                if p.returncode not in (0, 2):
                    last = p.stderr.strip()[-300:]
            print("  %-36s %-9s exits %s  (%.1f s)%s" % (name, how, dict(codes), time.time() - t, "  | " + last if last else ""), flush=True)
print("\n== what the system says about the kills", flush=True)
print(subprocess.run(["bash", "-c", "log show --last 10m --style compact --predicate 'eventMessage CONTAINS[c] \"guard\" OR eventMessage CONTAINS[c] \"SIGKILL\" OR eventMessage CONTAINS[c] \"code signing\" OR eventMessage CONTAINS[c] \"memorystatus\"' 2>/dev/null | grep -i python | tail -25"], capture_output=True, text=True).stdout[-5000:])
for f in sorted(glob.glob(os.path.expanduser("~/Library/Logs/DiagnosticReports/*ython*")) + glob.glob("/Library/Logs/DiagnosticReports/*ython*"))[:2]:
    print("--", f)
    print(open(f, errors="replace").read()[:3500])
shutil.rmtree(base, ignore_errors=True)
