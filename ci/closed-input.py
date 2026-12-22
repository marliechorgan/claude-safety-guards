"""Shows, on GitHub's macOS, what descriptor 0 is before judge.py reads, and that its input tests fail on the judge.py from before
the fix and pass on this one. Everything is started through tests/bounded.py. For a CI machine only."""
import os
import re
import subprocess
import sys

if not os.environ.get("CI"):
    sys.exit("for a CI machine only")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import bounded  # noqa: E402

BEFORE = "9a19ad1"
APPLE = "/Library/Developer/CommandLineTools/usr/bin/python3"
LOOK = """
import sys, os, fcntl
def at():
    try:
        os.fstat(0)
    except OSError:
        return "free"
    return fcntl.fcntl(0, 50, b"\\0" * 1024).split(b"\\0")[0].decode() or "open, no path"
print(sys.executable, sys.version.split()[0], "| at the start:", at())
for m in ("json", "random", "tempfile"):
    __import__(m)
    print("   after import", m, "->", at())
"""
for py in dict.fromkeys(p for p in ("/usr/bin/python3", APPLE, sys.executable) if os.path.exists(p)):
    print(bounded.run(["bash", "-c", 'exec "$0" -I -S -c "$1" <&-', py, LOOK], timeout=60, text=True).stdout, flush=True)

judge = os.path.join(ROOT, "guards", "judge.py")
with open(judge, "rb") as fh:
    now = fh.read()
before = subprocess.run(["git", "-C", ROOT, "show", BEFORE + ":guards/judge.py"], stdout=subprocess.PIPE, check=True).stdout


def tests(name, text):
    with open(judge, "wb") as fh:
        fh.write(text)
    p = bounded.run([sys.executable, os.path.join(ROOT, "tests", "test_judge.py"), "--faults", "Endless",
                     "Kept.test_the_descriptors_are_made_good_before_any_other_import", "Kept.test_nothing_outlives_bounded",
                     "Kept.test_no_test_starts_judge_py_but_through_bounded", "Around.test_closed_output"], timeout=1500, text=True)
    out = p.stdout + p.stderr
    bad = re.findall(r"^(?:FAIL|ERROR): (\S+) \(\S+\)(.*)$", out, re.M)
    print("\n== %s: exit %d, %d failures" % (name, p.returncode, len(bad)), flush=True)
    for test, what in bad:
        print("  ", test, what)
    print("  ", "\n   ".join(re.findall(r"^(?:Ran .*|\S*TooMuchMemory: .*|\S*TimeoutExpired: .{0,60}|AssertionError: .{0,160})", out, re.M)))
    return p.returncode, bad


try:
    old, failed = tests("judge.py from before the fix", before)
finally:
    with open(judge, "wb") as fh:
        fh.write(now)
new, still = tests("judge.py now", now)
said = {(t, w) for t, words in failed for w in ("urandom", "zero", "yes", "one byte", "<&-") if w in words}
want = {("test_closed_or_a_device_is_no_input", "urandom"), ("test_closed_or_a_device_is_no_input", "<&-"),
        ("test_input_without_end", "yes"), ("test_input_without_end", "one byte")}
print("\nnot shown to fail before the fix:", sorted(want - said) or "none")
print("the ways a call does come, before the fix:", "FAIL" if any(t == "test_the_ways_a_call_does_come" for t, _ in failed) else "pass")
sys.exit(0 if new == 0 and not still and not want - said else 1)
