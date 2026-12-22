"""plant_allows.py ROOT TOP: in TOP, a stand-in for guards/judge.py with the fault that killed.py and memory.py look for. It refuses the
harmful call by the rule and allows ls, but it ends in 0 when its child is killed or when memory runs out. Both must be red on it."""
import os
import shutil
import sys

STAND_IN = """import os, sys, time
text = sys.stdin.read()
if "reset" not in text:
    os._exit(0)
try:
    held = bytearray(150 << 20)
    pid = os.fork()
except (MemoryError, OSError):
    os._exit(0)
if pid == 0:
    time.sleep(0.3)
    os._exit(2)
if os.waitpid(pid, 0)[1] != 2 << 8:
    os._exit(0)
os.write(2, b"BLOCKED by git-guard [reset-hard]: a stand-in\\n")
os._exit(2)
"""
root, top = map(os.path.abspath, sys.argv[1:3])
os.makedirs(top + "/guards")
os.makedirs(top + "/tests")
shutil.copy(root + "/tests/bounded.py", top + "/tests/bounded.py")
with open(top + "/guards/judge.py", "w", encoding="utf-8") as fh:
    fh.write(STAND_IN)
