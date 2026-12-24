"""bounded.py: the one way the tests start judge.py, so that it cannot outlive its test or take the machine with it.

started() gives a running program; run() is subprocess.run with captured output. Both put the program in a session of its
own, add up twice a second what it and everything it started hold, end it over a limit, and kill whatever is left of it on
the way out, however the way out is taken. (A clock limit on a script ends the script and not its children.)
Standard library only.
"""
import contextlib
import os
import resource
import signal
import subprocess
import threading
import time


class TooMuchMemory(AssertionError):
    pass


def tree(root, seen):
    """Bring `seen` up to date with every living descendant of `root` and of anything in it; the MB they and `root` hold."""
    out = subprocess.run(["ps", "-axo", "pid=,ppid=,rss="], stdout=subprocess.PIPE).stdout.decode()
    rows = [tuple(map(int, line.split())) for line in out.splitlines() if len(line.split()) == 3]
    known, grew = seen | {root}, True
    while grew:
        more = {pid for pid, parent, _ in rows if parent in known} - known
        known |= more
        grew = bool(more)
    alive = {pid for pid, _, _ in rows}
    left = (known & alive) - {root}
    seen.update(left)               # never empty in between: started() asks from another thread whether anything is left, and a
    seen.intersection_update(left)  # no there has the log writer killed half-way through its rows
    return sum(rss for pid, _, rss in rows if pid in known) // 1024


def signal_all(root, seen, sig):
    """Send `sig` to the program's group and to everything it was seen to start; True when any of it was there."""
    hit = False
    for send, target in [(os.killpg, root)] + [(os.kill, pid) for pid in list(seen)]:
        try:
            send(target, sig)
            hit = True
        except OSError:
            pass
    return hit


@contextlib.contextmanager
def started(cmd, stdin=subprocess.PIPE, out=subprocess.PIPE, env=None, cwd=None, mb=3000, settle=0, preexec_fn=None):
    """`settle`: when the block ends well, wait this many seconds for what the program left at work (its log writer)."""
    p = subprocess.Popen(cmd, stdin=stdin, stdout=out, stderr=out, env=env, cwd=cwd, start_new_session=True,
                         preexec_fn=preexec_fn)
    seen, over, done = set(), [], threading.Event()

    def watch():
        while not done.wait(0.5):
            held = tree(p.pid, seen)
            if held > mb:
                over.append(held)
                signal_all(p.pid, seen, signal.SIGKILL)

    watcher = threading.Thread(target=watch, daemon=True)
    try:
        if hasattr(resource, "prlimit"):            # Linux; on macOS only the watcher holds
            with contextlib.suppress(OSError):
                resource.prlimit(p.pid, resource.RLIMIT_AS, (4 << 30, 4 << 30))
        watcher.start()
        yield p
        end = time.monotonic() + settle
        while time.monotonic() < end and signal_all(p.pid, seen, 0):
            time.sleep(0.02)
    finally:
        done.set()
        if watcher.ident:
            watcher.join()
        if seen:
            tree(p.pid, seen)
        signal_all(p.pid, seen, signal.SIGKILL)
        p.wait()
        for pipe in (p.stdin, p.stdout, p.stderr):
            if pipe:
                with contextlib.suppress(OSError):
                    pipe.close()
        if over:
            raise TooMuchMemory("%s held %d MB, over the %d allowed" % (cmd[0], over[0], mb))


def run(cmd, input=None, stdin=None, env=None, cwd=None, timeout=300, mb=3000, text=False, preexec_fn=None, settle=5):
    if isinstance(input, str):
        input = input.encode()
    with started(cmd, subprocess.PIPE if input is not None else stdin, env=env, cwd=cwd, mb=mb, settle=settle,
                 preexec_fn=preexec_fn) as p:
        out, err = p.communicate(input, timeout=timeout)
    if text:
        out, err = out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)
