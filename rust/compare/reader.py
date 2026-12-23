#!/usr/bin/env python3
"""reader.py SOURCE START COUNT [--guard G] [--seed N] [--show N] [--lines FILE]: the shared reader in Python and in Rust on the same commands.

Compared: the plain spelling and its status (lib/unmask.py), whether the command is read in pieces, and every further text
(lib/extras.py). --lines keeps the lines of lib/unmask.py that ran in FILE, over many runs, and writes FILE.left: those of the part
"programs in other languages" that hold code and that none of the runs reached. Exit 1 on any difference. SWARM_BATCH names another Rust program (for a planted fault).
"""
import json
import os
import subprocess
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import inputs  # noqa: E402

BATCH = os.environ.get("SWARM_BATCH", os.path.join(ROOT, "rust", "target", "release", "swarm-batch"))


def load(name):
    path = os.path.join(ROOT, "lib", name + ".py")
    mod = types.ModuleType(name)
    mod.__file__ = path
    with open(path, encoding="utf-8") as fh:
        exec(compile(fh.read(), path, "exec"), mod.__dict__)
    return mod


unmask, extras = load("unmask"), load("extras")


def python_side(cmd):
    plain, status = unmask.plain_status(cmd)
    try:
        misread = extras.misread(cmd)
    except Exception:
        misread = None
    try:
        further = [[f, lines, whole, isinstance(x, extras.Added)] for x in extras.further(cmd) for f, lines, whole in [x]]
    except Exception:
        further = None
    return {"plain": plain, "status": status, "misread": misread, "further": further}


class Rust:
    def __init__(self):
        self.p = None

    def ask(self, req):
        if self.p is None or self.p.poll() is not None:
            self.p = subprocess.Popen([BATCH], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.p.stdin.write((json.dumps(req) + "\n").encode())
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            self.p = None
            return {"error": "died"}
        return json.loads(line)


def watch_lines(path):
    """Note every line of lib/unmask.py that runs from here on. Returns what writes them down and names those not reached."""
    ran, tool = set(), sys.monitoring.COVERAGE_ID
    name = unmask.plain_status.__code__.co_filename

    def seen(code, line):
        if code.co_filename == name:
            ran.add(line)
        return sys.monitoring.DISABLE

    sys.monitoring.use_tool_id(tool, "lines")
    sys.monitoring.register_callback(tool, sys.monitoring.events.LINE, seen)
    sys.monitoring.set_events(tool, sys.monitoring.events.LINE)

    def done():
        sys.monitoring.set_events(tool, 0)
        with open(name, encoding="utf-8") as fh:
            text = fh.read()
        rows = text.split("\n")
        first = next(n for n, r in enumerate(rows, 1) if r.startswith("# -") and r.endswith(" programs in other languages"))
        last = next(n for n, r in enumerate(rows, 1) if n > first and r.startswith("# ---- wrappers"))
        todo, code = [compile(text, "x", "exec")], set()
        while todo:
            c = todo.pop()
            code.update(n for _, _, n in c.co_lines() if n and first < n < last)
            todo += [x for x in c.co_consts if hasattr(x, "co_lines")]
        with open(path, "a", encoding="utf-8") as fh:
            fh.writelines("%d\n" % n for n in sorted(ran))
        with open(path, encoding="utf-8") as fh:
            before = {int(x) for x in fh}
        # what ran once, when the library was loaded, was not watched
        loaded = {n for n in code if n < first + 40 or not rows[n - 1].startswith("  ") or rows[n - 1].startswith(("    def ", '    """One program'))}
        left = sorted(code - before - loaded)
        with open(path + ".left", "w", encoding="utf-8") as fh:
            fh.writelines("%d: %s\n" % (n, rows[n - 1]) for n in left)
        print("lines of the part with code: %d, not reached yet: %d" % (len(code - loaded), len(left)))
    return done


def main(argv):
    source, start, count = argv[0], int(argv[1]), int(argv[2])
    seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 1
    show = int(argv[argv.index("--show") + 1]) if "--show" in argv else 3
    if "--guard" in argv:
        inputs.set_guard(argv[argv.index("--guard") + 1])
    rust = Rust()
    cmds = inputs.take(source, start, count, seed)
    diffs, kinds, shown = 0, {}, 0
    done = watch_lines(argv[argv.index("--lines") + 1]) if "--lines" in argv else None
    stats = {"plain": 0, "further": 0, "gave_up": 0}
    for n, cmd in enumerate(cmds, start):
        try:
            cmd.encode("utf-8")
        except UnicodeError:
            continue
        a = python_side(cmd)
        b = rust.ask({"mode": "reader", "cmd": cmd})
        stats["plain"] += bool(a["plain"])
        stats["further"] += bool(a["further"])
        stats["gave_up"] += a["status"] == "gave_up"
        if a != b:
            diffs += 1
            keys = tuple(sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k)))
            kinds[keys] = kinds.get(keys, 0) + 1
            if shown < show:
                shown += 1
                print("---- %s %d: %r" % (source, n, cmd[:600]))
                for k in keys:
                    print("  %-8s py   %s" % (k, json.dumps(a.get(k))[:500]))
                    print("  %-8s rust %s" % (k, json.dumps(b.get(k))[:500]))
    if done:
        done()
    print("%s %d+%d: %d compared, %d differ %s | with a plain spelling %d, with further texts %d, given up %d" % (
        source, start, count, len(cmds), diffs, dict(kinds) if kinds else "", stats["plain"], stats["further"], stats["gave_up"]))
    return 1 if diffs or not cmds else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
