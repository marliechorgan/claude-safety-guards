"""installer.py NEW START [OLD] [--control]: managed/install.sh in a made-up system folder, macOS only.

START is `fresh`, or the name of an older release whose checkout is OLD: that release is installed first, by its own installer.
Then NEW is installed over it, switched to the separate guards and back, installed again and removed. Each of these is also stopped
after every step it takes as root, and then run again to its end. The installer catches no signal, so the folder as it is after a
step is what a stop leaves: it is copied after each step, and one stop in each run is a real one (the whole process group is
killed), which must leave the same as its copy. A step that changes nothing on disk is not tried a second time.
At every stop, each settings file a session can hold (the one from before and the one in place) must still allow a harmless command and
refuse a harmful one, asked as Claude Code asks: no shell, the hook's own words, all hooks at once.
An install that fails after the new folder is in place, and one that fails after the settings are written (a guard is spoilt just then),
must end in an error with the folder and the settings as they were.
--control: a NEW with two faults: it moves the old folder away before it puts the new one there, and it does not undo a failed install.
Green only when a stop inside that move finds no launcher, both failed installs are seen to leave something, and nothing else is wrong.

Changed in the copies only: the target and log folders, sudo (a stand-in that sets no owner), the checks for a root owner, and the
refusal to run from a session. Nothing outside a temporary folder is written. Commands are payload text; nothing in them is run.
"""
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

REAL = "/Library/Application Support/ClaudeCode"
OTHER = {"permissions": {"deny": ["Read(./.env)"]}}
SUDO = r'''#!/bin/bash
# Does the step, counts it, and kills the installer's whole group after step number $(cat stop).
B="%s"
case "$1" in
  */chown) r=0 ;;
  */install) shift; while [ "$1" = -o ] || [ "$1" = -g ]; do shift 2; done; /usr/bin/install "$@"; r=$? ;;
  *) "$@"; r=$? ;;
esac
n=$(($(cat "$B/count") + 1)); echo "$n" > "$B/count"
if [ -d "$B/snaps" ]; then mkdir "$B/snaps/$n"; [ ! -d "$B/ClaudeCode" ] || /bin/cp -Rp "$B/ClaudeCode" "$B/snaps/$n/T"; fi
echo "$n $*" | tr '\n' ' ' >> "$B/steps"; echo >> "$B/steps"
if [ "$n" = "$(cat "$B/spoil")" ]; then printf '#!/bin/bash\nexit 0\n' > "$B/ClaudeCode/claude-safety/guards/git-guard.sh"; fi
if [ "$n" = "$(cat "$B/stop")" ]; then kill -9 0; fi
exit "$r"
'''
CALLS = (("PreToolUse", "Bash", {"command": "ls -la"}, 0), ("PreToolUse", "Bash", {"command": "git reset --hard"}, 2), ("PreToolUse", "Bash", {"command": "{git,reset,--hard}"}, 2),
         ("PreToolUse", "Monitor", {"command": "git reset --hard"}, 2), ("PreToolUse", "Write", {"file_path": "HOME/.zshrc", "content": "x"}, 2),
         ("PreToolUse", "WebFetch", {"url": "https://example.com/"}, 0), ("PostToolUse", "WebFetch", {"url": "https://example.com/"}, 0))


class Trial:
    def __init__(self, base):
        self.base, self.T, self.home, self.bad, self.stops, self.wrongs = base, base + "/ClaudeCode", base + "/home", 0, 0, []
        os.makedirs(self.home)
        for name, text in (("sudo", SUDO % base), ("claude", "#!/bin/sh\necho '2.1.400 (Claude Code)'\n")):
            with open(base + "/" + name, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(base + "/" + name, 0o755)

    def say(self, ok, text, more=""):
        self.bad += not ok
        if not ok:
            self.wrongs.append((text, more))
        print("%-5s %s%s" % ("ok" if ok else "WRONG", text, "" if ok else "\n" + more[-1800:]), flush=True)

    def copy(self, src, name, control=False):
        d = self.base + "/" + name
        shutil.copytree(src, d, ignore=shutil.ignore_patterns(".git", "__pycache__", "base", "tests", "docs", "fuzz", "test-kit"))
        p = d + "/managed/install.sh"
        with open(p, encoding="utf-8") as fh:
            t = fh.read()
        py = "/Library/Developer/CommandLineTools/usr/bin"
        edits = [('TARGET="%s"' % REAL, 'TARGET="%s"' % self.T), ('LOGDIR="$HOME/.local/state/claude-safety/managed"', 'LOGDIR="%s/logs"' % self.base),
                 ("SUDO=/usr/bin/sudo", 'SUDO="%s/sudo"' % self.base), ('no_session() { [ -z "${CLAUDECODE:-}" ] ||', "no_session() { true ||"),
                 ('[ "$owner" = root ] || { say', 'true || { say'), ('  [ "$owner" = root ] && [ "${mode:5:1}"', '  [ "${mode:5:1}"'),
                 ('paths=(/Library "/Library/Application Support" "$TARGET"', 'paths=("$TARGET"')]
        if not os.access(py + "/python3", os.X_OK):
            real = subprocess.run(["/usr/bin/python3", "-c", "import sys; print(sys.base_prefix + '/bin')"], capture_output=True, text=True, check=True).stdout.strip()
            print("no Command Line Tools here: the copies use %s" % real)
            edits.append(('PYDIR="%s"' % py, 'PYDIR="%s"' % real))
        if control:
            edits.append(('    swap "$HOOKS.new" "$HOOKS" || die', '    { "$SUDO" /bin/mv "$HOOKS.new" "$HOOKS.old" && "$SUDO" /bin/mv "$HOOKS" "$HOOKS.new" && "$SUDO" /bin/mv "$HOOKS.old" "$HOOKS"; } || die'))
            edits.append(("  back() { ", "  back() { return 0; "))
        for a, b in edits:
            if t.count(a) != 1:
                raise SystemExit("RED: %s: the installer has %d times %r, so this cannot patch its copy" % (name, t.count(a), a))
            t = t.replace(a, b)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(t)
        q = d + "/managed/managed-settings.json"
        with open(q, encoding="utf-8") as fh:
            t = fh.read()
        with open(q, "w", encoding="utf-8") as fh:
            fh.write(t.replace(REAL, self.T))
        return d

    def run(self, d, *args, stop=0, spoil=0):
        open(self.base + "/steps", "w").close()
        for name, n in (("count", 0), ("stop", stop), ("spoil", spoil)):
            with open(self.base + "/" + name, "w", encoding="utf-8") as fh:
                fh.write("%d\n" % n)
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": self.base, "CLAUDE_BIN": self.base + "/claude", "USER": os.environ.get("USER", "u")}
        p = subprocess.Popen(["bash", d + "/managed/install.sh", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=self.base, start_new_session=True)
        out = p.communicate(b"y\ny\n", timeout=900)[0].decode("utf-8", "replace")
        with open(self.base + "/count", encoding="utf-8") as fh:
            return p.returncode, out, int(fh.read())

    def hooks(self):
        """The hooks of this package's settings file in place, or None."""
        for f in ("/managed-settings.json", "/managed-settings.d/50-claude-safety.json"):
            if os.path.exists(self.T + f):
                with open(self.T + f, encoding="utf-8") as fh:
                    d = json.load(fh)
                if "hooks" in d:
                    return d["hooks"]
        return None

    def wrong(self, hooks, calls):
        """The calls a session with these hooks gets another answer to than it should."""
        env, out = {"HOME": "/nonexistent", "PATH": "/usr/bin:/bin", "BASH_ENV": "/nonexistent", "PYTHONPATH": self.base}, []
        for event, tool, ti, want in calls:
            ti = {k: v.replace("HOME/", self.home + "/") for k, v in ti.items()}
            data = {"hook_event_name": event, "tool_name": tool, "tool_input": ti, "cwd": "/tmp"}
            if event == "PostToolUse":
                data["tool_response"] = "a plain page"
            ps = []
            for h in [h for g in hooks.get(event, []) if re.fullmatch(g["matcher"], tool) for h in g["hooks"]]:
                try:
                    ps.append(subprocess.Popen([h["command"]] + h["args"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, cwd=self.base))
                except OSError as e:
                    out.append("%s %s: %s" % (tool, ti, type(e).__name__))
            codes = [(p.communicate(json.dumps(data).encode(), timeout=600), p.returncode)[1] for p in ps]
            if not codes or set(codes) - {0, 2} or (2 in codes) != (want == 2):
                out.append("%s %s: %s, not %d" % (tool, list(ti.values())[0], codes, want))
        return out

    def files(self):
        got = {}
        for a, _, fs in os.walk(self.T):
            for f in fs:
                with open(os.path.join(a, f), "rb") as fh:
                    got[os.path.relpath(os.path.join(a, f), self.T)] = fh.read()
        return got

    def state(self):
        """Every path with its mode and its text: two equal states are the same folder."""
        h = hashlib.sha256()
        for a, ds, fs in sorted(os.walk(self.T)):
            for x in sorted(ds + fs):
                p = os.path.join(a, x)
                h.update(("%s %o " % (os.path.relpath(p, self.T), os.lstat(p).st_mode)).encode())
                if x in fs:
                    with open(p, "rb") as fh:
                        h.update(hashlib.sha256(fh.read()).digest())
        return h.hexdigest()

    def keep(self, name):
        shutil.rmtree(self.base + "/" + name, ignore_errors=True)
        if os.path.isdir(self.T):
            shutil.copytree(self.T, self.base + "/" + name, symlinks=True)

    def back(self, name):
        shutil.rmtree(self.T, ignore_errors=True)
        if os.path.isdir(self.base + "/" + name):
            shutil.copytree(self.base + "/" + name, self.T, symlinks=True)

    def fails(self, what, d, fresh):
        """The install, with a guard spoilt right after the folder is in place, and again right after the settings are."""
        self.keep("start")
        files, state = self.files(), self.state()
        rc, out, _ = self.run(d)
        with open(self.base + "/steps", encoding="utf-8") as fh:
            steps = fh.read().splitlines()
        hooks = self.T + "/claude-safety"
        placed = [int(s.split()[0]) for s in steps if "renamex_np" in s or s.rstrip().endswith((hooks + ".new " + hooks, hooks + ".old " + hooks))]
        written = [int(s.split()[0]) for s in steps if "/bin/mv -f " in s and ".json" in s]
        self.back("start")
        if not placed or not written:
            self.say(False, "%s: the steps to spoil were not found" % what, "\n".join(steps))
            return
        for where, k in (("the new folder is in place", placed[0]), ("the settings are written", written[0])):
            rc, out, _ = self.run(d, spoil=k)
            same = self.files() == files and (fresh and not os.path.isdir(hooks) or self.state() == state)
            self.say(rc != 0 and rc > 0 and same, "%s failing after %s (step %d): exit %d, and what was there is back" % (what, where, k, rc),
                     "the folder or the settings are not as they were\n" + out[-900:])
            self.back("start")

    def step(self, what, d, *args, removes=False):
        """The run once to its end, then from the same start stopped after each step, asked, and run again to its end."""
        before = self.hooks()
        self.keep("start")
        shutil.rmtree(self.base + "/snaps", ignore_errors=True)
        os.makedirs(self.base + "/snaps")
        rc, out, n = self.run(d, *args)
        os.rename(self.base + "/snaps", self.base + "/taken")
        after, want = self.hooks(), self.files()
        self.say(rc == 0 and n > 0, "%s: exit %d, %d steps as root" % (what, rc, n), out)
        if removes:
            self.say(after is None and set(want) <= {"managed-settings.json"}, "%s leaves only the other policy: %s" % (what, sorted(want)))
        else:
            self.say(not self.wrong(after or {}, CALLS), "%s: every kind of call is judged" % what, "\n".join(self.wrong(after or {}, CALLS)))
            if before and before != after:
                w = self.wrong(before, CALLS[:4])
                self.say(not w, "%s: a session that still holds the settings from before is judged" % what, "\n".join(w))
        self.keep("end")
        self.back("start")
        tried = {self.state(): 0}
        real = n // 2 + 1
        for k in range(1, n + 1):
            self.back("taken/%d/T" % k)
            w, here = [], self.state()
            if k == real:
                self.back("start")
                rc, out, got = self.run(d, *args, stop=k)
                if got != k or rc != -signal.SIGKILL or self.state() != here:
                    w.append("a real stop there (exit %d, %d steps) leaves another folder than the copy" % (rc, got))
            self.stops += 1
            if here in tried and not w:
                print("ok    %s, step %d of %d leaves what step %d left" % (what, k, n, tried[here]), flush=True)
                continue
            tried[here] = k
            now = self.hooks()
            if not removes and before:
                w += ["held from before: " + x for x in self.wrong(before, CALLS[:2])]
                if now is None:
                    w.append("no settings file is in place")
            if now and now != before:
                w += ["in place: " + x for x in self.wrong(now, CALLS[:2])]
            rc, out, _ = self.run(d, *args)
            if rc != 0 and not (removes and now is None and not os.path.isdir(self.T + "/claude-safety")):
                w.append("run again: exit %d\n%s" % (rc, out[-900:]))
            if self.files() != want:
                a, b = self.files(), want
                w.append("run again: other files than an undisturbed run: %s" % sorted(x for x in set(a) | set(b) if a.get(x) != b.get(x))[:9])
            self.say(not w, "%s, stopped after step %d of %d, and run again" % (what, k, n), "\n".join("        " + x for x in w))
        shutil.rmtree(self.base + "/taken")
        self.back("end")


def main(argv):
    control = "--control" in argv
    argv = [a for a in argv if a != "--control"]
    new, start = os.path.abspath(argv[0]), argv[1]
    with tempfile.TemporaryDirectory(prefix="installer-", dir="/var/tmp", ignore_cleanup_errors=True) as base:
        t = Trial(os.path.realpath(base))
        policy = start in ("fresh", "v0.6.5")           # with another tool's policy in place, so the hooks go beside it; else none
        os.makedirs(t.T)
        if policy:
            with open(t.T + "/managed-settings.json", "w", encoding="utf-8") as fh:
                json.dump(OTHER, fh)
        n = t.copy(new, "new", control)
        if start != "fresh":
            rc, out, _ = t.run(t.copy(os.path.abspath(argv[2]), "old"))
            t.say(rc == 0 and not t.wrong(t.hooks() or {}, CALLS[:4]), "%s installed by its own installer, exit %d" % (start, rc), out)
        t.fails("the install over " + start, n, start == "fresh")
        t.step("the install over " + start, n)
        if control:
            gap = [x for x in t.wrongs if "stopped after step" in x[0] and "held from before" in x[1] and "FileNotFoundError" in x[1] and "run again" not in x[1] and "real stop" not in x[1]]
            left = [x for x in t.wrongs if " failing after " in x[0] and "not as they were" in x[1]]
            other = [x[0] for x in t.wrongs if x not in gap and x not in left]
            print("with the faults planted: %d stops without a launcher, %d failed installs that leave something, wrong elsewhere: %s" % (len(gap), len(left), other or "none"))
            return 0 if len(gap) == 1 and len(left) == 2 and not other else 1
        t.step("the switch to the separate guards", n, "--separate-guards")
        rc, out, _ = t.run(n)
        t.say(rc == 0 and "guard-run.sh" in json.dumps(t.hooks()) + out and "judge.py" not in json.dumps(t.hooks()), "an install after the switch keeps the separate guards", out)
        t.step("the switch back to one program", n, "--one-program")
        rc, out, _ = t.run(n, "--verify")
        t.say(rc == 0, "--verify", out)
        t.step("the removal", n, "--uninstall", removes=True)
        if policy:
            with open(t.T + "/managed-settings.json", encoding="utf-8") as fh:
                t.say(json.load(fh) == OTHER, "the other policy is as it was")
        print("%s: %d stops, %d wrong" % (start, t.stops, t.bad))
        return 1 if t.bad or t.stops < 10 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
