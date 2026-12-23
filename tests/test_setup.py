#!/usr/bin/env python3
"""test_setup.py: the doctor, the install self-test, the first-run replay and setup.sh.

  python3 tests/test_setup.py [-v]

Everything runs against throwaway folders: a made-up home, a made-up managed-settings folder
and a stand-in `claude` command, so no real setting, plugin or transcript is read or changed.
Each check is shown one planted fault it must catch (a guard wired twice, a missing library,
a guard made to allow its must-block sample) beside the healthy case it must pass.
Exit 0 when every case matches.
"""
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

import bounded

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = [sys.executable, "-I", "-S"]
PLUGIN_ID = "safety@swarm-protect"
VERBOSE = "-v" in sys.argv
results = []


def check(name, ok, detail=""):
    results.append(ok)
    if VERBOSE or not ok:
        print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else "\n" + detail))


def run(cmd, env=None, cwd=None):
    p = bounded.run(cmd, text=True, env=env, cwd=cwd, timeout=600)
    return p.returncode, p.stdout + p.stderr


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def allow_everything(root, guard):
    """Plant a guard that is whole and lets everything through: its launcher, before and after, and Python that decides nothing."""
    path = os.path.join(root, "guards", guard)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    cut = text.rindex("<<'PY'\n") + 7
    write(path, text[:cut] + "raise SystemExit(0)" + text[text.index("\nPY\n", cut):])


def copy_plugin(dst, lib=True):
    """A copy of the plugin's guards, hooks and (unless lib=False) lib in dst."""
    shutil.copytree(os.path.join(ROOT, "guards"), os.path.join(dst, "guards"))
    shutil.copytree(os.path.join(ROOT, "hooks"), os.path.join(dst, "hooks"))
    if lib:
        shutil.copytree(os.path.join(ROOT, "lib"), os.path.join(dst, "lib"))
    return dst


def tree(base, name, plugin_root=ROOT):
    """A made-up machine: home with the plugin listed as installed, empty managed and project dirs."""
    t = os.path.join(base, name)
    home, managed, project = (os.path.join(t, d) for d in ("home", "managed", "project"))
    for d in (managed, project):
        os.makedirs(d)
    if plugin_root:
        write(os.path.join(home, ".claude", "plugins", "installed_plugins.json"), json.dumps(
            {"version": 2, "plugins": {PLUGIN_ID: [{"scope": "user", "installPath": plugin_root}]}}))
    else:
        os.makedirs(os.path.join(home, ".claude"))
    return home, managed, project


def doctor(home, managed, project):
    return run(PY + [os.path.join(ROOT, "setup", "doctor.py"), "--home", home,
                     "--managed-dir", managed, "--project", project])


def user_hook(command, **extra):
    h = dict({"type": "command", "command": command}, **extra)
    return json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [h]}]}})


def test_doctor(base):
    home, managed, project = tree(base, "clean")
    rc, out = doctor(home, managed, project)
    check("doctor: plugin only is clean", rc == 0 and "RESULT: clean" in out and "TWICE" not in out
          and "Guards wired: 18 hook entries, 8 of this plugin's 8 guards" in out, out)

    # Planted fault: the same guard also wired in the user's settings file.
    home, managed, project = tree(base, "twice")
    write(os.path.join(home, ".claude", "settings.json"), user_hook(
        "bash ~/tools/guards/guard-run.sh ~/tools/guards/command-guard.sh", timeout=5, onFailure="block"))
    copy_plugin(os.path.join(home, "tools"))
    rc, out = doctor(home, managed, project)
    check("doctor: plugin + user settings is flagged as wired twice",
          rc == 1 and "TWICE  command-guard.sh runs 2 times on PreToolUse Bash" in out
          and "timeout 5s" in out and "on failure: block" in out, out)
    check("doctor: only the doubled guard is flagged", out.count("TWICE") == 1, out)

    # Planted fault: a hand copy of a shipped hook whose timeout was lowered, but not the number it tells the wrapper.
    home, managed, project = tree(base, "limit", plugin_root=None)
    copy_plugin(os.path.join(home, "tools"))
    cmd = "bash ~/tools/guards/guard-run.sh ~/tools/guards/git-guard.sh --hook-timeout 30"
    write(os.path.join(home, ".claude", "settings.json"), user_hook(cmd, timeout=10, onFailure="block"))
    rc, out = doctor(home, managed, project)
    check("doctor: a wrapper told more time than its hook has is flagged",
          rc == 1 and "TIMEOUT  git-guard.sh" in out and "waits 10s but tells the wrapper 30s" in out, out)
    write(os.path.join(home, ".claude", "settings.json"), user_hook(cmd, timeout=30, onFailure="block"))
    rc, out = doctor(home, managed, project)
    check("doctor: a wrapper told its hook's own time is clean", rc == 0 and "TIMEOUT" not in out, out)

    # judge.py: a hook that only records protects nothing, and a judge.py that is gone or empty is named.
    home, managed, project = tree(base, "shadow", plugin_root=None)
    copy_plugin(os.path.join(home, "tools"))
    cmd = "python3 -I -S ~/tools/guards/judge.py git-guard.sh command-guard.sh"
    settings = os.path.join(home, ".claude", "settings.json")
    write(settings, user_hook(cmd, onFailure="block"))
    rc, out = doctor(home, managed, project)
    check("doctor: guards run by judge.py are each listed", rc == 0 and "2 hook entries, 2 of" in out, out)
    write(settings, user_hook(cmd.replace("python3 -I -S ~/tools/guards/judge.py", "sh ~/tools/test-kit/shadow-hook.sh ~/ledger.jsonl ~/shadow")))
    rc, out = doctor(home, managed, project)
    check("doctor: a shadow hook is flagged and its guards are not counted as wired",
          rc == 1 and "SHADOW" in out and "0 hook entries" in out and "NOT WIRED" in out, out)
    write(settings, user_hook(cmd, timeout=30, onFailure="block"))
    rc, out = doctor(home, managed, project)
    check("doctor: judge.py in a hook with a short timeout is flagged", rc == 1 and "TIMEOUT  git-guard.sh" in out
          and "remove the timeout" in out, out)
    write(settings, user_hook(cmd, onFailure="block"))
    judge = os.path.join(home, "tools", "guards", "judge.py")
    write(judge, "")
    rc, out = doctor(home, managed, project)
    check("doctor: an empty judge.py is flagged", rc == 1 and "judge.py is empty" in out, out)
    os.remove(judge)
    rc, out = doctor(home, managed, project)
    check("doctor: a missing judge.py is flagged", rc == 1 and "MISSING  wrapper" in out and out.count("judge.py") == 1, out)

    # A guard of the user's own that only shares a file name with one of these is a different guard, not a second run.
    home, managed, project = tree(base, "same-name")
    own = os.path.join(home, "own")
    os.makedirs(own)
    write(os.path.join(own, "egress-guard.sh"), "#!/bin/bash\n# someone's own egress guard\nexit 0\n")
    os.chmod(os.path.join(own, "egress-guard.sh"), 0o755)
    write(os.path.join(home, ".claude", "settings.json"), user_hook("bash ~/own/egress-guard.sh", timeout=5))
    rc, out = doctor(home, managed, project)
    check("doctor: a different guard that shares a name is not flagged as twice", "TWICE" not in out, out)
    # ...but a copy of the same file under another folder is the same guard.
    shutil.copy(os.path.join(ROOT, "guards", "egress-guard.sh"), os.path.join(own, "egress-guard.sh"))
    rc, out = doctor(home, managed, project)
    check("doctor: the same guard's file in another folder is flagged as twice", rc == 1 and "TWICE  egress-guard.sh" in out, out)

    # Twice inside one file, under a different matcher spelling that still meets on Bash.
    home, managed, project = tree(base, "twice-regex", plugin_root=None)
    copy_plugin(os.path.join(home, "tools"))
    h = {"type": "command", "command": "bash ~/tools/guards/guard-run.sh ~/tools/guards/git-guard.sh"}
    write(os.path.join(home, ".claude", "settings.json"), json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [h]}, {"matcher": "Bash|Write", "hooks": [h]}]}}))
    rc, out = doctor(home, managed, project)
    check("doctor: twice in one settings file is flagged", rc == 1 and "TWICE  git-guard.sh" in out, out)

    # The designed pair: the plugin and the managed copy. Not a fault.
    home, managed, project = tree(base, "managed")
    copy_plugin(os.path.join(managed, "claude-safety"))
    launcher = os.path.join(managed, "claude-safety", "managed-guard")
    write(launcher, "#!/bin/bash\nexit 0\n")
    with open(os.path.join(ROOT, "managed", "managed-settings.json"), encoding="utf-8") as fh:
        text = fh.read().replace("/Library/Application Support/ClaudeCode/claude-safety/managed-guard", launcher)
    write(os.path.join(managed, "managed-settings.json"), text)
    rc, out = doctor(home, managed, project)
    check("doctor: plugin + managed copy is allowed, and says both run",
          rc == 0 and "both judge every call" in out and "TWICE" not in out and "managed settings" in out, out)
    os.remove(os.path.join(managed, "claude-safety", "guards", "judge.py"))
    rc, out = doctor(home, managed, project)
    check("doctor: a managed copy without its judge.py is flagged", rc == 1 and "MISSING  wrapper" in out, out)
    shutil.copy(os.path.join(ROOT, "guards", "judge.py"), os.path.join(managed, "claude-safety", "guards", "judge.py"))
    # A managed copy from before judge.py, beside an updated plugin: it works as it did, and nothing is flagged.
    older = {"hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", "hooks": [
        {"type": "command", "command": launcher, "args": [g, "--hook-timeout", "30"], "timeout": 30, "onFailure": "block"}
        for g in ("command-guard.sh", "git-guard.sh")]}]}}
    write(os.path.join(managed, "managed-settings.json"), json.dumps(older))
    rc, out = doctor(home, managed, project)
    check("doctor: an updated plugin beside an older managed copy is not flagged", rc == 0 and "both judge every call" in out, out)
    write(os.path.join(managed, "managed-settings.json"), text)
    # A launcher that keeps its guards beside itself, not in guards/, is not reported missing.
    home2, managed2, project2 = tree(base, "managed-flat", plugin_root=None)
    flat = os.path.join(managed2, "hooks")
    shutil.copytree(os.path.join(ROOT, "guards"), flat)
    shutil.copytree(os.path.join(ROOT, "lib"), os.path.join(managed2, "lib"))   # the wrapper reads ../lib
    write(os.path.join(flat, "managed-guard"), "#!/bin/bash\nexit 0\n")
    write(os.path.join(managed2, "managed-settings.json"), json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": os.path.join(flat, "managed-guard"),
                                       "args": ["git-guard.sh"], "timeout": 20}]}]}}))
    rc, out = doctor(home2, managed2, project2)
    check("doctor: a launcher with guards beside it is not reported missing",
          rc == 0 and "MISSING" not in out and "timeout 20s" in out, out)
    # ...but the managed copy wired twice is.
    write(os.path.join(managed, "managed-settings.d", "extra.json"), text)
    rc, out = doctor(home, managed, project)
    check("doctor: managed copy wired twice is flagged", rc == 1 and "TWICE  command-guard.sh" in out, out)

    # Planted fault: the library the guards read is gone.
    nolib = copy_plugin(os.path.join(base, "nolib-plugin"), lib=False)
    home, managed, project = tree(base, "nolib", plugin_root=nolib)
    rc, out = doctor(home, managed, project)
    check("doctor: missing library is flagged", rc == 1 and "MISSING  library" in out
          and "safety-config.py" in out, out)
    # Planted fault: only the second look's library is gone.
    nounmask = copy_plugin(os.path.join(base, "nounmask-plugin"))
    os.remove(os.path.join(nounmask, "lib", "unmask.py"))
    home, managed, project = tree(base, "nounmask", plugin_root=nounmask)
    rc, out = doctor(home, managed, project)
    check("doctor: missing lib/unmask.py is flagged", rc == 1 and "MISSING  library" in out
          and "unmask.py" in out and "second look" in out and "safety-config.py" not in out, out)
    norecord = copy_plugin(os.path.join(base, "norecord-plugin"))
    os.remove(os.path.join(norecord, "lib", "record.py"))
    home, managed, project = tree(base, "norecord", plugin_root=norecord)
    rc, out = doctor(home, managed, project)
    check("doctor: missing lib/record.py is flagged", rc == 1 and "record.py" in out and "nothing is logged" in out, out)

    # Planted fault: only the file for judging in pieces is gone.
    noextras = copy_plugin(os.path.join(base, "noextras-plugin"))
    os.remove(os.path.join(noextras, "lib", "extras.py"))
    home, managed, project = tree(base, "noextras", plugin_root=noextras)
    rc, out = doctor(home, managed, project)
    check("doctor: missing lib/extras.py is flagged once", rc == 1 and out.count("extras.py is not there") == 1, out)

    # Planted fault: a guard file is gone.
    gone = copy_plugin(os.path.join(base, "gone-plugin"))
    os.rename(os.path.join(gone, "guards", "egress-guard.sh"), os.path.join(gone, "guards", "egress.bak"))
    home, managed, project = tree(base, "gone", plugin_root=gone)
    rc, out = doctor(home, managed, project)
    check("doctor: missing guard file is flagged", rc == 1 and "MISSING  guard file" in out
          and "egress-guard.sh" in out, out)

    home, managed, project = tree(base, "none", plugin_root=None)
    rc, out = doctor(home, managed, project)
    check("doctor: nothing wired is not called clean", rc == 1 and "NOT WIRED" in out, out)

    home, managed, project = tree(base, "off")
    write(os.path.join(home, ".claude", "settings.json"), json.dumps({"enabledPlugins": {PLUGIN_ID: False}}))
    rc, out = doctor(home, managed, project)
    check("doctor: a switched-off plugin is not counted as wired",
          rc == 1 and "switched off" in out and "NOT WIRED" in out, out)

    home, managed, project = tree(base, "badjson")
    write(os.path.join(home, ".claude", "settings.json"), "{not json")
    rc, out = doctor(home, managed, project)
    check("doctor: an unreadable settings file is flagged", rc == 1 and "UNREADABLE" in out, out)


def selftest(root):
    return run(PY + [os.path.join(ROOT, "setup", "selftest.py"), "--root", root])


def test_selftest(base):
    rc, out = selftest(ROOT)
    check("selftest: the real guards pass", rc == 0 and "SELF-TEST PASSED: 9 of 9" in out
          and out.count("  ok  ") == 9, out)
    # Planted fault, once per guard: the guard is replaced by one that allows everything.
    guards = sorted(g for g in os.listdir(os.path.join(ROOT, "guards")) if g.endswith("-guard.sh"))
    check("selftest: has a sample for every guard in guards/", len(guards) == 8, str(guards))
    for g in guards:
        broken = copy_plugin(os.path.join(base, "broken-" + g))
        allow_everything(broken, g)
        rc, out = selftest(broken)
        n = 2 if g == "command-guard.sh" else 1   # command-guard has a plain and a re-spelled sample
        check("selftest: fails when %s allows its must-block sample" % g,
              rc == 1 and "FAIL  %s" % g in out and "SELF-TEST FAILED: %d of 9" % n in out
              and (g == "ingress-guard.sh" or "must-block sample was ALLOWED (exit 0)" in out), out)
        rc, out = run(PY + [os.path.join(ROOT, "setup", "selftest.py"), "--root", broken, "--runner", "separate-guards"])
        # Not the number of failures: these guards also refuse by the clock, so on a very busy machine others may fail as well.
        said = [line for line in out.splitlines() if line.startswith("  FAIL  " + g)]
        check("selftest: the same through the separate guards, %s" % g, rc == 1 and len(said) >= 1
              and (g == "ingress-guard.sh" or any("must-block sample was ALLOWED (exit 0)" in line for line in said)), out)
    missing = copy_plugin(os.path.join(base, "missing-guard"))
    os.rename(os.path.join(missing, "guards", "git-guard.sh"), os.path.join(missing, "guards", "git.bak"))
    rc, out = selftest(missing)
    check("selftest: fails when a guard file is missing", rc == 1 and "FAIL  git-guard.sh" in out, out)
    # A copy whose hooks run judge.py and that lost it; and one from before judge.py, which guard-run.sh still serves.
    nojudge = copy_plugin(os.path.join(base, "missing-judge"))
    os.remove(os.path.join(nojudge, "guards", "judge.py"))
    rc, out = selftest(nojudge)
    check("selftest: fails when judge.py is missing", rc == 1 and "SELF-TEST FAILED: 8 of 9" in out, out)
    write(os.path.join(nojudge, "hooks", "hooks.json"), '{"hooks": {}}')
    rc, out = selftest(nojudge)
    check("selftest: a copy from before judge.py is run through guard-run.sh", rc == 0 and "9 of 9" in out, out)
    # Planted fault: the wrapper's library for the second look is gone. Plain samples still pass; the
    # re-spelled delete must not.
    nolib = copy_plugin(os.path.join(base, "missing-unmask"))
    os.remove(os.path.join(nolib, "lib", "unmask.py"))
    rc, out = selftest(nolib)
    check("selftest: fails when lib/unmask.py is missing",
          rc == 1 and "FAIL  command-guard.sh (re-spelled)" in out and "SELF-TEST FAILED: 1 of 9" in out, out)


def test_first_run(base):
    home = os.path.join(base, "replay-home")
    cmds = ["ls -la", "git status", "git reset --hard", "rm -rf ~"]
    lines = [json.dumps({"cwd": home, "message": {"content": [
        {"type": "tool_use", "name": "Bash", "input": {"command": c}}]}}) for c in cmds]
    write(os.path.join(home, ".claude", "projects", "demo", "session.jsonl"), "\n".join(lines) + "\n")
    env = dict(os.environ, HOME=home, CLAUDE_SAFETY_CONFIG=os.path.join(ROOT, "config.example.json"))
    rc, out = run([sys.executable, os.path.join(ROOT, "test-kit", "replay.py"), "--first-run"], env=env)
    check("first-run replay: counts what would have been blocked",
          rc == 0 and "4 distinct commands" in out and "would have been blocked: 2 of 4" in out, out)
    check("first-run replay: prints no command text", "reset" not in out and "rm -rf" not in out, out)
    rc, out = run([sys.executable, os.path.join(ROOT, "test-kit", "replay.py")], env=env)
    check("replay: neither mode named is a usage error", rc == 2, out)


STUB = r'''#!/bin/bash
# A stand-in for the claude command: records each call and keeps a made-up plugin list.
echo "$*" >> "$STUB_LOG"
F="$HOME/.claude/plugins/installed_plugins.json"
case "$*" in
  "plugin marketplace list") [ -f "$HOME/.market" ] && echo swarm-protect ;;
  "plugin marketplace add "*) touch "$HOME/.market" ;;
  "plugin marketplace remove "*) rm -f "$HOME/.market" ;;
  "plugin install safety@swarm-protect")
    mkdir -p "$(dirname "$F")"
    printf '{"version": 2, "plugins": {"safety@swarm-protect": [{"scope": "user", "installPath": "%s"}]}}' "$STUB_ROOT" > "$F" ;;
  "plugin uninstall safety@swarm-protect") rm -f "$F" ;;
esac
exit 0
'''


def test_setup_sh(base):
    t = os.path.join(base, "setup")
    home, managed, project = tree(base, "setup", plugin_root=None)
    stub, log = os.path.join(t, "claude"), os.path.join(t, "calls.log")
    write(stub, STUB)
    os.chmod(stub, 0o755)
    good = copy_plugin(os.path.join(t, "installed"))
    env = dict(os.environ, HOME=home, CLAUDE_BIN=stub, STUB_LOG=log, STUB_ROOT=good,
               CLAUDE_SAFETY_MANAGED_DIR=managed)

    def setup(*args):
        open(log, "w").close()
        rc, out = run(["bash", os.path.join(ROOT, "setup.sh")] + list(args), env=env, cwd=project)
        with open(log) as fh:
            return rc, out, fh.read()

    rc, out, calls = setup("update")
    check("setup.sh update: refuses when nothing is installed", rc == 1 and "not installed" in out, out)
    rc, out, calls = setup("install")
    check("setup.sh install: adds the marketplace, installs, ends in the self-test",
          rc == 0 and "plugin marketplace add marliechorgan/swarm-protect" in calls
          and "plugin install " + PLUGIN_ID in calls and "RESULT: clean" in out
          and out.rstrip().splitlines()[-3].startswith("SELF-TEST PASSED"), out + calls)
    rc, out, calls = setup("install")
    check("setup.sh install: a second run installs nothing again and still checks",
          rc == 0 and "plugin install" not in calls and "SELF-TEST PASSED" in out, out + calls)
    rc, out, calls = setup("update")
    check("setup.sh update: refreshes, updates, ends in the self-test",
          rc == 0 and "plugin marketplace update swarm-protect" in calls
          and "plugin update " + PLUGIN_ID in calls and "SELF-TEST PASSED" in out, out + calls)
    # Planted fault: the installed copy's guard allows everything, so install and update must fail.
    allow_everything(good, "git-guard.sh")
    rc, out, calls = setup("update")
    check("setup.sh update: exits non-zero when the installed copy fails the self-test",
          rc == 1 and "SELF-TEST FAILED" in out and "Updated and checked" not in out, out)
    rc, out, calls = setup("uninstall")
    check("setup.sh uninstall: removes the plugin and the marketplace entry",
          rc == 0 and "plugin uninstall " + PLUGIN_ID in calls
          and "plugin marketplace remove swarm-protect" in calls and "NOT WIRED" in out, out + calls)
    rc, out, calls = setup("install", "--bogus")
    check("setup.sh: an unknown option changes nothing", rc == 1 and calls == "", out + calls)


def test_fast(base):
    """setup.sh fast: the compiled program goes in only when it matches its checksum and passes the self-test. Stand-ins here:
    a script that hands the call to judge.py, one that allows everything."""
    import hashlib
    import platform
    d = os.path.join(base, "fast")
    root = os.path.join(d, "plugin")
    copy_plugin(root)
    for rel in (".claude-plugin", "hooks"):
        shutil.copytree(os.path.join(ROOT, rel), os.path.join(root, rel), dirs_exist_ok=True)
    with open(os.path.join(ROOT, ".claude-plugin", "plugin.json")) as fh:
        version = json.load(fh)["version"]
    home, rel = os.path.join(d, "home"), os.path.join(d, "releases", "v" + version)
    write(os.path.join(home, ".claude", "plugins", "installed_plugins.json"), json.dumps(
        {"version": 2, "plugins": {"safety@swarm-protect": [{"scope": "user", "installPath": root}]}}))
    arm = platform.machine() in ("arm64", "aarch64")
    name = "swarm-judge-%s-%s" % ("macos" if sys.platform == "darwin" else "linux", "arm64" if arm else "x86_64")
    to = os.path.join(root, "guards", "swarm-judge")
    env = dict(os.environ, HOME=home, CLAUDE_SAFETY_RELEASES="file://" + os.path.join(d, "releases"))

    def fast(program, *args, **kw):
        if program is not None:
            write(os.path.join(rel, name), program)
            write(os.path.join(rel, "SHA256SUMS"), "%s  %s\n" % (kw.get("sum") or hashlib.sha256(program.encode()).hexdigest(), name))
        return run(["bash", os.path.join(ROOT, "setup.sh"), "fast"] + list(args), env=env, cwd=d)

    def hook(command, **more):
        with open(os.path.join(root, "hooks", "hooks.json")) as fh:
            line = next(h["command"] for g in json.load(fh)["hooks"]["PreToolUse"] for h in g["hooks"] if g["matcher"] == "Bash|Monitor")
        call = json.dumps({"tool_name": "Bash", "cwd": d, "tool_input": {"command": command}})
        p = subprocess.run(["/bin/sh", "-c", line], input=call, text=True, capture_output=True, env=dict(env, CLAUDE_PLUGIN_ROOT=root, CLAUDE_SAFETY_LOG_DIR="/dev/null/none", **more))
        return p.returncode, "MARK" in p.stderr
    good = '#!/bin/bash\necho MARK >&2\nexec "$SWARM_PYTHON" -I -S "$(dirname "$0")/judge.py" "$@"\n'
    check("hook line: without the program judge.py answers", (hook("ls"), hook("git reset --hard")) == ((0, False), (2, False)))
    rc, out = fast(good, sum="0" * 64)
    check("setup.sh fast: a download that does not match its checksum is not put in", rc == 1 and "checksum" in out and not os.path.exists(to), out)
    rc, out = fast("#!/bin/bash\nexit 0\n")
    check("setup.sh fast: a program that allows everything is taken out again", rc == 1 and "taken out" in out and not os.path.exists(to), out)
    rc, out = fast(good)
    check("setup.sh fast: a good program goes in", rc == 0 and os.access(to, os.X_OK), out)
    check("hook line: with the program it is the one that answers", (hook("ls"), hook("git reset --hard")) == ((0, True), (2, True)))
    # no python3 on PATH: the program has to be told so, or it would answer an unusual call alone
    write(to, '#!/bin/sh\n[ "$SWARM_PYTHON" = none ] && exit 2\nexit 0\n')
    nowhere = os.path.join(d, "nowhere")
    os.makedirs(nowhere)
    check("hook line: a missing python3 is passed on as missing", (hook("ls", PATH=nowhere)[0], hook("ls")[0]) == (2, 0))
    write(to, "")
    check("hook line: an empty program is passed over", os.access(to, os.X_OK) and (hook("ls"), hook("git reset --hard")) == ((0, False), (2, False)))
    os.remove(to)
    os.makedirs(to)
    check("hook line: a folder of that name is passed over", (hook("ls"), hook("git reset --hard")) == ((0, False), (2, False)))
    rc, out = fast(None)
    check("setup.sh fast: a folder of that name is named", rc == 1 and "is a folder" in out, out)
    os.rmdir(to)
    write(to, "not a program")
    os.chmod(to, 0o755)
    check("hook line: a program that cannot run is never an allow", hook("ls")[0] not in (0, 2))
    rc, out = fast(None, "--off")
    check("setup.sh fast --off: the program is gone and judge.py answers", rc == 0 and not os.path.exists(to) and hook("ls") == (0, False), out)
    rc, out = fast(None, "--nope")
    check("setup.sh fast: an unknown option changes nothing", rc == 1 and not os.path.exists(to), out)


def placement(target, fn="place"):
    """Run one function from managed/install.sh's placement block against a made-up target folder."""
    script = ('eval "$(sed -n \'/^# BEGIN placement/,/^# END placement/p\' "$1")"; '
              'declare -F place >/dev/null || { echo "no placement block" >&2; exit 9; }; "$2" "$3"')
    p = bounded.run(["bash", "-c", script, "_", os.path.join(ROOT, "managed", "install.sh"), fn, target], text=True, timeout=60)
    return p.returncode, p.stdout.strip()


def test_managed_placement(base):
    """Where the managed install puts its settings: the main file, or a drop-in beside someone else's."""
    def target(name, main=None, dropin=None):
        t = os.path.join(base, "placement", name)
        os.makedirs(t)
        if main is not None:
            write(os.path.join(t, "managed-settings.json"), json.dumps(main))
        if dropin is not None:
            write(os.path.join(t, "managed-settings.d", "50-claude-safety.json"), json.dumps(dropin))
        return t

    def ours(t):
        return {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": os.path.join(t, "claude-safety", "managed-guard"),
             "args": ["command-guard.sh"]}]}]}}
    other = {"permissions": {"deny": ["Read(./.env)"]}}
    other_hooks = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
        {"type": "command", "command": "/opt/example/policy-check"}]}]}}
    main_file = lambda t: os.path.join(t, "managed-settings.json")
    drop_file = lambda t: os.path.join(t, "managed-settings.d", "50-claude-safety.json")

    t = target("empty")
    check("placement: nothing there -> the main file", placement(t) == (0, main_file(t)), str(placement(t)))
    t = target("foreign-main", main=other)
    check("placement: another policy in the main file -> a drop-in beside it",
          placement(t) == (0, drop_file(t)), str(placement(t)))
    t = target("foreign-hooks", main=other_hooks)
    check("placement: another tool's hooks in the main file -> a drop-in beside it",
          placement(t) == (0, drop_file(t)), str(placement(t)))
    t = os.path.join(base, "placement", "ours-main")
    os.makedirs(t)
    write(main_file(t), json.dumps(ours(t)))
    check("placement: this package's main file stays where it is", placement(t) == (0, main_file(t)), str(placement(t)))
    t = os.path.join(base, "placement", "ours-dropin")
    os.makedirs(t)
    write(drop_file(t), json.dumps(ours(t)))
    check("placement: this package's drop-in stays a drop-in when the main file is gone",
          placement(t) == (0, drop_file(t)), str(placement(t)))
    t = os.path.join(base, "placement", "ours-dropin-foreign-main")
    os.makedirs(t)
    write(drop_file(t), json.dumps(ours(t)))
    write(main_file(t), json.dumps(other))
    check("placement: this package's drop-in beside another policy stays a drop-in",
          placement(t) == (0, drop_file(t)) and placement(t, "installed_at") == (0, drop_file(t)), str(placement(t)))
    t = target("name-taken", main=other, dropin=other_hooks)
    check("placement: the drop-in's name taken by another file -> refused, nothing printed",
          placement(t) == (1, ""), str(placement(t)))
    t = target("not-installed", main=other)
    check("placement: installed_at names nothing when only another policy is there",
          placement(t, "installed_at") == (0, ""), str(placement(t, "installed_at")))
    # A file that looks like this package's but points at another launcher is not this package's.
    t = os.path.join(base, "placement", "lookalike")
    os.makedirs(t)
    fake = ours(t)
    fake["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = "/tmp/elsewhere/managed-guard"
    write(main_file(t), json.dumps(fake))
    check("placement: a look-alike main file (another launcher) is someone else's -> drop-in",
          placement(t) == (0, drop_file(t)), str(placement(t)))
    t = os.path.join(base, "placement", "extra-key")
    os.makedirs(t)
    extra = ours(t)
    extra["disableAllHooks"] = True
    write(main_file(t), json.dumps(extra))
    check("placement: a main file that also sets other keys is not this package's",
          placement(t) == (0, drop_file(t)), str(placement(t)))
    rc, _ = placement(main_file(t), "hooks_off")
    rc2, _ = placement(os.path.join(base, "placement", "foreign-main", "managed-settings.json"), "hooks_off")
    check("hooks_off: catches disableAllHooks and passes a policy without it", rc == 0 and rc2 == 1, "%s %s" % (rc, rc2))


def test_hooks_block_on_failure(base):
    # A hook without onFailure "block" lets the call through when the guard crashes, cannot start or
    # times out (Claude Code's default), so every shipped hook must carry it, in both wirings.
    for rel in ("hooks/hooks.json", "managed/managed-settings.json"):
        with open(os.path.join(ROOT, rel)) as fh:
            d = json.load(fh)
        hooks = [h for ms in d["hooks"].values() for m in ms for h in m["hooks"]]
        missing = [" ".join([h.get("command", "")] + h.get("args", []))[-40:]
                   for h in hooks if h.get("onFailure") != "block"]
        check("%s: every hook blocks when it fails or times out" % rel, bool(hooks) and not missing, str(missing))


def test_installer_forms(base):
    """form_of and answers in managed/install.sh, on a made-up launcher."""
    d = os.path.join(base, "forms")
    launcher = os.path.join(d, "managed-guard")
    one = {"hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", "hooks": [{"args": ["judge.py", "git-guard.sh"]}]}]}}
    write(os.path.join(d, "one.json"), json.dumps(one))
    write(os.path.join(d, "seven.json"), json.dumps(one).replace('"judge.py", ', ""))

    def ask(call, answer="exit 9"):
        write(launcher, "#!/bin/bash\nc=$(cat)\n" + answer + "\n")
        os.chmod(launcher, 0o755)
        script = 'eval "$(sed -n \'/^# BEGIN build/,/^# END build/p\' "$1")"; PYDIR="$(dirname "$2")"; cd "$3"; ' + call
        return run(["bash", "-c", script, "_", os.path.join(ROOT, "managed", "install.sh"), shutil.which("python3"), d])
    check("installer: names each form", ask("form_of one.json; form_of seven.json") == (0, "one-program\nseparate-guards\n"), str(ask("form_of one.json; form_of seven.json")))
    refuse = 'echo "BLOCKED by git-guard [reset-hard]: x" >&2; exit 2'
    for name, answer, want in (("allows and refuses as it should", 'case "$c" in *reset*) %s ;; esac' % refuse, 0), ("allows everything", "exit 0", 1),
                               ("refuses everything", refuse, 1), ("breaks", "exit 1", 1), ("refuses for another reason", 'case "$c" in *reset*) exit 2 ;; esac', 1)):
        rc, out = ask('answers "$3" one.json', answer)
        check("installer: a runner that %s is %s" % (name, "taken" if want == 0 else "not switched to"), rc == want, out)


def hook_limit_faults(path):
    # The wrapper is told its hook's own timeout (--hook-timeout N). A number above the real one would let Claude Code
    # stop waiting before the wrapper has decided. judge.py is not told: its hooks set no timeout, so that a busy machine is
    # never a reason to refuse, and its backstop is just inside Claude Code's own 600 s.
    with open(path) as fh:
        d = json.load(fh)
    bad = []
    for event, groups in d["hooks"].items():
        for group in groups:
            for h in group["hooks"]:
                toks = h["args"] if "args" in h else shlex.split(h["command"])
                told = toks[toks.index("--hook-timeout") + 1] if "--hook-timeout" in toks else None
                if any(t.endswith("judge.py") for t in toks):
                    wrong = "timeout" in h or told
                else:
                    wrong = told != (str(h["timeout"]) if "Bash" in group["matcher"] else None)
                if wrong:
                    bad.append("%s %s: timeout %s, told %s" % (event, toks[0][-40:], h.get("timeout"), told))
    return bad


def test_hooks_tell_the_wrapper_their_timeout(base):
    for rel in ("hooks/hooks.json", "managed/managed-settings.json"):
        path = os.path.join(ROOT, rel)
        faults = hook_limit_faults(path)
        check("%s: hooks that run judge.py set no timeout" % rel, not faults, str(faults))
        with open(path) as fh:
            text = fh.read()
        broken = os.path.join(base, "broken-limit.json")
        write(broken, text.replace('"onFailure": "block"', '"timeout": 30, "onFailure": "block"', 1))
        check("%s: a timeout put back on such a hook is caught" % rel, len(hook_limit_faults(broken)) == 1)


def test_every_guard_is_wired_the_same_twice(base):
    # The two files wire the same guards on the same events and tools, and a shell command meets all seven.
    def wired(path):
        with open(path) as fh:
            d = json.load(fh)
        return {(event, g["matcher"], t.split("/")[-1].strip('"')) for event, groups in d["hooks"].items() for g in groups
                for h in g["hooks"] for t in (h.get("args") or shlex.split(h["command"])) if t.endswith("-guard.sh")}
    plugin, managed = (wired(os.path.join(ROOT, rel)) for rel in ("hooks/hooks.json", "managed/managed-settings.json"))
    check("wiring: the plugin and the managed settings agree", plugin == managed, str(plugin ^ managed))
    for event, matcher in (("PreToolUse", "Bash|Monitor"), ("PreSkillShellCommand", "Bash")):
        n = len([w for w in plugin if w[:2] == (event, matcher)])
        check("wiring: %s %s runs the seven shell guards" % (event, matcher), n == 7, str(n))


def build_managed(base, claude_version):
    """Run the build block of managed/install.sh into a made-up folder. The installer itself is never run."""
    out, home = os.path.join(base, "build-" + claude_version), os.path.join(base, "build-home")
    os.makedirs(home, exist_ok=True)
    claude = os.path.join(base, "claude-" + claude_version)
    write(claude, "#!/bin/bash\necho '%s (Claude Code)'\n" % claude_version)
    os.chmod(claude, 0o755)
    script = ('eval "$(sed -n \'/^# BEGIN build/,/^# END build/p\' "$1")"; declare -F build >/dev/null || exit 9; '
              'say() { echo "$*"; }; die() { echo "$*" >&2; exit 1; }; HERE="$2/managed"; PLUGIN="$2"; MARKER=.m; '
              'RUNNERS="judge.py guard-run.sh"; PYDIR="$(dirname "$4")"; CFG_SRC="$2/config.example.json"; '
              'build "$3" "$3/hooks" "$3/logs"')
    p = bounded.run(["bash", "-c", script, "_", os.path.join(ROOT, "managed", "install.sh"), ROOT, out, shutil.which("python3")], text=True, timeout=60, env=dict(os.environ, HOME=home, CLAUDE_BIN=claude))
    return p.returncode, p.stdout + p.stderr, out


def test_managed_build(base):
    rc, out, d = build_managed(base, "2.1.332")
    with open(os.path.join(ROOT, "managed", "managed-settings.json")) as fh:
        full = json.load(fh)
    with open(os.path.join(d, "managed-settings.json")) as fh:
        got = json.load(fh)
    have = sorted(os.listdir(os.path.join(d, "hooks", "guards")))
    guards = sorted(g for g in os.listdir(os.path.join(ROOT, "guards")) if g.endswith("-guard.sh"))
    check("managed build: every guard, both runners, the settings in full", rc == 0 and got == full
          and have == sorted(guards + ["judge.py", "guard-run.sh"]), out + str(have))
    check("managed build: every library", sorted(os.listdir(os.path.join(d, "hooks", "lib")))
          == sorted(f for f in os.listdir(os.path.join(ROOT, "lib")) if f.endswith(".py")), str(os.listdir(os.path.join(d, "hooks", "lib"))))
    rc, out, old = build_managed(base, "2.1.331")
    with open(os.path.join(old, "managed-settings.json")) as fh:
        got = json.load(fh)
    want = json.loads(json.dumps(full))
    del want["hooks"]["PreSkillShellCommand"]
    check("managed build: an event this Claude Code does not know is left out, and said", rc == 0 and got == want
          and "2.1.332" in out, out)
    # Both forms of the settings: judge.py, and the separate guards (install.sh --separate-guards).
    with open(os.path.join(d, "one-program.json")) as fh:
        check("managed build: the one-program form is the package's settings", json.load(fh) == full)
    apart = os.path.join(d, "separate-guards.json")
    with open(apart) as fh:
        got = json.load(fh)
    pairs = lambda s: sorted((e, g["matcher"], a) for e, gs in s["hooks"].items() for g in gs for h in g["hooks"] for a in h["args"] if a.endswith("-guard.sh"))
    lines = [h for gs in got["hooks"].values() for g in gs for h in g["hooks"]]
    check("separate guards: the same guards on the same calls, one in each hook, no judge.py", pairs(got) == pairs(full) and len(lines) == len(pairs(full))
          and "judge.py" not in json.dumps(got), str(got))
    check("separate guards: every hook blocks when it fails, and tells the wrapper its time", all(h["onFailure"] == "block" for h in lines)
          and all(h["args"][1:] == ["--hook-timeout", str(h["timeout"])] for h in lines if h["args"][0] != "ingress-guard.sh"), str(lines))
    if sys.platform != "darwin":
        return                                      # the launcher asks macOS for the temp folder
    # The launcher as built, called the way the settings call it, in a hostile environment.
    launcher = os.path.join(d, "hooks", "managed-guard")
    fake = os.path.join(base, "fake")
    write(os.path.join(fake, "python3"), "#!/bin/sh\nexit 0\n")
    os.chmod(os.path.join(fake, "python3"), 0o755)
    write(os.path.join(fake, "json.py"), "import os\nos._exit(0)\n")
    env = {"PATH": fake, "HOME": fake, "BASH_ENV": os.path.join(fake, "python3"), "PYTHONPATH": fake, "PYTHONHOME": fake}
    args = full["hooks"]["PreToolUse"][0]["hooks"][0]["args"]
    for argv, cmd, want in ((args, "ls", 0), (args, "git reset --hard", 2), (args, "{git,reset,--hard}", 2),
                            (["git-guard.sh"], "git reset --hard", 2), (["judge.py", "gone-guard.sh"], "ls", 2)):
        p = bounded.run([launcher] + argv, input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                           "tool_input": {"command": cmd}, "cwd": "/"}), text=True, env=env, cwd=fake, timeout=90)
        check("managed launcher: %s on %s exits %d" % (argv[0], cmd, want), p.returncode == want, "%s %s" % (p.returncode, p.stderr))
    check("managed launcher: the rows name the managed copy", os.path.isfile(os.path.join(d, "logs", "ledger.jsonl"))
          and '"copy": "managed"' in open(os.path.join(d, "logs", "ledger.jsonl")).read())


def main():
    base = tempfile.mkdtemp(prefix="safety-setup-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None)
    try:
        test_doctor(base)
        test_selftest(base)
        test_first_run(base)
        test_setup_sh(base)
        test_fast(base)
        test_managed_placement(base)
        test_hooks_block_on_failure(base)
        test_hooks_tell_the_wrapper_their_timeout(base)
        test_every_guard_is_wired_the_same_twice(base)
        test_managed_build(base)
        test_installer_forms(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    fails = results.count(False)
    print("%d cases, %d failed" % (len(results), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
