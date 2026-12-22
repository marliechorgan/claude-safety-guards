#!/usr/bin/env python3
"""doctor.py: show which of this plugin's guards Claude Code is set to run, and from where.

  python3 -I -S setup/doctor.py [--home DIR] [--managed-dir DIR] [--project DIR]

(CLAUDE_SAFETY_MANAGED_DIR sets the default for --managed-dir.)

Reads, and never changes, the places a guard can be wired:
  plugin    an installed plugin's hooks/hooks.json (~/.claude/plugins/installed_plugins.json)
  user      ~/.claude/settings.json
  project   .claude/settings.json and .claude/settings.local.json in the current folder
  managed   managed-settings.json and managed-settings.d/*.json in the system folder

For every wiring it prints the guard, the event and tools it runs on, the source, the hook's
timeout and its failure setting (onFailure). It flags:
  TWICE     the same guard (the same file, or files with the same content) runs more than once on
            the same tool call. Two different guards that share a file name are not flagged. The
            managed copy beside one other copy is the designed setup and is not flagged; two copies
            outside the managed settings, or two inside them, are.
  MISSING   a guard file, its wrapper (judge.py, guard-run.sh), or a library a guard or its wrapper
            reads (lib/safety-config.py, lib/unmask.py, lib/record.py) is not where the wiring
            points, or is empty.
  TIMEOUT   a hook tells guard-run.sh a longer time (--hook-timeout N) than its own timeout, so
            Claude Code can stop waiting before the wrapper has decided; or a hook that runs
            judge.py sets a timeout under 600, Claude Code's default, which makes a busy moment
            a refusal.
  SHADOW    a hook runs test-kit/shadow-hook.sh, which records and never blocks. It protects nothing, so
            its guards are not counted as wired.

Exit 0 when guards are wired and nothing is flagged, 1 otherwise. Standard library only.
"""
import argparse
import glob
import json
import os
import re
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# Tool names a matcher is tried against, to tell whether two wirings meet on the same call.
PROBE_TOOLS = ["Bash", "Monitor", "Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "WebFetch",
               "WebSearch", "mcp__server__tool"]
RUNNERS = ("judge.py", "guard-run.sh")   # judge.py runs several guards for one hook, guard-run.sh one
DEFAULT_TIMEOUT = 600  # Claude Code's default for a command hook, in seconds


def known_guards():
    return sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "guards", "*-guard.sh")))


def load(path):
    """The parsed JSON object in `path`, or None when the file is absent. Unreadable = flagged."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError) as e:
        return {"__error__": str(e)}
    return d if isinstance(d, dict) else {"__error__": "not a JSON object"}


def tools_for(matcher):
    if matcher in (None, "", "*"):
        return set(PROBE_TOOLS)
    try:
        return {t for t in PROBE_TOOLS if re.fullmatch(matcher, t)}
    except re.error:
        return set()


def wirings(hooks, source, layer, home, plugin_root=None):
    """One row per hook entry that runs a known guard."""
    rows = []
    names = set(known_guards())
    if not isinstance(hooks, dict):
        return rows
    for event, groups in sorted(hooks.items()):
        for group in groups if isinstance(groups, list) else []:
            if not isinstance(group, dict):
                continue
            for h in group.get("hooks") or []:
                if not isinstance(h, dict) or h.get("type", "command") != "command":
                    continue
                cmd = str(h.get("command") or "")
                if plugin_root:
                    cmd = cmd.replace("${CLAUDE_PLUGIN_ROOT}", plugin_root).replace("$CLAUDE_PLUGIN_ROOT", plugin_root)
                cmd = cmd.replace("${HOME}", home).replace("$HOME", home)
                args = h.get("args") if isinstance(h.get("args"), list) else None
                if args is not None:          # exec form: the command is one program path
                    toks = [cmd] + [str(a) for a in args]
                else:
                    try:
                        toks = shlex.split(cmd)
                    except ValueError:
                        toks = cmd.split()
                toks = [home + t[1:] if t.startswith("~/") else t for t in toks]
                wrapper = next((t for t in toks if os.path.basename(t) in RUNNERS + ("managed-guard",)), None)
                runner = wrapper
                if wrapper and os.path.basename(wrapper) == "managed-guard":     # it runs a runner kept beside the guards
                    name = "judge.py" if "judge.py" in toks else "guard-run.sh"
                    beside = os.path.join(os.path.dirname(wrapper), name)
                    runner = os.path.join(os.path.dirname(wrapper), "guards", name)
                    if not os.path.isfile(runner) and os.path.isfile(beside):
                        runner = beside
                for t in toks:
                    base = os.path.basename(t)
                    if base not in names:
                        continue
                    if wrapper and os.path.basename(wrapper) == "judge.py":      # it takes names, from its own folder
                        t = os.path.join(os.path.dirname(wrapper), base)
                    elif wrapper and os.path.basename(wrapper) == "managed-guard" and "/" not in t:
                        # This package's launcher keeps guards in guards/; another launcher of
                        # the same name may keep them beside itself.
                        d = os.path.dirname(wrapper)
                        flat = os.path.join(d, t)
                        t = os.path.join(d, "guards", t)
                        if not os.path.isfile(t) and os.path.isfile(flat):
                            t = flat
                    rows.append({"guard": base, "path": t, "wrapper": wrapper, "runner": runner, "event": event,
                                 "shadow": any(os.path.basename(t) in ("shadow.py", "shadow-hook.sh") for t in toks),
                                 "matcher": group.get("matcher") or "*", "source": source,
                                 "layer": layer, "timeout": h.get("timeout"),
                                 "told": toks[toks.index("--hook-timeout") + 1]
                                 if "--hook-timeout" in toks[:-1] else None,
                                 "onFailure": h.get("onFailure")})
    return rows


def collect(home, managed_dir, project):
    rows, notes, problems = [], [], []

    def add(path, source, layer, plugin_root=None):
        d = load(path)
        if d is None:
            return
        if "__error__" in d:
            problems.append("UNREADABLE  %s: %s" % (path, d["__error__"]))
            return
        rows.extend(wirings(d.get("hooks"), source, layer, home, plugin_root))

    add(os.path.join(managed_dir, "managed-settings.json"), "managed settings", "managed")
    for f in sorted(glob.glob(os.path.join(managed_dir, "managed-settings.d", "*.json"))):
        add(f, "managed settings (%s)" % os.path.basename(f), "managed")
    user = os.path.join(home, ".claude", "settings.json")
    add(user, "user settings (%s)" % user, "session")
    seen = {os.path.realpath(user)}
    for name in ("settings.json", "settings.local.json"):
        p = os.path.join(project, ".claude", name)
        if os.path.realpath(p) not in seen:
            seen.add(os.path.realpath(p))
            add(p, "project settings (%s)" % p, "session")

    enabled = (load(user) or {}).get("enabledPlugins")
    enabled = enabled if isinstance(enabled, dict) else {}
    inst = load(os.path.join(home, ".claude", "plugins", "installed_plugins.json")) or {}
    plugins = inst.get("plugins") if isinstance(inst.get("plugins"), dict) else {}
    for pid, entries in sorted(plugins.items()):
        entries = entries if isinstance(entries, list) else [entries]
        roots = []
        for e in entries:
            r = e.get("installPath") if isinstance(e, dict) else None
            if r and r not in roots:
                roots.append(r)
        for r in roots[:1]:   # one plugin loads once, however many scopes list it
            hf = os.path.join(r, "hooks", "hooks.json")
            if enabled.get(pid) is False:
                if load(hf) and wirings((load(hf) or {}).get("hooks"), pid, "session", home, r):
                    notes.append("plugin %s is installed but switched off, so its guards do not run" % pid)
                continue
            add(hf, "plugin %s (%s)" % (pid, r), "session", r)
        if len(roots) > 1:
            notes.append("plugin %s is listed with %d install folders; the first is shown" % (pid, len(roots)))
    return rows, notes, problems


def identity(path):
    """What makes two wirings the same guard: the file's content, or its resolved path when it cannot be read."""
    try:
        import hashlib
        with open(path, "rb") as fh:
            return "sha256:" + hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return "path:" + os.path.realpath(path)


def check(rows):
    problems, notes = [], []
    for source, event in sorted({(r["source"], r["event"]) for r in rows if r["shadow"]}):
        problems.append("SHADOW  a hook on %s from %s only records what the guards say and blocks nothing; remove it "
                        "when the trial is over" % (event, source))
    rows[:] = [r for r in rows if not r["shadow"]]
    # Twice: two wirings of one guard (the same file, or the same content), in one layer, that meet on the same event
    # and tool. A guard of the user's own that shares a name with one of these is a different guard.
    ids = {}
    for layer in ("session", "managed"):
        seen = {}
        for r in rows:
            if r["layer"] != layer:
                continue
            ident = ids.setdefault(r["path"], identity(r["path"]))
            for tool in sorted(tools_for(r["matcher"])):
                seen.setdefault((r["guard"], ident, r["event"], tool), []).append(r["source"])
        grouped = {}
        for (guard, _ident, event, tool), srcs in seen.items():
            if len(srcs) > 1:
                grouped.setdefault((guard, event, tuple(srcs)), []).append(tool)
        for (guard, event, srcs), tools in sorted(grouped.items()):
            problems.append("TWICE  %s runs %d times on %s %s: %s" % (
                guard, len(srcs), event, "|".join(tools), "  AND  ".join(srcs)))
    if {r["layer"] for r in rows} == {"session", "managed"}:
        notes.append("guards run from the managed settings and from one other place: both judge every call, and a call "
                     "needs both to allow it. To save the time of the second, turn the plugin off once the managed "
                     "copy is shown to work (managed/README.md)")
    # A wrapper told it has longer than the hook really waits (a hand copy whose timeout was lowered).
    for r in rows:
        told, real = r.get("told"), r.get("timeout")
        if told is not None and re.match(r"^[1-9][0-9]{0,2}$", told) and isinstance(real, (int, float)) \
                and int(told) > real:
            problems.append("TIMEOUT  %s from %s: the hook waits %ss but tells the wrapper %ss; set "
                            "--hook-timeout to the timeout" % (r["guard"], r["source"], real, told))
    # judge.py waits as long as the machine needs; a short timeout on its hook turns a busy moment into a refusal.
    for r in rows:
        if os.path.basename(r["runner"] or "") == "judge.py" and isinstance(r["timeout"], (int, float)) and r["timeout"] < DEFAULT_TIMEOUT:
            problems.append("TIMEOUT  %s from %s: the hook stops judge.py after %ss, so a busy machine refuses harmless calls; "
                            "remove the timeout" % (r["guard"], r["source"], r["timeout"]))
    # Missing files.
    done = set()
    for r in rows:
        key = (r["path"], r["wrapper"])
        if key in done:
            continue
        done.add(key)
        if not os.path.isfile(r["path"]):
            problems.append("MISSING  guard file %s (wired from %s)" % (r["path"], r["source"]))
            continue
        if not os.access(r["path"], os.X_OK):
            problems.append("MISSING  %s is not executable, so its wrapper refuses every call" % r["path"])
        for w in dict.fromkeys(w for w in (r["wrapper"], r["runner"]) if w and w not in done):
            done.add(w)
            if not os.path.isfile(w):
                problems.append("MISSING  wrapper %s (wired from %s)" % (w, r["source"]))
            elif os.path.getsize(w) == 0:
                problems.append("MISSING  wrapper %s is empty, so it lets every call through (wired from %s)" % (w, r["source"]))
        try:
            with open(r["path"], encoding="utf-8", errors="replace") as fh:
                needs_lib = "safety-config.py" in fh.read()
        except OSError:
            needs_lib = False
        lib = os.path.join(os.path.dirname(r["path"]), "..", "lib", "safety-config.py")
        if needs_lib and not os.path.isfile(lib):
            problems.append("MISSING  library %s, which %s reads; the guard falls back to built-in "
                            "defaults and ignores your config" % (os.path.normpath(lib), r["guard"]))
        # The wrapper beside the guard reads lib/unmask.py for its second look at a re-spelled command.
        # Without it guard-run.sh has no second look, silently, and judge.py refuses every command it would
        # read; an empty one makes both refuse.
        runner = r["runner"] or os.path.join(os.path.dirname(r["path"]), "guard-run.sh")
        record = os.path.normpath(os.path.join(os.path.dirname(r["path"]), "..", "lib", "record.py"))
        if r["runner"] and record not in done and os.path.isfile(runner):
            done.add(record)
            with open(runner, encoding="utf-8", errors="replace") as fh:
                if "record.py" in fh.read() and not os.path.isfile(record):
                    problems.append("MISSING  library %s, which %s reads; nothing is logged" % (record, runner))
        unmask = os.path.normpath(os.path.join(os.path.dirname(r["path"]), "..", "lib", "unmask.py"))
        if unmask not in done and os.path.isfile(runner):
            done.add(unmask)
            try:
                with open(runner, encoding="utf-8", errors="replace") as fh:
                    reads_unmask = "unmask.py" in fh.read()
            except OSError:
                reads_unmask = False
            if reads_unmask and not os.path.isfile(unmask):
                problems.append("MISSING  library %s, which %s reads; its second look at a re-spelled "
                                "command is off%s" % (unmask, runner, ", so it refuses every command it would read with it"
                                                      if os.path.basename(runner) == "judge.py" else ""))
            elif reads_unmask and os.path.getsize(unmask) == 0:
                problems.append("MISSING  library %s is empty; %s refuses every command it would read "
                                "with it" % (unmask, runner))
        # A guard hands a command with a $( ), a here-document or the like to lib/extras.py. Without that file it refuses them all.
        extras = os.path.normpath(os.path.join(os.path.dirname(r["path"]), "..", "lib", "extras.py"))
        try:
            with open(r["path"], encoding="utf-8", errors="replace") as fh:
                uses_extras = "lib/extras.py" in fh.read()
        except OSError:
            uses_extras = False
        if uses_extras and extras not in done and not (os.path.isfile(extras) and os.path.getsize(extras)):
            done.add(extras)
            problems.append("MISSING  library %s is not there or empty; the guards refuse every command that holds a $( ), a "
                            "here-document or the like" % extras)
    return problems, notes


def main(argv):
    ap = argparse.ArgumentParser(description="Show which guards are wired and from where.")
    ap.add_argument("--home", default=os.path.expanduser("~"))
    ap.add_argument("--managed-dir", default=os.environ.get("CLAUDE_SAFETY_MANAGED_DIR") or (
        "/Library/Application Support/ClaudeCode" if sys.platform == "darwin" else "/etc/claude-code"))
    ap.add_argument("--project", default=os.getcwd())
    a = ap.parse_args(argv)
    home = os.path.abspath(a.home)
    rows, notes, problems = collect(home, a.managed_dir, os.path.abspath(a.project))
    p2, n2 = check(rows)
    problems += p2
    notes += n2

    print("Guards wired: %d hook entries, %d of this plugin's %d guards" % (
        len(rows), len({r["guard"] for r in rows}), len(known_guards())))
    for r in sorted(rows, key=lambda r: (r["guard"], r["layer"], r["source"], r["event"], r["matcher"])):
        timeout = "%ss" % r["timeout"] if r["timeout"] is not None else "%ss (default)" % DEFAULT_TIMEOUT
        fail = r["onFailure"] or "unset (a hook that fails or times out lets the call through)"
        print("  %-22s %-11s %-34s timeout %-6s on failure: %s" % (
            r["guard"], r["event"], r["matcher"][:34], timeout, fail))
        print("      from %s%s" % (r["source"], "" if r["wrapper"] else "  [no wrapper: nothing is logged]"))
    unwired = [g for g in known_guards() if g not in {r["guard"] for r in rows}]
    if rows and unwired:
        notes.append("not wired anywhere: " + ", ".join(unwired))
    for n in notes:
        print("NOTE  " + n)
    if not rows:
        problems.append("NOT WIRED  no guard is wired in the plugin list, user, project or managed settings")
    for p in problems:
        print(p)
    if problems:
        print("RESULT: %d problem(s) found." % len(problems))
        return 1
    print("RESULT: clean. Every wired guard runs once per layer and its files are in place.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
