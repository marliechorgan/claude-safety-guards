#!/usr/bin/env python3
"""onecopy.py: will the root-owned managed copy judge this call exactly as this copy would? (CONTRACT.md, "One copy runs")

The managed installer puts root-owned copies of the guards on this Mac, and Claude Code runs them for every call. When
the managed copy is the same files, run the same way, on the same settings, running the plugin copy as well only doubles
the cost: a call needs both to allow it, and both would give the same answer. So the plugin copy stands down. The proof
rests only on root-owned files the agent cannot write; anything missing, unreadable, different or not owned by root
means this copy runs. Nothing in the environment can make it stand down that would not also make the managed copy judge
the call the same way.

guards/judge.py loads this and calls runs_same(); guards/guard-run.sh runs it as a script, exit 0 meaning "the same".
Standard library only.
"""
import json
import os
import re
import stat
import sys


def owned(path, owner, parents=False):
    """Owned by the managed owner, not a link, not writable by group or others."""
    st = os.lstat(path)
    if st.st_uid != owner or stat.S_ISLNK(st.st_mode) or st.st_mode & 0o022:
        return False
    if parents:
        d = os.path.dirname(path)
        while d and d != "/":
            pst = os.lstat(d)
            if pst.st_uid not in (0, owner) or stat.S_ISLNK(pst.st_mode) or pst.st_mode & 0o022:
                return False
            d = os.path.dirname(d)
    return True


def same(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()


def settings(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        user = json.load(fh)
    if not isinstance(user, dict):
        raise ValueError("config is not an object")
    return user


def python_files(folder):
    return {f for f in os.listdir(folder) if f.endswith(".py")} if os.path.isdir(folder) else set()


def wired_names(hook, launcher, runner):
    """The guards one managed hook runs through `runner`: guard-run.sh is named by the guard alone, judge.py by itself."""
    if hook.get("type") != "command" or hook.get("command") != launcher:
        return []
    args = hook.get("args") or []
    if "--shadow" in args:                                      # it only records: nobody would be judging the call
        return []
    if runner == "guard-run.sh":
        return args[:1]
    return args[1:] if args[:1] == [runner] else []


def _runs_same(home, owner, runner, guards, data, env):
    root = os.path.join(home, "claude-safety")
    here = os.path.dirname(runner)
    if not os.path.isdir(root) or os.path.realpath(here) == os.path.realpath(os.path.join(root, "guards")):
        return False                                            # not installed, or this is the managed copy
    event, tool = data["hook_event_name"], data["tool_name"]
    if not (guards and isinstance(event, str) and isinstance(tool, str) and event and tool):
        return False
    # 1. The managed copy's files: root-owned, and the same files as this copy's.
    names = [os.path.basename(g) for g in guards]
    pairs = [(g, os.path.join(root, "guards", n)) for g, n in zip(guards, names)]
    pairs.append((runner, os.path.join(root, "guards", os.path.basename(runner))))
    mine_lib, their_lib = os.path.normpath(os.path.join(here, "..", "lib")), os.path.join(root, "lib")
    for f in sorted(python_files(mine_lib) | python_files(their_lib)):
        pairs.append((os.path.join(mine_lib, f), os.path.join(their_lib, f)))
    launcher = os.path.join(root, "managed-guard")
    if not owned(launcher, owner, parents=True):
        return False
    for mine, theirs in pairs:
        if not (owned(theirs, owner) and owned(os.path.dirname(theirs), owner) and same(mine, theirs)):
            return False
    # 2. The settings: a root-owned managed settings file wires the managed launcher for each guard, on this event and
    #    tool, no managed file switches hooks off, and the session started after that file last changed (so it loaded it).
    files = [os.path.join(home, "managed-settings.json")]
    dd = os.path.join(home, "managed-settings.d")
    if os.path.isdir(dd):
        files += sorted(os.path.join(dd, f) for f in os.listdir(dd) if f.endswith(".json"))
    wired = {}
    for f in files:
        if not os.path.exists(f):
            continue
        if not owned(f, owner, parents=True):
            return False
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
        if not isinstance(d, dict) or d.get("disableAllHooks") is True:
            return False
        for group in (d.get("hooks") or {}).get(event) or []:
            m = group.get("matcher") or ""
            try:
                hit = m in ("", "*") or re.fullmatch(m, tool) is not None
            except re.error:
                hit = False
            for h in group.get("hooks") or [] if hit else []:
                for n in wired_names(h, launcher, os.path.basename(runner)):
                    wired[n] = f
    if not set(names) <= set(wired):
        return False
    tp = data.get("transcript_path")
    if not isinstance(tp, str) or not tp:
        return False
    born = os.stat(tp)
    born = getattr(born, "st_birthtime", born.st_mtime)
    if any(os.stat(wired[n]).st_mtime >= born for n in names):
        return False
    # 3. The same settings, folders and environment as the managed launcher gives its copy.
    with open(launcher, encoding="utf-8") as fh:
        m = re.search(r'\bHOME="([^"$`\\]*)"', fh.read())
    if not m or os.path.realpath(m.group(1)) != os.path.realpath(os.path.expanduser("~")):
        return False
    if os.path.realpath(env.get("TMPDIR") or "/tmp") != os.path.realpath(os.confstr(65537)):   # DARWIN_USER_TEMP_DIR
        return False
    mine = None
    for c in (env.get("CLAUDE_SAFETY_CONFIG"),
              os.path.join(env["CLAUDE_PLUGIN_DATA"], "config.json") if env.get("CLAUDE_PLUGIN_DATA") else None,
              os.path.expanduser("~/.config/claude-safety/config.json")):
        if c and os.path.isfile(c):
            mine = c
            break
    theirs = os.path.join(root, "config.json")
    return owned(theirs, owner) and settings(mine) == settings(theirs)


def runs_same(home, owner, runner, guards, data, env):
    """home: the system folder of the managed settings; owner: the user id its files must have; runner: this copy's
    guard-run.sh or judge.py; guards: this copy's guard files; data: the hook payload, parsed. Any doubt is False."""
    try:
        return _runs_same(home, owner, runner, guards, data, env)
    except Exception:
        return False


def main(env):
    try:
        with open(env["GR_IN"], encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        return 0 if runs_same(env["GR_MH"], int(env["GR_MO"]), env["GR_SELF"], [env["GR_GUARD"]], data, env) else 1
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main(os.environ))

# guard-end
