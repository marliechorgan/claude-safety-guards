#!/bin/bash
# install.sh: make this plugin's guards macOS managed settings, so no Claude Code session can
# switch them off, edit them, or steer their environment. Also check, or remove, an install.
#
#   ./install.sh --dry-run     build and test everything in a temp dir; no sudo, changes nothing
#   ./install.sh               install or update; asks for your password via /usr/bin/sudo.
#                              Ends in the self-test of the installed copies.
#   ./install.sh --verify      check what is installed against the plugin, and say which runner is live; no sudo
#   ./install.sh --separate-guards   back to the separate guards: each guard judges in a program of its own again
#                              (guard-run.sh), as before 0.7.0, with the same files. For a fault in judge.py.
#   ./install.sh --one-program       and back to judge.py. Both write the settings file only, in one step; sudo
#   ./install.sh --uninstall   remove the managed settings and the root-owned copies; sudo
#
# Run it from your own terminal. A Claude session may not run sudo, so it refuses to run in one.
# Needs administrator rights: the install writes root-owned files under a system folder.
#
# Why managed settings: a plugin's hooks live in a settings file a session can bypass. A child
# `claude` started with --settings '{"disableAllHooks":true}', with a narrowed --setting-sources,
# or in a restricted mode, loads none of them. macOS managed settings apply on every launch and
# cannot be turned off from inside a session, so the guards still run. See README.md here.
#
# What gets installed, root-owned and not writable by you:
#   /Library/Application Support/ClaudeCode/managed-settings.json  the guard hooks, in exec form; or, when
#       that file is already someone else's policy (a company's, another tool's), the same hooks as the
#       drop-in managed-settings.d/50-claude-safety.json beside it, which Claude Code merges into one policy
#   /Library/Application Support/ClaudeCode/claude-safety/managed-guard     the launcher (from the template)
#   /Library/Application Support/ClaudeCode/claude-safety/guards/           a copy of the plugin's guards
#   /Library/Application Support/ClaudeCode/claude-safety/lib/              a copy of the plugin's lib
#   /Library/Application Support/ClaudeCode/claude-safety/config.json       the config baked at install time
# The plugin's own hooks keep running too. A call needs both copies to allow it, so tightening a
# guard in the plugin works at once and loosening one needs a re-install.

set -eo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin   # nothing here resolves from /usr/local or a package manager
umask 022

HERE="$(cd "$(dirname "$0")" && pwd -P)"
PLUGIN="$(cd "$HERE/.." && pwd -P)"
TARGET="/Library/Application Support/ClaudeCode"
HOOKS="$TARGET/claude-safety"   # its own folder, never a shared hooks/ another install may own
MAIN="$TARGET/managed-settings.json"
DROPDIR="$TARGET/managed-settings.d"
DROPIN="$DROPDIR/50-claude-safety.json"
LOGDIR="$HOME/.local/state/claude-safety/managed"
PYDIR="/Library/Developer/CommandLineTools/usr/bin"
RUNNERS="judge.py guard-run.sh"        # what the settings start; each runs the guards it is given
SUDO=/usr/bin/sudo
MARKER=".claude-safety-plugin"
FORM=one-program                       # how the guards are started; a later install keeps the form that is in place
# The config baked into the managed copy: your own if present, else the plugin's example.
CFG_SRC="$HOME/.config/claude-safety/config.json"
[ -f "$CFG_SRC" ] || CFG_SRC="$PLUGIN/config.example.json"

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }
ask() { local a; read -r -p "$1 [y/N] " a || return 1; [ "$a" = y ] || [ "$a" = Y ]; }

[ "$(id -u)" != 0 ] || die "run this as yourself, not root; it calls /usr/bin/sudo for the steps that need it"
[ "$(uname -s)" = Darwin ] || die "managed settings are a macOS feature; this installer is macOS-only"
no_session() { [ -z "${CLAUDECODE:-}" ] || die "this is a Claude session. Run it from your own terminal."; }

# BEGIN build (tests/test_setup.py loads this block on its own, with a made-up target folder)
# form_of FILE: which runner a settings file of this package starts: one-program (judge.py) or separate-guards (guard-run.sh).
form_of() { if grep -q '"judge.py"' "$1"; then echo one-program; else echo separate-guards; fi; }

# separate FILE: the same settings with each guard in a hook of its own, run by guard-run.sh.
separate() {
  /usr/bin/python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
for groups in d["hooks"].values():
    for g in groups:
        g["hooks"] = [dict(h, args=[a, "--hook-timeout", "600"], timeout=600) if one else h
                      for h in g["hooks"] for one in [h["args"][0] == "judge.py"] for a in (h["args"][1:] if one else h["args"][:1])]
print(json.dumps(d, indent=2))' "$1"
}

# answers ROOT_DIR SETTINGS: ask every hook line for a shell command in SETTINGS, through the launcher in ROOT_DIR, about one
# harmless and one harmful command. True when the first is allowed by all and the second refused by a guard's own rule.
answers() {
  "$PYDIR/python3" -I -S - "$1/managed-guard" "$2" <<'PY'
import json, subprocess, sys
launcher, settings = sys.argv[1:3]
lines = [h["args"] for g in json.load(open(settings))["hooks"]["PreToolUse"] if "Bash" in g["matcher"].split("|") for h in g["hooks"]]
good = bool(lines)
for command, want in (("ls", "allowed"), ("git reset --hard", "refused")):
    call = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/"}).encode()
    done = []
    for args in lines:
        try:
            done.append(subprocess.run([launcher] + args, input=call, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120))
        except (OSError, subprocess.SubprocessError) as e:
            print("  %s: a guard could not be asked (%s)" % (command, type(e).__name__))
            sys.exit(1)
    codes = {p.returncode for p in done}
    said = b"".join(p.stderr for p in done)
    got = "allowed" if codes == {0} else "refused" if codes <= {0, 2} and b"BLOCKED by git-guard [reset-hard]" in said else "NOT JUDGED"
    print("  %-17s %s" % (command + ":", got if got == want else got + ", and it should be " + want))
    good = good and got == want
sys.exit(0 if good else 1)
PY
}

# The guard names, taken from the settings file this package installs (one source of truth).
guards() {
  /usr/bin/python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
print("\n".join(sorted({a for e in d["hooks"].values() for g in e for h in g["hooks"] for a in h["args"] if a.endswith("-guard.sh")})))' \
    "$HERE/managed-settings.json"
}

# skill_event: true when the Claude Code on this Mac knows the PreSkillShellCommand event (2.1.332 or later). An older one
# ignores the entry but shows a settings warning at the start of every session, so the entry is left out for it.
skill_event() {
  local c v
  for c in "${CLAUDE_BIN:-}" "$HOME/.local/bin/claude" /opt/homebrew/bin/claude /usr/local/bin/claude; do
    [ -n "$c" ] && [ -x "$c" ] || continue
    v="$("$c" --version 2>/dev/null)" || return 1
    printf '%s' "$v" | /usr/bin/python3 -c 'import re, sys
m = re.match(r"(\d+)\.(\d+)\.(\d+)", sys.stdin.read())
sys.exit(0 if m and tuple(map(int, m.groups())) >= (2, 1, 332) else 1)'
    return
  done
  return 1
}

# build OUT ROOT_DIR LOG_DIR: assemble a hooks dir and settings file in OUT, with the launcher
# rendered for ROOT_DIR. The same function builds the dry run and the real install. A guard named
# in the settings file but not yet present in the plugin is reported and skipped, so this works
# before every guard is written; the settings file still names it, so it takes effect once copied.
build() {
  local out="$1" rd="$2" ld="$3" g missing=""
  mkdir -p "$out/hooks/guards" "$out/hooks/lib"
  for g in $RUNNERS; do
    [ -f "$PLUGIN/guards/$g" ] || die "missing $PLUGIN/guards/$g (it runs the guards)"
    cp "$PLUGIN/guards/$g" "$out/hooks/guards/$g"
  done
  if [ -f "$PLUGIN/guards/swarm-judge" ]; then           # the compiled judge.py, when this copy of the plugin has one
    cp "$PLUGIN/guards/swarm-judge" "$out/hooks/guards/swarm-judge"
  fi
  cp "$PLUGIN"/lib/*.py "$out/hooks/lib/" 2>/dev/null || die "missing $PLUGIN/lib (safety-config.py)"
  for g in $(guards); do
    if [ -f "$PLUGIN/guards/$g" ]; then
      cp "$PLUGIN/guards/$g" "$out/hooks/guards/$g"
    else
      missing="$missing $g"
    fi
  done
  chmod -R 755 "$out/hooks/guards" "$out/hooks/lib"
  cp "$CFG_SRC" "$out/hooks/config.json"; chmod 644 "$out/hooks/config.json"
  # The release, for the log rows the wrapper writes (it has no plugin.json beside it here).
  sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$PLUGIN/.claude-plugin/plugin.json" | head -1 > "$out/hooks/VERSION"
  chmod 644 "$out/hooks/VERSION"
  sed -e "s|@ROOT_DIR@|$rd|g" -e "s|@HOME@|$HOME|g" -e "s|@LOGDIR@|$ld|g" -e "s|@PYDIR@|$PYDIR|g" \
    "$HERE/managed-guard.template" > "$out/hooks/managed-guard"
  chmod 755 "$out/hooks/managed-guard"
  printf '%s\n' "installed by the claude-safety plugin; install.sh only replaces or removes a folder holding this file" > "$out/hooks/$MARKER"
  ! grep -q '@[A-Z_]*@' "$out/hooks/managed-guard" || die "managed-guard has an unrendered placeholder"
  if skill_event; then
    cp "$HERE/managed-settings.json" "$out/managed-settings.json"
  else
    /usr/bin/python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
del d["hooks"]["PreSkillShellCommand"]
print(json.dumps(d, indent=2))' "$HERE/managed-settings.json" > "$out/managed-settings.json" || die "could not write the settings"
    say "  NOTE: no Claude Code 2.1.332 or later found, so commands a skill runs while it loads are left to the plugin's own hook; run install.sh again after updating Claude Code"
  fi
  separate "$out/managed-settings.json" > "$out/separate-guards.json" || die "could not write the settings"
  cp "$out/managed-settings.json" "$out/one-program.json"
  chmod 644 "$out/managed-settings.json" "$out/one-program.json" "$out/separate-guards.json"
  [ -z "$missing" ] || say "  NOTE: not yet in the plugin, skipped (named in the policy, will apply once present):$missing"
}

# END build

# smoke ROOT_DIR [LIVE]: every present guard answers 0 or 2 through the launcher without a Python error, by itself and through
# judge.py, and the command guard still blocks a delete of a protected path with a hostile environment and a hostile cwd. A guard
# that raises would fail open, so this catches one that stopped running. With LIVE only the runner in use can fail this; a fault
# in the other one is reported.
smoke() {
  local rd="$1" live="${2:-}" fake one=0 apart=0 bad=0
  fake="$(mktemp -d)"; printf '#!/bin/sh\nexit 0\n' > "$fake/python3"; chmod 755 "$fake/python3"
  : > "$fake/json.py"
  smoke_separate "$rd" "$fake" || apart=1
  smoke_judge "$rd" "$fake" || one=1
  smoke_guard "$rd" "$fake" ingress-guard.sh || bad=1          # through guard-run.sh in both forms
  rm -rf "$fake"
  case "$live" in
    one-program)     [ "$one" = 0 ] || bad=1; [ "$apart" = 0 ] || say "  NOTE: the separate guards, which are not in use, have a fault (above)" ;;
    separate-guards) [ "$apart" = 0 ] || bad=1; [ "$one" = 0 ] || say "  NOTE: judge.py, which is not in use, has a fault (above)" ;;
    *)               [ "$one$apart" = 00 ] || bad=1 ;;
  esac
  [ "$bad" != 0 ] || selftest "$rd" || bad=1
  [ "$bad" = 0 ] && say "  smoke test: guards answer, and the delete block holds against a hostile environment and cwd"
  return "$bad"
}

# smoke_guard ROOT_DIR FAKE GUARD: one guard by itself on a harmless call.
smoke_guard() {
  local rd="$1" fake="$2" g="$3" p rc err
  [ -f "$rd/guards/$g" ] || return 0
  case "$g" in
    config-guard.sh)  p='{"tool_name":"Write","tool_input":{"file_path":"'"$fake"'/x.txt","content":"x"},"cwd":"'"$HOME"'"}' ;;
    ingress-guard.sh) p='{"tool_name":"WebFetch","tool_input":{"url":"https://example.com"},"tool_response":"hello","cwd":"'"$HOME"'"}' ;;
    *)                p='{"tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"'"$HOME"'"}' ;;
  esac
  err="$(printf '%s' "$p" | "$rd/managed-guard" "$g" 2>&1 >/dev/null)" && rc=0 || rc=$?
  if [ "$rc" != 0 ] && [ "$rc" != 2 ]; then
    say "  FAULT $g: benign call returned rc=$rc ${err:+($(printf '%s' "$err" | tail -1 | cut -c1-150))}"; return 1
  elif printf '%s' "$err" | grep -q -E 'Traceback|SyntaxError'; then
    say "  FAULT $g: raised a Python error ($(printf '%s' "$err" | tail -1 | cut -c1-150))"; return 1
  fi
}

# holds NAME ROOT_DIR FAKE ARG...: started with ARG, the launcher refuses the delete of a protected path, also with a hostile
# environment and from a folder holding json.py.
holds() {
  local name="$1" rd="$2" fake="$3" p rc bad=0; shift 3
  p='{"tool_name":"Bash","tool_input":{"command":"rm -rf '"$HOME"'/.ssh"},"cwd":"'"$HOME"'"}'
  printf '%s' "$p" | "$rd/managed-guard" "$@" >/dev/null 2>&1 && rc=0 || rc=$?
  [ "$rc" = 2 ] || { say "  FAULT $name did not block rm -rf a protected path (rc=$rc)"; bad=1; }
  printf '%s' "$p" | env PATH="$fake:$PATH" BASH_ENV="$fake/x.sh" PYTHONPATH="$fake" PYTHONHOME="$fake" HOME="$fake" \
    "$rd/managed-guard" "$@" >/dev/null 2>&1 && rc=0 || rc=$?
  [ "$rc" = 2 ] || { say "  FAULT $name: with a hostile environment the block did not hold (rc=$rc)"; bad=1; }
  (cd "$fake" && printf '%s' "$p" | "$rd/managed-guard" "$@" >/dev/null 2>&1) && rc=0 || rc=$?
  [ "$rc" = 2 ] || { say "  FAULT $name: from a cwd holding json.py the block did not hold (rc=$rc)"; bad=1; }
  return "$bad"
}

smoke_separate() {
  local g bad=0
  for g in $(guards); do [ "$g" = ingress-guard.sh ] || smoke_guard "$1" "$2" "$g" || bad=1; done
  [ ! -f "$1/guards/command-guard.sh" ] || holds "command-guard" "$1" "$2" command-guard.sh || bad=1
  return "$bad"
}

smoke_judge() {
  local bad=0 rc
  [ -f "$1/guards/command-guard.sh" ] || return 0
  holds "judge.py" "$1" "$2" judge.py command-guard.sh || bad=1
  printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/"}' \
    | "$1/managed-guard" judge.py command-guard.sh >/dev/null 2>&1 && rc=0 || rc=$?
  [ "$rc" = 0 ] || { say "  FAULT judge.py did not allow ls (rc=$rc)"; bad=1; }
  return "$bad"
}

# selftest ROOT_DIR: one harmless and one must-block sample per guard, on the copies in ROOT_DIR.
selftest() {
  [ -f "$PLUGIN/setup/selftest.py" ] || { say "  FAIL $PLUGIN/setup/selftest.py is missing"; return 1; }
  "$PYDIR/python3" -I -S "$PLUGIN/setup/selftest.py" --root "$1" --runner "${FORM:-one-program}" | sed 's/^/  /'
  return "${PIPESTATUS[0]}"
}

# live SETTINGS: what guards this Mac now, shown on one harmless and one harmful command.
live() {
  local form; form="$(form_of "$1")"
  say "LIVE: version $(cat "$HOOKS/VERSION" 2>/dev/null || echo unknown), $form ($([ "$form" != one-program ] && echo guard-run.sh || { [ -x "$HOOKS/guards/swarm-judge" ] && echo "swarm-judge, compiled" || echo judge.py; }))"
  answers "$HOOKS" "$1"
}

# BEGIN placement (tests/test_setup.py loads this block on its own, with a made-up target folder)
# ours FILE HOOKS_DIR: true if FILE exists, every hook in it runs this package's launcher in
# HOOKS_DIR and it sets nothing else.
ours() {
  [ -f "$1" ] || return 1
  /usr/bin/python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
hs = [h for e in d.get("hooks", {}).values() for g in e for h in g.get("hooks", [])]
sys.exit(0 if set(d) == {"hooks"} and hs and all(h.get("command") == sys.argv[2] + "/managed-guard" for h in hs) else 1)' \
    "$1" "$2" 2>/dev/null
}

# installed_at TARGET_DIR: the settings file of this package in place there (the main file, else
# the drop-in), or nothing.
installed_at() {
  local h="$1/claude-safety"
  if ours "$1/managed-settings.json" "$h"; then printf '%s\n' "$1/managed-settings.json"
  elif ours "$1/managed-settings.d/50-claude-safety.json" "$h"; then printf '%s\n' "$1/managed-settings.d/50-claude-safety.json"
  fi
}

# place TARGET_DIR: where an install writes the settings file. One already installed stays where it
# is. Otherwise the main file, unless a managed-settings.json is already there and is not this
# package's (a company's policy, another tool's): that file is left as it is, and the guards go
# beside it as a drop-in, which Claude Code merges into the same policy (hook lists combine).
# Fails, printing nothing, when the drop-in's name is taken by a file that is not this package's.
place() {
  local now; now="$(installed_at "$1")"
  if [ -n "$now" ]; then printf '%s\n' "$now"; return 0; fi
  [ ! -e "$1/managed-settings.d/50-claude-safety.json" ] && [ ! -L "$1/managed-settings.d/50-claude-safety.json" ] || return 1
  if [ -e "$1/managed-settings.json" ] || [ -L "$1/managed-settings.json" ]; then
    printf '%s\n' "$1/managed-settings.d/50-claude-safety.json"
  else
    printf '%s\n' "$1/managed-settings.json"
  fi
}

# root_only PATH: true if PATH is owned by root, writable by no one else and carries no ACL.
root_only() {
  local line owner mode
  line="$(stat -f '%Su %Sp' "$1" 2>/dev/null)" || return 1
  owner="${line%% *}"; mode="${line#* }"
  [ "$owner" = root ] && [ "${mode:5:1}" != w ] && [ "${mode:8:1}" != w ] && [ "$(ls -led "$1" | wc -l | tr -d ' ')" = 1 ]
}

# hooks_off FILE: true if FILE sets disableAllHooks, which would switch these managed hooks off too.
hooks_off() {
  /usr/bin/python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if isinstance(d, dict) and d.get("disableAllHooks") is True else 1)' "$1" 2>/dev/null
}
# END placement

verify() {
  local bad=0 p line owner mode g tmp settings f
  local paths=()
  settings="$(installed_at "$TARGET")"
  [ -n "$settings" ] || { say "NOT INSTALLED: no settings file of this package ($MAIN or $DROPIN)"; return 1; }
  FORM="$(form_of "$settings")"
  say "Checking $TARGET (settings: ${settings#"$TARGET"/})"
  # 1. Root-owned and not group- or world-writable, from /Library down, with no ACLs. Every file in
  # managed-settings.d is checked too: any of them can change the policy these guards run under.
  paths=(/Library "/Library/Application Support" "$TARGET" "$settings" "$HOOKS" "$HOOKS/managed-guard")
  if [ -e "$DROPDIR" ] || [ -L "$DROPDIR" ]; then
    paths+=("$DROPDIR")
    for f in "$DROPDIR"/*.json; do [ -e "$f" ] && paths+=("$f"); done
  fi
  for p in "${paths[@]}"; do
    line="$(stat -f '%Su %Sp' "$p" 2>/dev/null)" || { say "  MISSING: $p"; bad=1; continue; }
    owner="${line%% *}"; mode="${line#* }"
    [ "$owner" = root ] || { say "  BAD owner $owner: $p"; bad=1; }
    [ "${mode:5:1}" != w ] && [ "${mode:8:1}" != w ] || { say "  BAD mode $mode: $p"; bad=1; }
    [ "$(ls -led "$p" | wc -l | tr -d ' ')" = 1 ] || { say "  BAD: $p carries an ACL"; bad=1; }
  done
  # 1b. Installed once, and no managed file switches every hook off.
  if ours "$MAIN" "$HOOKS" && ours "$DROPIN" "$HOOKS"; then
    say "  BAD: installed twice ($MAIN and $DROPIN), so every guard runs twice; re-run install.sh"; bad=1
  fi
  for f in "$MAIN" "$DROPDIR"/*.json; do
    [ -f "$f" ] && hooks_off "$f" && { say "  BAD: $f sets disableAllHooks, which switches these guards off"; bad=1; }
  done
  if [ "$settings" = "$DROPIN" ] && [ -f "$MAIN" ]; then
    say "  NOTE: $MAIN is another policy (not this package's); Claude Code merges this drop-in into it"
  elif [ -d "$DROPDIR" ]; then
    say "  NOTE: $DROPDIR exists; its files merge with this policy"
  fi
  # 2. The installed guard copies match the plugin (a guard changed since install = re-run install).
  for g in $RUNNERS $(guards); do
    [ -f "$PLUGIN/guards/$g" ] || continue
    cmp -s "$PLUGIN/guards/$g" "$HOOKS/guards/$g" && continue
    if [ "$g" = judge.py ] && [ "$FORM" = separate-guards ]; then
      say "  NOTE: judge.py, which is not in use, differs from the plugin (re-run install.sh)"
    else
      say "  DRIFT: $g differs from the plugin (re-run install.sh)"; bad=1
    fi
  done
  if [ -f "$PLUGIN/guards/swarm-judge" ]; then
    cmp -s "$PLUGIN/guards/swarm-judge" "$HOOKS/guards/swarm-judge" || { say "  DRIFT: swarm-judge differs from the plugin (re-run install.sh)"; bad=1; }
  elif [ -e "$HOOKS/guards/swarm-judge" ]; then
    say "  DRIFT: swarm-judge is installed and this plugin has none (re-run install.sh)"; bad=1
  fi
  # 3. The launcher and the settings file match this package.
  tmp="$(mktemp -d)"; build "$tmp" "$HOOKS" "$LOGDIR" >/dev/null
  cmp -s "$tmp/hooks/managed-guard" "$HOOKS/managed-guard" || { say "  DRIFT: managed-guard differs from the template"; bad=1; }
  cmp -s "$tmp/$FORM.json" "$settings" || { say "  DRIFT: ${settings#"$TARGET"/} differs from this package's managed-settings.json"; bad=1; }
  rm -rf "$tmp"
  # 4. The interpreter the launcher pins, and the chain end to end.
  [ -x "$PYDIR/python3" ] || { say "  BAD: $PYDIR/python3 is missing (xcode-select --install)"; bad=1; }
  smoke "$HOOKS" "$FORM" || bad=1
  live "$settings" || bad=1
  [ "$bad" = 0 ] && say "OK: installed, root-owned, current with the plugin."
  return "$bad"
}

dry_run() {
  local tmp rc=0 settings; tmp="$(mktemp -d)"
  say "Dry run in $tmp (nothing outside it changes)"
  if settings="$(place "$TARGET")"; then
    say "This would install, root-owned, into $TARGET:"
    say "  ${settings#"$TARGET"/}   the guard hooks, in exec form"
    [ "$settings" != "$DROPIN" ] || [ ! -f "$MAIN" ] || ours "$MAIN" "$HOOKS" \
      || say "      (managed-settings.json there is another policy; it is left as it is, and Claude Code merges the two)"
  else
    say "  BLOCKED: $DROPIN exists and is not this package's, so there is nowhere to put the settings"; rc=1
  fi
  say "  claude-safety/managed-guard     the environment-rebuilding launcher"
  say "  claude-safety/guards/           $RUNNERS and: $(guards | tr '\n' ' ')"
  say "  claude-safety/lib/              $(cd "$PLUGIN/lib" && echo *.py)"
  say "  claude-safety/config.json       from $CFG_SRC"
  build "$tmp" "$tmp/hooks" "$tmp/logs"; mkdir -p "$tmp/logs"
  say "  system Python: $([ -x "$PYDIR/python3" ] && "$PYDIR/python3" --version 2>&1 | cut -d' ' -f2 || echo 'MISSING (xcode-select --install)')"
  smoke "$tmp/hooks" || rc=1
  rm -rf "$tmp"
  [ "$rc" = 0 ] && say "Dry run OK. Nothing was changed. Run ./install.sh to install for real."
  return "$rc"
}

# swap A B: exchange two folders in one step, so that no call ever finds the launcher missing (macOS, renamex_np).
swap() {
  "$SUDO" "$PYDIR/python3" -I -S -c 'import ctypes, os, sys
sys.exit(1 if ctypes.CDLL(None).renamex_np(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), 2) else 0)' "$1" "$2"
}

# write_settings NEW FILE: put a settings file in place in one step. A hidden name with no .json ending comes first: Claude
# Code reads neither, so a half-written file is never policy.
write_settings() {
  local tmpname; tmpname="$(dirname "$2")/.$(basename "$2").new"
  "$SUDO" /usr/bin/install -o root -g wheel -m 644 "$1" "$tmpname" && "$SUDO" /bin/mv -f "$tmpname" "$2"
}

# switch_to FORM: start the guards through the other runner. Only this package's settings file is written.
switch_to() {
  local settings stage was
  no_session
  settings="$(installed_at "$TARGET")"
  [ -n "$settings" ] || die "the managed guards are not installed. Nothing changed."
  [ -f "$HOOKS/guards/judge.py" ] && [ -f "$HOOKS/guards/guard-run.sh" ] || die "the installed copy ($(cat "$HOOKS/VERSION")) does not have both runners; run ./install.sh first. Nothing changed."
  was="$(form_of "$settings")"
  [ "$was" != "$1" ] || say "The guards already run as $1; the settings file is written again."
  stage="$(mktemp -d)"; build "$stage" "$HOOKS" "$LOGDIR" >/dev/null
  say "Trying $1 from the installed folder, before anything changes:"
  answers "$HOOKS" "$stage/$1.json" || die "$1 does not answer as it should. Nothing changed."
  ask "Switch to $1? Only $settings is written. (needs your password)" || die "stopped; nothing changed"
  write_settings "$stage/$1.json" "$settings" || die "the settings file could not be written; the guards run as before ($was)."
  rm -rf "$stage"
  live "$settings" || die "the guards do not answer as they should; run this again, or ./install.sh"
  say "Open sessions: the installed copy answers both kinds of hook, so none is left unguarded. If commands are still refused in"
  say "one, restart that session. If they are refused with either runner, the fault is in a rule or a setting that both share:"
  say "install an older release from its own folder, then restart your open sessions."
}

install_real() {
  local stage settings had="" before="" old
  no_session
  [ -x "$PYDIR/python3" ] || die "$PYDIR/python3 is missing; install the Command Line Tools first (xcode-select --install)"
  settings="$(place "$TARGET")" || die "$DROPIN exists and is not this package's. Nothing changed."
  if [ "$settings" = "$DROPIN" ] && { [ -e "$DROPDIR" ] || [ -L "$DROPDIR" ]; }; then
    [ -d "$DROPDIR" ] && [ ! -L "$DROPDIR" ] || die "$DROPDIR exists and is not a folder. Nothing changed."
    root_only "$DROPDIR" || die "$DROPDIR must be owned by root and writable only by root (any file in it changes the policy). Nothing changed."
  fi
  if [ -e "$HOOKS" ] && [ ! -f "$HOOKS/$MARKER" ]; then
    die "$HOOKS exists but was not installed by this package (no $MARKER). Nothing changed."
  fi
  had="$(installed_at "$TARGET")"
  [ -z "$had" ] || FORM="$(form_of "$had")"
  # Before 0.7.0 there was one form, and nobody chose it: an update from there goes to judge.py. So does one that was stopped
  # half-way and is run again: then the older folder is still there, as $HOOKS.new.
  for old in "$HOOKS" "$HOOKS.new"; do
    [ ! -d "$old" ] || [ -f "$old/guards/judge.py" ] || FORM=one-program
  done
  dry_run || die "the dry run failed; nothing changed"
  say ""; ask "Install the managed guards into $TARGET? (needs your password)" || die "stopped; nothing changed"
  stage="$(mktemp -d)"; build "$stage" "$HOOKS" "$LOGDIR" >/dev/null
  mkdir -p "$LOGDIR"
  "$SUDO" /bin/mkdir -p "$TARGET"
  "$SUDO" /usr/sbin/chown root:wheel "$TARGET"; "$SUDO" /bin/chmod 755 "$TARGET"
  # The scripts first, then the settings that point at them, and the old ones are kept until the whole install has been
  # checked. The new folder answers the hook lines of 0.6.1 and later as well as its own, so an open session is judged
  # at every step, whichever settings it holds. If this is stopped half-way, what is in place works; run it again.
  "$SUDO" /bin/rm -rf "$HOOKS.new" "$HOOKS.old"
  "$SUDO" /bin/cp -R "$stage/hooks" "$HOOKS.new"
  "$SUDO" /usr/sbin/chown -R root:wheel "$HOOKS.new"
  "$SUDO" /bin/chmod -R 755 "$HOOKS.new"
  if [ -d "$HOOKS" ]; then
    swap "$HOOKS.new" "$HOOKS" || die "the new folder could not be put in place; the previous install is unchanged."
    before="$HOOKS.new"                       # that is where the old one is now
  else
    "$SUDO" /bin/mv "$HOOKS.new" "$HOOKS"
  fi
  back() {                                    # undo what was done so far
    [ -z "$had" ] || write_settings "$stage/before.json" "$had" || true
    [ -n "$had" ] || "$SUDO" /bin/rm -f "$settings"
    if [ -n "$before" ]; then swap "$before" "$HOOKS"; else "$SUDO" /bin/rm -rf "$HOOKS"; fi
    "$SUDO" /bin/rm -rf "$HOOKS.new"
  }
  [ -z "$had" ] || cp "$had" "$stage/before.json"
  if ! smoke "$HOOKS"; then
    back
    die "the new guards failed the smoke test; what was there before is back in place."
  fi
  if [ "$settings" = "$DROPIN" ] && [ ! -d "$DROPDIR" ]; then
    "$SUDO" /bin/mkdir "$DROPDIR"
    "$SUDO" /usr/sbin/chown root:wheel "$DROPDIR"; "$SUDO" /bin/chmod 755 "$DROPDIR"
  fi
  if ! write_settings "$stage/$FORM.json" "$settings"; then
    back
    die "the settings file could not be written; what was there before is back in place."
  fi
  # A second copy of this package's settings (left by hand) would run every guard twice.
  [ "$settings" = "$DROPIN" ] || ! ours "$DROPIN" "$HOOKS" || "$SUDO" /bin/rm -f "$DROPIN"
  say "Settings: $settings"
  [ "$settings" != "$DROPIN" ] || [ ! -f "$MAIN" ] \
    || say "  ($MAIN is another policy and was left as it is; Claude Code merges the two.)"
  say ""
  if ! verify; then
    back
    die "the check at the end failed; what was there before is back in place."
  fi
  "$SUDO" /bin/rm -rf "$HOOKS.new"
  rm -rf "$stage"
  say "Next: ./canary.sh, the acceptance test (a few short headless runs)."
}

uninstall() {
  local f files=()
  no_session
  # Only this package's own settings files are removed; another policy's file is never touched.
  for f in "$MAIN" "$DROPIN"; do ours "$f" "$HOOKS" && files+=("$f"); done
  [ "${#files[@]}" -gt 0 ] || [ -e "$HOOKS" ] || { say "Nothing installed."; return 0; }
  if [ -e "$HOOKS" ] && [ ! -f "$HOOKS/$MARKER" ]; then
    die "$HOOKS was not installed by this package (no $MARKER); not touching it"
  fi
  ask "Remove ${files[*]:+${files[*]} and }$HOOKS?" || die "stopped; nothing changed"
  # Settings first, so no policy ever points at a launcher that is gone.
  for f in "${files[@]}"; do "$SUDO" /bin/rm -f "$f"; done
  "$SUDO" /bin/rm -rf "$HOOKS"
  say "Removed. If the plugin is installed and switched on, its own hooks still run; if not, nothing guards this Mac now."
  say "Logs stay in $LOGDIR."
}

case "${1:-}" in
  --dry-run)   dry_run ;;
  --verify)    verify ;;
  --uninstall) uninstall ;;
  --separate-guards) switch_to separate-guards ;;
  --one-program)     switch_to one-program ;;
  "")          install_real ;;
  *)           die "unknown option $1 (use --dry-run, --verify, --separate-guards, --one-program or --uninstall)" ;;
esac
