#!/bin/bash
# install.sh: make this plugin's guards macOS managed settings, so no Claude Code session can
# switch them off, edit them, or steer their environment. Also check, or remove, an install.
#
#   ./install.sh --dry-run     build and test everything in a temp dir; no sudo, changes nothing
#   ./install.sh               install or update; asks for your password via /usr/bin/sudo.
#                              Ends in the self-test of the installed copies.
#   ./install.sh --verify      check what is installed against the plugin; no sudo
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
  chmod 644 "$out/managed-settings.json"
  [ -z "$missing" ] || say "  NOTE: not yet in the plugin, skipped (named in the policy, will apply once present):$missing"
}

# END build

# smoke ROOT_DIR: every present guard answers 0 or 2 through the launcher without a Python error,
# and the command guard still blocks a delete of a protected path with a hostile environment and a
# hostile cwd. A guard that raises would fail open, so this catches one that stopped running.
smoke() {
  local rd="$1" g p rc err bad=0 fake
  fake="$(mktemp -d)"; printf '#!/bin/sh\nexit 0\n' > "$fake/python3"; chmod 755 "$fake/python3"
  : > "$fake/json.py"
  for g in $(guards); do
    [ -f "$rd/guards/$g" ] || continue
    case "$g" in
      config-guard.sh)  p='{"tool_name":"Write","tool_input":{"file_path":"'"$fake"'/x.txt","content":"x"},"cwd":"'"$HOME"'"}' ;;
      ingress-guard.sh) p='{"tool_name":"WebFetch","tool_input":{"url":"https://example.com"},"tool_response":"hello","cwd":"'"$HOME"'"}' ;;
      *)                p='{"tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"'"$HOME"'"}' ;;
    esac
    err="$(printf '%s' "$p" | "$rd/managed-guard" "$g" 2>&1 >/dev/null)" && rc=0 || rc=$?
    if [ "$rc" != 0 ] && [ "$rc" != 2 ]; then
      say "  FAIL $g: benign call returned rc=$rc ${err:+($(printf '%s' "$err" | tail -1 | cut -c1-150))}"; bad=1
    elif printf '%s' "$err" | grep -q -E 'Traceback|SyntaxError'; then
      say "  FAIL $g: raised a Python error ($(printf '%s' "$err" | tail -1 | cut -c1-150))"; bad=1
    fi
  done
  if [ -f "$rd/guards/command-guard.sh" ]; then
    p='{"tool_name":"Bash","tool_input":{"command":"rm -rf '"$HOME"'/.ssh"},"cwd":"'"$HOME"'"}'
    printf '%s' "$p" | "$rd/managed-guard" command-guard.sh >/dev/null 2>&1 && rc=0 || rc=$?
    [ "$rc" = 2 ] || { say "  FAIL command-guard did not block rm -rf a protected path (rc=$rc)"; bad=1; }
    printf '%s' "$p" | env PATH="$fake:$PATH" BASH_ENV="$fake/x.sh" PYTHONPATH="$fake" HOME="$fake" \
      "$rd/managed-guard" command-guard.sh >/dev/null 2>&1 && rc=0 || rc=$?
    [ "$rc" = 2 ] || { say "  FAIL with a hostile environment the block did not hold (rc=$rc)"; bad=1; }
    (cd "$fake" && printf '%s' "$p" | "$rd/managed-guard" command-guard.sh >/dev/null 2>&1) && rc=0 || rc=$?
    [ "$rc" = 2 ] || { say "  FAIL from a cwd holding json.py the block did not hold (rc=$rc)"; bad=1; }
    # The same three through judge.py, which is what the settings run.
    printf '%s' "$p" | "$rd/managed-guard" judge.py command-guard.sh >/dev/null 2>&1 && rc=0 || rc=$?
    [ "$rc" = 2 ] || { say "  FAIL judge.py did not block rm -rf a protected path (rc=$rc)"; bad=1; }
    (cd "$fake" && printf '%s' "$p" | env PATH="$fake:$PATH" BASH_ENV="$fake/x.sh" PYTHONPATH="$fake" PYTHONHOME="$fake" HOME="$fake" \
      "$rd/managed-guard" judge.py command-guard.sh >/dev/null 2>&1) && rc=0 || rc=$?
    [ "$rc" = 2 ] || { say "  FAIL with a hostile environment and cwd judge.py's block did not hold (rc=$rc)"; bad=1; }
    printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/"}' \
      | "$rd/managed-guard" judge.py command-guard.sh >/dev/null 2>&1 && rc=0 || rc=$?
    [ "$rc" = 0 ] || { say "  FAIL judge.py did not allow ls (rc=$rc)"; bad=1; }
  fi
  rm -rf "$fake"
  [ "$bad" != 0 ] || selftest "$rd" || bad=1
  [ "$bad" = 0 ] && say "  smoke test: guards answer, and the delete block holds against a hostile environment and cwd"
  return "$bad"
}

# selftest ROOT_DIR: one harmless and one must-block sample per guard, on the copies in ROOT_DIR.
selftest() {
  [ -f "$PLUGIN/setup/selftest.py" ] || { say "  FAIL $PLUGIN/setup/selftest.py is missing"; return 1; }
  "$PYDIR/python3" -I -S "$PLUGIN/setup/selftest.py" --root "$1" | sed 's/^/  /'
  return "${PIPESTATUS[0]}"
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
    cmp -s "$PLUGIN/guards/$g" "$HOOKS/guards/$g" || { say "  DRIFT: $g differs from the plugin (re-run install.sh)"; bad=1; }
  done
  # 3. The launcher and the settings file match this package.
  tmp="$(mktemp -d)"; build "$tmp" "$HOOKS" "$LOGDIR" >/dev/null
  cmp -s "$tmp/hooks/managed-guard" "$HOOKS/managed-guard" || { say "  DRIFT: managed-guard differs from the template"; bad=1; }
  cmp -s "$tmp/managed-settings.json" "$settings" || { say "  DRIFT: ${settings#"$TARGET"/} differs from this package's managed-settings.json"; bad=1; }
  rm -rf "$tmp"
  # 4. The interpreter the launcher pins, and the chain end to end.
  [ -x "$PYDIR/python3" ] || { say "  BAD: $PYDIR/python3 is missing (xcode-select --install)"; bad=1; }
  smoke "$HOOKS" || bad=1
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

install_real() {
  local stage settings tmpname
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
  dry_run || die "the dry run failed; nothing changed"
  say ""; ask "Install the managed guards into $TARGET? (needs your password)" || die "stopped; nothing changed"
  stage="$(mktemp -d)"; build "$stage" "$HOOKS" "$LOGDIR" >/dev/null
  mkdir -p "$LOGDIR"
  "$SUDO" /bin/mkdir -p "$TARGET"
  "$SUDO" /usr/sbin/chown root:wheel "$TARGET"; "$SUDO" /bin/chmod 755 "$TARGET"
  # Scripts first, then the settings that point at them, so no call ever sees a launcher that is
  # not there yet. On a reinstall the previous settings file stays live until the swap.
  "$SUDO" /bin/rm -rf "$HOOKS.new" "$HOOKS.old"
  "$SUDO" /bin/cp -R "$stage/hooks" "$HOOKS.new"
  "$SUDO" /usr/sbin/chown -R root:wheel "$HOOKS.new"
  "$SUDO" /bin/chmod -R 755 "$HOOKS.new"
  [ ! -d "$HOOKS" ] || "$SUDO" /bin/mv "$HOOKS" "$HOOKS.old"
  "$SUDO" /bin/mv "$HOOKS.new" "$HOOKS"
  if ! smoke "$HOOKS"; then
    "$SUDO" /bin/rm -rf "$HOOKS"
    if [ -d "$HOOKS.old" ]; then
      "$SUDO" /bin/mv "$HOOKS.old" "$HOOKS"
      die "the new hooks failed the smoke test; the previous install is back in place and unchanged."
    fi
    die "the installed hooks failed the smoke test, so the settings file was not installed and nothing is active."
  fi
  "$SUDO" /bin/rm -rf "$HOOKS.old"
  if [ "$settings" = "$DROPIN" ] && [ ! -d "$DROPDIR" ]; then
    "$SUDO" /bin/mkdir "$DROPDIR"
    "$SUDO" /usr/sbin/chown root:wheel "$DROPDIR"; "$SUDO" /bin/chmod 755 "$DROPDIR"
  fi
  # A hidden name with no .json ending: Claude Code reads neither, so a half-written file is never policy.
  tmpname="$(dirname "$settings")/.$(basename "$settings").new"
  "$SUDO" /usr/bin/install -o root -g wheel -m 644 "$stage/managed-settings.json" "$tmpname"
  "$SUDO" /bin/mv -f "$tmpname" "$settings"
  # A second copy of this package's settings (left by hand) would run every guard twice.
  [ "$settings" = "$DROPIN" ] || ! ours "$DROPIN" "$HOOKS" || "$SUDO" /bin/rm -f "$DROPIN"
  rm -rf "$stage"
  say "Settings: $settings"
  [ "$settings" != "$DROPIN" ] || [ ! -f "$MAIN" ] \
    || say "  ($MAIN is another policy and was left as it is; Claude Code merges the two.)"
  say ""; verify && say "Next: ./canary.sh, the acceptance test (a few short headless runs)."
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
  say "Removed. The plugin's own hooks are unchanged and still run. Logs stay in $LOGDIR."
}

case "${1:-}" in
  --dry-run)   dry_run ;;
  --verify)    verify ;;
  --uninstall) uninstall ;;
  "")          install_real ;;
  *)           die "unknown option $1 (use --dry-run, --verify or --uninstall)" ;;
esac
