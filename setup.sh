#!/bin/bash
# setup.sh: install, update, check or remove the safety guards with one command.
#
#   bash setup.sh install [--managed]     add the marketplace, install the plugin, then check it
#   bash setup.sh update [--managed]      fetch the latest version, then check it
#   bash setup.sh uninstall [--managed]   remove the plugin (and, with --managed, the managed copy)
#   bash setup.sh check                   doctor + self-test of the installed plugin
#   bash setup.sh doctor                  which guards are wired, from where; flags doubles and gaps
#   bash setup.sh selftest                each guard on one harmless and one must-block sample
#   bash setup.sh replay [--days N]       counts of what the guards would have blocked in your
#                                         own recent commands (nothing is printed but counts)
#
# --managed also installs, re-installs or removes the root-owned macOS copy (managed/install.sh),
# which asks for your password and must be run from your own terminal, not a Claude session.
# install and update end in the self-test and exit non-zero if a guard fails it.
#
# Works on bash 3.2. Uses the `claude` command on your PATH (CLAUDE_BIN names another).

set -u
HERE="$(cd "$(dirname "$0")" && pwd -P)"
CLAUDE="${CLAUDE_BIN:-claude}"
MARKET="claude-safety-guards"
PLUGIN_ID="safety@$MARKET"
SOURCE="${CLAUDE_SAFETY_SOURCE:-marliechorgan/claude-safety-guards}"

say() { printf '%s\n' "$*"; }
die() { printf 'setup.sh: %s\n' "$*" >&2; exit 1; }
py()  { python3 -I -S "$@"; }

# The folder Claude Code installed the plugin into, or nothing when it is not installed.
installed_root() {
  py - "$HOME/.claude/plugins/installed_plugins.json" "$PLUGIN_ID" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    e = d["plugins"][sys.argv[2]]
    e = e if isinstance(e, list) else [e]
    print(e[0]["installPath"])
except Exception:
    pass
PY
}

need_claude() { command -v "$CLAUDE" >/dev/null 2>&1 || die "the '$CLAUDE' command is not on PATH; install Claude Code first"; }

# check: the doctor, then the self-test, both on the installed copy. Non-zero if either fails.
check() {
  local root rc=0
  root="$(installed_root)"
  [ -n "$root" ] && [ -d "$root/guards" ] || die "the plugin is not installed (run: bash setup.sh install)"
  say ""; py "$HERE/setup/doctor.py" || rc=1
  say ""; py "$HERE/setup/selftest.py" --root "$root" || rc=1
  return "$rc"
}

managed() {   # managed [--uninstall]: run the managed installer from the installed plugin copy
  local root; root="$(installed_root)"; [ -n "$root" ] && [ -f "$root/managed/install.sh" ] || root="$HERE"
  bash "$root/managed/install.sh" "$@"
}

WANT_MANAGED=0
CMD="${1:-}"; [ $# -gt 0 ] && shift
case "$CMD" in install|update|uninstall)
  for a in "$@"; do
    case "$a" in --managed) WANT_MANAGED=1 ;; *) die "unknown option $a (only --managed)" ;; esac
  done ;;
esac

case "$CMD" in
  install)
    need_claude
    if [ -n "$(installed_root)" ]; then
      say "The plugin is already installed; checking it. (To fetch a newer version: bash setup.sh update)"
    else
      "$CLAUDE" plugin marketplace list 2>/dev/null | grep -q "$MARKET" \
        || "$CLAUDE" plugin marketplace add "$SOURCE" || die "could not add the marketplace $SOURCE"
      "$CLAUDE" plugin install "$PLUGIN_ID" || die "could not install $PLUGIN_ID"
    fi
    [ "$WANT_MANAGED" = 0 ] || managed || die "the managed install did not finish; the plugin itself is installed"
    check || die "the install did not pass its checks (see above)"
    say ""; say "Installed and checked. Restart Claude Code so the hooks load." ;;
  update)
    need_claude
    [ -n "$(installed_root)" ] || die "the plugin is not installed (run: bash setup.sh install)"
    "$CLAUDE" plugin marketplace update "$MARKET" || die "could not refresh the marketplace"
    "$CLAUDE" plugin update "$PLUGIN_ID" || die "could not update $PLUGIN_ID"
    [ "$WANT_MANAGED" = 0 ] || managed || die "the managed re-install did not finish; the plugin itself is updated"
    check || die "the update did not pass its checks (see above)"
    say ""; say "Updated and checked. Restart Claude Code so the new hooks load." ;;
  uninstall)
    need_claude
    [ "$WANT_MANAGED" = 0 ] || managed --uninstall || die "the managed copy was not removed; nothing else changed"
    if [ -n "$(installed_root)" ]; then
      "$CLAUDE" plugin uninstall "$PLUGIN_ID" || die "could not uninstall $PLUGIN_ID"
    else
      say "The plugin was not installed."
    fi
    ! "$CLAUDE" plugin marketplace list 2>/dev/null | grep -q "$MARKET" \
      || "$CLAUDE" plugin marketplace remove "$MARKET" || say "NOTE: the marketplace entry $MARKET is still listed"
    say ""; say "Removed. What is still wired on this machine:"
    py "$HERE/setup/doctor.py" || true
    say "Your config (~/.config/claude-safety) was left in place. Claude Code deletes the plugin's own block log with the plugin; logs in ~/.local/state/claude-safety stay." ;;
  check)    check ;;
  doctor)   py "$HERE/setup/doctor.py" "$@" ;;
  selftest) py "$HERE/setup/selftest.py" "$@" ;;
  replay)   python3 "$HERE/test-kit/replay.py" --first-run "$@" ;;
  *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; [ -z "$CMD" ] || [ "$CMD" = -h ] || [ "$CMD" = --help ] || exit 1 ;;
esac
