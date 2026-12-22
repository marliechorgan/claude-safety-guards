#!/bin/sh
# shadow-hook.sh LEDGER FOLDER GUARD.sh ... : the front of the shadow trial, for a hook marked "async": true.
#
# LEDGER is the ledger.jsonl of the guards that decide, FOLDER is where the trial keeps its own lines. It never prints and
# always exits 0, so it cannot decide a call. A script cannot tell whether its hook is marked async, so all the work is done
# in a detached child and this returns at once either way. Most calls end without starting Python:
#   - not a Bash or Monitor call: nothing.
#   - the machine is busy (1-minute load 80 or more): one "skipped" line.
#   - one call in ten, chosen by a checksum of the call's id: shadow.py judges it now.
#   - any other: 15 seconds later, shadow.py judges it only if a live guard refused it.
# No command text is written: a line holds the id, cut to [A-Za-z0-9_-]. test-kit/shadow.py says what it adds.
# SHADOW_TEST_LOAD and SHADOW_TEST_WAIT are for tests/test_shadow.py; they only change when this looks.
exec > /dev/null 2>&1
umask 077
LC_ALL=C
export LC_ALL
[ $# -ge 3 ] || exit 0
ledger=$1 folder=$2
shift 2
here=${0%/*}
payload=$(cat)

# The tool and the id. A quote inside the call's own text arrives as \", so only the call's real keys match.
found=$(printf '%s\n' "$payload" | sed -n 'h
s/.*[{,] *"tool_name" *: *"\([^"]*\)".*/tool \1/p
g
s/.*[{,] *"tool_use_id" *: *"\([^"]*\)".*/id \1/p')
case "$found" in
  "tool Bash"*|"tool Monitor"*) ;;
  *) exit 0 ;;
esac
id=$(printf '%s\n' "$found" | sed -n 's/^id //p' | tr -cd 'A-Za-z0-9_-' | cut -c1-80)
[ -n "$id" ] || exit 0

# From here on nobody waits for this: the child holds none of the hook's input or output.
(
trap '' HUP
judge() {   # judge sampled|refused GUARD...
  printf '%s' "$payload" | python3 -I -S "$here/shadow.py" hook "$folder" "$id" "$@"
  exit 0
}

load=${SHADOW_TEST_LOAD:-}
if [ -z "$load" ] && [ -r /proc/loadavg ]; then load=$(cat /proc/loadavg); fi
[ -n "$load" ] || load=$(sysctl -n vm.loadavg)
load=${load#"{ "}
load=${load%%.*}
if [ "$load" -ge 80 ]; then
  mkdir -p "$folder"
  printf '{"ts": "%s", "id": "%s", "what": "skipped"}\n' "$(date +%Y-%m-%dT%H:%M:%S%z)" "$id" >> "$folder/seen-$(date +%Y-%m-%d).jsonl"
  exit 0
fi

sum=$(printf '%s' "$id" | cksum)
[ $((${sum%% *} % 10)) -ne 0 ] || judge sampled "$@"

sleep "${SHADOW_TEST_WAIT:-15}"
tail -c 400000 "$ledger" | grep -F "\"tool_use_id\": \"$id\"" | grep -q '"verdict": "\(block\|absent\)"' || exit 0
judge refused "$@"
) < /dev/null &
exit 0
