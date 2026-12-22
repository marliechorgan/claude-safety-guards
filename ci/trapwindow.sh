#!/bin/bash
# Does a background subshell killed at once run its parent's TERM and EXIT traps? (guard-run.sh's watchdog is one.)
# usage: BASH trapwindow.sh ROUNDS
W="$(mktemp -d)"; : > "$W/in"
main=$BASHPID
note() { echo "$1 trap ran in the child" >> "$W.log"; }
trap '[ "$BASHPID" = "$main" ] || note EXIT' EXIT
_stopped() { [ "$BASHPID" = "$main" ] || note TERM; exit 143; }
trap _stopped TERM
: > "$W.log"
for ((i = 0; i < $1; i++)); do
  ( sp=""; trap '[ -n "$sp" ] && kill "$sp"; exit 0' TERM; sleep 1 & sp=$!; wait "$sp" ) < /dev/null > /dev/null 2>&1 &
  wd=$!
  [ $((i % 3)) = 0 ] || for ((k = 0; k < (i % 40) * 20; k++)); do :; done
  kill "$wd" 2> /dev/null
  { wait "$wd"; } 2> /dev/null
done
echo "bash $BASH_VERSION, $1 rounds:"; sort "$W.log" | uniq -c
rm -f "$W/in" "$W.log"; rmdir "$W"
