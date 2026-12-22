#!/bin/bash
# gate-planted.sh: random scripts and ordinary commands on two planted copies (fuzz/plant_rules.py). Each must be red, and for the planted reason.
T=$(mktemp -d /var/tmp/plantedXXXX); bad=0
python3 "$ROOT/fuzz/plant_rules.py" "$ROOT" "$T" || exit 1
one() { # NAME ROOT LEAST TEXT COMMAND...
  local n=$1 r=$2 least=$3 say=$4 rc=0 hits; shift 4
  ROOT=$r "$@" > "$T/out" 2>&1 || rc=$?
  hits=$(grep -c -- "$say" "$T/out" || true)
  if [ $rc = 1 ] && [ "$hits" -ge "$least" ]; then echo "ok    $n: red, $hits lines with '$say'"; else echo "WRONG $n: exit $rc, $hits lines with '$say', wanted 1 and $least or more"; tail -5 "$T/out" | cut -c1-300; bad=1; fi
}
one "a lost refusal, random scripts" "$T/loss" 3 "^=== SERIOUS git allows" python3 "$ROOT/fuzz/fuzz.py" guards /bin/bash 200 7 --show 100000
one "a false alarm, ordinary commands" "$T/alarm" 1 "^NEW REFUSAL git," python3 "$ROOT/fuzz/ordinary.py" 1/18
exit $bad
