#!/bin/bash
# trial.sh ROOT OLD_ROOT: each list with whole judge.py calls, once as it is (green wanted) and once on a planted copy (red wanted, for the
# reason planted). Red unless every line says ok.
R=$1; export OLD_ROOT=$2 JUDGE="${JUDGE:-1}"; F=$R/fuzz; T=$(mktemp -d /var/tmp/trialXXXX); bad=0
python3 "$F/plant_rules.py" "$R" "$T" || exit 1
one() { # NAME WANT ROOT LEAST TEXT COMMAND...: at least LEAST lines of all that it prints must hold TEXT
  local n=$1 w=$2 r=$3 least=$4 say=$5 rc=0 o=ok hits; shift 5
  ROOT=$r "$@" > "$T/out" 2>&1 || rc=$?
  hits=$(grep -c -- "$say" "$T/out" || true)
  [ $rc = "$w" ] && [ "$hits" -ge "$least" ] || { o=WRONG; bad=1; }
  echo "=== $n: exit $rc, wanted $w; $hits lines with '$say', wanted $least or more: $o"; tail -4 "$T/out" | cut -c1-300
}
one "ordinary, as it is" 0 "$R" 1 "newly refused beyond those: 0" python3 "$F/ordinary.py" 1/6
one "ordinary, planted alarm" 1 "$T/alarm" 3 "^NEW REFUSAL git," python3 "$F/ordinary.py" 1/6
one "random, as it is" 0 "$R" 1 "'serious guards': 0," python3 "$F/fuzz.py" guards /bin/bash 400 5 --show 3
one "random, planted loss" 1 "$T/loss" 5 "^=== SERIOUS git allows" python3 "$F/fuzz.py" guards /bin/bash 400 5 --show 100000
one "random, its own control" 0 "$R" 1 "red, as it must be" python3 "$F/fuzz.py" dropped /bin/bash 480 6
one "longest, as it is" 0 "$R" 1 "refused: 0$" python3 "$F/longest.py" "$R"
one "longest, planted alarm" 1 "$T/alarm" 1 " git .*exit 2  BLOCKED by git-guard .planted." python3 "$F/longest.py" "$T/alarm"
one "rows, as it is" 0 "$R" 1 ", 0 wrong$" python3 "$F/accept.py" /bin/bash /bin/zsh
one "rows, planted loss" 1 "$T/loss" 5 " git  *ran True  *refused now False .*WRONG$" python3 "$F/accept.py" /bin/bash /bin/zsh
exit $bad
