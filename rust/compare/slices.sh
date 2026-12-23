#!/bin/bash
# slices.sh GUARD SOURCE TOTAL PROCS OUTDIR [START]: one comparison in PROCS parts at once. Exit 1 if any part differs or did not finish.
g=$1 s=$2 n=$3 p=$4 o=$5 b=${6:-0}
mkdir -p "$o"
step=$(((n + p - 1) / p)) bad=0 pids=()
for ((k = b; k < b + n; k += step)); do
  python3 "$(dirname "$0")/guard.py" "$s" "$k" "$step" --guard "$g" --show 4 --diffs "$o/$s.jsonl" >"$o/$g-$s-$k.txt" 2>&1 &
  pids+=($!)
done
for x in "${pids[@]}"; do wait "$x" || bad=1; done
grep -h ' compared, ' "$o/$g-$s"-*.txt | sed 's/|.*//'
exit $bad
