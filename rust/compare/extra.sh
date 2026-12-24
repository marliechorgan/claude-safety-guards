#!/bin/bash
# extra.sh GUARD OUTDIR [PROCS]: the commands of extra.py and extra_more.py for one guard, and which of its lines nothing has reached.
g=$1 o=$2 p=${3:-5}
mkdir -p "$o"
cd "$(dirname "$0")/.." || exit 2
n=$(python3 -c "import sys; sys.path.insert(0, 'compare'); import inputs; inputs.set_guard('$g'); print(len(inputs.take('extra', 0, 10**6)))")
step=$((n / p + 1))
touch "$o/$g.lines"
for ((k = 0; k < p; k++)); do
  cp "$o/$g.lines" "$o/$g.$k.lines"
  python3 compare/guard.py extra $((k * step)) $step --guard "$g" --show 40 --diffs "$o/$g.jsonl" --lines "$o/$g.$k.lines" >"$o/$g-$k.txt" 2>&1 &
done
wait
sort -un "$o/$g".*.lines -o "$o/$g.lines"
cat "$o/$g"-*.txt | grep -v '^\.\.\.\|^lines of'
