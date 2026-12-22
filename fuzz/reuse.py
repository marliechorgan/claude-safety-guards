"""reuse.py: the last release's answers, taken over from an earlier run for the cases that are the same.

  python3 fuzz/reuse.py take BASE KEPT KIND K/N DISGUISED OUT
  python3 fuzz/reuse.py check OUT

BASE is the last release's checkout and KEPT a folder of answers BASE gave on this system (KEPT/KIND-*/old.jsonl, KIND is `cases` or
`unattended`). `take` writes to OUT the answers for this part's cases whose payload, variables and expectation are the same in BASE's
tests/ and here, all but one in twenty. test-kit/compare-runners.py then goes on where OUT stops: it judges the rest afresh, and
those one in twenty too. `check` compares these with the kept answers: another exit code, outcome, rule or second look is red. It also prints how many were reused.
Disguised commands are never taken over: they are named by their place in the list, which moves when a case is added.
"""
import glob
import importlib.util
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def runner():
    spec = importlib.util.spec_from_file_location("compare_runners", ROOT + "/test-kit/compare-runners.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def lines(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh]


def text(path):
    with open(path, "rb") as fh:
        return fh.read()


def take(base, kept, kind, part, disguised, out):
    mod = runner()
    k, n = map(int, part.split("/"))
    ids = [j[0] for j in mod.jobs(int(disguised))[k - 1::n]]
    have = {}
    for f in sorted(glob.glob("%s/%s-*/old.jsonl" % (kept, kind))):
        have.update({d["id"]: d for d in lines(f)})
    helpers = [os.path.basename(f) for f in glob.glob(ROOT + "/tests/config*.json")] + ["run_cases.py", "bounded.py"]
    changed = [h for h in helpers if not os.path.exists(base + "/tests/" + h) or text(base + "/tests/" + h) != text(ROOT + "/tests/" + h)]
    if set(changed) - {"bounded.py"}:                   # bounded.py only starts the programs; 0.6.5 has none
        print("nothing is taken over: %s changed since the last release" % ", ".join(sorted(changed)))
        have = {}
    cases, same = {}, []
    for i in ids:
        f, _, at = i.partition("#")
        if i not in have or not at or any(map(mod.no_answer, have[i]["guards"].values())):
            continue
        if f not in cases:
            cases[f] = [json.loads(text("%s/tests/%s" % (r, f))) if os.path.exists("%s/tests/%s" % (r, f)) else [] for r in (base, ROOT)]
        a, b = (c[int(at)] if int(at) < len(c) else None for c in cases[f])
        if a is not None and b is not None and all(a.get(x) == b.get(x) for x in ("payload", "env", "platforms", "expect")):
            same.append(i)
    again = set(random.Random(part).sample(same, max(5, len(same) // 20))) if len(same) >= 100 else set(same)
    for path, some in ((out, [i for i in same if i not in again]), (out + ".again", sorted(again))):
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(have[i]) + "\n" for i in some)
    print("this part: %d cases, %d taken over, %d judged afresh, %d of them to compare with their kept answer"
          % (len(ids), len(same) - len(again), len(ids) - len(same) + len(again), len(again)))


def check(out):
    now = {d["id"]: d for d in lines(out)}
    kept = lines(out + ".again")
    both = [(d["id"], g, r, now.get(d["id"], {}).get("guards", {}).get(g, {})) for d in kept for g, r in d["guards"].items()]
    bad = [x for x in both if any(x[2].get(f) != x[3].get(f) for f in ("code", "outcome", "class", "second_look"))]
    other = [x for x in both if x[2] != x[3] and x not in bad]
    for i, g, a, b in other[:5]:
        print("same answer, other words: %s %s: %s" % (i, g, json.dumps({f: (a.get(f), b.get(f)) for f in set(a) | set(b) if a.get(f) != b.get(f)})[:300]))
    for i, g, a, b in bad[:40]:
        print("NOT THE SAME %s %s: kept %s, now %s" % (i, g, json.dumps(a)[:300], json.dumps(b)[:300]))
    print("%d cases judged again, %d guard answers differ from the kept ones" % (len(kept), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit({"take": take, "check": check}[sys.argv[1]](*sys.argv[2:]))
