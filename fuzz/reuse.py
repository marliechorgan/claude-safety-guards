"""reuse.py: the last release's answers, taken over from the round that released it, for the calls that are the same.

  python3 fuzz/reuse.py take BASE KEPT KIND K/N DISGUISED OUT [ROOT]
  python3 fuzz/reuse.py check OUT

BASE is the last release's checkout. KEPT holds the answers BASE gave through judge.py on this system, KEPT/KIND-*/new-judge.jsonl, where
KIND is `cases` or `unattended`. ROOT is the checkout whose cases are judged, this one if it is not given.

`take` writes to OUT the kept answers for this part's calls, all but one in twenty. A call is the same when its guards, its payload, its
variables and the text of every settings file it uses are the same, wherever it stands in the lists. Nothing is taken over when the
code that judges and compares has changed (CODE). test-kit/compare-runners.py then goes on where OUT stops: it judges the rest afresh,
and those one in twenty too. `check` compares them with the kept answers: another exit code, outcome, rule or second look is red.
So kept answers that are wrong in general are found. A single wrong one is found one time in twenty.
"""
import glob
import hashlib
import importlib.util
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE = ("test-kit/compare-runners.py", "test-kit/disguises.py", "tests/run_cases.py", "tests/bounded.py")
SAME = ("code", "outcome", "class", "second_look")


def lines(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh]


def text(path):
    if not os.path.exists(path):
        return b"(not there)"
    with open(path, "rb") as fh:
        return fh.read()


def calls(root, disguised):
    """([id], {id: what the call is made of}, the comparison program) for a checkout, read by its own program."""
    spec = importlib.util.spec_from_file_location("compare_runners", root + "/test-kit/compare-runners.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ids, made_of = [], {}
    for name, guards, data, env in mod.jobs(int(disguised)):
        whole = json.dumps([guards, data, env], sort_keys=True)
        used = {"config.test.json"} | set(re.findall(r"\$TESTS/([\w./-]+)", whole))
        ids.append(name)
        made_of[name] = whole + "".join("\n%s %s" % (f, hashlib.sha256(text(root + "/tests/" + f)).hexdigest()) for f in sorted(used))
    return ids, made_of, mod


def take(base, kept, kind, part, disguised, out, root=HERE):
    k, n = map(int, part.split("/"))
    ids, now, mod = calls(root, disguised)
    ids = ids[k - 1::n]
    have = {}
    changed = [f for f in CODE if text(base + "/" + f) != text(root + "/" + f)]
    if changed:
        print("nothing is taken over: %s changed since the last release" % ", ".join(changed))
    else:
        _, then, _ = calls(base, disguised)
        for f in sorted(glob.glob("%s/%s-*/new-judge.jsonl" % (kept, kind))):
            for d in lines(f):
                if d["id"] in then and not any(map(mod.no_answer, d["guards"].values())):
                    have[then[d["id"]]] = d
    same = [i for i in ids if now[i] in have]
    again = set(random.Random(part).sample(same, max(5, len(same) // 20))) if len(same) >= 100 else set(same)
    for path, some in ((out, [i for i in same if i not in again]), (out + ".again", sorted(again))):
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(dict(have[now[i]], id=i)) + "\n" for i in some)
    print("this part: %d calls, %d taken over, %d judged afresh, %d of them to compare with their kept answer"
          % (len(ids), len(same) - len(again), len(ids) - len(same) + len(again), len(again)))
    return 0


def check(out):
    now = {d["id"]: d for d in lines(out)}
    kept = lines(out + ".again")
    bad = [(d["id"], g, r, now.get(d["id"], {}).get("guards", {}).get(g, {})) for d in kept for g, r in d["guards"].items()]
    bad = [x for x in bad if any(x[2].get(f) != x[3].get(f) for f in SAME)]
    for i, g, a, b in bad[:40]:
        print("NOT THE SAME %s %s: kept %s, now %s" % (i, g, *({f: x.get(f) for f in SAME} for x in (a, b))))
    print("%d calls judged again, %d guard answers differ from the kept ones" % (len(kept), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit({"take": take, "check": check}[sys.argv[1]](*sys.argv[2:]))
