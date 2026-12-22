"""test_reuse.py: what fuzz/reuse.py takes over and what it must not. No guard runs: the kept answers here are made up, one for each call.
Each check changes one thing in a copy of this checkout and looks at exactly which calls are then judged afresh."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile

import reuse

BAD = []


def say(ok, what, more=""):
    BAD.extend([] if ok else [what])
    print("%-5s %s%s" % ("ok" if ok else "WRONG", what, "" if ok else ": %s" % (more,)))


def copy(to):
    for part in ("tests", "test-kit"):
        shutil.copytree(reuse.HERE + "/" + part, to + "/" + part, ignore=shutil.ignore_patterns("__pycache__"))
    return to


def change(path, f):
    with open(path, encoding="utf-8") as fh:
        t = f(fh.read())
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(t)


def taken(base, kept, root, part="1/1"):
    """(ids taken over or in the sample, ids in the sample, all ids of the part, what was printed)"""
    out, said = kept + "/out.jsonl", io.StringIO()
    with contextlib.redirect_stdout(said):
        reuse.take(base, kept, "cases", part, 40, out, root)
    k, n = map(int, part.split("/"))
    a, b = ({d["id"] for d in reuse.lines(p)} for p in (out, out + ".again"))
    return a | b, b, set(reuse.calls(root, 40)[0][k - 1::n]), said.getvalue()


def main():
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
        base = copy(d + "/base")
        ids, made_of, _ = reuse.calls(base, 40)
        kept = d + "/kept"
        os.makedirs(kept + "/cases-1")
        rows = [{"id": i, "exit": 0, "guards": {"git-guard": {"outcome": "allow", "code": 0, "class": None, "second_look": "not-needed"}}, "command": ""} for i in ids]
        with open(kept + "/cases-1/new-judge.jsonl", "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in rows)

        got, again, every, _ = taken(base, kept, copy(d + "/same"))
        say(got == every == set(ids), "an unchanged checkout: every call is taken over or in the sample", len(every - got))
        say(len(again) == len(ids) // 20, "one in twenty is judged again", len(again))

        root = copy(d + "/case")
        f = root + "/tests/git-guard.cases.json"
        cases = json.loads(open(f, encoding="utf-8").read())
        n = next(i for i, c in enumerate(cases) if c["payload"].get("tool_name") == "Bash" and not c.get("env"))
        cases[n]["payload"]["tool_input"]["command"] += " # changed"
        change(f, lambda _: json.dumps(cases))
        got, _, every, _ = taken(base, kept, root)
        plain = {i for i in every - got if "#" in i}
        say(plain == {"git-guard.cases.json#%d" % n}, "a changed command: of the cases, only it is judged afresh", plain)

        root = copy(d + "/first")
        change(root + "/tests/git-guard.cases.json", lambda t: json.dumps([{"name": "new", "payload": {"tool_name": "Bash", "tool_input": {"command": "echo a new case"}}, "expect": "allow"}] + json.loads(t)))
        got, _, every, _ = taken(base, kept, root)
        plain = {i for i in every - got if "#" in i}
        say(plain == {"git-guard.cases.json#0"}, "a new case put first: the others are found in their new places", sorted(plain)[:5])

        users = {i for i in ids if "$TESTS/config.lease-block.json" in made_of[i]}
        root = copy(d + "/settings")
        change(root + "/tests/config.lease-block.json", lambda t: t + "\n")
        got, _, every, _ = taken(base, kept, root)
        say(users and every - got == users, "a changed settings file: exactly the calls that use it are judged afresh", (len(users), len(every - got)))
        root = copy(d + "/test-settings")
        change(root + "/tests/config.test.json", lambda t: t + "\n")
        say(not taken(base, kept, root)[0], "changed settings that every call uses: nothing is taken over")

        for c in reuse.CODE:
            root = copy(d + "/" + os.path.basename(c))
            change(root + "/" + c, lambda t: t + "\n")
            got, _, _, said = taken(base, kept, root)
            say(not got and c in said, "changed code, %s: nothing is taken over" % c, len(got))
        root = copy(d + "/names")
        change(root + "/tests/config-guard.gaps.cases.json", lambda t: t.replace('"name": "', '"name": "x ', 1))
        got, _, every, _ = taken(base, kept, root)
        say(got == every, "a case file that is only worded differently changes nothing", len(every - got))

        # the sample against answers judged now: right ones, and kept ones that were wrong
        def compare(wrong):
            _, again, _, _ = taken(base, kept, d + "/same")
            now = [dict(r, id=i) for i in ids for r in rows[:1]]
            with open(kept + "/out.jsonl", "w", encoding="utf-8") as fh:
                fh.writelines(json.dumps(r) + "\n" for r in now)
            change(kept + "/out.jsonl.again", lambda t: "".join(json.dumps(wrong(r)) + "\n" for r in map(json.loads, t.splitlines())))
            with contextlib.redirect_stdout(io.StringIO()):
                return reuse.check(kept + "/out.jsonl")
        first = []

        def one(r):
            first.append(r)
            return dict(r, guards={"git-guard": dict(r["guards"]["git-guard"], code=2, outcome="block")}) if len(first) == 1 else r
        say(compare(lambda r: r) == 0, "a sample that agrees is green")
        say(compare(one) == 1, "one wrong kept answer in the sample is red")
    print("%d wrong" % len(BAD))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
