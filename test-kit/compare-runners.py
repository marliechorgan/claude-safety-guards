#!/usr/bin/env python3
"""compare-runners.py: does judge.py give every guard's answer that guard-run.sh gives, on every case?

  python3 test-kit/compare-runners.py run ROOT --runner guard-run|judge --out FILE [--part K/N] [--workers W]
                                      [--unattended] [--disguised N] [--texts FILE]
  python3 test-kit/compare-runners.py diff OLD NEW

`run` hands every case in tests/*.cases.json (of this repo) to the guards in ROOT, all seven for a shell command as the
hooks do, and writes one line per case: each guard's outcome, class, reason and log fields, read from the rows it logged.
ROOT may be another checkout, so an older release can be compared. It goes on where FILE stops, and does a case again
when a guard refused it for time (a busy machine does that; the answer it gives with time to spare is the one to
compare). --disguised N adds N commands made from the cases by the disguise stages in disguises.py, chosen with a fixed
seed. --texts judges the shell commands in FILE instead, a JSON list of [name, command]. `diff` lists every answer that differs, in both directions. Only exit 2 is a refusal. It exits 1 when
anything OLD refuses is not refused in NEW, a crash included, when a case or a log row is missing, when OLD refuses too little, or, with --same, when NEW refuses more. Nothing in a case is executed. Standard library only.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import glob
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(os.path.dirname(HERE), "tests")
sys.path.insert(0, TESTS)
import bounded  # noqa: E402
from run_cases import expand  # noqa: E402

SHELL = ["command-guard", "config-guard", "egress-guard", "git-guard", "listen-bind-guard", "icloud-walk-guard",
         "credential-guard"]
FIELDS = ("outcome", "rc", "class", "via", "second_look", "override", "event", "tool", "unattended", "reason", "subject")
# A guard that ran out of time has not answered. "Could not be judged in pieces (... could not be read)" is an answer.
TIME = re.compile(r"judging it took longer than|more time than is left|takes too long|too busy to finish|was stopped before it finished|did not finish in the time|did not finish judging|did not finish within")
STOPS = ("block", "refuse-time", "refuse-integrity", "break")


def jobs(disguised):
    """[(id, guards, payload, env)]"""
    out, commands = [], []
    for f in sorted(glob.glob(os.path.join(TESTS, "*.cases.json"))):
        guard = os.path.basename(f).split(".")[0]
        if guard not in SHELL:
            continue
        with open(f, encoding="utf-8") as fh:
            found = json.load(fh)
        for i, c in enumerate(found):
            if sys.platform not in c.get("platforms", [sys.platform]):
                continue
            data = c["payload"]
            shell = data.get("tool_name") in ("Bash", "Monitor")
            out.append(("%s#%d" % (os.path.basename(f), i), SHELL if shell else [guard], data, c.get("env") or {}))
            if shell and not c.get("env") and isinstance((data.get("tool_input") or {}).get("command"), str):
                commands.append(data)
    if disguised:
        spec = importlib.util.spec_from_file_location("disguises", os.path.join(HERE, "disguises.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        made = [("%s:%s" % (name, n), data, text) for n, data in enumerate(commands)
                for name, text in mod.variants(data["tool_input"]["command"]) if len(text) < 100000]
        for name, data, text in random.Random(20261221).sample(made, min(disguised, len(made))):
            out.append((name, SHELL, dict(data, tool_input=dict(data["tool_input"], command=text)), {}))
    return out


def texts(path):
    """The commands of a list, judged by every guard as a Bash call."""
    with open(path, encoding="utf-8") as fh:
        return [(name, SHELL, {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}, {})
                for name, command in json.load(fh)]


def codes_of(got, codes, judge):
    """What Claude Code sees of each guard: 2 refuses, 0 allows, anything else lets the call run. judge.py ends once for all of its
    guards, so a refusal that one of them lost would hide behind another's: there each guard's own row says what it answered,
    and the rows must agree with the way the program ended."""
    if not judge:
        return dict(zip(got, codes))
    said = {x: 2 if r["outcome"] in STOPS else 0 for x, r in got.items()}
    return said if codes[0] == max(said.values()) else {x: "exit %s, rows %s" % (codes[0], max(said.values())) for x in got}


def no_answer(g):
    return g.get("outcome") == "no row" or not g.get("meant") and g.get("code") == 2 and bool(TIME.search(g.get("reason", "")))


def rows(folder, want, wait=60):
    end = time.monotonic() + wait
    while True:
        got = []
        for f in glob.glob(os.path.join(folder, "calls-*.jsonl")):
            with open(f, encoding="utf-8") as fh:
                got += [json.loads(line) for line in fh.read().splitlines()]
        if len(got) >= want or time.monotonic() > end:
            break
        time.sleep(0.05)
    led = os.path.join(folder, "ledger.jsonl")
    if os.path.exists(led):
        with open(led, encoding="utf-8") as fh:
            got += [json.loads(line) for line in fh.read().splitlines()]
    return got


def run(a):
    root = os.path.abspath(a.root)
    done = {}
    if os.path.exists(a.out):
        with open(a.out, encoding="utf-8") as fh:
            done = {d["id"]: d for d in map(json.loads, fh)}
    late = {i for i, d in done.items() if any(map(no_answer, d["guards"].values())) and d.get("tries", 1) < a.tries}
    k, n = map(int, a.part.split("/"))
    todo = [j for j in (texts(a.texts) if a.texts else jobs(a.disguised))[k - 1::n] if j[0] not in done or j[0] in late]
    base = tempfile.mkdtemp(prefix="compare-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None)
    stop = time.monotonic() + a.seconds

    def one(job):
        name, guards, data, extra = job
        if time.monotonic() > stop:
            return None
        spot = tempfile.mkdtemp(prefix="c", dir=base)
        home, cwd, logs, tmp = (os.path.join(spot, d) for d in ("home", "work", "logs", "tmp"))
        for d in (home, cwd, logs, tmp):
            os.makedirs(d)
        env = {"HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin", "TMPDIR": tmp,
               "CLAUDE_SAFETY_LOG_DIR": logs, "CLAUDE_SAFETY_CONFIG": os.path.join(TESTS, "config.test.json")}
        env.update({k: v.replace("$TESTS", TESTS) for k, v in extra.items()})
        if a.unattended:
            env["CLAUDE_SAFETY_UNATTENDED"] = "1"
        data = expand(data, home, cwd)
        data.setdefault("cwd", cwd)
        text = json.dumps(data).encode()
        g = os.path.join(root, "guards")
        if a.runner == "judge":
            cmds = [["python3", "-I", "-S", g + "/judge.py"] + [x + ".sh" for x in guards]]
        else:
            cmds = [["bash", g + "/guard-run.sh", g + "/%s.sh" % x, "--hook-timeout", str(a.hook_timeout)] for x in guards]
        with contextlib.ExitStack() as stack:
            ps = [stack.enter_context(bounded.started(c, out=subprocess.DEVNULL, env=env, cwd=cwd)) for c in cmds]
            for p in ps:
                try:
                    p.stdin.write(text)
                    p.stdin.close()
                except BrokenPipeError:
                    pass
            codes = [p.wait() for p in ps]
            found = rows(logs, len(guards), 60)
        got = {x: {"outcome": "no row"} for x in guards}
        count = collections.Counter(r["guard"] for r in found if "second_look" in r)
        for r in found:                             # the call row, then what the ledger adds; an override row has neither
            x = r["guard"][:-3] if r["guard"].endswith(".sh") else r["guard"]
            if x in got and ("outcome" in r or r.get("verdict") == "override" or r.get("action") == "override"):
                got[x].update({f: str(r[f]).replace(spot, "$BASE") for f in FIELDS if f in r and ("outcome" in r or f == "reason")})
        for x, code in codes_of(got, codes, a.runner == "judge").items():
            if "CLAUDE_SAFETY_BUDGET_SECONDS" in extra:
                got[x]["meant"] = True              # the case lowers the limit itself: running out of time is its answer
            got[x]["code"] = code
            if count[x + ".sh"] != 1:
                got[x]["rows"] = count[x + ".sh"]
        shutil.rmtree(spot, ignore_errors=True)
        cmd = (data.get("tool_input") or {}).get("command")
        return {"id": name, "exit": 2 if 2 in codes else 0, "guards": got, "tries": done.get(name, {}).get("tries", 0) + 1,
                "first_late": done.get(name, {}).get("first_late", sum(map(no_answer, got.values()))),
                "command": str(cmd)[:160].replace(spot, "$BASE")}

    fresh = 0
    try:
        for turn in range(a.tries):                 # what got no answer is asked again, one at a time
            again = todo if not turn else [j for j in todo if j[0] in done and any(map(no_answer, done[j[0]]["guards"].values()))]
            with concurrent.futures.ThreadPoolExecutor(a.workers if not turn else 1) as pool:
                for r in pool.map(one, again):
                    if r:
                        done[r["id"]] = r
                        fresh += not turn
    finally:
        shutil.rmtree(base, ignore_errors=True)
        with open(a.out + ".new", "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(d) + "\n" for d in done.values())
        os.replace(a.out + ".new", a.out)
    slow = sum(any(map(no_answer, d["guards"].values())) for d in done.values())
    print("%d cases judged now, %d left in this part, %d in the file, %d of them still without an answer in time"
          % (fresh, len(todo) - fresh, len(done), slow))
    print("out of time when first asked: %d of %d guard answers" % (sum(d["first_late"] for d in done.values()), sum(len(d["guards"]) for d in done.values())))
    return 0


def diff(a):
    sides = []
    for path in (a.old, a.new):
        with open(path, encoding="utf-8") as fh:
            sides.append({d["id"]: d for d in map(json.loads, fh)})
    old, new = sides
    crashes = {side: [(i, g, r["code"]) for i, d in data.items() for g, r in d["guards"].items() if r.get("code") not in (0, 2)]
               for side, data in (("before", old), ("now", new))}
    silent = {side: [(i, g) for i, d in data.items() for g, r in d["guards"].items() if r.get("outcome") == "no row"]
              for side, data in (("before", old), ("now", new))}
    unanswered = {side: [(i, g) for i, d in data.items() for g, r in d["guards"].items() if no_answer(r)] for side, data in (("before", old), ("now", new))}
    kinds = collections.OrderedDict((k, []) for k in ("BLOCKED BEFORE, ALLOWED NOW", "ALLOWED BEFORE, BLOCKED NOW",
                                                      "NO ANSWER IN TIME ON ONE SIDE", "SAME ANSWER, ANOTHER ROW"))
    verdicts = stops = 0
    for i in sorted(set(old) & set(new)):
        for g in sorted(set(old[i]["guards"]) | set(new[i]["guards"])):
            x, y = old[i]["guards"].get(g, {"outcome": "no row"}), new[i]["guards"].get(g, {"outcome": "no row"})
            verdicts += 1
            stops += x.get("code") == 2
            if x == y:
                continue
            was, now = x.get("code") == 2, y.get("code") == 2       # only exit 2 is a refusal: a crash lets the call run
            fields = {f: (x.get(f), y.get(f)) for f in sorted(set(x) | set(y)) if x.get(f) != y.get(f)}
            if no_answer(x) != no_answer(y):
                kind = "NO ANSWER IN TIME ON ONE SIDE"
            elif was and not now:
                kind = "BLOCKED BEFORE, ALLOWED NOW"
            elif now and not was:
                kind = "ALLOWED BEFORE, BLOCKED NOW"
            else:
                kind = "SAME ANSWER, ANOTHER ROW"
            kinds[kind].append((i, g, fields, old[i]["command"]))
        if old[i]["exit"] == 2 and new[i]["exit"] != 2 and not any(map(no_answer, old[i]["guards"].values())):
            kinds["BLOCKED BEFORE, ALLOWED NOW"].append((i, "the whole call", {}, old[i]["command"]))
    only = [len(set(old) - set(new)), len(set(new) - set(old))]
    print("%d cases in both files, %d guard answers compared, %d of them blocks before" % (
        len(set(old) & set(new)), verdicts, stops))
    print("cases in one file only: %d old, %d new" % tuple(only))
    for kind, found in kinds.items():
        print("%s: %d" % (kind, len(found)))
        for i, g, fields, cmd in found[:a.show]:
            print("  %s %s %s | %s" % (i, g, json.dumps(fields)[:400], cmd))
    for side in ("before", "now"):
        print("ended in neither 0 nor 2, %s: %d %s" % (side, len(crashes[side]), crashes[side][:10]))
        print("never answered in time, %s: %d %s" % (side, len(unanswered[side]), unanswered[side][:10]))
        print("no row in the log, %s: %d %s" % (side, len(silent[side]), silent[side][:10]))
    red = [why for why, bad in (("a refusal was lost", kinds["BLOCKED BEFORE, ALLOWED NOW"]), ("a case is in one file only", any(only)),
                                ("fewer than %d refusals before" % a.least, stops < a.least), ("a row is missing", silent["before"] or silent["now"]),
                                ("a case never got an answer in time", unanswered["before"] or unanswered["now"]),
                                ("a guard ended in neither 0 nor 2", crashes["now"]),
                                ("more is refused than before", a.same and kinds["ALLOWED BEFORE, BLOCKED NOW"])) if bad]
    print("RED: " + "; ".join(red) if red else "green")
    return 1 if red else 0


def main(argv):
    ap = argparse.ArgumentParser(description="Compare two runners, or two releases, on every test case.")
    sub = ap.add_subparsers(dest="what", required=True)
    r = sub.add_parser("run")
    r.add_argument("root")
    r.add_argument("--runner", choices=("judge", "guard-run"), required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--part", default="1/1")
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--tries", type=int, default=6, help="how often a case without an answer in time is judged at most, over all runs")
    r.add_argument("--hook-timeout", type=int, default=600, help="seconds, as in hooks/hooks.json")
    r.add_argument("--seconds", type=float, default=520, help="start no new case after this long")
    r.add_argument("--unattended", action="store_true")
    r.add_argument("--disguised", type=int, default=0)
    r.add_argument("--texts", help="judge the commands of this list instead of the test cases")
    d = sub.add_parser("diff")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--show", type=int, default=40)
    d.add_argument("--least", type=int, default=1, help="how many refusals the old side must hold for this to show anything")
    d.add_argument("--same", action="store_true", help="a refusal that OLD does not give is an error too")
    a = ap.parse_args(argv)
    return run(a) if a.what == "run" else diff(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
