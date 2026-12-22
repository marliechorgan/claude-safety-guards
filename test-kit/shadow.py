#!/usr/bin/env python3
"""shadow.py: run a new judge.py beside the guards that decide, and list where the two disagree.

  python3 -I -S test-kit/shadow.py hook GUARD.sh ... < payload      (from a hook marked "async": true)
  python3 -I -S test-kit/shadow.py report LIVE-LEDGER ... [--shadow DIR] [--show N]

`hook` hands the call to this copy's guards/judge.py with its log pointed at <log folder>/shadow, throws the answer away,
prints nothing and always exits 0, so it can never decide a call. It adds one line to shadow/seen-YYYY-MM-DD.jsonl: the
call's id, time, judge.py's exit code and a hash of the redacted command and folder, never the command. Only a hook that
names this file starts it: nothing in the environment does, and no shipped hook has it.

`report` compares those calls with the ledger.jsonl of the guards that decided. A ledger holds blocks, so a call with no
row there was let through. Rows are matched on the call's id where the ledger has one, else on the same hash within two
minutes. It lists, apart: calls blocked live and allowed in shadow, calls blocked in shadow and allowed live, refusals for
time on either side, and live blocks the shadow never saw (Claude Code may skip a later hook once an earlier one has
blocked; those are not agreement). A call that judge.py started and never finished is counted as killed, on either side, and
never as an answer. Exit 1 when anything blocked live was allowed in shadow, or nothing was compared.
Standard library only.
"""
import argparse
import glob
import hashlib
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNING = 600                   # a hook's longest life: a start older than this with no answer was killed
WINDOW = 120                    # seconds between a live row and the shadow's for the same command


def record_library():
    path = os.path.join(ROOT, "lib", "record.py")
    space = {"__name__": "record", "__file__": path}
    with open(path, encoding="utf-8") as fh:
        exec(compile(fh.read(), path, "exec"), space)
    return space


def key(subject, cwd):
    return hashlib.sha256(("%s\0%s" % (subject, cwd)).encode("utf-8", "replace")).hexdigest()[:16]


def shadow_folder():
    live = (os.environ.get("CLAUDE_SAFETY_LOG_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
            or os.path.join(os.path.expanduser("~"), ".local", "state", "claude-safety"))
    return os.path.join(live, "shadow")


def hook(args):
    raw = sys.stdin.buffer.read()
    folder = shadow_folder()
    os.makedirs(folder, exist_ok=True)
    code = subprocess.run([sys.executable, "-I", "-S", os.path.join(ROOT, "guards", "judge.py")] + args, input=raw,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ, CLAUDE_SAFETY_LOG_DIR=folder)).returncode
    lib = record_library()
    data = lib["parse"](raw.decode("utf-8", "replace"))
    ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    subject = lib["redact"](ti.get("command") or ti.get("file_path") or ti.get("url") or ti.get("path") or "", 120)
    ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    lib["append"](folder, "seen-%s.jsonl" % ts[:10], json.dumps({
        "ts": ts, "id": str(data.get("tool_use_id") or ""), "tool": str(data.get("tool_name") or ""), "exit": code,
        "key": key(subject, str(data.get("cwd") or ""))}))


def rows(pattern):
    for path in sorted(glob.glob(pattern)):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def seconds(row):
    return time.mktime(time.strptime(row["ts"][:19], "%Y-%m-%dT%H:%M:%S"))


def killed(folder):
    """{id: start row} of the calls judge.py began and wrote no answer for. One begun in the last 10 minutes may still be
    running, so it is left out of both."""
    ended = {r.get("tool_use_id") for r in rows(os.path.join(folder, "calls-*.jsonl"))}
    return {r["tool_use_id"]: r for r in rows(os.path.join(folder, "started-*.jsonl"))
            if r.get("tool_use_id") and r["tool_use_id"] not in ended and time.time() - seconds(r) > RUNNING}


def late(row):
    return row.get("outcome") == "refuse-time" or "[TOO_COMPLEX]" in row.get("reason", "")


def report(ledgers, folder, show):
    seen = list(rows(os.path.join(folder, "seen-*.jsonl")))
    cut_mine = killed(folder)
    cut_live = {}
    for path in ledgers:
        cut_live.update(killed(os.path.dirname(os.path.abspath(path))))
    if not seen:
        print("nothing in %s: the shadow hook has not run" % folder)
        return 1
    mine = {}
    for r in rows(os.path.join(folder, "ledger.jsonl")):
        if r.get("verdict") in ("block", "absent", "break"):
            mine.setdefault(r.get("tool_use_id"), []).append(r)
    start = min(map(seconds, seen)) - WINDOW
    live = [r for path in ledgers for r in rows(path) if r.get("verdict") in ("block", "absent") and seconds(r) >= start]
    by_id, by_key = {}, {}
    for r in live:
        if r.get("tool_use_id"):
            by_id.setdefault(r["tool_use_id"], []).append(r)
        else:
            by_key.setdefault(key(r.get("subject", ""), r.get("cwd", "")), []).append(r)
    kinds = {k: [] for k in ("BLOCKED LIVE, ALLOWED IN SHADOW", "ALLOWED LIVE, BLOCKED IN SHADOW", "A REFUSAL FOR TIME ON ONE SIDE")}
    used, allowed, blocked, no_answer = set(), 0, 0, 0
    for s in seen:
        if s["id"] in cut_live or s["id"] in cut_mine:
            no_answer += 1
            continue
        theirs = by_id.get(s["id"], []) if s["id"] else []
        theirs = theirs + [r for r in by_key.get(s["key"], []) if abs(seconds(r) - seconds(s)) <= WINDOW]
        used.update(map(id, theirs))
        ours = mine.get(s["id"], []) if s["exit"] else []
        if bool(theirs) == bool(s["exit"]):
            blocked, allowed = blocked + bool(theirs), allowed + (not theirs)
            continue
        kind = "BLOCKED LIVE, ALLOWED IN SHADOW" if theirs else "ALLOWED LIVE, BLOCKED IN SHADOW"
        if (theirs or ours) and all(map(late, theirs or ours)):
            kind = "A REFUSAL FOR TIME ON ONE SIDE"
        kinds[kind].append((s, theirs or ours))
    unseen = [r for r in live if id(r) not in used]
    print("%d calls judged in shadow: %d allowed by both, %d blocked by both" % (len(seen), allowed, blocked))
    for kind, found in kinds.items():
        print("%s: %d" % (kind, len(found)))
        for s, why in found[:show]:
            print("  %s %s %s | %s" % (s["ts"], s["tool"], s["id"], "; ".join(
                "%s: %s" % (r["guard"], str(r.get("reason", ""))[:140]) for r in why) or "exit %s, no row" % s["exit"]))
    print("killed before an answer: %d live, %d in shadow (%d of the calls above, not compared)" % (
        len(cut_live), len(cut_mine), no_answer))
    print("live blocks the shadow never saw: %d (not counted as agreement)" % len(unseen))
    return 1 if kinds["BLOCKED LIVE, ALLOWED IN SHADOW"] else 0


def main(argv):
    if argv[:1] == ["hook"]:
        try:
            hook(argv[1:])
        finally:
            os._exit(0)         # whatever went wrong: this never decides a call
    ap = argparse.ArgumentParser(description="Compare the shadow's answers with the guards that decided.")
    ap.add_argument("what", choices=("report",))
    ap.add_argument("ledgers", nargs="+")
    ap.add_argument("--shadow", default=shadow_folder())
    ap.add_argument("--show", type=int, default=40)
    a = ap.parse_args(argv)
    return report(a.ledgers, a.shadow, a.show)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
