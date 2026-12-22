#!/usr/bin/env python3
"""shadow.py: judge real calls with this copy's judge.py beside the guards that decide, and list where the two disagree.

  python3 -I -S test-kit/shadow.py hook FOLDER ID sampled|refused GUARD.sh ... < payload     (test-kit/shadow-hook.sh runs it)
  python3 -I -S test-kit/shadow.py report LIVE-LEDGER ... --shadow FOLDER [--show N]

`hook` hands the call to guards/judge.py with its logs off, throws the answer away, prints nothing and always exits 0, so it
can never decide a call. It writes to FOLDER/seen-YYYY-MM-DD.jsonl (mode 600) a "begin" line before and an "end" line after:
the call's id, how it was chosen, judge.py's exit code, each guard that refused with its class, and a hash of the redacted
command and folder, keyed with a random key kept in FOLDER/key (mode 600). No text of the command is kept, plain or redacted.
The line also says where the settings came from: a hook in your own settings is not told a plugin's data folder, so settings
kept only there are not seen, and a difference may be theirs.

`report` compares those calls with the ledger.jsonl of the guards that decided, on the call's id where the ledger has one,
else on the same keyed hash within two minutes. A ledger holds refusals; the calls-*.jsonl beside it say that a call was
judged, and by which version. Only calls the live guards judged in this copy's own version are compared: another version may
give another answer for its own reasons. What is no answer is counted apart, with the reason. The bar is 2,000 compared calls
and no refusal lost. Exit 1 when a call refused live was allowed here, or nothing was compared.
Standard library only.
"""
import argparse
import glob
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNING = 600                   # a hook's longest life: a beginning older than this with no end was killed
WINDOW = 120                    # seconds between a live row and the shadow's for the same command, when there is no id
ENOUGH = 2000                   # compared calls below which the report says it is too early to tell
LOST, GUARD_LOST, FOR_TIME = "REFUSED LIVE, ALLOWED IN SHADOW", "BOTH REFUSED, A LIVE GUARD'S REFUSAL MISSING", "A REFUSAL FOR TIME ON ONE SIDE"
REFUSED = re.compile(r"^(?:The refusal below is also for: ([a-z, -]+)\.\n)?(?:Judged as [^\n]*\n)?BLOCKED by ([a-z-]+) \[([A-Za-z_-]{1,40})\]", re.M)


def record_library():
    path = os.path.join(ROOT, "lib", "record.py")
    space = {"__name__": "record", "__file__": path}
    with open(path, encoding="utf-8") as fh:
        exec(compile(fh.read(), path, "exec"), space)
    return space


def version():
    """This copy's version, read the way lib/record.py reads the live one's."""
    for name in ("VERSION", os.path.join(".claude-plugin", "plugin.json")):
        try:
            with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
                text = fh.read()
            return str(json.loads(text).get("version") or "") if name.endswith(".json") else text.strip()
        except (OSError, ValueError):
            pass
    return ""


def secret(folder, make):
    """The random key, made once. Two hooks at once: one link wins and both read that one."""
    path = os.path.join(folder, "key")
    if make and not os.path.exists(path):
        mine = "%s.%d" % (path, os.getpid())
        fd = os.open(mine, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, os.urandom(32))
        os.close(fd)
        try:
            os.link(mine, path)
        except FileExistsError:
            pass
        os.unlink(mine)
    with open(path, "rb") as fh:
        return fh.read()


def keyed(key, subject, cwd):
    return hmac.new(key, ("%s\0%s" % (subject, cwd)).encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:24]


def add(folder, row):
    """One write to a file opened for appending, so two hooks at once cannot mix their lines."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    fd = os.open(os.path.join(folder, "seen-%s.jsonl" % ts[:10]), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK, 0o600)
    try:
        os.write(fd, (json.dumps(dict({"ts": ts}, **row)) + "\n").encode())
    finally:
        os.close(fd)


def refusals(text, guards):
    """[[guard, class]] in judge.py's message. Only guards it was given, and only a class written in their own files, so no
    text of the call can get into a line."""
    words = set()
    for name in ["judge.py"] + [os.path.basename(g) for g in guards]:
        try:
            with open(os.path.join(ROOT, "guards", name), encoding="utf-8") as fh:
                words |= set(re.findall(r"[A-Za-z_-]+", fh.read()))
        except OSError:
            pass
    known = {os.path.basename(g).replace(".sh", "") for g in guards} | {"judge"}
    found = {(name, cls) for others, first, cls in REFUSED.findall(text) for name in others.split(", ") + [first]}
    return sorted([n, c if c in words else "other"] for n, c in found if n in known)


def settings_from():
    """(where the settings come from, the variable that keeps them in force): judge.py runs without CLAUDE_PLUGIN_DATA here,
    so that nothing is logged there, and settings found through it are handed over by name."""
    given, data = os.environ.get("CLAUDE_SAFETY_CONFIG"), os.environ.get("CLAUDE_PLUGIN_DATA")
    if given and os.path.isfile(given):
        return "given", {}
    if data and os.path.isfile(os.path.join(data, "config.json")):
        return "plugin data", {"CLAUDE_SAFETY_CONFIG": os.path.join(data, "config.json")}
    home = os.path.isfile(os.path.expanduser("~/.config/claude-safety/config.json"))
    return ("home" if home else "built-in"), {}


def hook(folder, call, how, guards):
    os.umask(0o077)
    raw = sys.stdin.buffer.read()
    os.makedirs(folder, mode=0o700, exist_ok=True)
    row = {"id": re.sub("[^A-Za-z0-9_-]", "", call)[:80], "how": how}
    add(folder, dict(row, what="begin"))
    start = time.monotonic()
    where, keep = settings_from()
    p = subprocess.run([sys.executable, "-I", "-S", os.path.join(ROOT, "guards", "judge.py")] + guards, input=raw,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=dict(os.environ, CLAUDE_SAFETY_LOG_DIR="/dev/null/none", CLAUDE_PLUGIN_DATA="/dev/null/none", **keep))
    ms = int((time.monotonic() - start) * 1000)
    why = refusals(p.stderr.decode("utf-8", "replace"), guards) if p.returncode else []
    try:
        lib = record_library()
        data = lib["parse"](raw.decode("utf-8", "replace"))
        ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
        row["key"] = keyed(secret(folder, True), lib["redact"](ti.get("command") or "", 120), str(data.get("cwd") or ""))
    except Exception:
        pass                    # without the hash the id still matches
    add(folder, dict(row, what="end", exit=p.returncode, refused=why, asked=bool(p.stdout), ms=ms, settings=where,
                     guards=[os.path.basename(g) for g in guards]))


def rows(pattern):
    for path in sorted(glob.glob(pattern)):
        try:
            fh = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict) and r.get("ts"):
                    yield r


def times(what, found):
    found = sorted(found)
    if found:
        print("  %s: median %.2f s, 95 in 100 under %.2f s, longest %.2f s" % (
            what, found[len(found) // 2] / 1000, found[len(found) * 95 // 100] / 1000, found[-1] / 1000))


def seconds(row):
    return time.mktime(time.strptime(row["ts"][:19], "%Y-%m-%dT%H:%M:%S"))


def report(ledgers, folder, show):
    ends, begins, skipped = {}, {}, set()
    first = None
    for r in rows(os.path.join(folder, "seen-*.jsonl")):
        first = min(first or seconds(r), seconds(r))
        if r.get("what") == "skipped":
            skipped.add(r["id"])
        elif r.get("what") == "begin":
            begins[r["id"]] = r
        elif r.get("what") == "end":
            ends[r["id"]] = r
    if first is None:
        print("NOTHING COMPARED: no lines in %s, the shadow hook has not run" % folder)
        return 1
    cut = [i for i in begins if i not in ends and time.time() - seconds(begins[i]) > RUNNING]
    # The live side: refusals by call. A newer release also logs starts, so a call killed there is known and is no answer.
    by_id, by_key, cut_live, live = {}, {}, set(), []
    judged, took, nameless, mine = {}, {}, 0, version()
    ours = {g for s in ends.values() for g in s.get("guards", [])}
    try:
        key = secret(folder, False)
    except OSError:
        key = None
    for path in ledgers:
        beside = os.path.dirname(os.path.abspath(path))
        ended = set()
        for r in rows(os.path.join(beside, "calls-*.jsonl")):
            i = re.sub("[^A-Za-z0-9_-]", "", r.get("tool_use_id") or "")[:80]
            ended.add(r.get("tool_use_id"))
            if i in ends and (not ours or r.get("guard") in ours):
                judged[i] = r.get("version") or "?"
                took[i] = max(took.get(i, 0), (r.get("ms") or {}).get("total") or 0)
        cut_live |= {r.get("tool_use_id") for r in rows(os.path.join(beside, "started-*.jsonl"))
                     if r.get("tool_use_id") not in ended and time.time() - seconds(r) > RUNNING}
        for r in rows(path):
            if r.get("verdict") not in ("block", "absent") or r.get("tool") not in ("Bash", "Monitor") or seconds(r) < first - WINDOW \
                    or ours and r.get("guard") not in ours | {"guard-run.sh", "judge.py"}:
                continue
            if not r.get("tool_use_id") and "tool_use_id" in r:
                nameless += 1               # no call of a session: a guard run by hand or by a test
                continue
            live.append(r)
            if r.get("tool_use_id"):
                by_id.setdefault(re.sub("[^A-Za-z0-9_-]", "", r["tool_use_id"])[:80], []).append(r)
            elif key:
                by_key.setdefault(keyed(key, r.get("subject", ""), r.get("cwd", "")), []).append(r)
    kinds = {k: [] for k in (LOST, "ALLOWED LIVE, REFUSED IN SHADOW", GUARD_LOST, "BOTH REFUSED, MORE GUARDS IN SHADOW", FOR_TIME)}
    used, both_allow, both_refuse, compared, others, no_row, ms = set(), 0, 0, 0, {}, 0, ([], [])
    for i, s in sorted(ends.items(), key=lambda x: x[1]["ts"]):
        if i in cut_live:
            continue
        theirs = by_id.get(i) or [r for r in by_key.get(s.get("key"), []) if abs(seconds(r) - seconds(s)) <= WINDOW]
        used.update(map(id, theirs))
        by = judged.get(i) or next((r["version"] for r in theirs if r.get("version")), None)
        if by and by != mine:
            others[by] = others.get(by, 0) + 1
            continue
        if not by and judged:                   # the live log names its calls, and this one is not there
            no_row += 1
            continue
        compared += 1
        ms[0].append(s.get("ms", 0))
        if i in took:
            ms[1].append(took[i])
        was = {(r["guard"].replace(".sh", ""), (re.search(r"\[([A-Za-z_-]+)\]", r.get("reason", "")) or [0, "?"])[1]) for r in theirs}
        now = {tuple(x) for x in s.get("refused", [])} if s["exit"] else set()
        if not was and not s["exit"]:
            both_allow += 1
            continue
        if was and s["exit"] and {g for g, _ in was} == {g for g, _ in now}:
            both_refuse += 1
            continue
        kind = (LOST if was and not s["exit"] else "ALLOWED LIVE, REFUSED IN SHADOW" if not was
                else GUARD_LOST if {g for g, _ in was} - {g for g, _ in now} else "BOTH REFUSED, MORE GUARDS IN SHADOW")
        if {c for _, c in was ^ now} == {"TOO_COMPLEX"}:
            kind = FOR_TIME
        kinds[kind].append((i, was, now or ({("judge.py", "exit %s" % s["exit"])} if s["exit"] else set())))
    how = [s.get("how") for s in ends.values()]
    if others and not compared:
        print("NOTHING COMPARED: the live guards are version %s and this copy is %s. Install %s as the live version first; the "
              "trial counts from then on." % (", ".join(sorted(others)), mine, mine))
        return 1
    print("compared %d calls, both sides version %s (judged here: %d sampled, %d picked up because a live guard refused them)" % (
        compared, mine if judged else mine + ", the live one not known", how.count("sampled"), how.count("refused")))
    used_settings = sorted({s.get("settings", "?") for s in ends.values()})
    print("settings used here: %s%s" % (", ".join(used_settings), "" if used_settings == ["given"] else
          " (name the live guards' file in CLAUDE_SAFETY_CONFIG, or a difference may only be other settings)"))
    if compared < ENOUGH:
        print("TOO FEW TO JUDGE BY: %d compared, fewer than %d" % (compared, ENOUGH))
    print("agreements: %d allowed by both, %d refused by both" % (both_allow, both_refuse))
    for kind, found in kinds.items():
        print("%s: %d" % (kind, len(found)))
        for i, was, now in found[:show]:
            print("  %s live: %s | shadow: %s" % (i, *(", ".join("%s [%s]" % x for x in sorted(side)) or "allowed" for side in (was, now))))
    print("time for a call, all its guards:")
    times("here", ms[0])
    times("live, the slowest guard", ms[1])
    unseen = {r.get("tool_use_id") or id(r) for r in live if id(r) not in used}
    print("not compared:")
    for n, why in ((len(skipped), "skipped, the machine was busy (load 80 or more)"), (len(cut), "killed in shadow"), (len(cut_live), "killed live"),
                   (sum(others.values()), "judged live by another version (%s)" % ", ".join(sorted(others))), (no_row, "with no answer in the live log"),
                   (len(unseen), "refused live and not judged here"), (nameless, "live refusals that name no call (a guard run by hand or by a test)")):
        print("  %d %s" % (n, why))
    lost = len(kinds[LOST]) + len(kinds[GUARD_LOST])
    print("THE BAR, %d compared and no refusal lost: %s" % (ENOUGH, "NOT MET, %d lost" % lost if lost else
          "not yet, %d compared" % compared if compared < ENOUGH else "met, once the %d refusals for time are read" % len(kinds[FOR_TIME])
          if kinds[FOR_TIME] else "met"))
    return 1 if lost or not compared else 0


def main(argv):
    if argv[:1] == ["hook"]:
        try:
            hook(argv[1], argv[2], argv[3], argv[4:])
        finally:
            os._exit(0)         # whatever went wrong: this never decides a call
    ap = argparse.ArgumentParser(description="Compare the shadow's answers with the guards that decided.")
    ap.add_argument("what", choices=("report",))
    ap.add_argument("ledgers", nargs="+")
    ap.add_argument("--shadow", required=True)
    ap.add_argument("--show", type=int, default=40)
    a = ap.parse_args(argv)
    return report(a.ledgers, a.shadow, a.show)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
