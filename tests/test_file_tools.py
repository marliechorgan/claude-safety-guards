#!/usr/bin/env python3
"""test_file_tools.py: credential-guard on Claude's Read and Grep tools, where a path on disk is not what its name says.

A made-up home folder holds a made-up key and .env file, and links to them. Each call goes to guards/judge.py as the hook sends it, and to
guards/guard-run.sh as the separate guards do. Nothing in a file is read or printed by this test."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    bad = 0
    with tempfile.TemporaryDirectory(prefix="safety-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None) as base:
        home, work = base + "/home", base + "/work"
        for d in (home + "/.ssh", home + "/.aws", work + "/sub"):
            os.makedirs(d)
        for f in (home + "/.ssh/id_rsa", home + "/.ssh/id_rsa.pub", home + "/.aws/credentials", work + "/.env", work + "/.env.example", work + "/notes.txt"):
            with open(f, "w", encoding="utf-8") as fh:
                fh.write("A=1\n")
        for to, link in ((home + "/.ssh/id_rsa", "notes.md"), (home + "/.ssh", "folder"), ("notes.md", "twice.md"), (work + "/.env", "settings.txt"), (home + "/.ssh/id_rsa.pub", "public.txt"),
                         ("notes.txt", "plain.txt"), ("nowhere", "broken.txt"), ("loop.txt", "loop.txt")):
            os.symlink(to, work + "/" + link)
        os.makedirs(work + "/venv/.env")                # a folder of that name is no secret
        rows = [("Read", {"file_path": p}, want) for p, want in (
            (work + "/notes.md", 2), (work + "/folder/id_rsa", 2), (work + "/twice.md", 2), (work + "/settings.txt", 2), (work + "/public.txt", 0), (work + "/plain.txt", 0),
            (work + "/broken.txt", 0), (work + "/loop.txt", 0), (work + "/sub/../.env", 2), (work + "/.env.example", 0), (home + "/.ssh/../.ssh/id_rsa", 2),
            (home.upper() + "/.ssh/id_rsa", 2 if os.path.exists(home.upper()) else 0), (home + "/.SSH/ID_RSA", 2), (work + "/.ENV", 2), ("~/.ssh/id_rsa", 2), (".env", 2), ("folder/id_rsa", 2))]
        rows += [("Grep", {"pattern": "A", "path": p, "output_mode": mode}, want) for p, mode, want in (
            (work + "/notes.md", "content", 2), (work + "/folder", "content", 2), (work + "/settings.txt", "content", 2), (work + "/settings.txt", "count", 0),
            (work + "/notes.md", "files_with_matches", 0), (work + "/plain.txt", "content", 0), (home + "/.SSH/ID_RSA", "content", 2))]
        env = dict(os.environ, HOME=home, TMPDIR=base, CLAUDE_SAFETY_LOG_DIR=base + "/logs")
        env.pop("CLAUDE_SAFETY_CONFIG", None)
        guard = ROOT + "/guards/credential-guard.sh"
        ways = (("judge.py", [sys.executable, "-I", "-S", ROOT + "/guards/judge.py", "credential-guard.sh"]), ("guard-run.sh", ["bash", ROOT + "/guards/guard-run.sh", guard, "--hook-timeout", "600"]))
        for tool, given, want in rows:
            for way, args in ways:
                p = subprocess.run(args, input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": given, "cwd": work}), text=True, capture_output=True, env=env, cwd=work)
                if p.returncode != want:
                    bad += 1
                    print("FAIL %s, %s %s: exit %d, not %d %s" % (way, tool, json.dumps(given).replace(base, "$BASE"), p.returncode, want, p.stderr[:160].replace("\n", " ")))
    print("%d calls, %d wrong" % (len(rows) * len(ways), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
