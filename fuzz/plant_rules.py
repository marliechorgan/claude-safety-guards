"""plant_rules.py ROOT TOP: two copies of ROOT with a planted fault.
TOP/alarm: git-guard also refuses `git status` and calls over 9,000 characters.
TOP/loss: git-guard allows what holds a << or no plain `reset --hard`, and judge.py judges no command in pieces, for any guard. The
second part is needed, because the pieces find what git-guard's own rules lost; it also makes the other guards lose refusals, so a
check that is to see git-guard's loss has to look for git-guard by name.
The lists must go red on them."""
import os
import shutil
import sys

LINE = '        data = json.loads(os.fdopen(3, "rb").read().decode("utf-8", "replace") or "{}")\n'
FAULTS = {"alarm": """        raw_ = json.dumps(data)
        if "git status" in raw_ or len(raw_) > 9000:
            sys.stderr.write("BLOCKED by git-guard [planted]: a false alarm\\n"); sys.exit(2)
""", "loss": """        if "reset --hard" not in json.dumps(data) or "<<" in json.dumps(data):
            sys.exit(0)
"""}
root, top = map(os.path.abspath, sys.argv[1:3])
for name, fault in FAULTS.items():
    for part in ("guards", "lib", "tests"):
        shutil.copytree("%s/%s" % (root, part), "%s/%s/%s" % (top, name, part), ignore=shutil.ignore_patterns("__pycache__"))
    path = "%s/%s/guards/git-guard.sh" % (top, name)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    assert text.count(LINE) == 1
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.replace(LINE, LINE + fault))
    if name == "loss":                                  # and judge.py that never judges in pieces: the pieces would find the loss
        path = "%s/loss/guards/judge.py" % top
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        assert text.count("\nPIECES_ALLOW = ") == 1
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace("\nPIECES_ALLOW = ", "\nMARKS = re.compile(rb'(?!)')\nPIECES_ALLOW = "))
