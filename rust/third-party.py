#!/usr/bin/env python3
"""third-party.py: write THIRD-PARTY.txt, the licence texts of the crates the compiled program holds. Run it in rust/ when Cargo.lock changes.
ruff's crates carry no licence file: its text is read from ruff-LICENSE.txt, kept beside this file."""
import glob
import json
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
meta = json.loads(subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=HERE, capture_output=True, check=True).stdout)
texts = {}
for p in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
    if p["source"] is None:
        continue
    root, found = os.path.dirname(p["manifest_path"]), []
    for f in sorted(glob.glob(root + "/*")):
        name = os.path.basename(f).upper()
        if name.startswith(("LICENSE", "COPYING", "UNLICENSE", "NOTICE")) and not ("APACHE" in name and glob.glob(root + "/LICENSE-MIT*")):
            found.append(f)
    if not found and p["name"].startswith("ruff_"):
        found = [os.path.join(HERE, "ruff-LICENSE.txt")]
    if not found:
        raise SystemExit("no licence text for " + p["name"])
    for f in found:
        with open(f, encoding="utf-8") as fh:
            texts.setdefault(fh.read().strip(), []).append("%s %s (%s)" % (p["name"], p["version"], p["license"]))
with open(os.path.join(HERE, "THIRD-PARTY.txt"), "w", encoding="utf-8") as out:
    out.write("The compiled program swarm-judge holds these crates. Each is used under the licence shown with it, MIT where there is a choice.\n")
    for text, names in texts.items():
        out.write("\n%s\n%s\n%s\n\n%s\n" % ("=" * 80, "\n".join(sorted(set(names))), "=" * 80, text))
