"""verdict.py: read every job's result from NEEDS (toJSON(needs)). Exit 1 unless all of the sixteen ended in "success": failure, cancelled and
skipped are not a pass, and neither is a job that is not there."""
import json
import os
import sys

ITEMS = {"gate": "0 the five-minute gate", "checks": "0 the project's own checks, both systems", "same-code": "1 the guards' Python is the last release's, on the release commit",
         "cases-linux": "2 nothing the last release refuses is allowed, both runners, Linux",
         "cases-macos": "2 nothing the last release refuses is allowed, judge.py, macOS",
         "plan": "2 how much guard-run.sh is asked on macOS",
         "runners-macos": "2 guard-run.sh refuses what judge.py refuses, macOS",
         "weaker": "2 every reader of a key, with every option",
         "planted-loss": "2 the comparison sees a planted loss, both runners", "random": "3 random scripts against real shells",
         "rows": "4 the reviewers' rows, both runners", "damaged": "5 damaged and planted files, settings, kills, memory",
         "ordinary": "6 ordinary commands, both runners",
         "controls": "6 every list goes red on a planted fault", "longest": "7 the longest honest scripts, both runners",
         "installer": "8 the managed installer, stopped after every step"}


def main():
    got = {k: v.get("result") for k, v in json.loads(os.environ["NEEDS"]).items()}
    for job, item in ITEMS.items():
        print("%-66s %s" % (item, got.get(job, "NOT THERE")))
    good = set(got) == set(ITEMS) and all(v == "success" for v in got.values())
    print("9 every job finished and is green: %s" % ("yes" if good else "NO"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
