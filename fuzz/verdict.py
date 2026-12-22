"""verdict.py: read every job's result from NEEDS (toJSON(needs)). Exit 1 unless all of the twelve ended in "success": failure, cancelled and
skipped are not a pass, and neither is a job that is not there."""
import json
import os
import sys

ITEMS = {"checks": "0 the project's own checks, both systems", "same-code": "1 the guards' Python is v0.6.5's, on the release commit",
         "cases-linux": "2 nothing v0.6.5 refuses is allowed, both runners, Linux",
         "cases-macos": "2 nothing v0.6.5 refuses is allowed, both runners, macOS",
         "planted-loss": "2 the comparison sees a planted loss, both runners", "random": "3 random scripts against real shells, both runners",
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
