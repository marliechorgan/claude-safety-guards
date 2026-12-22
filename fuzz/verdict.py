"""verdict.py: read every job's result from NEEDS (toJSON(needs)). Exit 1 unless all of the nine ended in "success": failure, cancelled and
skipped are not a pass, and neither is a job that is not there."""
import json
import os
import sys

ITEMS = {"checks": "0 the project's own checks, both systems", "same-code": "1 the guards' Python is v0.6.4's, on the release commit",
         "old-against-new": "2 nothing v0.6.4 refuses is allowed", "planted-loss": "2 the comparison sees a planted loss",
         "random": "3 random scripts against real shells", "rows": "4 the reviewers' rows", "damaged": "5 a damaged extras.py",
         "ordinary": "6 ordinary commands", "longest": "7 the longest honest scripts"}


def main():
    got = {k: v.get("result") for k, v in json.loads(os.environ["NEEDS"]).items()}
    for job, item in ITEMS.items():
        print("%-52s %s" % (item, got.get(job, "NOT THERE")))
    good = set(got) == set(ITEMS) and all(v == "success" for v in got.values())
    print("8 every job finished and is green: %s" % ("yes" if good else "NO"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
