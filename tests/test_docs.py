#!/usr/bin/env python3
"""test_docs.py: the pages say what the repo holds.

  python3 tests/test_docs.py [repo-root]

Three checks over the Markdown pages:
  1. every relative link and image points at a file that exists, and every #anchor at a heading;
  2. each "N test cases" figure in README.md is the number of cases in tests/*.cases.json;
  3. every guards/*-guard.sh is named in README.md and docs/guards.md and wired in hooks/hooks.json.

Then it checks itself: it copies the repo, plants one break per check, and fails unless each
break is reported. A check that cannot fail proves nothing. Exit 0 when the pages are right and
every planted break was caught.
"""
import glob
import json
import os
import re
import shutil
import sys
import tempfile

SKIP_DIRS = {".git", "worktrees", "node_modules"}
FENCE = re.compile(r"^(```|~~~).*?^\1[^\n]*$", re.S | re.M)
CODE = re.compile(r"`[^`\n]*`")
LINK = re.compile(r"\]\(\s*<?([^)\s>]+)>?[^)]*\)|\b(?:src|href)=\"([^\"]+)\"")
HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$", re.M)
COUNT = re.compile(r"\b(\d[\d,]*) test cases\b")


def pages(root):
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name.endswith(".md"):
                yield os.path.join(folder, name)


def prose(path):
    """The page without fenced blocks, where a link-shaped line is an example, not a link."""
    return FENCE.sub("", open(path, encoding="utf-8").read())


def anchors(path):
    """The anchors GitHub gives a page's headings: lower case, punctuation dropped, spaces to hyphens."""
    seen, out = {}, set()
    for title in HEADING.findall(prose(path)):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(slug if n == 0 else f"{slug}-{n}")
    return out


def check_links(root):
    problems = []
    for page in pages(root):
        rel = os.path.relpath(page, root)
        for a, b in LINK.findall(CODE.sub("", prose(page))):
            target = a or b
            if re.match(r"[a-z][a-z0-9+.\-]*:", target, re.I):
                continue  # http:, https:, mailto:
            path, _, frag = target.partition("#")
            dest = os.path.normpath(os.path.join(os.path.dirname(page), path)) if path else page
            if not os.path.exists(dest):
                problems.append(f"{rel}: link to {target} points at nothing")
            elif frag and dest.endswith(".md") and frag.lower() not in anchors(dest):
                problems.append(f"{rel}: link to {target} names no heading in {os.path.relpath(dest, root)}")
    return problems


def check_count(root):
    files = glob.glob(os.path.join(root, "tests", "*.cases.json"))
    real = sum(len(json.load(open(f, encoding="utf-8"))) for f in files)
    stated = COUNT.findall(open(os.path.join(root, "README.md"), encoding="utf-8").read())
    if not stated:
        return ["README.md: states no test case count"]
    return [f"README.md: says {s} test cases, tests/*.cases.json hold {real:,}"
            for s in stated if int(s.replace(",", "")) != real]


def check_guards(root):
    def text(*parts):
        path = os.path.join(root, *parts)
        return open(path, encoding="utf-8").read() if os.path.exists(path) else ""
    readme, full, wiring = text("README.md"), text("docs", "guards.md"), text("hooks", "hooks.json")
    problems = []
    names = sorted(os.path.basename(f)[:-3] for f in glob.glob(os.path.join(root, "guards", "*-guard.sh")))
    if not names:
        problems.append("guards/: no guard files found")
    for name in names:
        for where, body, needle in (("README.md", readme, f"`{name}`"), ("docs/guards.md", full, f"## {name}\n"),
                                    ("hooks/hooks.json", re.sub(r"[/\"\\]", " ", wiring) + " ", f" {name}.sh ")):
            if needle not in body:
                problems.append(f"{where}: guard {name} is missing")
    return problems


def check_all(root):
    return check_links(root) + check_count(root) + check_guards(root)


def edit(path, old, new):
    body = open(path, encoding="utf-8").read()
    assert body.count(old) >= 1, f"self-check anchor not found in {path}: {old!r}"
    open(path, "w", encoding="utf-8").write(body.replace(old, new, 1))


def self_check(root):
    """Plant one break per check in a copy and return the breaks that went unreported."""
    missed = []
    base = tempfile.mkdtemp(prefix="safety-docs-")
    try:
        copy = os.path.join(base, "repo")
        shutil.copytree(root, copy, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        readme = os.path.join(copy, "README.md")
        if check_all(copy):
            return ["the untouched copy is not clean"]
        plants = (
            ("a wrong test case count", "says 7 test cases",
             lambda: edit(readme, COUNT.search(open(readme, encoding="utf-8").read()).group(0), "7 test cases")),
            ("a link to a missing file", "docs/no-such-page.md points at nothing",
             lambda: edit(readme, "](docs/limits.md)", "](docs/no-such-page.md)")),
            ("a link to a missing heading", "#no-such-heading names no heading",
             lambda: edit(readme, "](CONTRACT.md)", "](CONTRACT.md#no-such-heading)")),
            ("a guard nobody documented or wired", "guard planted-guard is missing",
             lambda: open(os.path.join(copy, "guards", "planted-guard.sh"), "w").close()),
        )
        for what, expect, plant in plants:
            plant()
            if not any(expect in p for p in check_all(copy)):
                missed.append(what)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return missed


def main(argv):
    root = os.path.abspath(argv[0]) if argv else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    problems = check_all(root)
    for p in problems:
        print("FAIL " + p)
    missed = [] if problems else self_check(root)
    for m in missed:
        print("FAIL the check did not report a planted break: " + m)
    if problems or missed:
        return 1
    print(f"OK: {len(list(pages(root)))} pages; links, test case count and guard names agree; 4 planted breaks caught")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
