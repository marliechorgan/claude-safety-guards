"""same_judge.py REVIEWED: this branch differs from the reviewed commit only in tests, their tools, pages and workflows, and in the opening
text of guards/judge.py. Exit 1 on any other difference: then the review and earlier rounds say nothing about what is compared here."""
import ast
import subprocess
import sys

TESTS = ("tests/", "test-kit/", "fuzz/", "docs/", ".github/workflows/")


def git(*args):
    return subprocess.run(["git", *args], stdout=subprocess.PIPE, check=True).stdout.decode("utf-8")


def program(text):
    """The file without its opening text and comments."""
    tree = ast.parse(text)
    assert isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant)
    del tree.body[0]
    return ast.dump(tree)


def main(reviewed):
    bad = []
    if subprocess.run(["git", "merge-base", "--is-ancestor", reviewed, "HEAD"]).returncode:
        bad.append("%s is not in this branch's history" % reviewed)
    for f in git("diff", "--name-only", reviewed, "HEAD").split("\n"):
        if not f or f.startswith(TESTS):
            continue
        if f == "guards/judge.py" and program(git("show", reviewed + ":" + f)) == program(git("show", "HEAD:" + f)):
            print("%s: only its opening text or comments differ" % f)
            continue
        bad.append(f + " differs")
    print("\n".join(bad) if bad else "the same program as %s" % reviewed)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
