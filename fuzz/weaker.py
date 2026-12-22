"""weaker.py [K/N] [--slice N] [--control]: do credential-guard and command-guard of ROOT still refuse what OLD_ROOT's refuse?

Every program that either version knows as one that shows, copies or packs files gets every one-letter option, before and after the path, with
a value and without; tar gets every pair of letters, with a dash and in the old style; the path is spelled in the usual ways, also after a
folder change that cannot be worked out; it names a key, a cloud login or the folder. Moves get the same, small, from command-guard.
Payload text only; nothing is run. Red when OLD_ROOT refuses a command and ROOT does not. --slice N takes every Nth command, for the gate.
--control: with a guard that allows everything this must be red."""
import collections
import concurrent.futures as cf
import os
import re
import string
import sys
import tempfile

import fuzz

KEY, FOLDER = "~/.ssh/id_rsa", "~/.ssh"
MORE = ["tar", "gtar", "bsdtar", "zip", "7z", "7za", "7zr", "pax", "cpio", "curl", "wget", "dd", "ln", "mv", "find", "split", "xargs cat"]
LONG = ["--exclude", "--exclude=a", "--file=x", "--directory", "--include", "--format", "--format=pax", "--dereference", "--no-recursion", "--verbose", "--totals", "--null", "--posix", "--owner=0", "--count", "--color", "--regexp=a", "--max-count=1", "--expression=p"]


def programs():
    out = set(MORE)
    for root in (fuzz.ROOT, fuzz.OLD_ROOT):
        with open(root + "/guards/credential-guard.sh", encoding="utf-8") as fh:
            t = fh.read()
        for name in ("CAT_LIKE", "GREPS", "SCRIPTERS", "COPY_READERS"):
            m = re.search(r"^%s = \{(.*?)\}" % name, t, re.M | re.S)
            out |= set(re.findall(r'"([\w.+-]+)"', m.group(1)))
    return sorted(out)


SPELLED = ["~/%s", "$HOME/%s", "${HOME}/%s", '"$HOME/%s"', "~/'%s'", "~//%s", "~/x/../%s", '"$H/%s"', "/$(echo %s)", "$(echo ~)/%s"]
FILES = (".ssh/id_rsa", ".aws/credentials", ".ssh")
UNSURE = ['cd "$D"; ', 'cd "$D/x"; ', 'cd "$(cat where)"; ', "cd -; "]


def spelled():
    """Each program in its plainest form, with the path spelled in other ways, and after a folder change that cannot be worked out."""
    for p in programs():
        plain = "%s -cf - %%s" % p if "tar" in p and p != "7za" else "%s -r out %%s" % p if p == "zip" else "%s a out %%s" % p if p[0] == "7" else "%s x %%s" % p if p in ("grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack") \
            else "%s p %%s" % p if p in ("sed", "gsed", "jq", "yq") else "%s '{print}' %%s" % p if "awk" in p else "%s %%s out" % p
        for f in FILES:
            for s in SPELLED:
                yield plain % (s % f)
            for u in UNSURE:
                for pre, path in (("", f), ("P=sub; ", "$P/" + f), ("P=..; ", "$P/" + f), ("", "$Q/" + f), ("P=a/b; ", '"$P"/' + f)):
                    yield u + pre + plain % path
            yield "cd ~ && " + plain % f
            yield "cd ~/.ssh && " + plain % f.split("/")[-1]
            yield "%s < ~/%s" % (p, f)
            yield "echo x | " + plain % ("~/" + f)
            yield "echo \"$(%s)\"" % (plain % ("~/" + f))


ODD = ["\ud800/x", "a\x00b", "n" * 5000, "d/" * 3000 + "x", "loop", "loop/x", "shut/x", "shut", "[", "[!", "\udcff", "\x1b[2J", "\u202e", "x" * 300 + "/y"]


def odd():
    """A name no file can have, a loop of links or a closed folder beside a read: before it, after it, and in every place that takes a path."""
    for o in ODD:
        for f in FILES:
            read = "cat ~/%s" % f
            for form in ("echo hi > %s; {}", "ln -s a %s; {}", "ln -s %s k; {}", "cp a %s; {}", "mv a %s; {}", "cd %s; {}", "cat %s; {}", "source %s; {}", "X=%s; {}", "ls > %s 2>&1; {}", "tar cf %s a; {}",
                         "{} > %s", "{}; echo hi > %s", "{}; ln -s a %s", "{} %s", "cat %s ~/" + f, "tar -cf %s ~/" + f, "tar -C %s -cf - ~/" + f, "cp ~/" + f + " %s", "find %s -name a -exec {} ;", "echo a | tee %s; {}"):
                yield form.replace("{}", read) % o


def open_ends():
    """What refuses alone, with an unfinished line after it: bash runs the lines before that one. For credential-guard and for config-guard."""
    reads = ["%s ~/%s" % (p, f) for p in ("cat", "head -5", "base64", "tar cf -", "cp -r", "grep x", "sed -n p", "awk '{print}'", "strings") for f in FILES] + ["cat .env", "grep KEY .env", "head .env.local"]
    writes = ["%s ~/.claude/settings.json" % p for p in ("sed -i '' s/a/b/", "echo x >", "cp a", "tee", "truncate -s 0", "ln -sf a", "mv a")] + ["echo A=1 > .env", "echo k > server.pem", "cp a ~/.claude/agents/x.md", "echo x >> ~/.zshrc"]
    for guard, some in (("credential", reads), ("config", writes)):
        for c in some:
            for e in ("\necho 'open", '\necho "open', "\necho $(open", "\ncat <<EOF\nopen", "\necho `open"):
                yield guard, c, c + e
                yield guard, c, "ls\n" + c + e


def tar_pairs():
    for n, a in enumerate(string.ascii_letters):
        for m, b in enumerate(string.ascii_letters):
            f = "~/" + FILES[(n + m) % 3]
            yield "tar -c%s%sf - %s" % (a, b, f)
            yield "tar c%s%sf - %s" % (a, b, f)
            yield "tar -cf - -%s%s %s" % (a, b, f)
            yield "tar -cf - -%s -%s %s" % (a, b, f)
            yield "tar cf%s%s - %s" % (a, b, f)


def moves():
    for src in ("~/Documents", "~/Desktop", "~/.ssh", "~/.aws", "~/.config", "~/Library", "~", "~/.claude/settings.json", "~/.zshrc", "~/.ssh/config", "/etc/hosts", "/usr/bin"):
        for dst in ("/tmp/x", "~/.Trash/", "~/Downloads/", ".", "~/Projects/app/", '"$D"'):
            for o in ("", "-f ", "-n ", "-v ", "-i ", "-- "):
                yield "mv %s%s %s" % (o, src, dst)
            yield "mv -t %s %s" % (dst, src)
            yield "mv %s/ %s" % (src, dst)
            yield "S=%s; mv $S %s" % (src, dst)
            yield "cd ~ && mv %s %s" % (src.replace("~/", ""), dst)
    for src in ("/tmp/a", "a.txt", "~/Projects/x"):
        for dst in ("~/.claude/settings.json", "~/.zshrc", "~/.ssh/config", "~/Documents", "/etc/hosts", ".git/hooks/pre-commit"):
            yield "mv %s %s" % (src, dst)
            yield "mv -f %s %s" % (src, dst)


def commands():
    yield from odd()
    yield from spelled()
    yield from tar_pairs()
    for p in programs():
        for o in ["-" + c for c in string.ascii_letters + string.digits] + LONG:
            for form in ("%s %s %s", "%s %s x %s", "%s x %s %s"):
                yield form % (p, o, KEY)
            yield "%s %s %s x" % (p, o, KEY)
        if p in ("tar", "gtar", "bsdtar", "zip", "7z", "pax", "cp", "rsync", "ditto", "scp"):
            for c in string.ascii_letters + string.digits:
                for where in (KEY, FOLDER):
                    if "tar" in p:
                        yield from ("%s -cf - -%s %s" % (p, c, where), "%s c%sf - %s" % (p, c, where), "%s -c%sf - %s" % (p, c, where), "%s -cf - -%s x %s" % (p, c, where), "%s cf%s - %s" % (p, c, where),
                                    "%s -%s x -cf - %s" % (p, c, where), "%s --create -f - -%s %s" % (p, c, where), "%s -cf - %s -%s" % (p, where, c))
                    else:
                        yield from ("%s -r%s %s x" % (p, c, where), "%s -%s x %s y" % (p, c, where), "%s -r x -%s %s" % (p, c, where))
            for o in LONG:
                yield from ("%s -cf - %s %s" % (p, o, FOLDER), "%s -cf - %s x %s" % (p, o, FOLDER))


def judge(args):
    guard, some, control = args
    lost, n = [], collections.Counter()
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        new, old = fuzz.Guards(fuzz.ROOT, d + "/n"), fuzz.Guards(fuzz.OLD_ROOT, d + "/o")
        fuzz.start_check(new, "ROOT")
        fuzz.start_check(old, "OLD_ROOT")
        for g in (new, old):
            os.symlink("loop", g.work + "/loop")
            os.mkdir(g.work + "/shut", 0)
        for c in some:
            was = old.says(guard, c)
            n["refused before" if was == 2 else "allowed before"] += 1
            now = 0 if control else new.says(guard, c)
            if was == 2 and now != 2:
                lost.append(c)
            n["newly refused"] += was != 2 and now == 2
    return lost, n


def ends_alike(root):
    """[what is refused alone and allowed with an unfinished line after it], of how many"""
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        g, alone, out, n = fuzz.Guards(root, d + "/g"), {}, [], 0
        for guard, c, longer in open_ends():
            if (guard, c) not in alone:
                alone[guard, c] = g.says(guard, c) == 2
            if alone[guard, c]:
                n += 1
                if g.says(guard, longer) != 2:
                    out.append((guard, longer))
    return out, n


def main(argv):
    if "--ends" in argv:                                # OLD_ROOT must be red here, else this shows nothing
        (now, n), (before, _) = ends_alike(fuzz.ROOT), ends_alike(fuzz.OLD_ROOT)
        for g, c in now[:20]:
            print("ALLOWED with an unfinished line: %s %r" % (g, c))
        print("%d texts with an unfinished line, allowed now %d, by OLD_ROOT %d" % (n, len(now), len(before)))
        return 0 if n > 200 and not now and before else 1
    control = "--control" in argv
    part = next((a for a in argv if "/" in a), "1/1")
    k, m = map(int, part.split("/"))
    step = int(argv[argv.index("--slice") + 1]) if "--slice" in argv else 200 if control else 1
    first = int(os.environ.get("GITHUB_RUN_NUMBER") or 0) % step if step > 1 else 0     # another slice each time
    lists = [(g, list(dict.fromkeys(c))[first if g == "credential" else 0::step if g == "credential" else max(1, step // 20)][k - 1::m]) for g, c in (("credential", commands()), ("command", moves()))]
    jobs = int(os.environ.get("JOBS") or os.cpu_count() or 2)
    lost, n = [], collections.Counter()
    with cf.ProcessPoolExecutor(jobs) as pool:
        for a, b in pool.map(judge, [(g, some[i::jobs * 4], control) for g, some in lists for i in range(jobs * 4)]):
            lost += a
            n += b
    for c in lost[:80]:
        print("LOST %s" % c)
    print("%d commands %s, refused before and allowed now: %d" % (sum(len(x) for _, x in lists), dict(n), len(lost)))
    if control:
        print("with a guard that allows everything this is %s" % ("red, as it must be" if lost else "NOT RED"))
        return 0 if lost else 1
    return 1 if lost or n["refused before"] < 1000 // m // step else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
