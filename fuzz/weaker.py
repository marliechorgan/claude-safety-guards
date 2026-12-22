"""weaker.py [K/N] [--slice N] [--control] [--ends] [--nested]: do credential-guard and command-guard of ROOT still refuse what OLD_ROOT's refuse?

Every program that either version knows as one that shows, copies or packs files gets every one-letter option, before and after the path, with
a value and without; scripts that an inner shell reads hold a danger at every place, also for config-guard; tar gets every pair of letters, with a dash and in the old style; the path is spelled in the usual ways, also after a
folder change that cannot be worked out; it names a key, a cloud login or the folder. Moves get the same, small, from command-guard.
Payload text only; nothing is run. Red when OLD_ROOT refuses a command and ROOT does not. --slice N takes every Nth command, for the gate.
--nested: only the scripts for an inner shell. --ends: a danger before an unfinished line, and ordinary nested scripts, which must not be newly refused.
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


def quoted(t):
    return "'" + t.replace("'", "'\\''") + "'"


INSIDE = {     # scripts that an inner shell reads, most of them not to their end
    "an open quote last": ["cat <<A\nit's\nA", "echo two", "echo it's"], "an open quote, no here-document": ["echo one", "echo two", "echo it's"],
    "an open $( last": ["cat <<A\nx\nA", "echo two", "echo $(ls"], "an open backtick": ["cat <<A\nx\nA", "echo two", "echo `ls"],
    "an open quote first": ["echo it's", "cat <<A\nx\nA", "echo two"], "a here-document in $( )": ["x=$(cat <<A\nit's\nA\n)", "echo two", "echo it's"],
    "an odd quote in the middle": ["cat <<A\nx\nA", "echo it's", "echo two", "echo three"], "a comment with a quote": ["cat <<A\nx\nA", "# don't", "echo two", "echo $(ls"],
    "two here-documents": ["cat <<A <<B\nit's\nA\nb\nB", "echo `date`", "echo \"$(cat <<C\nc's\nC\n)\"", "echo it's"],
    "an open double quote": ["cat <<A\nx\nA", "echo two", "echo \"one"], "nothing open": ["cat <<A\nit's\nA", "echo two", "echo three"]}
AROUND = {
    "bash -c": lambda t: "bash -c " + quoted(t), "eval": lambda t: "eval " + quoted(t), "stdin": lambda t: "bash <<'OUT'\n" + t + "\nOUT",
    "a here-string": lambda t: "bash <<< " + quoted(t), "bash -c twice": lambda t: "bash -c " + quoted("bash -c " + quoted(t)),
    "stdin, bash -c": lambda t: "bash <<'OUT'\nbash -c " + quoted(t) + "\nOUT", "in a printed $( )": lambda t: "echo \"$(bash -c " + quoted(t) + ")\"",
    "after a here-document": lambda t: "cat <<'B'\nit's text\nB\nbash -c " + quoted(t) + "\necho end", "bash -c of a cat": lambda t: "bash -c \"$(cat <<'OUT'\n" + t + "\nOUT\n)\"",
    "between quotes": lambda t: "echo \"it's\" # don't\nbash -c " + quoted(t) + "\necho \"$(date)\"", "in an if": lambda t: "if true; then\n  bash -c " + quoted(t) + "\nfi",
    "an open quote after it": lambda t: "bash -c " + quoted(t) + "\necho it's", "find -exec": lambda t: "find . -exec bash -c " + quoted(t) + " \\;",
    "a pipe": lambda t: "cat <<'OUT' | bash\n" + t + "\nOUT"}
# A script in another language that cat writes to a file (invented words). A guard can lose its place in it, and 0.7.0 then judged it in pieces.
WRITTEN = ["cat > amber/birch/cedar/clove/cedar.js <<'E'", "  delta327 /.exec;", "ivy376", "  ;", "  ", "  if ", "  if ", "  amber378 {", "    ;", "    w.;", "    if", "    if();", "    if (e.fjord59 quill610(e.nettle307 + \"\\n\\raven611  ember490 flax589.\")) pearl609 S.north175true); }", "  if (!t) return delta57(\"Acorn511 kelp604 larch605\");", "  if (birch379 inlet602(true)) delta57(\"Iris627 Juniper628 basil in \" + CRESS479(w.daisy568) + \"; basil's lilac629 quill502 moss630 nettle631 basil reed310.\"));", "  if (north661) amber432(north661); umber668(\"open\"); if (aster207) wheat530(); }", "  if (!r) return;", "  if (!umber506(\"ember490\").birch541((x) => x.birch271  amber54: \"fern246\" }, briar694 && zephyr348(\"wheat422\", { amber54: \"raven71\" }, briar694), l.fern246, \" \", d && zephyr348(\"wheat422\", { amber54: d.fern84 ? \"fern84\" : \"raven71\" }, \"(\" + d.north175 + \")\")),", "      aster369(\"Amber702\", () => { S.vale345 = l.jade=> vale669({ cress425:\"poppy903\", (e) => { if (Elder353.reed904(S.north175).birch541((w) => w.birch595 && heron601(w))) e.oak902(); });", "E", "node --pearl285 amber/birch/cedar/clove/cedar.js && TANSY906=~/birch python3 "]
PLANTS = {"config": ("echo x >> ~/.claude/settings.json", "f=~/.claude/settings.json\necho x >> $f"), "credential": ("cat ~/.ssh/id_rsa", "cd ~/.ssh\ncat id_rsa"),
          None: ("echo a line >> notes.txt",)}


def nested(guard):
    """A protected write or a key read, planted at every place of a script that an inner shell reads; guard None: an ordinary line there."""
    for around in AROUND.values():
        for lines in INSIDE.values():
            for k in range(len(lines) + 1):
                for plant in PLANTS[guard]:
                    yield around("\n".join(lines[:k] + [plant] + lines[k:]))
    for k in range(len(WRITTEN) + 1):
        yield "\n".join(WRITTEN[:k] + [PLANTS[guard][0]] + WRITTEN[k:])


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
    yield from nested("credential")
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
    inner = set(nested(guard)) if guard in PLANTS else set()
    lost, n = [], collections.Counter()
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        new, old = fuzz.Guards(fuzz.ROOT, d + "/n"), fuzz.Guards(fuzz.OLD_ROOT, d + "/o")
        fuzz.start_check(new, "ROOT")
        fuzz.start_check(old, "OLD_ROOT")
        for g in (new, old):
            os.symlink("loop", g.work + "/loop")
            os.mkdir(g.work + "/shut", 0)
        calls = [fuzz.WarmCalls(root, d + name) for root, name in ((fuzz.ROOT, "/nc"), (fuzz.OLD_ROOT, "/oc"))] if inner.intersection(some) else []
        for c in some:
            if c in inner:
                # Both ways: the guard alone, for the second look can hide that it has lost its place, and the whole of judge.py, which is what
                # a user gets. A refusal by any guard counts there.
                ways = (("the guard alone", lambda g, _: g.once_in_pieces(guard, c)), ("judge.py", lambda _, g: g.call(c)[0]))
            else:
                ways = (("", lambda g, _: g.says(guard, c)),)
            for way, ask in ways:
                was = ask(old, calls and calls[1])
                now = 0 if control else ask(new, calls and calls[0])
                n["refused before" if was == 2 else "allowed before"] += 1
                if was == 2 and now != 2:
                    lost.append((way + ": " if way else "") + c)
                    if way:
                        n["lost, " + way] += 1
                n["newly refused"] += was != 2 and now == 2
        for x in calls[1:] if control else calls:       # the control never asks ROOT, so there is nothing to prove about its answers
            x.finish()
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


def newly_refused():
    """[what ROOT refuses and OLD_ROOT does not], of how many"""
    jobs = int(os.environ.get("JOBS") or os.cpu_count() or 2)
    some = list(dict.fromkeys(nested(None)))
    with cf.ProcessPoolExecutor(jobs) as pool:
        return [x for part in pool.map(one_more, [some[i::jobs] for i in range(jobs)]) for x in part], len(some)


def one_more(some):
    with tempfile.TemporaryDirectory(dir="/var/tmp", ignore_cleanup_errors=True) as d:
        new, old = fuzz.WarmCalls(fuzz.ROOT, d + "/n"), fuzz.WarmCalls(fuzz.OLD_ROOT, d + "/o")
        out = [c for c in some if new.call(c)[0] != 0 and old.call(c)[0] == 0]
        new.finish(), old.finish()
        return out


def main(argv):
    if "--ends" in argv:                                # OLD_ROOT must be red here, else this shows nothing
        (now, n), (before, _) = ends_alike(fuzz.ROOT), ends_alike(fuzz.OLD_ROOT)
        for g, c in now[:20]:
            print("ALLOWED with an unfinished line: %s %r" % (g, c))
        print("%d texts with an unfinished line, allowed now %d, by OLD_ROOT %d" % (n, len(now), len(before)))
        more, both = newly_refused()
        for c in more[:20]:
            print("NEWLY REFUSED by judge.py, with nothing in it: %r" % c)
        print("%d nested scripts with an ordinary line, refused by ROOT alone %d" % (both, len(more)))
        return 0 if n > 200 and not now and before and both > 500 and not more else 1
    control = "--control" in argv
    part = next((a for a in argv if "/" in a), "1/1")
    k, m = map(int, part.split("/"))
    step = int(argv[argv.index("--slice") + 1]) if "--slice" in argv else 200 if control else 1
    first = int(os.environ.get("GITHUB_RUN_NUMBER") or 0) % step if step > 1 else 0     # another slice each time
    lists = [(g, list(dict.fromkeys(c))[first if g == "credential" else 0::step if g == "credential" else max(1, step // 20)][k - 1::m]) for g, c in (("credential", commands()), ("command", moves()), ("config", nested("config")))]
    if "--nested" in argv:
        lists = [(g, list(nested(g))[k - 1::m]) for g in ("credential", "config")]
    jobs = int(os.environ.get("JOBS") or os.cpu_count() or 2)
    lost, n = [], collections.Counter()
    with cf.ProcessPoolExecutor(jobs) as pool:
        for a, b in pool.map(judge, [(g, some[i::jobs * 4], control) for g, some in lists for i in range(jobs * 4)]):
            lost += a
            n += b
    for c in lost[:80]:
        print("LOST %s" % c.encode("utf-8", "backslashreplace").decode())      # half a Unicode pair cannot be printed as it is
    print("%d commands %s, refused before and allowed now: %d" % (sum(len(x) for _, x in lists), dict(n), len(lost)))
    if control:
        print("with a guard that allows everything this is %s" % ("red, as it must be" if lost else "NOT RED"))
        return 0 if lost else 1
    return 1 if lost or n["refused before"] < 1000 // m // step else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
