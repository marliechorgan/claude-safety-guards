"""same_code.py ROOT OLD_ROOT: the Python in all seven guards is the last release's, byte for byte, and lib/unmask.py differs from it
only where an error gives up. Exit 1 when that is not so."""
import sys

GUARDS = "command config credential egress git icloud-walk listen-bind".split()
GIVES_UP = [
    ('''    except Exception:
        return "", ("gave_up" if state["gave_up"] else "unsure")
''', '''    except Exception:
        return "", "gave_up"        # a fault in here: nobody has read the command, so it is never "nothing to see"
'''),
    ('''    except (RecursionError, MemoryError):
        return 3            # too deep or too big to read: gave up, never "nothing to see"
    except BaseException:
        pass
    return 0
''', '''    except BaseException:
        return 3            # too deep, too big, or a fault in here: gave up, never "nothing to see"
    return 0
'''),
]


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def python(path):
    text = read(path)
    assert text.count("<<'PY'\n") >= 1 and "\nPY\n" in text, path
    return text[text.rindex("<<'PY'\n"):text.rindex("\nPY\n")]


def main(new, old):
    bad = 0
    for g in GUARDS:
        f = "/guards/%s-guard.sh" % g
        a, b = python(new + f), python(old + f)
        ok = a == b and len(a) > 10000
        bad += not ok
        print("%-12s guard's Python, %6d characters: %s" % (g, len(a), "the same" if ok else "DIFFERS"))
    want = read(old + "/lib/unmask.py")
    for before, after in GIVES_UP:
        assert want.count(before) == 1, before
        want = want.replace(before, after)
    ok = read(new + "/lib/unmask.py") == want
    bad += not ok
    print("lib/unmask.py: %s" % ("the last release's, but that an error gives up" if ok else "DIFFERS elsewhere"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
