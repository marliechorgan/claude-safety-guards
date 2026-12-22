#!/usr/bin/env python3
"""plant_breaks.py: every test of guards/judge.py has been seen to fail.

  python3 tests/plant_breaks.py [first [last]]      one or a range, by number
  python3 tests/plant_breaks.py --macos              only those whose test needs macOS (the stand-down tests)

Copies the repo, plants one break in the copy and runs the tests that must catch it, for each break below. Exit 0 when all
were caught. Off macOS the ones that need it are left out, and said. Nothing in a payload is executed.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
J, R, O = "guards/judge.py", "lib/record.py", "lib/onecopy.py"
# name, file, text to replace, replacement, tests that must fail
BREAKS = [
    ('compiled copies kept and read by the guards', J,
     'sys.dont_write_bytecode, sys.pycache_prefix = True, "/dev/null/none"',
     'sys.dont_write_bytecode, sys.pycache_prefix = False, None',
     ['Around.test_nothing_is_left_behind']),
    ('breaks let through', J,
     'if x.verdict in ("block", "absent", "break")]',
     'if x.verdict in ("block", "absent")]',
     ['Broken.test_a_guard_that_breaks_blocks_by_name_and_hides_nobody']),
    ('missing guard let through', J,
     'if x.verdict in ("block", "absent", "break")]',
     'if x.verdict in ("block", "break")]',
     ['Broken.test_a_guard_file_that_is_not_whole', 'Broken.test_no_payload']),
    ('nonsense output is an allow', J,
     'if rc != 0 or (out.strip() and not isinstance(parse(out), dict)):',
     'if rc != 0:',
     ['Broken.test_a_guard_that_breaks_blocks_by_name_and_hides_nobody']),
    ('shell part not checked', J,
     '    if sorted(given) != sorted(',
     '    if False and sorted(given) != sorted(',
     ['Broken.test_a_guard_file_that_is_not_whole']),
    ('text after the Python ignored', J,
     'if text.find("\\nPY\\n", begin) != len(text) - 4:',
     'if text.find("\\nPY\\n", begin) < 0:',
     ['Broken.test_a_guard_file_that_is_not_whole']),
    ('only the first block shown', J,
     '            for x in blocks:\n',
     '            for x in blocks[:1]:\n',
     ['Answers.test_every_guard_that_blocks_is_shown_and_recorded']),
    ('an ask beats a block', J,
     '        if blocks:\n            shown',
     '        if blocks and not any(x.verdict == "ask" for x in self.looks):\n            shown',
     ['Answers.test_an_ask_is_passed_on_and_a_block_beats_it']),
    ('JSON deny ignored', J,
     'return {"deny": "block", "ask": "ask"}',
     'return {"ask": "ask"}',
     ['Answers.test_a_json_deny_is_a_block']),
    ('no second look', J,
     'and may_hide(command, len(self.raw)):',
     'and False:',
     ['Answers.test_plain_allow_block_and_second_look', 'Answers.test_commands_run_while_a_skill_loads']),
    ('second look writes rows', J,
     '        env = dict(NO_ROWS)\n',
     '        env = {}\n',
     ['Answers.test_override_is_recorded_once_and_refused_unattended']),
    ('second look loses the settings', J,
     '        if cfg:\n',
     '        if False:\n',
     ['Answers.test_the_second_look_uses_the_same_settings_file']),
    ('missing library skipped', J,
     '            self.library = False\n',
     '            self.library = None\n',
     ['Broken.test_the_library']),
    ('library that gives up allows', J,
     'if lib.rc in (3, 128 + signal.SIGXCPU):',
     'if lib.rc == 33:',
     ['Broken.test_the_library', 'Around.test_huge_payloads']),
    ('killed library allows', J,
     'elif lib.rc > 128:',
     'elif lib.rc > 999:',
     ['Broken.test_the_library']),
    ('library break not recorded', J,
     'self.note_break(x, lib.rc, lib.text[1], "the plain-spelling library broke: exit %d; " % lib.rc)',
     'pass',
     ['Broken.test_the_library']),
    ('no clock limit', J,
     '            if self.left() <= 0:\n',
     '            if False:\n',
     ['Broken.test_a_guard_that_hangs']),
    ('no processor limit', J,
     'resource.setrlimit(resource.RLIMIT_CPU, (most, most + 1))',
     'pass',
     ['Broken.test_a_guard_that_works_without_end_is_stopped_on_its_work']),
    ('guards kept to the clock', J,
     'which, max(seconds, clock) if which == signal.ITIMER_REAL and seconds > 0 else seconds, interval)',
     'which, seconds, interval)',
     ['Broken.test_waiting_is_not_work']),
    ('lower limit of the caller breaks', J,
     '    except (ValueError, OSError):               # a lower',
     '    except ZeroDivisionError:               # a lower',
     ['Around.test_limits_set_by_the_caller']),
    ('cut-off file exits 0', J,
     'atexit.register(_fell_off_the_end)',
     'atexit.register(int)',
     ['Broken.test_judge_itself_cut_off_never_allows']),
    ('own failure allows', J,
     '        code, out, err = 2, b"", call.answer()[2] or why\n',
     '        code, out, err = 0, b"", b""\n',
     ['Broken.test_the_settings_reader', 'Around.test_no_fork']),
    ('empty payload judged', J,
     '        if not self.raw.strip():\n',
     '        if False:\n',
     ['Broken.test_no_payload']),
    ('stop signal allows', J,
     '        code, out, err = 2, b"", (\n            "BLOCKED by judge [stopped]',
     '        code, out, err = 0, b"", (\n            "BLOCKED by judge [stopped]',
     ['Around.test_stop_signals']),
    ('children left running', J,
     '    for k in call.kids:\n        k.stop()\n',
     '',
     ['Around.test_stop_signals']),
    ('temp folder needed', J,
     '            tempfile.tempdir = "/tmp" ',
     '            raise ',
     ['Around.test_no_room_on_disk']),
    ('libraries imported, compiled copies read', J,
     '    space = {"__name__": name[:-3], "__file__": path, "__builtins__": __builtins__}\n    exec(compile(text, path, "exec"), space)\n    return space\n',
     '    import importlib.util as u\n    s = u.spec_from_file_location(name[:-3], path)\n    m = u.module_from_spec(s)\n    s.loader.exec_module(m)\n    return vars(m)\n',
     ['Around.test_a_compiled_copy_beside_a_library_is_not_read', 'Around.test_nothing_is_left_behind']),
    ('any one wired guard is enough', O,
     'if not set(names) <= set(wired):',
     'if not set(names) & set(wired):',
     ['StandDown.test_only_when_the_managed_copy_judges_with_the_same_files']),
    ('libraries not compared', O,
     '    for f in sorted(python_files(mine_lib) | python_files(their_lib)):\n',
     '    for f in ():\n',
     ['StandDown.test_only_when_the_managed_copy_judges_with_the_same_files']),
    ('the managed copy stands down', O,
     'if not os.path.isdir(root) or os.path.realpath(here) == os.path.realpath(os.path.join(root, "guards")):',
     'if not os.path.isdir(root):',
     ['StandDown.test_the_managed_copy_never_stands_down']),
    ('no redaction', R,
     '        text = re.sub(pat, rep, text, flags=re.S)\n',
     '        pass\n',
     ['Rows.test_the_judged_line_is_redacted_and_short', 'Rows.test_rows_are_the_ones_guard_run_writes']),
    ("a field missing from judge.py's rows", J,
     '"second_look": x.second_look,',
     '"second_look": "",',
     ['Rows.test_rows_are_the_ones_guard_run_writes']),
    ('the call waits for its rows', J,
     'write_rows(call.rows, 0 if quiet else',
     'write_rows(call.rows, 30 if quiet else',
     ['Rows.test_rows_never_hold_up_the_call']),
    ('waits for ever on a stuck log', J,
     'min(3, max(0.2, call.left() + 0.5))',
     '80',
     ['Rows.test_rows_never_hold_up_the_call']),
    ('a row lost', J,
     '        for row in rows:\n',
     '        for row in rows[1:]:\n',
     ['Rows.test_calls_at_once_do_not_mix']),
    ('a limit can be raised from the environment', J,
     'return min(v, most) if v > 0 else most',
     'return v if v > 0 else most',
     ['Around.test_a_limit_can_be_lowered_and_never_raised']),
    ('the library not held to a limit', J,
     '    count_work_not_waiting(clock)\n    space',
     '    space',
     ['Around.test_the_library_is_given_the_same_work']),
    ('an error in the library is nothing to see', J,
     '    except (RecursionError, MemoryError):\n        return 3\n',
     '    except Exception:\n        sys.stdout.write(json.dumps(""))\n',
     ['Broken.test_the_library']),
    ('a call that cannot be read goes on', J,
     '        if not isinstance(self.data, dict):\n',
     '        if False:\n',
     ['Around.test_a_call_that_cannot_be_read']),
    ('a plain spelling that cannot be read is nothing to see', J,
     'if self.plain is None and not self.read_plain(lib.text[0]):',
     'if self.plain is None and not self.read_plain(lib.text[0]) and False:',
     ['Broken.test_the_library']),
    ('files that went away are not noticed', J,
     '        if self.settings_on_disk() != self.settings:\n',
     '        if False:\n',
     ['Broken.test_files_that_go_away_while_it_judges']),
    ('a closed output is left as it is', J,
     '    if getattr(sys, _name) is None:\n        setattr(sys, _name, stream(_fd))\n',
     '',
     ['Around.test_closed_output']),
    ('a library that broke is an allow', J,
     'x.refuse("working out what it would run ended in an error (exit %d)" % lib.rc, BACK, "second-look-broke", "broke")',
     'x.decide("allow", 0, x.out, x.err, "broke")',
     ['Broken.test_the_library']),
    ('a guard that broke on the plain spelling is an allow', J,
     'x.refuse("this guard ended in an error on what the command would run (exit %d)" % k.rc, BACK, "second-look-broke", "broke")',
     'x.decide("allow", 0, x.out, x.err, "broke")',
     ['Broken.test_a_guard_that_breaks_on_the_plain_spelling']),
    ('no start row', J,
     '        self.note_start()\n        self.start_all()\n',
     '        self.start_all()\n',
     ['Around.test_a_call_that_is_killed_leaves_its_start']),
    ('writing the start can wait for ever', J,
     ' | os.O_NONBLOCK',
     '',
     ['Around.test_a_call_that_is_killed_leaves_its_start']),
    ("a guard's shell part changed", 'guards/git-guard.sh',
     '\nHOOK_INPUT="$(cat)"\n',
     '\nHOOK_INPUT="$(cat)"\nEXTRA=1\n',
     ['Kept.test_the_guards_shell_parts_are_the_ones_judge_py_knows']),
]


def main(argv):
    only_mac = "--macos" in argv
    argv = [a for a in argv if a != "--macos"]
    left_out = 0
    first, last = ([int(a) for a in argv] * 2)[:2] if argv else (1, len(BREAKS))
    missed = 0
    for i, (name, path, old, new, tests) in enumerate(BREAKS, 1):
        needs_mac = any(t.startswith("StandDown") for t in tests)
        if not first <= i <= last or (only_mac and not needs_mac):
            continue
        if needs_mac and sys.platform != "darwin":
            left_out += 1
            continue
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            text = fh.read()
        if old not in text:
            missed += 1
            print("MISSED %2d %s: the text to break is not in %s" % (i, name, path))
            continue
        base = tempfile.mkdtemp(prefix="breaks-", dir="/var/tmp")
        try:
            copy = os.path.join(base, "repo")
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "base", "*.jsonl"))
            with open(os.path.join(copy, path), "w", encoding="utf-8") as fh:
                fh.write(text.replace(old, new, 1))
            for t in tests:
                p = subprocess.run([sys.executable, os.path.join(copy, "tests", "test_judge.py"), "--faults", t],
                                   capture_output=True, text=True, timeout=400)
                caught = p.returncode != 0 and re.search(r"^Ran 1 test", p.stderr, re.M)
                missed += not caught
                print("%s %2d %s -> %s" % ("caught" if caught else "MISSED", i, name, t), flush=True)
        finally:
            shutil.rmtree(base, ignore_errors=True)
    if left_out:
        print("%d left out: their tests need macOS" % left_out)
    print("%d missed" % missed if missed else "OK: every planted break was caught")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
