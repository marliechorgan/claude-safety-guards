# Working on the guards

[Back to the README](../README.md)

For people changing the guards or checking them. To report a way round one, see [SECURITY.md](../SECURITY.md); to send a change, see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Run the tests

```bash
python3 tests/run_cases.py              # every guard against its test cases (-j 8: eight at a time)
python3 tests/test_guard_run.py         # the wrapper
python3 tests/test_guard_run_plain.py   # the wrapper's second look at the plain spelling
python3 tests/test_precheck_sound.py    # its shortcut skips no tested command the library rewrites
python3 -I -S tests/test_unmask.py      # the library that re-spells a command plainly
python3 tests/test_links_on_disk.py    # command-guard follows links already on disk, with and without a wildcard
python3 tests/test_pieces.py         # judging a command once more in pieces (lib/extras.py)
python3 tests/test_unreadable.py       # every guard refuses a call it cannot read
python3 tests/test_perl_wrapper.py      # the perl timeout idiom's one grammar, and Monitor payloads
python3 tests/test_setup.py             # the doctor, the self-test and setup.sh
python3 tests/test_docs.py              # the numbers, guard names and links in these pages
python3 test-kit/probe.py --guard guards/command-guard.sh --guard guards/config-guard.sh --guard guards/egress-guard.sh --guard guards/git-guard.sh --guard guards/listen-bind-guard.sh --guard guards/icloud-walk-guard.sh --guard guards/credential-guard.sh
```

The last line should end `0 HOLES | 0 OVER-BLOCKS`. Probe one guard alone and it reports holes in the classes other guards own; that is expected (see [test-kit/README.md](../test-kit/README.md)). The full case run takes a few minutes and prints only at the end.

Nothing in a test case is ever run: the guards read each command as text. All of these also run on every push, on macOS and Linux.

## What's in the repo

```
guards/      the hooks that block dangerous actions, plus the wrapper that runs them
hooks/       the wiring that tells Claude Code when to run each guard
lib/         the settings reader (safety-config.py) and unmask.py, which re-spells a disguised command plainly, and extras.py, which has a guard judge
             a command once more in pieces
tests/       the test cases for every guard, and tests for the wrapper, its second look, unmask.py and these pages
setup.sh     install, update, uninstall, doctor, self-test and first-run replay in one command
setup/       the doctor and the self-test
test-kit/    tools to attack your own guards and replay real commands (disguises.py: the disguise stages)
managed/     macOS installer that makes the guards impossible for a session to switch off
docs/        every guard in full, the evidence, the layers, the known limits, the scoreboard and the pictures (docs/img/)
```

How a guard must behave (exit codes, messages, time budget, logging) is in [CONTRACT.md](../CONTRACT.md).
