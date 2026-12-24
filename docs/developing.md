# Working on the guards

[Back to the README](../README.md)

For people changing the guards or checking them. To report a way round one, see [SECURITY.md](../SECURITY.md); to send a change, see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Run the tests

```bash
python3 tests/test_judge.py             # judge.py: every case, the same log rows as guard-run.sh, every way it can fail
python3 tests/plant_breaks.py           # each planted break in judge.py is caught by its test
python3 tests/test_shadow.py            # test-kit/shadow.py reports a planted disagreement
python3 tests/test_guard_run.py         # guard-run.sh, the wrapper for one guard
python3 tests/run_cases.py              # every guard against its test cases (-j 8: eight at a time)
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
guards/      the hooks that block dangerous actions; judge.py runs several for one call, guard-run.sh runs one
hooks/       the wiring that tells Claude Code when to run each guard
lib/         the settings reader (safety-config.py), unmask.py, which re-spells a disguised command plainly,
             extras.py, which has a guard judge a command once more in pieces, and record.py, which writes the log rows
tests/       the test cases for every guard, and tests for the wrapper, its second look, unmask.py and these pages
setup.sh     install, update, uninstall, doctor, self-test and first-run replay in one command
setup/       the doctor and the self-test
test-kit/    tools to attack your own guards and replay real commands (disguises.py: the disguise stages)
rust/        the same guards as one compiled program, and compare/, which holds it against judge.py ([fast.md](fast.md))
managed/     macOS installer that makes the guards impossible for a session to switch off
docs/        every guard in full, the evidence, the layers, the known limits, the scoreboard and the pictures (docs/img/)
```

`test_judge.py` takes `[workers [nth [first]]]` to run the case files in parts (`6 4 2`: every fourth case from the second on, six at a time), or `--faults` for everything but the case files.

## When you change a guard

- `judge.py` runs the Python in the guard's `.sh` file as it is, so a change there needs nothing else.
- A change to the shell lines above the Python does: `judge.py` does that work itself. `test_judge.py` fails until `SETTINGS` in `judge.py` and the hash in the test are brought in line.
- The compiled program in `rust/` has to follow every change to a guard or to `lib/`. The `fast` checks on GitHub compare the two on every push and fail until they agree.
- A new shell guard needs an entry in `SETTINGS`, and its name in the hooks of `hooks/hooks.json` and `managed/managed-settings.json`.

## Compare two releases

`test-kit/compare-runners.py` runs every case through two copies and lists each guard's answer, reason or log field that differs, in both directions. It exits 1 when something the old copy blocked is allowed by the new one.

```bash
git worktree add ../old v0.6.1
python3 test-kit/compare-runners.py run ../old --runner guard-run --out old.jsonl
python3 test-kit/compare-runners.py run . --runner judge --out new.jsonl
python3 test-kit/compare-runners.py diff old.jsonl new.jsonl
```

Only exit code 2 counts as a refusal. A guard that ran out of time is asked again, up to six times, and a case that never gets an answer fails the comparison. `--least N` fails it when the old copy refused fewer than N times, `--same` also when the new copy refuses more, and `--texts FILE` compares a list of commands instead of the test cases.

## Try a release on real calls

`test-kit/shadow-hook.sh` has another copy of the plugin judge some of your real calls, and only records. It never decides a call. To keep the cost down it judges one call in ten, and any call the live guards refused; while the machine is busy (a load of 80 or more) it notes the call as skipped.

It needs a folder nobody edits, a copy of the whole repository at the release you are trying. Then add a hook of your own beside the ones that decide:

```json
{"matcher": "Bash|Monitor",
 "hooks": [{"type": "command", "async": true,
            "command": "sh \"$HOME/shadow-copy/test-kit/shadow-hook.sh\" \"$HOME/.local/state/claude-safety/ledger.jsonl\" \"$HOME/.local/state/swarm-shadow\" command-guard.sh config-guard.sh egress-guard.sh git-guard.sh listen-bind-guard.sh icloud-walk-guard.sh credential-guard.sh"}]}
```

The first path is the log of the guards that decide, the second the folder for its own lines: the call's id, the answer, and a keyed hash. No text of a command is kept. Compare the two with:

```bash
python3 test-kit/shadow.py report ~/.local/state/claude-safety/ledger.jsonl --shadow ~/.local/state/swarm-shadow
```

It compares only calls that the live guards judged in the copy's own version, and exits 1 when a refusal of theirs was lost. The bar is 2,000 compared calls and none lost. Calls that were skipped, killed, judged by another version, or refused live but not judged are counted apart: they are not agreement. Give the hook the live guards' own settings file (`CLAUDE_SAFETY_CONFIG`), `PATH` and `TMPDIR`, or a difference may be theirs. Remove the hook afterwards; `setup.sh doctor` reports it until you do.

How a guard must behave (exit codes, messages, time budget, logging) is in [CONTRACT.md](../CONTRACT.md).
