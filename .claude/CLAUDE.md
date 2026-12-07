# Working on this repo

A Claude Code marketplace holding one plugin, `safety`, at the repo root: guard hooks, their tests, a test kit and a macOS managed installer. It is public: everything committed here is published.

## Checks (run before every commit)
- `python3 tests/run_cases.py` and `python3 tests/test_guard_run.py`: every guard's cases and the wrapper.
- `python3 tests/test_guard_run_plain.py`, `python3 tests/test_precheck_sound.py` and `python3 -I -S tests/test_unmask.py`: the wrapper's plain-spelling second pass, its shortcut (it must never skip a command `lib/unmask.py` rewrites: add a new word the library looks through to the shortcut in `guards/guard-run.sh`) and the library itself.
- `python3 tests/test_perl_wrapper.py`: the perl timeout idiom reader is the same text in every Bash guard and in `lib/unmask.py`, its grammar, and Monitor payloads.
- `python3 tests/test_setup.py`: the doctor, the install self-test, the first-run replay and `setup.sh`.
- `python3 test-kit/probe.py --guard guards/command-guard.sh --guard guards/config-guard.sh --guard guards/egress-guard.sh --guard guards/git-guard.sh --guard guards/listen-bind-guard.sh --guard guards/icloud-walk-guard.sh --guard guards/credential-guard.sh`: must end on `0 HOLES | 0 OVER-BLOCKS`.
- `claude plugin validate .`

## Rules
- **Nothing personal.** No real names, emails, company or client names, private paths, internal ids or real command history. Examples are invented (`~/Projects/app`, `example.net`).
- **Test cases are synthetic.** Never add cases taken from real transcripts.
- **Guards:** follow [CONTRACT.md](../CONTRACT.md) (exit 2 + a `DO THIS INSTEAD:` line to block, fail open on uncertainty, stdlib Python via `python3 -I -S`, bash 3.2). Every protection gets an allow case and a block case, including disguised forms.
- **Licences:** new files are MIT. `guards/command-guard.sh` is AGPL-3.0-or-later (derived from Tura); keep its header.
- **Walkthrough:** `docs/how-it-works.html` is one self-contained file with no build step and no outside requests. `docs/how-it-works.pdf` is printed from it (Chrome, A4, background graphics on, no headers or footers); update both together, and re-check any figure or message you change against the real guards.
