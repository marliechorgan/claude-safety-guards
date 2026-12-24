# Working on this repo

Swarm Protect: a Claude Code marketplace (`swarm-protect`) holding one plugin, `safety`, at the repo root: guard hooks, their tests, a test kit and a macOS managed installer. It is public: everything committed here is published.

## Checks (run before every commit)
- `python3 tests/run_cases.py` and `python3 tests/test_guard_run.py`: every guard's cases and the wrapper.
- `python3 tests/test_judge.py`: `guards/judge.py`, which the shipped hooks run, on every case and on every way it can fail. When a guard's shell part changes, bring `SETTINGS` in `judge.py` in line first, then the hash in the test. `python3 tests/plant_breaks.py` plants a break for each of its tests and fails unless every one is caught (on a CI machine only: some use memory until they are stopped); `python3 tests/test_shadow.py` covers `test-kit/shadow.py`.
- `python3 tests/test_guard_run_plain.py`, `python3 tests/test_precheck_sound.py` and `python3 -I -S tests/test_unmask.py`: the wrapper's plain-spelling second pass, its shortcut (it must never skip a command `lib/unmask.py` rewrites: add a new word the library looks through to the shortcut in `guards/guard-run.sh` and in `guards/judge.py`) and the library itself.
- `python3 tests/test_links_on_disk.py`: command-guard follows links that are already on disk, with and without a wildcard.
- `python3 tests/test_pieces.py`: a command that is easily misread is judged once more in pieces (`lib/extras.py`), and every way that can go wrong refuses.
- `python3 tests/test_file_tools.py`: credential-guard on Claude's Read and Grep tools, with links on disk and other letter case, through both runners.
- `python3 tests/test_reader_faults.py`: each function of credential-guard's and config-guard's reader is made to fail in turn; what they protect must still be refused.
- `python3 tests/test_open_quote.py`: a harmful line is refused by each guard also when a line with an open quote follows it.
- `python3 tests/test_unreadable.py`: every guard refuses a call it cannot read.
- `python3 tests/test_perl_wrapper.py`: the perl timeout idiom reader is the same text in every Bash guard and in `lib/unmask.py`, its grammar, and Monitor payloads.
- `python3 tests/test_setup.py`: the doctor, the install self-test, the first-run replay and `setup.sh`.
- `python3 tests/test_docs.py`: every link in the Markdown pages resolves, the README's test case count is the real one, and every guard is named in the README and `docs/guards.md` and wired in `hooks/hooks.json`. It plants a break for each check in a copy and fails unless each is caught.
- `python3 test-kit/probe.py --guard guards/command-guard.sh --guard guards/config-guard.sh --guard guards/egress-guard.sh --guard guards/git-guard.sh --guard guards/listen-bind-guard.sh --guard guards/icloud-walk-guard.sh --guard guards/credential-guard.sh`: must end on `0 HOLES | 0 OVER-BLOCKS`.
- The compiled program in `rust/` answers as `judge.py` does: `cd rust && cargo build --release --locked`, then `python3 rust/compare/whole.py 0 1` and `bash rust/compare/slices.sh command-guard random 3000 3 OUT` for each guard changed. `.github/workflows/fast.yml` does it on four systems. When `Cargo.lock` changes, run `python3 rust/third-party.py`.
- `claude plugin validate .`

## Rules
- **Names:** the project is Swarm Protect. The plugin is still `safety`, and `~/.config/claude-safety`, the `CLAUDE_SAFETY_*` variables, `CLAUDE_GUARD_OVERRIDE`, the managed folder and the guard file names keep their old names, because installed copies depend on them. Claim support for Claude Code only.
- **Nothing personal.** No real names, emails, company or client names, private paths, internal ids or real command history. Examples are invented (`~/Projects/app`, `example.net`).
- **Test cases are synthetic.** Never add cases taken from real transcripts.
- **Guards:** follow [CONTRACT.md](../CONTRACT.md) (exit 2 + a `DO THIS INSTEAD:` line to block, fail open on uncertainty, stdlib Python via `python3 -I -S`, bash 3.2). Every protection gets an allow case and a block case, including disguised forms.
- **Licences:** new files are MIT. `guards/command-guard.sh` and `rust/src/command/` are AGPL-3.0-or-later (derived from Tura); keep their headers.
- **README:** the first screen says what the guards stop, who they are for, and how to try, install and remove them; keep it short. Detail goes in `docs/guards.md` (every guard in full), `docs/limits.md` (what is not judged), `docs/layers.md` (how to set it up) and `docs/developing.md` (tests and folders). A new limit goes in `docs/limits.md`; a new guard goes in the README table and `docs/guards.md`.
- **Demo:** the guard's message in `docs/demo.svg` is copied from a real run. If the message changes, redraw it.
- **Comparison table:** it quotes other projects and carries the date it was read. Re-read the sources before changing a cell, and move the date.
- **Pictures:** the README shows `docs/demo.svg`, and the pages under `docs/` show the SVGs in `docs/img/`: plain files with no outside fonts, on a white card so they read in light and dark. They carry figures, limits and guard names, so check them when any of those change, and keep each `alt` text true. `docs/evidence.md` holds the results in full.
