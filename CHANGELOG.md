# Changelog

## Unreleased
- New guard, `icloud-walk-guard` (macOS only): refuses a recursive `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` or `ls -R` that would walk into iCloud-synced folders (`~/Desktop`, `~/Documents`, `~/Library/Mobile Documents`) without keeping out of them, because walking into an evicted file or package downloads it. It denies with the pruned form of the command as a hint. 205 new test cases.
- New setting `icloud_paths` to name the synced folders (see `config.example.json` and `CONTRACT.md`).
- `tests/run_cases.py`: a `$TESTS` in a case's `env` value stands for the tests folder, so a case can point at a config file kept there. `test-kit/probe.py` sets `CLAUDE_SAFETY_FORCE_PLATFORM=darwin` so the new guard is probed on Linux runners too.

## 0.3.0
- The guards have their own repository, `claude-safety-guards`, split out of `claude-setup`. Install with `safety@claude-safety-guards`.
- Holes closed, with 150 new test cases (775 in all, up from 625). 49 of them fail on 0.2.0; the rest pin spellings that must keep working:
  - Every guard that reads a shell command: a wrapper's options are read the way the real tool reads them, so `sudo -nu root`, `doas -nu root`, `sudo --user root`, `caffeinate -t 60`, `timeout -s KILL 30`, `env -vS` and `env --split-string=` no longer hide the command behind them.
  - `command-guard`: a delete or move through a link the same command made, including `..` after the link (`ln -s ~/a h; rm -rf h/../b`, which the kernel reads as `~/b`). `rm -rf .`, or the session folder by its own path: the session folder covers what is inside it, not the folder itself.
  - `egress-guard`: flags written `$'-d'`, `$(( ))` in an earlier argument, and numeric hosts (`16909060` is `1.2.3.4`).
  - `git-guard`: `$'git'` and other decoded spellings, and a program or verb held in a variable or a substitution (`V=reset; git $V --hard`, `$(which git) reset --hard`).
  - `guard-run`: an empty payload is refused rather than handed to a guard that would allow it.
- `docs/how-it-works.html` and `.pdf` have a new, plainer look. The page is now one file with no build step and no embedded fonts, and it follows your system's light or dark setting.

## 0.2.0
- Guards brought up to date with fixes from daily use since 30 Sep 2026: 161 new test cases (625 in all, up from 464). Each fix that closes a hole has a case that fails on 0.1.4.
- `command-guard`: a variable rebound in a way the guard did not track (`T+=`, `for T in`, `read T`, `printf -v T`, `declare -n`, `eval`, `${T:=}`, quoted spellings such as `declare "T=..."`) no longer lets `rm -rf "$T"` reach a protected folder. Deleting your own temp files works with `${TMPDIR:-/tmp}`, `${TMPDIR%/}`, a `cd "$(mktemp -d)" && pwd` folder, a temp path built in an earlier assignment, and the `/private` spelling macOS gives temp folders.
- `egress-guard`: blocks `curl --url-query @file`, `-G -d @file` and `--data-urlencode name@file`; `-G` no longer cancels `-T`/`-F` uploads; a backslash-newline can no longer split `curl` from its arguments; quotes inside `$(...)` no longer hide the rest of a command; `timeout -s KILL 30 curl` and shortened wget options (`--post-fi=`) are recognised.
- `config-guard`: blocks writes through sed `w`/`W`/`e`, a command word held in a variable, interpreter code piped into a shell, a module written then loaded, and programs `git -c` can name (aliases, pager, editor, sshCommand, credential.helper and similar).
- `ingress-guard`: a grep pattern or an escaped `\|` that only names `curl` or `gh pr view` is no longer treated as a web read.
- `tests/run_cases.py` now checks what a PostToolUse guard prints (`out`, `contains`, `lacks`), not only its exit code; keeps its fixture out of `/tmp`, so cases about leaving TMPDIR mean the same on Linux; and supports `platforms` for a case about one OS's paths.

## 0.1.4
- `docs/how-it-works.html`: a visual walkthrough of every guard, with the real verdicts and messages, measured on 2 Oct 2026, and `docs/how-it-works.pdf`, a copy that reads on GitHub.
- README: the speed figure counts the guards running in parallel, as Claude Code runs them: about 0.15 seconds a shell command, not 0.3.

## 0.1.3
- The example settings allow no upload hosts. They used to allow `api.github.com`, `registry.npmjs.org` and `pypi.org`, and an agent can post any file to a public gist through the first of those. Add hosts deliberately.
- README: the known limits now name the publishing tools these guards don't judge (`git push`, `npm publish`, `twine upload`, and `gh` posting in attended sessions).

## 0.1.2
- The guards now protect their own settings (`~/.config/claude-safety`) and the installed plugins (`~/.claude/plugins`), so an agent can't loosen or blank them.
- README: paste one sentence into Claude Code and it sets everything up, following step-by-step instructions written for it.

## 0.1.1
- The plugin moved under `plugins/` in `claude-setup`, so installing it copies only the plugin.
- Automatic checks on every push (macOS and Linux), a security policy and an issue template.

## 0.1.0
- First release: six guards, a guard wrapper, a test kit, a macOS managed-settings installer and a guide.
