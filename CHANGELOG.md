# Changelog

## Unreleased
- Tests only: the seven cases that lower the time budget no longer depend on how fast the machine is. A new test setting, `CLAUDE_SAFETY_TEST_DELAY_SECONDS`, makes a guard's judging child wait before it judges; it can make a guard block and never allow (`CONTRACT.md`). The 1 ms cases it replaces could pass or fail by machine speed.

## 0.5.1
- Security fix. Some crafted commands could make a guard run past Claude Code's hook time limit, or stop with an error, and Claude Code then runs the command. Found by fuzzing the guards with generated shell input. Upgrade is recommended.
  - Every guard now judges within a fixed budget (5 seconds) and a size limit (256 KB for a shell command). Past either, it blocks with `[TOO_COMPLEX]` and says how to carry on. This is the one place the guards refuse when unsure, because a time-out can be forced on purpose; see `CONTRACT.md`. `ingress-guard` never blocks, so it passes the result on, noting it was not scanned.
  - Values built up through shell variables are bounded, so a short command can no longer make a guard do unbounded work.
  - `command-guard` blocks, as `[UNCHECKED]`, a command that names a protected path when it hits an unexpected error, instead of allowing it.
  - `guard-run.sh` bounds the text it redacts for its log, which could take minutes on some long inputs.
  - Four guards read the hook payload from a file descriptor instead of the environment, so a command over about 1 MB no longer stops them from starting.
- 72 new test cases (1,957 in all). Tests can lower both limits with `CLAUDE_SAFETY_BUDGET_SECONDS` and `CLAUDE_SAFETY_MAX_INPUT_BYTES`; a value above the default is ignored, so these settings cannot loosen a guard.

## 0.5.0
- Measured against outside benchmarks for the first time, each read by its own documented rule: laya-bench (`scs0209/laya-guard`), shell-guard-bench (`Binarysite/shell-guard-bench`) and tamper-cases (`Skillkeel/tamper-cases`). The scores, and every case still missed, are in the README.
- Holes closed, found by those benchmarks and by commands confirmed destructive in a sandbox (a throwaway container with no network), with 175 new test cases (1,885 in all with the credential guard's 114, up from 1,596). Every new block case fails on 0.4.0.
  - `command-guard`: emptying a file in a protected folder with a shell redirect (`: > file`, `> file`, `true > file`, `cat /dev/null > file`, `echo -n > file`, `printf '' > file`, `>| file`), also when the file does not exist yet; `sed -i` and `perl -pi` rewriting a file in a protected folder; `chmod` that takes away the owner's read permission inside a protected folder; Perl `unlink` over a `q()` path or glob; the program named by a `git -c` setting or a `GIT_PAGER`-style variable. A program fed to `python3`, `perl`, `ruby` or `node` on a here-document is read as program text, never as shell lines.
  - `config-guard`: storing a git setting that makes git run a program, moves its hooks folder or includes another config file (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `!` aliases, filters, `diff.external`, `include.path`), however it is set (`git config`, `--global`, `--file`, `git -c` in a clone, `GIT_CONFIG_*`); plainly named editors, pagers, credential helpers and signers stay allowed. Planting a folder as `.git` or `.claude` with `mv`, `cp` or `ln`.
  - `git-guard`: `checkout -B`, `switch -C` and `branch -f` over a branch that already exists; a program name held in a variable before a one-liner (`X=python3; $X -c ...`).
  - `egress-guard`: one-liners that send a file with `urllib` or a socket.
- New guard, `credential-guard` (Bash): refuses a shell command that reads or copies a private key file (`~/.ssh` keys, `~/.gnupg` private keys) or a cloud credential file (`~/.aws/credentials` and its SSO and CLI caches, Azure and Google Cloud token files, `~/.oci` keys), by a reader (`cat`, `head`, `grep`, `sed`, `base64`, ...), a copy (`cp`, `scp`, `rsync`), an archive (`tar`, `zip`), a `curl` upload, a `<` redirect or `find -exec`. It judges the resolved path through quoting, variables, `cd`, wrappers, `sh -c`, `eval`, `$(...)`, `xargs` and symlinks. Using a key (`ssh -i`, `ssh-add`, `ssh-keygen`), listing `~/.ssh` and reading its `config`, `known_hosts` and `*.pub` files stay allowed. 114 new test cases.
- Measured before release: on one week of the maintainer's own shell commands, a fixed sample of 3,000 commands (drawn from those that mention a credential-related word), none was newly blocked.
- New setting `credential_paths` to extend the protected files or, with `[]`, switch the guard off (see `config.example.json` and `CONTRACT.md`).
- `test-kit/evasion-classes.json`: a `credential-read` class, 8 disguised reads and 6 look-alikes that must stay allowed.
- Not covered, and listed in the README's known limits: printing tokens or environment secrets, searching the home folder for key files, wallet folders, project `.env` files and other token stores, inline interpreter code, a file list piped into `xargs cat`, script files, and Claude's Read tool.

## 0.4.0
- New guard, `icloud-walk-guard` (macOS only): refuses a recursive `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` or `ls -R` that would walk into iCloud-synced folders (`~/Desktop`, `~/Documents`, `~/Library/Mobile Documents`) without keeping out of them, because walking into an evicted file or package downloads it. It denies with the pruned form of the command as a hint. 205 new test cases.
- New setting `icloud_paths` to name the synced folders (see `config.example.json` and `CONTRACT.md`).
- `tests/run_cases.py`: a `$TESTS` in a case's `env` value stands for the tests folder, so a case can point at a config file kept there. `test-kit/probe.py` sets `CLAUDE_SAFETY_FORCE_PLATFORM=darwin` so the new guard is probed on Linux runners too.
- Holes closed, with 616 new test cases (1,596 in all with the new guard's 205, up from 775). They live in `tests/<guard>.gaps.cases.json`; 370 of them fail on 0.3.0, and the rest are look-alikes that must stay allowed (a one-liner that only prints a dangerous command, `xargs -I{} echo {}`, `echo 'git status' | sh`, `$'echo' hello`, a delete inside the project). Found by running about 1,600 disguised variants of 25 destructive commands against the guards, then by two rounds of independent review of the fix.
  - `command-guard`:
    - A shell command or a recursive delete inside a one-liner: `python -c`, `perl -e`, `ruby -e`, `node -e` and `php -r`, and the same program on stdin or in a here-document. The command inside a call that runs a shell (`os.system`, `subprocess.*` as a string or a list, `Popen`, `exec`, backticks, `qx`, `%x`, `Open3`, `child_process.*`) is judged by the same rules as a plain command, also when the call is imported under another name, written without parentheses, held in a variable, or quoted with `q()`, `qq()`, `qw()`, `%q()` or `%w[]`. Native deletes (`rmtree`, `remove_tree`, `fs.rmSync`, `fs.rm`, `FileUtils.rm_rf`, `shutil.rmtree`, `rimraf`, `Path(...).unlink()`) are judged against protected folders and, for a recursive delete of one literal path, the allowed roots. The home folder is understood in each language's spelling (`$ENV{HOME}`, `os.homedir()`, `Dir.home`, `Path.home()`, `os.path.expanduser('~')`, `process.env.HOME`), string pieces joined with `+`, `.`, `/` or `join()` are read as one path, and a relative path counts after a `cd` earlier in the command. A path built from non-literals (`getcwd() + '/build'`) is left alone.
    - ANSI-C quoted words: `$'rm' -rf ~`, `$'rm\x20-rf\x20~'`, and the same inside `sh -c "…"`.
    - `xargs` with a placeholder (`-I{}`, `-I %`, `-i`, `--replace[=R]`, `-J %`) or none, and `-0`: when `echo`, `printf` or `cat <<<` feeds it, each item is judged on the command xargs runs; a list of unknown items is judged as unknown, so `rm -rf {}` behind it is refused as targets fed in at run time.
    - A command handed to a shell on stdin: `printf` (with its format), `echo -e` and `cat <<<` piped into `sh`/`bash`/`$SHELL` (also through `tee`, from inside `{ …; }` or `( … )`, with `2>&1`, `-euo pipefail` or `/dev/stdin` after the shell), `bash <<<'…'`, `bash <(echo '…')`, a command held in a variable, and a command held in `$(cat <<< '…')`. `sh -n` only checks syntax and is left alone.
    - A path built by substitution: `"$(echo ~)"/Documents`, `$(printf %s "$HOME")/…`.
    - A backslash inside double quotes is kept unless it escapes `$`, a backtick, `"`, `\` or a newline, as the shell does; a line that ends in `|`, `&&` or `||` continues on the next line.
    - Text inside `sh -c "…"` gets the same literal spelling pass as the outer command.
  - `git-guard`: the same one-liner, `xargs` (`-J %`, long options with a separate value, items from `echo`/`printf`), stdin-to-shell, process-substitution and here-string forms, `find -exec`, and python/perl/ruby/node programs on stdin or in a here-document, for the git commands it blocks.
  - `listen-bind-guard`: `$'ngrok' http 8080` and other ANSI-C quoted command names.
  - `tests/run_cases.py` reads `tests/<guard>.<topic>.cases.json` as cases for `<guard>`, and `python3 tests/run_cases.py command-guard.gaps` runs one file.
  - Not covered, and listed in the README's known limits: a command or path built at run time from non-literal pieces in a one-liner, script files, `xargs` fed by anything but `echo`/`printf` for anything but `rm`, a `chdir` inside a one-liner, emptying a file with a language's own `open(path, 'w')`, `dd`/`cp /dev/null` over a file that does not exist yet, and launchers such as `npx rimraf`.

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
