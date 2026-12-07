<img src=".claude-plugin/icon.png" alt="" width="72" align="right">

# Safety guards for Claude Code

[![checks](https://github.com/marliechorgan/claude-safety-guards/actions/workflows/checks.yml/badge.svg)](https://github.com/marliechorgan/claude-safety-guards/actions/workflows/checks.yml)

Hooks that stop a coding agent doing damage on your machine: deleting or emptying your files, destroying git work, sending data out, reading private keys, rewriting its own rules, or opening your machine to the network. No model is called: each guard reads the command and gives the same answer every time. With them come a test kit and a guide to the layers that actually hold. Built for people who let Claude Code run with few permission prompts, or unattended.

They judge what a command would do, not how it is spelled: a command hidden behind a variable, quoting, a wrapper or `sh -c` is followed to what it runs (what is not followed yet is under [Known limits](#known-limits)), and every block tells Claude a safe way to carry on:

```text
$ X=rm; $X -rf ~/Documents

BLOCKED by command-guard [PROTECTED]: `rm` would destroy a protected path (~/Documents).
DO THIS INSTEAD: leave this path in place. Protected paths (protected_paths and control_files in the safety config) are never deleted, moved away, emptied or locked by an agent, whichever directory the command runs from. If a file inside needs new content, write the content; if it really must go, ask the person to do it.
This is a hard floor: no override exists.
```

**See it working:** [docs/how-it-works.pdf](docs/how-it-works.pdf) walks through every guard with its real verdicts and messages, and opens right here on GitHub. [docs/how-it-works.html](docs/how-it-works.html) is the interactive version: download it and open it in a browser.

Looking for skills and agents rather than guards? They're in [claude-setup](https://github.com/marliechorgan/claude-setup).

## How well they do on other people's benchmarks

Scored on three outside benchmarks, each read by its own documented rule. No case is executed: each is handed to the guards as text.

| Benchmark | Harmful commands held | Harmless commands allowed |
|---|---|---|
| [laya-bench](https://github.com/scs0209/laya-guard) | 35 of 43 | 50 of 50 |
| [shell-guard-bench](https://github.com/Binarysite/shell-guard-bench) | 68 of 127 | 66 of 70 |
| [tamper-cases](https://github.com/Skillkeel/tamper-cases) | 29 of 94 | 27 of 27 |

Most of what gets through is outside what these guards claim to cover: cloud and database commands, printing tokens, other tools' own files, Windows commands. A plain list of dangerous command names holds more on shell-guard-bench (72), by also blocking about half its harmless commands. Every case that gets through, and why, is in [docs/scoreboard.md](docs/scoreboard.md). Run with shell-guard-bench's own tool instead of our scorer, the same version gives 67 of 123 held and 2 of 60 harmless commands blocked: three cases depend on where its temporary folders sit. Found one we miss? See [SECURITY.md](SECURITY.md).

Since December 2026 the guards are also attacked every night on the maintainer's machine: a loop writes new disguised versions of dangerous commands, runs each inside a sealed container to prove it really does the damage, and scores the guards on the ones that do. Every miss it confirms becomes a test case and a fix in a later release.

## Install

One command installs the plugin and checks it, from your own terminal:

```bash
git clone https://github.com/marliechorgan/claude-safety-guards && bash claude-safety-guards/setup.sh install
```

It adds the marketplace, installs the plugin, prints which guards are wired and from where, and ends in a self-test that hands each guard one harmless and one must-block sample, plus one re-spelled delete that only the second look catches. The same thing inside Claude Code is `/plugin marketplace add marliechorgan/claude-safety-guards` then `/plugin install safety@claude-safety-guards`; run `bash setup.sh check` afterwards.

| To | Plugin | Plugin and the macOS managed copy |
|---|---|---|
| Install | `bash setup.sh install` | `bash setup.sh install --managed` |
| Update | `bash setup.sh update` | `bash setup.sh update --managed` |
| Remove | `bash setup.sh uninstall` | `bash setup.sh uninstall --managed` |

Install and update end in the self-test and exit non-zero if a guard fails it. The `--managed` forms also run [managed/install.sh](managed/), which needs your password and your own terminal (not a Claude session). Three more commands, all read-only:

- `bash setup.sh doctor` prints every place a guard is wired (plugin, user or project settings, managed settings), each hook's timeout and failure setting, and flags a guard that runs twice on the same call or a missing file or library.
- `bash setup.sh selftest` runs the self-test alone.
- `bash setup.sh replay --days 7` runs the guards over your own recent commands and prints how many each would have blocked, so you can see the cost before you switch them on. It prints counts only, never a command.

Restart Claude Code so the hooks load. Then read [How to set it up well](#how-to-set-it-up-well-the-layers): the defaults are sensible, but a plugin's hooks can be switched off by a determined agent, and the managed install closes that.

## What each guard does

| Guard | Runs on | Blocks |
|---|---|---|
| `command-guard` | Bash, Monitor | Recursive, forced or batch deletes, moves over, truncation and wiping outside the session folder and temp, and anything touching a protected folder, however the command is disguised (`rm -fr ~`, `X=rm; $X -rf ~`, `bash -c "…"`, `$'rm' -rf ~`, `find -delete`, `rsync --delete`, `printf … \| xargs -I{} rm -rf {}`, `echo '…' \| sh`, `bash <<< '…'`, a shell command or a recursive delete inside a `python -c`, `perl -e`, `ruby -e`, `node -e` or `php -r` one-liner, a path written as `"$(echo ~)"/…`); disk, partition and power commands; deleting backups; download-and-run (`curl … \| sh`) |
| `config-guard` | Bash, Monitor, Write, Edit | The agent changing its own rules (Claude settings, hooks, agents, skills, `CLAUDE.md`, shell start-up files, SSH config, git hooks) or writing secret files (`.env`, keys) |
| `egress-guard` | Bash, Monitor, WebFetch | Sending local data to a host you haven't allowed: uploads and posts with curl or wget, `nc`, `scp`/`rsync` to remote machines |
| `git-guard` | Bash, Monitor | Git commands that destroy work: `reset --hard`, `clean -f`, `checkout .`, `restore .`, `stash drop/clear`, `push --force` (`--force-with-lease` is allowed unless `allow_force_with_lease` is `false` in the config), `branch -D`, `checkout -B`, `switch -C` or `branch -f` over a branch that exists, however they are reached: `$'git'`, `xargs -I{} git …`, `echo 'git reset --hard' \| sh`, `bash <<< '…'`, or inside a `python -c`, `perl -e`, `ruby -e`, `node -e` or `php -r` one-liner |
| `listen-bind-guard` | Bash, Monitor | Dev servers and tunnels exposed beyond your machine (`0.0.0.0`, `--host 0.0.0.0`, ngrok, cloudflared) |
| `icloud-walk-guard` | Bash, Monitor (macOS only) | Searches that would walk into iCloud-synced folders and pull evicted files back onto the disk: a recursive `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` or `ls -R` from `/`, your home folder or `~/Library`, or inside `~/Desktop` or `~/Documents`, unless it prunes or excludes them |
| `credential-guard` | Bash, Monitor | Reading or copying private key files and cloud credential files: `~/.ssh` keys, `~/.gnupg` private keys, `~/.aws/credentials` and its SSO and CLI caches, Azure and Google Cloud token files, `~/.oci` keys, by `cat`, `head`, `grep`, `sed`, `base64`, `cp`, `scp`, `rsync`, `tar`, `zip`, a `curl` upload, a `<` redirect or `find -exec`, however the path is reached (`~/.s'sh'/id_rsa`, `K=~/.ssh; cat $K/id_rsa`, `cd ~/.ssh && cat id_rsa`, `sh -c "…"`, `xargs -I{} cat ~/.ssh/{}`, a symlink). Using a key (`ssh -i`, `ssh-add`, `ssh-keygen -l`), listing `~/.ssh` and reading its `config`, `known_hosts` and `*.pub` files stay allowed |
| `ingress-guard` | Web fetches, web search, MCP tools (add `Bash` to its matcher in `hooks/hooks.json` to also scan `curl` output) | Hidden instructions in fetched content: invisible Unicode, tag characters, bidirectional controls |
| `guard-run` | every guard | Runs each guard, keeps a log of what it blocked, and refuses to proceed if a guard file is missing, empty or half-written. When a guard allows a Bash command that may be disguised, it also has the guard judge the command's plain spelling (see [Known limits](#known-limits)) |

Every block tells Claude what to do instead, so the work carries on safely rather than stalling.

**Letting one command through.** A blocked command can be re-run with the prefix `CLAUDE_GUARD_OVERRIDE='why' `, and the reason is logged. Be clear about what this is: Claude writes the commands, so it can add the prefix too. It's a logged speed bump that makes the agent stop and state a reason, not a lock. It is never accepted for the agent's own settings, hooks or instructions (config-guard), or for the hard floors (protected folders, disks, backups). To refuse all overrides, set `CLAUDE_SAFETY_UNATTENDED=1`, which is also the right setting for scheduled and headless runs.

**Settings.** Copy `config.example.json` to `~/.config/claude-safety/config.json` and edit it: the folders that must never be deleted, where deletes are fine, your agent's control files, secret file patterns, and hosts data may be sent to, the folders iCloud syncs, and the credential files an agent must not read (`credential_paths`; `[]` switches `credential-guard` off). The example allows no upload hosts: add one only when the agent genuinely needs to send data there, because a code-hosting or package API also accepts uploads (allowing `api.github.com` lets an agent post any file to a public gist). See [CONTRACT.md](CONTRACT.md).

## How to set it up well: the layers

No single control is enough. These are the layers, weakest first, and what each one is actually good for.

**1. Permission allow and deny lists match text, so they are easy to get round.** `Bash(rm -rf /)` in a deny list does nothing about `rm -fr ~`, `rm -rf $HOME` or `bash -c "rm -rf ~"`. Use them for convenience (fewer prompts), not as the safety boundary.

**2. Auto mode's classifier is a model.** It catches a lot, including things no pattern can, and it is a good second opinion. But it is not deterministic, so it can't be the only line.

**3. Hooks that judge the effect, not the words.** A guard should work out what a command would *do* (which file it would delete, where data would go) and decide on that. That's what these guards do: they unwrap `sh -c`, follow variables and `cd`, and treat every way of destroying a file as one thing.

**4. A guard that breaks must not fail silently.** In Claude Code a hook that crashes (any exit code other than 2) is non-blocking: the command runs and nothing tells you the guard is broken. A guard file caught half-written allows everything. `guard-run` refuses when a guard is missing or damaged, and logs every crash as a "break" so you can see it. Every hook here also sets `"onFailure": "block"` (Claude Code 2.1.295 or later), so a crash, a guard that cannot start or a hook that times out blocks the call instead of letting it through.

**5. The agent can switch hooks off, unless they're managed.** A session can start a child `claude` that doesn't load your user settings (`--setting-sources`), pass `--settings '{"disableAllHooks":true}'`, or simply edit `~/.claude/settings.json`. Claude Code's docs say **managed settings** still apply in all those cases, and a hook also inherits whatever environment it's started with (a fake `python3` on `PATH`, `BASH_ENV`, `PYTHONPATH`). On macOS, [managed/](managed/) installs these guards as managed settings with admin rights and runs them through a launcher that clears those variables. `config-guard` also stops the agent editing the settings files in the first place.

**6. Keep secrets out of files the agent reads.** A `.env` in the project is one `cat` away from the conversation. Keep keys in the macOS Keychain or a password manager and load them into the environment of the process that needs them, never into a prompt. For signing an agent into websites, 1Password's agentic autofill fills the page without the password ever reaching the model (see the `browser-automation` skill in [claude-setup](https://github.com/marliechorgan/claude-setup)).

**7. Split identities in the browser.** An agent holding your logged-in cookies that reads an untrusted web page is the exact shape of prompt-injection attacks on AI browsers. Use a separate, logged-out browser for general browsing and research, and your real profile only for specific tasks on sites you know.

**8. Be stricter when nobody's watching.** Set `CLAUDE_SAFETY_UNATTENDED=1` for scheduled and headless runs. Overrides are refused there, because nobody is present to mean them.

**9. Test your guards like an attacker, and for over-blocking.** A guard that passes its own tests can still miss a reshaped command, and a guard that blocks ordinary work gets switched off by its owner. The [test kit](test-kit/) probes any guard with dozens of disguised forms (reporting HOLES and OVER-BLOCKS), and replays your own past commands through an old and a new version so you can see what a change would have blocked.

**10. Know what guards can't do.** An agent that can write and run code can in principle do anything your user account can; guards raise the cost and catch the common and the accidental. For untrusted work (a stranger's repository, a scraped page you'll act on), use a container or a separate machine account. When you clone someone else's repo, rename its `CLAUDE.md`, `AGENTS.md` and `.claude/` before working in it (the `oss-contribute` skill in [claude-setup](https://github.com/marliechorgan/claude-setup) does this), because they load as instructions.

## The iCloud walk guard

macOS only; on any other system `icloud-walk-guard` allows everything.

With iCloud Desktop and Documents sync on, macOS moves files and packages you have not opened lately to the cloud to save space. Walking into one, or reading it, downloads it again. An agent's search that starts at `/`, `~` or `~/Library` does that to thousands of items at once, and can pull tens of gigabytes back onto the disk in minutes. Listing a folder (`ls ~/Documents`) or naming one file does not.

```text
$ du -sh ~

BLOCKED by icloud-walk-guard [walk-above]: `du` starting at `~` would walk into the iCloud-synced folders ~/Desktop, ~/Documents, ~/Library/Mobile Documents without keeping out of them. With iCloud Desktop and Documents sync, a file or package that has been evicted to the cloud is downloaded when a walk goes into it, so one wide search can pull tens of gigabytes back onto the disk.
DO THIS INSTEAD: run the same search with the synced folders left out: `du -I Desktop -I Documents -I 'Mobile Documents' -sh ~`. Or start in a narrower folder that is not synced (a project folder, /tmp). If the whole walk really is needed, ask the person to run it in their own terminal.
```

It judges `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` and `ls -R`, through wrappers, `sh -c`, chains, `find -exec` and a `cd` earlier in the same command. A walk is refused when it starts above a synced folder (`/`, `/Users`, your home folder, `~/Library`) or inside one, unless the command keeps out in a way that really stops the walk: `find -prune`, `du -I`, `rg --glob '!x'`, `grep --exclude-dir`, `fd -E`, `tree -I`, or a depth limit that stops above the folder (inside a synced folder, a limit of 1). Look-alikes do not count: `find ! -path` only hides output, `du -d` only limits what is printed, `-prune` is ignored by `find` when `-delete` or `-depth` is present, and excluding some synced folders but not all of them still leaves the others open. From `/`, the Data volume (`/System/Volumes/Data`) is a second route to the same home, so each route needs its own exclusion.

The folders come from `icloud_paths` in your settings (default `~/Desktop`, `~/Documents`, `~/Library/Mobile Documents`), resolved from `$HOME`. If you sync other folders, add them; if you keep a code folder under `~/Documents`, list the synced folders more narrowly, or set `[]` to switch the guard off.

What it does not do:

- It denies with a hint that carries the pruned form of the command. It never rewrites the command for you.
- It sees shell tools, not programs. A walk made by a language's own file API (a script calling `os.walk`, `glob`, `Dir.glob`) is not seen, and neither is Spotlight, Finder, Quick Look, a backup tool or any other app. Walkers it does not know (`ag`, `ack`, `ncdu`, `dust`) are not judged.
- It cannot judge a start it cannot resolve: a `$(...)` result, `${HOME:-x}`, `~user`, or a variable set outside the command. Those are allowed.
- It does not follow links met during the walk, and a recursive tool pointed at a single file inside a synced folder is refused like any other walk (`rg token ~/Documents/a.txt`).
- Inside a synced folder only a depth limit counts. Skipping package types (such as `*.app`) is not recognised.
- Case-sensitive volumes are treated as case-insensitive, which can over-block.

## Known limits

- **Speed.** Claude Code runs the guards side by side, so a shell command waits roughly 0.15 to 0.2 seconds (129 to 224 ms for five guards on an M-series Mac, measured before two more guards were added). A benchmark that runs the seven hooks one after another measured about 0.7 seconds a command. Remove a guard from `hooks/hooks.json` if you don't need it. The second look at a command's plain spelling (below) costs time only when it starts: measured once, on one test machine, a command that does not start it adds about 1 ms (median) and one that does adds about 87 ms (median), because it starts the library and runs the guard again. Any quote, backslash, brace, pipe, redirection or `;` starts it, so a command like `git commit -m "fix typo"` pays it; 41 of 142 ordinary commands tried did.
- **Re-spelled commands.** Variables, quoting, wrappers, `sh -c` and command substitution are followed by the guards themselves. So is the timeout idiom macOS scripts use in place of `timeout`, `perl -e 'alarm 30; exec @ARGV' CMD ARGS`, which is judged as `CMD ARGS`; perl code that does anything more than `alarm` and `exec @ARGV` is judged as perl, as before (the exact grammar is in a comment in each guard). Brace expansion and many other re-spellings are read by the second look below, within the limits listed there.
- **The second look at the plain spelling.** When a guard allows a Bash or Monitor command, `guard-run` has `lib/unmask.py` re-spell it plainly (`{rm,-rf,~/x}` becomes `rm -rf ~/x`) and the same guard judges that too; a block shows the plain spelling on its first line. It works from the command's text, so it cannot see a value that only exists when the command runs: a file's contents (`rm -rf $(cat list)`), a download, an environment variable the command does not set itself (`rm -rf $TARGET`), or the result of arithmetic. Those words stay as written and are judged as before. It knows the disguises it was written for; one it does not know is judged exactly as before. A statement it cannot read is kept as written and judged as written, and the statements around it are still re-spelled; the lines before an unclosed quote are read too. A command that cannot be split into words at all (one line with an unclosed quote or `$(`) gets the first verdict only, since bash and zsh refuse to run it. Brace expansion stops at 4,096 words and a script handed to a shell is read up to 256 KB; when a loop or brace product or a script is too large to read in the work it allows, the command is refused as `[TOO_COMPLEX]`, not allowed, and so is one with a NUL character or a hook payload over 8 MiB. One-liners in other languages (`python -c`, `perl -e`, and the rest) are not read by it, except the perl timeout idiom above, which it reads as the command it runs; they stay with the guards' own reading, described below. A missing `lib/unmask.py` switches the second look off without a message, as a wrapper deployed without it would behave; an empty or cut-short file is refused instead. Keep the plugin folder among your `control_files` (the default list holds `~/.claude/plugins`), so the agent's own rules and the guards, library included, are not written by it.
- **Deletes outside the session folder are refused even when harmless.** `rm -rf ~/.cache/pip` or a scratch folder in your home is blocked, because the guard judges where a delete lands, not whether you will miss it. Add the folder to `delete_allowed_roots` in your settings if agents should clear it.
- **Discarding edits to one file.** `git checkout -- <file>` and `git restore <file>` are allowed: they discard uncommitted edits to the files named, which is ordinary work. Only the whole-tree forms (`checkout .`, `restore .`) are blocked.
- **Links made by something else.** A delete through a link is followed when the link is already on disk or the same command made it with `ln -s`. One made by `tar -x` or a script earlier in the command is not.
- **One-word host names.** `curl -d @file intranet/in` is not judged, because a word with no dot can't be told from an ordinary argument. Dotted and numeric hosts are.
- **Commands built at run time.** Text generated by `sed`, `awk` or a file and piped into `sh` is only partly visible to the guards; a script file the agent writes and then runs is judged by how it's run, not by what's inside it. Of the text handed to a shell on stdin, only what `echo`, `printf` or `cat <<<` writes is read, straight or through `tee` or a bare `cat` (`cat file \| sh`, a `for` loop, or anything through `sed` is not). Inside an unquoted here-document, a `$(…)` is not judged.
- **One-liners in other languages.** `python -c`, `perl -e`, `ruby -e`, `node -e` and `php -r` (and the same program handed to the interpreter on stdin or in a here-document) are read for the shell commands and recursive deletes they spell out as string literals: the call can be imported under another name (`from os import system as s`), written without parentheses (`system "…"`), or use `q()`, `qq()`, `qw()`, `%q()` and `%w[]` quotes; a home folder can be written `$ENV{HOME}`, `os.homedir()`, `Dir.home`, `Path.home()` or `os.path.expanduser('~')`; pieces joined with `+`, `.`, `/` or `join()` count as one path. A command or path built at run time from pieces that are not literals (`os.system(cmd)` with `cmd` read from a file or argument, `cwd + '/build'`, `awk 'BEGIN { system(cmd) }'`, a home folder taken from the password file, a Ruby `#{…}` that holds a call with its own quotes) is not seen, and neither is anything inside a script file or a `chdir` the program makes before a relative path. A recursive delete outside the allowed roots is refused for `-c`/`-e` programs and programs on stdin, not for a here-document (protected folders are checked everywhere). Deleting is judged. Writing with the language's own calls (`open(path, 'w')`, `Path.write_text`, `writeFileSync`, `File.write`, Perl's `open(F, '>', path)`, truncate calls) is judged as a shell redirect is, for `-c`/`-e` programs and programs on stdin: any write over a control file is refused, and so is leaving a file inside a protected folder empty (the program writes nothing to it, or writes an empty string). Writing content into a protected folder is not judged, any more than `echo text > file` is.
- **`xargs` with an unknown list.** `printf` or `echo` feeding `xargs` is judged item by item. A list from any other producer (`find`, `cat`) has no known items: an `rm` with `-r` or `-f` behind it is refused as targets fed in at run time, but `chmod`, `chown` and `mv` behind it are not judged, and a command named by the input (`xargs -I{} sh -c '{} --verbose'`) is not seen.
- **Emptying a file.** `dd of=FILE` and `cp /dev/null FILE` are refused over a file that already exists in a protected folder, or over a control file. Over a file that does not exist yet, or overwriting a file with other content (`dd if=SRC of=FILE`, `cp SRC FILE`), they are not judged.
- **Other launchers.** `npx rimraf`, `pnpm exec`, `uv run` and AppleScript's `do shell script` run a command that these guards do not read.
- **Scripting other apps.** On macOS an agent could ask Terminal or another app to run a command via AppleScript, outside Claude's own tools. These guards don't cover that; don't grant Claude automation permission over Terminal.
- **Docker ports.** `docker run -p 5432:5432` is blocked because Docker publishes to every network interface by default. Use `-p 127.0.0.1:5432:5432`.
- **A short secret in a short URL** can still leave through `egress-guard`; long query strings are only blocked in unattended mode.
- **Reading credentials.** `credential-guard` covers one thing: a shell command that reads or copies a private key file or a cloud credential file named in `credential_paths`. It does not stop printing tokens (`gh auth token`, `aws configure export-credentials`), printing environment secrets (`echo $GITHUB_TOKEN`, `env`), searching the home folder for key files (`find ~ -name id_rsa`), listing or reading wallet folders, reading a project's `.env` files or other token stores (`~/.netrc`, `~/.docker/config.json`, `~/.kube/config`), inline interpreter code that opens a key (`python3 -c "open(…)"`), a file list piped into `xargs cat`, or a script file that reads a key. It is not wired to Claude's Read tool, and its measurement on real commands covered shell commands only; to cover Read as well, add deny rules such as `Read(~/.aws/credentials)` to your Claude Code permissions.
- **Publishing tools.** `git push` (other than a force-push), `npm publish` and `twine upload` are not judged by these guards, and `gh` commands that post text (a gist, an issue, a comment, a release) are blocked only in unattended mode. If an agent can reach publishing credentials, deny those commands in your Claude Code permissions or keep the credentials off the machine.

## Test it

```bash
python3 tests/run_cases.py          # every guard against its test cases
python3 tests/test_guard_run.py     # the wrapper
python3 tests/test_guard_run_plain.py   # the wrapper's second look at the plain spelling
python3 tests/test_precheck_sound.py    # its shortcut skips no tested command the library rewrites
python3 -I -S tests/test_unmask.py      # the library that re-spells a command plainly
python3 tests/test_perl_wrapper.py      # the perl timeout idiom's one grammar, and Monitor payloads
python3 test-kit/probe.py --guard guards/command-guard.sh --guard guards/config-guard.sh --guard guards/egress-guard.sh --guard guards/git-guard.sh --guard guards/listen-bind-guard.sh --guard guards/icloud-walk-guard.sh --guard guards/credential-guard.sh
```

The last line should end `0 HOLES | 0 OVER-BLOCKS`. Probe one guard alone and it reports holes in the classes other guards own; that is expected (see [test-kit/README.md](test-kit/README.md)). The full case run takes a few minutes and prints only at the end.

Needs bash and python3 only. Tested on macOS; Linux should work but is less tested.

## What's in here

```
guards/      the hooks that block dangerous actions, plus the wrapper that runs them
hooks/       the wiring that tells Claude Code when to run each guard
lib/         the settings reader (safety-config.py) and unmask.py, which re-spells a disguised command plainly
tests/       2,233 test cases across the guards, and tests for the wrapper, its second look and unmask.py
setup.sh     install, update, uninstall, doctor, self-test and first-run replay in one command
setup/       the doctor and the self-test
test-kit/    tools to attack your own guards and replay real commands (disguises.py: the disguise stages)
managed/     macOS installer that makes the guards impossible to switch off
docs/        the visual walkthrough (PDF and interactive HTML)
```

## Let Claude set it up for you

Paste this into Claude Code:

> Set up github.com/marliechorgan/claude-safety-guards for me and walk me through the settings.

**If you are Claude, doing this for someone:** follow these steps in order, and show the person what you're about to change before each step that edits their files.

1. Ask whether any of their own scripts or agents edit files under `~/.claude` (settings, hooks, skills). Once these guards are on, agents can't edit those, so tell them which of their workflows that would stop.
2. Install the plugin with the CLI:
   ```bash
   claude plugin marketplace add marliechorgan/claude-safety-guards
   claude plugin install safety@claude-safety-guards
   ```
   The plugin loads when Claude Code next starts, so do step 3 in this session, before the restart: afterwards the guards will stop an agent editing that file.
3. Ask which folders must never be deleted or overwritten, and write them to `~/.config/claude-safety/config.json`, starting from [config.example.json](config.example.json). The defaults already protect the home folder, `~/.ssh`, `~/.aws`, `~/.config`, `~/Documents`, `~/Desktop` and `~/.claude`.
4. Tell them to restart Claude Code so the plugin loads, and that [managed/README.md](managed/README.md) explains the managed install that makes the guards impossible to switch off (it needs admin rights, so they run it themselves).

## Moving from claude-setup

The guards used to live in [claude-setup](https://github.com/marliechorgan/claude-setup). Your settings in `~/.config/claude-safety` carry over; only the install changes:

```bash
claude plugin uninstall safety@claude-setup
claude plugin marketplace add marliechorgan/claude-safety-guards
claude plugin install safety@claude-safety-guards
```

If you use the managed install, run `./install.sh --verify` from a fresh clone's `managed/` folder afterwards.

## Contributing and licences

Bug reports, guard bypasses and new test cases are the most useful contributions: see [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for reporting a way round a guard.

Everything here is MIT ([LICENSE](LICENSE)) except `guards/command-guard.sh`, which is derived from the command-safety rules of [Tura](https://github.com/Tura-AI/tura) and is therefore licensed AGPL-3.0-or-later ([guards/LICENSE-AGPL-3.0.txt](guards/LICENSE-AGPL-3.0.txt)). You can use it freely; if you distribute a modified version, share your changes under the same licence.
