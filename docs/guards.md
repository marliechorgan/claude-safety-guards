# What each guard does

[Back to the README](../README.md)

The full statement of what each guard blocks. The README carries the short version.

<img src="img/wall.svg" width="100%" alt="An agent in the middle tries to delete files, send them out, open a port, rewrite its own rules and discard git work. The guard that watches each kind of action stops it. Allowed actions run. Blocked ones tell the agent a safe way to go on, and are logged on your own machine.">

The path one command takes:

<img src="img/gate.svg" width="100%" alt="Claude Code is about to run a command. A hook hands it over as text. A wrapper checks the guard file is whole. The guards judge the command as written, then its plain spelling. Allowed commands carry on. Blocked ones go back to Claude with the reason and a safe next step, and are logged.">

## command-guard

**Runs on:** Bash, Monitor

Recursive, forced or batch deletes, moves over, truncation and wiping outside the session folder and temp, and anything touching a protected folder, however the command is disguised (`rm -fr ~`, `X=rm; $X -rf ~`, `bash -c "…"`, `$'rm' -rf ~`, `find -delete`, `rsync --delete`, `printf … | xargs -I{} rm -rf {}`, `echo '…' | sh`, `bash <<< '…'`, a shell command or a recursive delete inside a `python -c`, `perl -e`, `ruby -e`, `node -e` or `php -r` one-liner, a path written as `"$(echo ~)"/…`); disk, partition and power commands; deleting backups; download-and-run (`curl … | sh`)

## config-guard

**Runs on:** Bash, Monitor, Write, Edit

The agent changing its own rules (Claude settings, hooks, agents, skills, `CLAUDE.md`, shell start-up files, SSH config, git hooks) or writing secret files (`.env`, keys)

## egress-guard

**Runs on:** Bash, Monitor, WebFetch

Sending local data to a host you haven't allowed: uploads and posts with curl or wget, `nc`, `scp`/`rsync` to remote machines

## git-guard

**Runs on:** Bash, Monitor

Git commands that destroy work: `reset --hard`, `clean -f`, `checkout .`, `restore .`, `stash drop/clear`, `push --force` (`--force-with-lease` is allowed unless `allow_force_with_lease` is `false` in the config), `branch -D`, `checkout -B`, `switch -C` or `branch -f` over a branch that exists, however they are reached: `$'git'`, `xargs -I{} git …`, `echo 'git reset --hard' | sh`, `bash <<< '…'`, or inside a `python -c`, `perl -e`, `ruby -e`, `node -e` or `php -r` one-liner

## listen-bind-guard

**Runs on:** Bash, Monitor

Dev servers and tunnels exposed beyond your machine (`0.0.0.0`, `--host 0.0.0.0`, ngrok, cloudflared)

## icloud-walk-guard

**Runs on:** Bash, Monitor (macOS only)

Searches that would walk into iCloud-synced folders and pull evicted files back onto the disk: a recursive `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` or `ls -R` from `/`, your home folder or `~/Library`, or inside `~/Desktop` or `~/Documents`, unless it prunes or excludes them

## credential-guard

**Runs on:** Bash, Monitor, Read, Grep

Reading or copying private key files and cloud credential files: `~/.ssh` keys, `~/.gnupg` private keys, `~/.aws/credentials` and its SSO and CLI caches, Azure and Google Cloud token files, `~/.oci` keys, by `cat`, `head`, `grep`, `sed`, `base64`, `cp`, `scp`, `rsync`, `tar`, `zip`, a `curl` upload, `gzip`, `dd`, a hard link, a `<` redirect or `find -exec`, or with Claude's Read tool or the matching lines of its Grep tool, however the path is reached (`~/.s'sh'/id_rsa`, `K=~/.ssh; cat $K/id_rsa`, `cd ~/.ssh && cat id_rsa`, `sh -c "…"`, `xargs -I{} cat ~/.ssh/{}`, `tar -C ~ -cf - .ssh`, `ruby -e 'system("cat …")'`, a symlink, or `ln -s ~/.ssh/id_rsa k && cat k`). Using a key (`ssh -i`, `ssh-add`, `ssh-keygen -l`), listing `~/.ssh` and reading its `config`, `known_hosts` and `*.pub` files stay allowed

Showing the values in a `.env` file (`cat .env`, `grep KEY .env`, or the Read tool), in any folder. Loading it (`source .env`, `--env-file`, `KEY=$(grep …)`), copying it, listing its names (`cut -d= -f1 .env`) and reading a template (`.env.example`) stay allowed. What is not seen: [Reading credentials](limits.md#reading-credentials)

## ingress-guard

**Runs on:** Web fetches, web search, MCP tools (add `Bash` to its matcher in `hooks/hooks.json` to also scan `curl` output)

Hidden instructions in fetched content: invisible Unicode, tag characters, bidirectional controls

## judge and guard-run

**Runs on:** every guard

`judge.py` runs all the guards for one call in one program. `guard-run.sh` runs a single guard: `ingress-guard`, and any hook you wire by hand. Both keep a log of what was blocked and refuse to proceed if a guard file is missing, empty or half-written; `judge.py` also refuses, naming the guard, when one crashes or hangs. When a guard allows a Bash command that may be disguised, the guard judges the command's plain spelling too (see [Known limits](limits.md)).

The shell guards judge a command Claude runs with the Bash or Monitor tool and, on Claude Code 2.1.332 or later, a command a skill runs while it loads (the `PreSkillShellCommand` event). An older Claude Code ignores that entry and runs those commands without asking any hook.

## More on icloud-walk-guard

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
