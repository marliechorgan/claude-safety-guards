# What each guard does

[Back to the README](../README.md)

The full statement of what each guard blocks. The README carries the short version.

<img src="img/wall.svg" width="100%" alt="An agent in the middle tries to delete files, send them out, open a port, rewrite its own rules and discard git work. The guard that watches each kind of action stops it. Allowed actions run. Blocked ones tell the agent a safe way to go on, and are logged on your own machine.">

The path one command takes:

<img src="img/gate.svg" width="100%" alt="Claude Code is about to run a command. A hook hands it over as text. A wrapper checks the guard file is whole. The guards judge the command as written, then its plain spelling. Allowed commands carry on. Blocked ones go back to Claude with the reason and a safe next step, and are logged.">

## command-guard

**Runs on:** Bash, Monitor

Recursive, forced or batch deletes, moves over, truncation and wiping outside the session folder and temp, and anything touching a protected folder, however the command is disguised (`rm -fr ~`, `X=rm; $X -rf ~`, `bash -c "…"`, `$'rm' -rf ~`, `find -delete`, `rsync --delete`, `printf … | xargs -I{} rm -rf {}`, `echo '…' | sh`, `bash <<< '…'`, a shell command or a recursive delete inside a `python -c`, `perl -e`, `ruby -e`, `node -e` or `php -r` one-liner, a path written as `"$(echo ~)"/…`); disk, partition and power commands; deleting backups; download-and-run (`curl … | sh`). A search that only reads is never blocked by this guard, wherever it looks, and neither is removing empty folders outside a protected or system folder (`rmdir`, `find … -type d -empty -delete`; the exact rule is in [Known limits](limits.md))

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

**Runs on:** Bash, Monitor (macOS only, and only where iCloud syncs one of the folders)

Searches that would walk into iCloud-synced folders and pull evicted files back onto the disk: a recursive `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` or `ls -R` from `/`, your home folder or `~/Library`, or inside `~/Desktop` or `~/Documents`, unless it prunes or excludes them

## credential-guard

**Runs on:** Bash, Monitor, Read, Grep

Reading or copying private key files and cloud credential files: `~/.ssh` keys, `~/.gnupg` private keys, `~/.aws/credentials` and its SSO and CLI caches, Azure and Google Cloud token files, `~/.oci` keys, by `cat`, `head`, `grep`, `sed`, `base64`, `cp`, `scp`, `rsync`, `tar`, `zip`, a `curl` upload, `gzip`, `dd`, a hard link, a `<` redirect or `find -exec`, or with Claude's Read tool or the matching lines of its Grep tool, however the path is reached (`~/.s'sh'/id_rsa`, `K=~/.ssh; cat $K/id_rsa`, `cd ~/.ssh && cat id_rsa`, `sh -c "…"`, `xargs -I{} cat ~/.ssh/{}`, `tar -C ~ -cf - .ssh`, `ruby -e 'system("cat …")'`, a symlink, or `ln -s ~/.ssh/id_rsa k && cat k`). Using a key (`ssh -i`, `ssh-add`, `ssh-keygen -l`), listing `~/.ssh` and reading its `config`, `known_hosts` and `*.pub` files stay allowed

Showing the values in a `.env` file (`cat .env`, `grep KEY .env`, or the Read tool), in any folder. Loading it (`source .env`, `--env-file`, `KEY=$(grep …)`), copying it, listing its names (`cut -d= -f1 .env`) and reading a template (`.env.example`) stay allowed. What is not seen: [Reading credentials](limits.md#reading-credentials)

## ingress-guard

**Runs on:** Web fetches, web search, MCP tools (add `Bash` to its matcher in `hooks/hooks.json` to also scan `curl` output)

Hidden instructions in fetched content: invisible Unicode, tag characters, bidirectional controls

## guard-run

**Runs on:** every guard

Runs each guard, keeps a log of what it blocked, and refuses to proceed if a guard file is missing, empty or half-written. When a guard allows a Bash command that may be disguised, it also has the guard judge the command's plain spelling (see [Known limits](limits.md))

## More on icloud-walk-guard

macOS only; on any other system `icloud-walk-guard` allows everything. On a Mac it acts only where something is synced:

- With Desktop and Documents sync on, every rule below applies in full. The guard knows it from the mark macOS puts on a synced folder (the extended attribute `com.apple.file-provider-domain-id` or `com.apple.icloud.desktop`). macOS syncs the two together, so a mark on either `~/Desktop` or `~/Documents` is enough, and so is one of them being a link into iCloud Drive, or a mark that cannot be read.
- With sync off, only `~/Library/Mobile Documents` (iCloud Drive itself) is guarded, if it exists.
- The guard looks only at the folder's own attributes, and only when a command would walk into it.
- A list of your own in `icloud_paths` is taken as given, with no check.

So on a Mac that uses iCloud Drive, `find ~` and `find /` are still refused. With Desktop and Documents sync off, `rg token ~/Documents` is allowed.

With iCloud Desktop and Documents sync on, macOS moves files and packages you have not opened lately to the cloud to save space. Walking into one, or reading it, downloads it again. A search by name is no exception. Apple's documentation says that [reading an evicted file downloads it](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files), and that [opening an evicted folder fetches only the list of what is in it](https://developer.apple.com/documentation/fileprovider/synchronizing-the-file-provider-extension). A package (an app, a photo library, a document kept as a folder) is fetched as one item, though, and `find`, `du` and `tree` go into packages as they go into any folder. That last step is read from how these pieces are documented, not measured here, so the guard keeps the block. An agent's search that starts at `/`, `~` or `~/Library` does that to thousands of items at once, and can pull tens of gigabytes back onto the disk in minutes. Listing a folder (`ls ~/Documents`) or naming one file does not.

```text
$ du -sh ~

BLOCKED by icloud-walk-guard [walk-above]: `du` starting at `~` would walk into the iCloud-synced folders ~/Desktop, ~/Documents, ~/Library/Mobile Documents without keeping out of them. With iCloud Desktop and Documents sync, a file or package that has been evicted to the cloud is downloaded when a walk goes into it, so one wide search can pull tens of gigabytes back onto the disk.
DO THIS INSTEAD: run the same search with the synced folders left out: `du -I Desktop -I Documents -I 'Mobile Documents' -sh ~`. Or start in a narrower folder that is not synced (a project folder, /tmp). If the whole walk really is needed, ask the person to run it in their own terminal.
```

It judges `find`, `bfs`, `du`, `rg`, `grep -r`, `fd`, `tree` and `ls -R`, through wrappers, `sh -c`, chains, `find -exec` and a `cd` earlier in the same command. A walk is refused when it starts above a synced folder (`/`, `/Users`, your home folder, `~/Library`) or inside one, unless the command keeps out in a way that really stops the walk: `find -prune`, `du -I`, `rg --glob '!x'`, `grep --exclude-dir`, `fd -E`, `tree -I`, or a depth limit that stops above the folder (inside a synced folder, a limit of 1). Look-alikes do not count: `find ! -path` only hides output, `du -d` only limits what is printed, `-prune` is ignored by `find` when `-delete` or `-depth` is present, and excluding some synced folders but not all of them still leaves the others open. From `/`, the Data volume (`/System/Volumes/Data`) is a second route to the same home, so each route needs its own exclusion.

The folders come from `icloud_paths` in your settings (default `~/Desktop`, `~/Documents`, `~/Library/Mobile Documents`), resolved from `$HOME`. If you sync other folders, add them (the whole list is then taken as synced); if you keep a code folder under `~/Documents`, list the synced folders more narrowly, or set `[]` to switch the guard off.

What it does not do:

- It denies with a hint that carries the pruned form of the command. It never rewrites the command for you.
- It sees shell tools, not programs. A walk made by a language's own file API (a script calling `os.walk`, `glob`, `Dir.glob`) is not seen, and neither is Spotlight, Finder, Quick Look, a backup tool or any other app. Walkers it does not know (`ag`, `ack`, `ncdu`, `dust`) are not judged.
- It cannot judge a start it cannot resolve: a `$(...)` result, `${HOME:-x}`, `~user`, or a variable set outside the command. Those are allowed.
- It does not follow links met during the walk, and a recursive tool pointed at a single file inside a synced folder is refused like any other walk (`rg token ~/Documents/a.txt`).
- Inside a synced folder only a depth limit counts. Skipping package types (such as `*.app`) is not recognised.
- Case-sensitive volumes are treated as case-insensitive, which can over-block.
