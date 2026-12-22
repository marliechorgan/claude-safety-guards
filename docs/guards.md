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

## remote-data-guard

**Runs on:** Bash, Monitor

Destroying something that this machine cannot bring back: a cloud resource, or a whole database, table, bucket, cluster, queue, volume, project or DNS zone. It reads the verb and the object in each tool's own grammar:

- cloud: `aws`, `gcloud`, `gsutil`, `bq`, `az`, `kubectl`, `helm`, `doctl`, `flyctl`, `vercel`, `heroku`, `railway`, `supabase`, `wrangler`, `netlify`, `firebase`, `gh repo delete`, `rclone purge` and others
- infrastructure as code: `terraform destroy` and `apply -destroy`, `tofu`, `terragrunt`, `pulumi`, `cdk`, `serverless`, `sam`, `sst`
- databases: `DROP`, `TRUNCATE` and `DELETE` with no `WHERE` given to `psql`, `mysql`, `sqlite3` and others by an option, a pipe or a here-document; `dropdb`, `redis-cli FLUSHALL`, `mongosh` `dropDatabase()`, and resets by Prisma, Rails, Django, Laravel and other frameworks
- Docker volumes: `volume rm`, `volume prune`, `compose down -v`, `system prune --volumes`
- a `DELETE`, or a GraphQL delete, sent to a cloud provider's own API with `curl`, `wget`, `http` or `gh api`

Commands run on another machine (`ssh`, `kubectl exec`, `heroku run`, `fly ssh console`) or behind a launcher (`npx`, `bundle exec`, `aws-vault exec`) are read too. Lists, plans, dry runs, one named object, one pod and rows picked by a `WHERE` stay allowed. More in [More on remote-data-guard](#more-on-remote-data-guard)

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

## More on remote-data-guard

**Where the command points decides a database's verdict.**

| The command shows | Verdict | Example |
|---|---|---|
| A server on this machine: a loopback address, a unix socket, a server inside a local container, a kind or minikube context, a local emulator's endpoint | allowed | `psql -h localhost shop -c 'DROP TABLE orders'` |
| A server elsewhere | blocked | `psql -h db.example.net shop_test -c 'DROP TABLE orders'` |
| No server, or one in a variable the command does not set | blocked, unless the database has a throwaway name (`shop_test`, `shop_dev`) | `psql "$DATABASE_URL" -c 'DROP TABLE orders'` |

The last row is a choice. `psql` and `redis-cli` with no address usually mean this machine, but an environment variable or a config file can point them anywhere, and the guard cannot see either. So it refuses and says how to name a local server, which costs the agent one more word and makes the command mean what it says.

A framework with named environments that starts in development (Rails, Laravel, Ecto, Sequelize) is allowed until the command names another one or switches the framework's own check off. One that acts on whatever address its settings hold (Prisma, Django, Flyway) is refused until the command shows a local address or a test environment.

```text
$ redis-cli FLUSHALL

BLOCKED by remote-data-guard [DATABASE-WIPE]: `FLUSHALL`, which empties the store, through `redis-cli` on a server the command does not name. That cannot be undone from here.
DO THIS INSTEAD: if this is a database on this machine, say so in the command: `-h 127.0.0.1`. If it is not, show the person what it holds, and ask them to run this command themselves. If they explicitly agree to this one command, rerun it as: CLAUDE_GUARD_OVERRIDE='<reason>' <the same command>. If this target is one agents may delete, they can add it to remote_delete_allowed in their settings.
```

**Why it blocks and does not ask.** A hook can also put the question to the person. In a session with permission prompts, Claude Code already asks before a command like these unless one of your allow rules covers it. In a session without them (auto mode, bypassed permissions) a question stops the work until somebody comes back, where a refusal lets the agent go on with the rest and say what it needs. `guard-run` also records a guard's question as an allowed call, so it would be missing from the log. A person who agrees can have the command run with the `CLAUDE_GUARD_OVERRIDE` prefix, which is logged and is refused in unattended runs. Claude writes that prefix, so it is a speed bump here too, not a lock.

**Letting an agent clear up after itself.** Add targets to `remote_delete_allowed` in your settings:

```json
{
  "remote_delete_allowed": ["s3://acme-scratch-*", "profile=sandbox", "context=preview", "host=ci-db.example.net", "~/Projects/app/infra/sandbox"]
}
```

`*` matches anything. An entry is a target as the command writes it, the folder of a Terraform configuration, or the account or place the command names (the full list is in [CONTRACT.md](../CONTRACT.md#configuration)). `"remote_delete_guard": false` switches the guard off.

**Credit.** The list of commands worth stopping was drawn up with the help of [shellfirm](https://github.com/kaplanelad/shellfirm) (Apache-2.0) and [cc-safety-net's rulebooks](https://github.com/cc-safety-net/rulebooks) (MIT). None of their code or patterns is copied: the commands were re-expressed as parsers, narrowed to deletes that cannot be undone, and judged by where they point.
