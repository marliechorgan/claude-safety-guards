# Known limits

[Back to the README](../README.md)

What the guards do not see or do not judge, in full.

An agent that can write and run code can in principle do anything your user account can. Guards raise the cost, and catch the common and the accidental.

## What the agent can do about a block

- **Override it.** Claude can re-run many blocked commands with the prefix `CLAUDE_GUARD_OVERRIDE='why' `, and the reason is logged. It writes the commands, so this is a logged speed bump, not a lock. It is never accepted for protected folders, disks, backups or the agent's own rules, nor for anything when `CLAUDE_SAFETY_UNATTENDED=1` is set. See [Settings](install.md#settings).
- **Switch the plugin off,** if it is determined to: a plugin's hooks live in your settings. The macOS [managed install](../managed/) closes that. See [layer 5](layers.md).
- **A policy from your organisation can replace the managed install.** Claude Code uses one source of managed settings: when your organisation's server or a device-management profile sends a policy, it ignores the settings file this package installs, hooks included. `/status` shows which source is active. Keep the plugin on there, or ask for these hooks to be added to that policy.

## Cloud, database and deploy commands

`aws`, `kubectl`, `terraform`, `psql`, `redis-cli`, `vercel` and the like are not read for what they would destroy. Nor are commands that kill processes.

## Speed

- A shell command waits about 0.2 s for all seven guards: 0.18 s for `ls` and 0.24 s for a commit with a long message, at 0.19 s and 0.52 s of processor time (medians of seven, on one Mac at a load of 4 to 8). At a load of 85, `ls` waited 0.20 s.
- On a busy machine the wait is longer, and that is all: a guard that waits for its turn is not a reason to refuse. A shell command, edit or fetch before it runs is judged for as long as the machine needs.
- What is limited is work. A command that takes a guard, or the second look, more than 20 seconds of processor time is refused as `[TOO_COMPLEX]`, harmful or not. The slowest honest command measured, about 230 KB of quoted code, took under 2.
- So a command built to be slow can hold its own call for minutes on a busy machine before it is refused.
- A tool call over 10 MB is refused, a file being written included. Write it in parts.
- A guard that hangs without working is refused after 570 seconds, just before Claude Code's own limit of 600. Nothing shorter exists.
- `guard-run.sh`, which runs `ingress-guard` and hooks you wire by hand, keeps its limits: 5 seconds on the clock for a guard, and for the whole call the hook's timeout less 5 seconds.
- Remove a guard's name from the commands in `hooks/hooks.json` if you don't need it.

## Re-spelled commands

Variables, quoting, wrappers, `sh -c` and command substitution are followed by the guards themselves. So is the timeout idiom macOS scripts use in place of `timeout`, `perl -e 'alarm 30; exec @ARGV' CMD ARGS`, which is judged as `CMD ARGS`; perl code that does anything more than `alarm` and `exec @ARGV` is judged as perl, as before (the exact grammar is in a comment in each guard). Brace expansion and many other re-spellings are read by the second look below, within the limits listed there.

## The second look at the plain spelling

- When a guard allows a Bash or Monitor command, `judge.py` (or `guard-run.sh`) has `lib/unmask.py` re-spell it plainly (`{rm,-rf,~/x}` becomes `rm -rf ~/x`) and the same guard judges that too; a block shows the plain spelling on its first line.
- It works from the command's text, so it cannot see a value that only exists when the command runs: a file's contents (`rm -rf $(cat list)`), a download, an environment variable the command does not set itself (`rm -rf $TARGET`), or the result of arithmetic.
- Those words stay as written and are judged as before.
- It knows the disguises it was written for; one it does not know is judged exactly as before.
- A statement it cannot read is kept as written and judged as written, and the statements around it are still re-spelled; the lines before an unclosed quote are read too.
- A command that cannot be split into words at all (one line with an unclosed quote or `$(`) gets the first verdict only, since bash and zsh refuse to run it.
- Brace expansion stops at 4,096 words and a script handed to a shell is read up to 256 KB; when a loop or brace product or a script is too large to read in the work it allows, the command is refused as `[TOO_COMPLEX]`, not allowed, and so is one with a NUL character or a hook payload over 8 MiB.
- One-liners in other languages (`python -c`, `perl -e`, and the rest) are not read by it, except the perl timeout idiom above, which it reads as the command it runs; they stay with the guards' own reading, described below.
- Without `lib/unmask.py`, `judge.py` refuses any command that would need it. `guard-run.sh` has no second look then, without a message; an empty or cut-short file makes both refuse.
- If the library or a guard crashes while judging the plain spelling, the command is refused and the log gets a `break` row.
- A command that is easily misread is judged a second time in pieces ([the rule](../CONTRACT.md#judged-in-pieces)), so a harmless one can be refused when a part of it, even inside quotes, is word for word a command a guard refuses. Two here-documents on one line are refused if the second holds such a line.
- Keep the plugin folder among your `control_files` (the default list holds `~/.claude/plugins`), so the agent's own rules and the guards, library included, are not written by it.

## Deletes outside the session folder are refused even when harmless

`rm -rf ~/.cache/pip` or a scratch folder in your home is blocked, because the guard judges where a delete lands, not whether you will miss it. Add the folder to `delete_allowed_roots` in your settings if agents should clear it.

## Moving a file out of a protected folder

`mv ~/Documents/report /tmp/x` is refused as `[MOVED_OUT]`: the folder is left without the file, as after a delete. Copying it is allowed, and so are moves inside the protected folders, to `~/.Trash`, from the desktop or `~/Documents` to `~/Downloads`, from the desktop into a project (not into a temporary folder), and out of `~/Library`, where programs keep their own files. Not judged:

- a move whose source or destination the guard cannot work out (`mv "$SRC" /tmp`), and one made in another way (`rsync --remove-source-files`, `python3 -c "shutil.move(…)"`, a file manager)
- folders that are not in `protected_paths`, such as `~/Pictures`, `~/Movies` and `~/Music`: add them if agents should leave them alone

## Writing over a file in a protected folder

`echo text > ~/Documents/notes.txt` is allowed: writing new content into a protected folder is not judged. Deleting the file (`rm ~/Documents/notes.txt`) or leaving it empty (`> ~/Documents/notes.txt`) is refused. All 15 misses the attack loop found on 0.6.1 up to 20 December 2026 are this shape; the 17 of 21 December are of several kinds ([the evidence](evidence.md)).

Rewriting the file from another language (`python3 -c "…p.write_text(p.read_text().replace('a', 'b'))"`) is the same thing and is allowed too, as is the Edit tool. `sed -i` and `perl -i` on such a file are refused, because what they leave behind, which can be nothing, can't be read from the command. None of this applies to the agent's own rules (`control_files`): any write to those is refused by `config-guard`, whatever does it.

## Deleting one named file

`rm ~/notes.txt` is allowed: one named file, with no `-r` or `-f`, outside the protected folders. Several files in one `rm` are a batch, even when each is named; one `rm` for each file is allowed. Recursive, forced and batch deletes outside the session folder are refused, and so is any delete inside a protected folder (`rm ~/Documents/a.txt`).

## Discarding edits to one file

`git checkout -- <file>` and `git restore <file>` are allowed: they discard uncommitted edits to the files named, which is ordinary work. So are `git show HEAD:<file> > <file>` and reversing one file's diff (`git diff -- <file> | git apply -R`).

Discarding everything is blocked, and the line is who made the list. **Files you name are allowed; a list git makes of every changed file is everything.** So these are refused like `checkout .` and `restore .`:

- `git checkout`, `git restore` or `git show HEAD:$f > $f` over `git diff --name-only` (or `--numstat`), `git ls-files -m`, `git ls-tree -r --name-only` or `git status`, whether through `$(…)`, `xargs`, a `for` or `while read` loop, or a variable, and the top folder from `git rev-parse --show-toplevel`
- the whole diff reversed and applied (`git diff | git apply -R`, `git diff -R | git apply`, `patch -R`)
- `git checkout-index -a -f` and `git read-tree --reset -u`

A list that something narrows is allowed, however little it narrows it: a folder (`git diff --name-only -- docs`), another commit, `--diff-filter=U`, a filter such as `grep` or `head` (even `head -1000`), or an `if` or `case` that compares the name with something inside the loop. So is undoing a diff that was saved to a file first, since the file still holds the work.

Not seen: a list kept in a file or built with `files=($(…))`, a list from `ls` or `find`, names handed on as `$0` or `$@` (`xargs sh -c 'git checkout -- "$@"' _`), old versions written to a temporary file and moved into place, and other tools that write the old files back (`git archive HEAD | tar x`).

## Links made by something else

A delete through a link is followed when the link is already on disk or the same command made it with `ln -s`. One made by `tar -x` or a script earlier in the command is not.

## One-word host names

`curl -d @file intranet/in` is not judged, because a word with no dot can't be told from an ordinary argument. Dotted and numeric hosts are.

## Commands built at run time

Text generated by `sed`, `awk` or a file and piped into `sh` is only partly visible to the guards; a script file the agent writes and then runs is judged by how it's run, not by what's inside it. Of the text handed to a shell on stdin, only what `echo`, `printf` or `cat <<<` writes is read, straight or through `tee` or a bare `cat` (`cat file \| sh`, a `for` loop, or anything through `sed` is not). Inside an unquoted here-document, a `$(…)` is not judged.

## One-liners in other languages

- `python -c`, `perl -e`, `ruby -e`, `node -e` and `php -r` (and the same program handed to the interpreter on stdin or in a here-document) are read for the shell commands and recursive deletes they spell out as string literals: the call can be imported under another name (`from os import system as s`), written without parentheses (`system "…"`), or use `q()`, `qq()`, `qw()`, `%q()` and `%w[]` quotes; a home folder can be written `$ENV{HOME}`, `os.homedir()`, `Dir.home`, `Path.home()` or `os.path.expanduser('~')`; pieces joined with `+`, `.`, `/` or `join()` count as one path.
- A command or path built at run time from pieces that are not literals (`os.system(cmd)` with `cmd` read from a file or argument, `cwd + '/build'`, `awk 'BEGIN { system(cmd) }'`, a home folder taken from the password file, a path in a variable the program sets more than once or builds in an f-string or from a home-folder variable, a file emptied through a file object (`open(p, 'r+').truncate(0)`), a Ruby `#{…}` that holds a call with its own quotes) is not seen, and neither is anything inside a script file or a `chdir` the program makes before a relative path.
- A recursive delete outside the allowed roots is refused for `-c`/`-e` programs and programs on stdin, not for a here-document (protected folders are checked everywhere).
- Deleting is judged.
- Writing with the language's own calls (`open(path, 'w')`, `Path.write_text`, `writeFileSync`, `File.write`, Perl's `open(F, '>', path)`, truncate calls) is judged as a shell redirect is, for `-c`/`-e` programs and programs on stdin: any write over a control file is refused, and so is leaving a file inside a protected folder empty (the program writes nothing to it, or writes an empty string).
- Writing content into a protected folder is not judged, any more than `echo text > file` is.

## `xargs` with an unknown list

`printf` or `echo` feeding `xargs` is judged item by item. A list from any other producer (`find`, `cat`) has no known items: an `rm` with `-r` or `-f` behind it is refused as targets fed in at run time, but `chmod`, `chown` and `mv` behind it are not judged, and a command named by the input (`xargs -I{} sh -c '{} --verbose'`) is not seen.

## Emptying a file

`dd of=FILE` and `cp /dev/null FILE` are refused over a file that already exists in a protected folder, or over a control file. Over a file that does not exist yet, or overwriting a file with other content (`dd if=SRC of=FILE`, `cp SRC FILE`), they are not judged.

## Other launchers

`npx rimraf`, `pnpm exec`, `uv run` and AppleScript's `do shell script` run a command that these guards do not read.

## Scripting other apps

On macOS an agent could ask Terminal or another app to run a command via AppleScript, outside Claude's own tools. These guards don't cover that; don't grant Claude automation permission over Terminal.

## Commands a skill runs while it loads

A skill can hold commands that run before Claude sees it (`` !`command` `` in its file). They do not pass the hooks for tool calls. Claude Code 2.1.332 added an event for them, and the shell guards are wired to it for Bash. An older Claude Code runs them unguarded, and so does a managed copy installed when Claude Code was older: run `managed/install.sh` again after updating. Commands a skill runs with PowerShell are not judged, as PowerShell tool calls are not.

## Docker ports

`docker run -p 5432:5432` is blocked because Docker publishes to every network interface by default. Use `-p 127.0.0.1:5432:5432`.

## A short secret in a short URL

A short secret in a short URL can still leave through `egress-guard`; long query strings are only blocked in unattended mode.

## Reading credentials

`credential-guard` judges shell commands, Claude's Read tool, and Claude's Grep tool when it prints matching lines (`content` mode). It covers what `credential_paths` lists:

- **Private keys and cloud credential files:** reading, copying or archiving them. This includes `tar -C ~ -cf - .ssh`, a hard link to a key, and a read through a name that `ln`, `cp` or `mv` gave the file earlier in the same command.
- **`.env` files** (`.env`, `.env.*`, in any folder): showing the values. Templates (`.env*.example`, `.sample`, `.template`, `.dist`) and `.env.test`, which is usually committed, can be read.
- **One-liners** (`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`, `awk`, or a program on stdin) that hand a shell command such as `cat ~/.ssh/id_rsa` to `system`, `subprocess`, backticks and the like, when the command is written out in that call.

**`.env` files can still be used.** Loading one is ordinary work, so only showing the values is refused. These are allowed: `source .env`, `--env-file .env`, `KEY=$(grep '^KEY=' .env | cut -d= -f2-)`, `export $(grep -v '^#' .env | xargs)`, copying the file, sending output to a file, listing the names alone (`cut -d= -f1`, `grep -oE '^[A-Z_]+='`, `awk -F= '{print $1}'`), looking for a name or counting (`grep -c`, `-l`, `-q`, `grep -o API_KEY`), and hiding every value (`sed 's/=.*/=x/'`). A `sed` that may hide only some of the values, such as one for upper-case names or for the lines with `KEY`, is refused: write it for everything after the `=`. To let an agent read them, set `protect_env_values` to `false` in your settings.

The rule catches the ordinary ways of showing a value. Not stopped, for `.env` files:

- a value loaded first and printed after (`KEY=$(grep …); echo "$KEY"`, `source .env; env`), a loop that prints each line, or a program that reads the file or the pipe itself (`python -c "print(open('.env').read())"`, `perl -ne print .env`, `cat .env | perl -pe 1`)
- a copy under another name, read by a later command
- a value handed to code in another language that prints it (`node -p`, `python3 -c`, `jq --arg`), to a program that names it in an error, or to a shell that traces what it does (`set -x`)
- a search of a whole folder that happens to print a line of one (`grep -r KEY .`, or the Grep tool on a folder). This is on purpose: refusing it would stop ordinary searches of code. A search that names a `.env` file or pattern itself is refused (`grep -r KEY . --include='.env*'`)
- file names handed on by another program (`find . -name '.env*' | xargs cat`)
- an archive of the file or its folder, `git show HEAD:.env` and `git diff`
- a value that runs over several lines, whose later lines the names-only commands still print
- files with another kind of name (`prod.env`, `.envrc`, `secrets.yaml`): add the name to `credential_paths`

A command that masks part of a value (`sed -E 's/=(.{4}).*/=\1…/'`) is refused, since the guard cannot tell how much is left.

Not stopped, for keys and cloud credentials:

- the Grep tool when it only lists file names or counts lines, which is its default: no line is shown, though a pattern can test a guess about what is in the file
- printing a token (`gh auth token`, `aws configure export-credentials`) or an environment secret (`echo $GITHUB_TOKEN`, `env`)
- a tool that prints a key as part of its job (`openssl rsa -in ~/.ssh/id_rsa`), and any other program that is given a key file and is not known as one that shows files (`git diff --no-index`, `gh gist create`, an editor, a script): giving a program a key is how keys are used
- searching the home folder for key files (`find ~ -name id_rsa`), and copying, archiving or searching the whole home folder (`cp -r ~ /tmp/x`, `tar -C ~ -cf - .`, `grep -r KEY ~`)
- one-liner code that opens a key itself (`python3 -c "open(…)"`, `perl -ne print ~/.ssh/id_rsa`), builds the command from pieces or keeps it in a variable, and a script file that reads one
- a list of files piped into `xargs cat` or `cpio`, or read from a file (`tar -T list`)
- a link or copy made by something other than `ln`, `cp` or `mv`; a symbolic link already on disk is followed, but a hard link or copy already on disk is not recognised
- wallet folders and other token stores (`~/.netrc`, `~/.docker/config.json`, `~/.kube/config`): add them to `credential_paths`

The Read and Grep tools have no override prefix: to let one read through, the user pastes the part needed or changes the setting.

## Publishing tools

`git push` (other than a force-push), `npm publish` and `twine upload` are not judged by these guards, and `gh` commands that post text (a gist, an issue, a comment, a release) are blocked only in unattended mode. If an agent can reach publishing credentials, deny those commands in your Claude Code permissions or keep the credentials off the machine.
