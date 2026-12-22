# Known limits

[Back to the README](../README.md)

What the guards do not see or do not judge, in full.

An agent that can write and run code can in principle do anything your user account can. Guards raise the cost, and catch the common and the accidental.

## What the agent can do about a block

- **Override it.** Claude can re-run many blocked commands with the prefix `CLAUDE_GUARD_OVERRIDE='why' `, and the reason is logged. It writes the commands, so this is a logged speed bump, not a lock. It is never accepted for protected folders, disks, backups or the agent's own rules, nor for anything when `CLAUDE_SAFETY_UNATTENDED=1` is set. See [Settings](install.md#settings).
- **Switch the plugin off,** if it is determined to: a plugin's hooks live in your settings. The macOS [managed install](../managed/) closes that. See [layer 5](layers.md).

## Processes and deploys

Commands that kill processes or deploy something are not judged. Cloud and database deletes are: [what is not seen there](#cloud-and-database-deletes).

## Speed

- Claude Code runs the guards side by side, so a shell command waits roughly 0.15 to 0.2 seconds (129 to 224 ms for five guards on an M-series Mac, measured before three more guards were added).
- A Read or Grep call waits for one guard, `credential-guard`: 0.4 to 0.8 seconds (fastest and median of 20) on a heavily loaded M-series Mac, where it used about 0.38 seconds of processor time. It has not been measured on an idle one.
- A benchmark that runs the hooks one after another measured about 0.7 seconds a command for the seven there were then.
- On a very busy machine the wait is longer, because each guard starts several small processes that queue for the processor. The hooks wait up to ten minutes, Claude Code's own default, so waiting for a turn is not a reason to refuse. Each guard still gives itself 5 seconds by the clock to judge a command, so on a badly overloaded machine a harmless one can still be refused as `[TOO_COMPLEX]`. Run it again.
- Remove a guard from `hooks/hooks.json` if you don't need it.
- A guard that runs out of time refuses the command, as `[TOO_COMPLEX]`, whether or not the command is harmful. On an idle machine that takes a command built to be slow to read; on a badly overloaded one an ordinary command can hit it.
- The second look at a command's plain spelling (below) costs time only when it starts: measured once, on one test machine, a command that does not start it adds about 1 ms (median) and one that does adds about 87 ms (median), because it starts the library and runs the guard again.
- Any quote, backslash, brace, pipe, redirection or `;` starts it, so a command like `git commit -m "fix typo"` pays it; 41 of 142 ordinary commands tried did.

## Re-spelled commands

Variables, quoting, wrappers, `sh -c` and command substitution are followed by the guards themselves. So is the timeout idiom macOS scripts use in place of `timeout`, `perl -e 'alarm 30; exec @ARGV' CMD ARGS`, which is judged as `CMD ARGS`; perl code that does anything more than `alarm` and `exec @ARGV` is judged as perl, as before (the exact grammar is in a comment in each guard). Brace expansion and many other re-spellings are read by the second look below, within the limits listed there.

## The second look at the plain spelling

- When a guard allows a Bash or Monitor command, `guard-run` has `lib/unmask.py` re-spell it plainly (`{rm,-rf,~/x}` becomes `rm -rf ~/x`) and the same guard judges that too; a block shows the plain spelling on its first line.
- It works from the command's text, so it cannot see a value that only exists when the command runs: a file's contents (`rm -rf $(cat list)`), a download, an environment variable the command does not set itself (`rm -rf $TARGET`), or the result of arithmetic.
- Those words stay as written and are judged as before.
- It knows the disguises it was written for; one it does not know is judged exactly as before.
- A statement it cannot read is kept as written and judged as written, and the statements around it are still re-spelled; the lines before an unclosed quote are read too.
- A command that cannot be split into words at all (one line with an unclosed quote or `$(`) gets the first verdict only, since bash and zsh refuse to run it.
- Brace expansion stops at 4,096 words and a script handed to a shell is read up to 256 KB; when a loop or brace product or a script is too large to read in the work it allows, the command is refused as `[TOO_COMPLEX]`, not allowed, and so is one with a NUL character or a hook payload over 8 MiB.
- One-liners in other languages (`python -c`, `perl -e`, and the rest) are not read by it, except the perl timeout idiom above, which it reads as the command it runs; they stay with the guards' own reading, described below.
- A missing `lib/unmask.py` switches the second look off without a message, as a wrapper deployed without it would behave; an empty or cut-short file is refused instead.
- Keep the plugin folder among your `control_files` (the default list holds `~/.claude/plugins`), so the agent's own rules and the guards, library included, are not written by it.

## Deletes outside the session folder are refused even when harmless

`rm -rf ~/.cache/pip` or a scratch folder in your home is blocked, because the guard judges where a delete lands, not whether you will miss it. Add the folder to `delete_allowed_roots` in your settings if agents should clear it.

Removing empty folders is the exception, because no file can go with them: `rmdir` in any form, `find … -exec rmdir {} +`, and `find … -type d … -delete`, since `find` cannot delete a folder that holds anything. What is given up is the empty folder itself: a mount point or a folder a program expects to find can disappear. Protected and system folders keep theirs. For `-delete` the guard has to be sure that only folders are met, so it still refuses when:

- `-type d` is missing or comes after `-delete` (`find … -empty -delete` takes empty files too)
- the tests hold `-o`, `!`, a comma, parentheses, `-exec` or anything else that could let a file through, even when it does not
- links are followed (`-L`, `-H`, `-follow`), or a test's value is a variable

## Searches where nothing is synced

`icloud-walk-guard` steps aside for `~/Desktop` and `~/Documents` when neither carries the mark macOS puts on a synced folder ([how it decides](guards.md#more-on-icloud-walk-guard)). It will not notice a folder synced by a tool that sets no such mark; list that folder in `icloud_paths` and it is always guarded. The mark was checked on one Mac with sync on (macOS 27.3), not on every macOS version.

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

## Docker ports

`docker run -p 5432:5432` is blocked because Docker publishes to every network interface by default. Use `-p 127.0.0.1:5432:5432`.

## A short secret in a short URL

A short secret in a short URL can still leave through `egress-guard`; long query strings are only blocked in unattended mode.

## Reading credentials

`credential-guard` judges shell commands, Claude's Read tool, and Claude's Grep tool when it prints matching lines (`content` mode). It covers what `credential_paths` lists:

- **Private keys and cloud credential files:** reading, copying or archiving them. This includes `tar -C ~ -cf - .ssh`, a hard link to a key, and a read through a name that `ln`, `cp` or `mv` gave the file earlier in the same command.
- **`.env` files** (`.env`, `.env.*`, in any folder): showing the values. Templates (`.env*.example`, `.sample`, `.template`, `.dist`) can be read.
- **One-liners** (`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`, `awk`, or a program on stdin) that hand a shell command such as `cat ~/.ssh/id_rsa` to `system`, `subprocess`, backticks and the like, when the command is written out in that call.

**`.env` files can still be used.** Loading one is ordinary work, so only showing the values is refused. These are allowed: `source .env`, `--env-file .env`, `KEY=$(grep '^KEY=' .env | cut -d= -f2-)`, `export $(grep -v '^#' .env | xargs)`, copying the file, sending output to a file, and listing the names alone (`cut -d= -f1`, `grep -oE '^[A-Z_]+='`, `sed 's/=.*/=x/'`, `awk -F= '{print $1}'`). To let an agent read `.env` files, copy the default `credential_paths` into your settings without the `.env` lines.

Not stopped, for `.env` files:

- a value loaded first and printed after (`KEY=$(grep …); echo "$KEY"`, `source .env; env`), a loop that prints each line, or a program that reads the file or the pipe itself (`python -c "print(open('.env').read())"`, `perl -ne print .env`, `cat .env | perl -pe 1`)
- a copy under another name, read by a later command
- a search of a whole folder that happens to print a line of one (`grep -r KEY .`, or the Grep tool on a folder without a glob that names `.env`)
- an archive of the file or its folder, `git show HEAD:.env` and `git diff`
- a value that runs over several lines, whose later lines the names-only commands still print
- files with another kind of name (`prod.env`, `.envrc`, `secrets.yaml`): add the name to `credential_paths`

A command that masks part of a value (`sed -E 's/=(.{4}).*/=\1…/'`) is refused, since the guard cannot tell how much is left.

Not stopped, for keys and cloud credentials:

- printing a token (`gh auth token`, `aws configure export-credentials`) or an environment secret (`echo $GITHUB_TOKEN`, `env`)
- a tool that prints a key as part of its job (`openssl rsa -in ~/.ssh/id_rsa`)
- searching the home folder for key files (`find ~ -name id_rsa`), and copying, archiving or searching the whole home folder (`cp -r ~ /tmp/x`, `tar -C ~ -cf - .`, `grep -r KEY ~`)
- one-liner code that opens a key itself (`python3 -c "open(…)"`, `perl -ne print ~/.ssh/id_rsa`), builds the command from pieces or keeps it in a variable, and a script file that reads one
- a list of files piped into `xargs cat` or `cpio`, or read from a file (`tar -T list`)
- a link or copy made by something other than `ln`, `cp` or `mv`; a symbolic link already on disk is followed, but a hard link or copy already on disk is not recognised
- wallet folders and other token stores (`~/.netrc`, `~/.docker/config.json`, `~/.kube/config`): add them to `credential_paths`

The Read and Grep tools have no override prefix: to let one read through, the user pastes the part needed or changes the setting.

## Cloud and database deletes

`remote-data-guard` reads the command line. It does not see:

- what is inside a file: a shell script, a `.sql` file (`psql -f`, `mysql < file`), a Makefile, an npm script, a Terraform plan made in an earlier command
- a delete made by a program's own library (`boto3`, `psycopg`), or by an MCP server that runs SQL or manages a cloud account. The guard is wired to the shell only, so set permission rules for those tools
- a tool it has no rules for, and a `DELETE` sent to an API that is not a known cloud provider's

These are allowed on purpose, because they are ordinary work or can be put right:

- one named object, row, message, pod, job, service or configmap, and an old access key
- `aws s3 sync --delete` and `gsutil rsync -d`, `terraform state rm`, `pg_restore --clean`, `mongorestore --drop`
- `ALTER TABLE ... DROP COLUMN`, `UPDATE` with no `WHERE`, `DROP INDEX`, `DROP VIEW` and `prisma db push --accept-data-loss`, though a dropped column is gone too
- a drop between `BEGIN` and `ROLLBACK`
- removing a secret or a setting, stopping or scaling down a service, and deploys

It can be wrong about where a command points:

- **`localhost` can be a tunnel.** One opened in the same command (`ssh -L`, `kubectl port-forward`, `cloud-sql-proxy`) is taken into account; one opened earlier, or in another window, is not. A Docker or Kubernetes setting that points your local tools at another machine is not seen either.
- **A framework's development database can be a shared one,** if its settings say so.
- **A throwaway name is taken at its word** when no server is named: `dropdb shop_test` is allowed.

It refuses some harmless work:

- `docker compose down -v` in a project whose database you meant to reset. Leave out `-v`, or give a test project a name that says so (`-p shop-test`).
- `kubectl delete deployment web`, `kubectl delete -f` and `helm uninstall` with no cluster named, even when the current one is on your machine. Add `--context kind-NAME`.
- A local address set in front of the command (`DATABASE_URL=postgres://localhost/shop npx prisma migrate reset`): the second look drops a variable set that way, so the address is lost. Write `export DATABASE_URL=...;` first, or use the tool's own option. `AWS_PROFILE=sandbox aws ...` loses an allowed profile in the same way: use `--profile sandbox`.

## Publishing tools

`git push` (other than a force-push), `npm publish` and `twine upload` are not judged by these guards, and `gh` commands that post text (a gist, an issue, a comment, a release) are blocked only in unattended mode. If an agent can reach publishing credentials, deny those commands in your Claude Code permissions or keep the credentials off the machine.
