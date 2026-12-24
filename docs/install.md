# Install, update, settings

[Back to the README](../README.md)

## With Claude Code's own commands

One line adds the marketplace and installs the plugin (Claude Code 2.1.292 or later has the option; the guards want 2.1.295):

```bash
claude plugin install safety --marketplace marliechorgan/swarm-protect
```

The same in two steps:

```bash
claude plugin marketplace add marliechorgan/swarm-protect
claude plugin install safety@swarm-protect
```

Inside a session, type `/plugin install safety --marketplace marliechorgan/swarm-protect`. Start a new session, or run `/reload-plugins`, for the guards to load.

To update:

```bash
claude plugin marketplace update swarm-protect
claude plugin update safety@swarm-protect
```

To remove the plugin and the marketplace entry:

```bash
claude plugin uninstall safety@swarm-protect
claude plugin marketplace remove swarm-protect
```

Your settings file stays. Claude Code deletes the plugin's log of blocks with the plugin; add `--keep-data` to the uninstall to keep it.

On Claude Code older than 2.1.295 the guards still block, but one that crashes or times out lets the command through.

## With setup.sh

`setup.sh` runs those commands for you, then checks the result. Run it from a clone of this repo.

| To | Plugin | Plugin and the macOS managed copy |
|---|---|---|
| Install | `bash setup.sh install` | `bash setup.sh install --managed` |
| Update | `bash setup.sh update` | `bash setup.sh update --managed` |
| Remove | `bash setup.sh uninstall` | `bash setup.sh uninstall --managed` |

Install adds two entries to `~/.claude/settings.json`, the marketplace and the plugin; the hooks stay inside the plugin. To install the copy you cloned and read instead of the one on GitHub, run `CLAUDE_SAFETY_SOURCE="$PWD" bash setup.sh install`.

Install and update end in a self-test and exit non-zero if a guard fails it. The self-test hands each guard one harmless and one must-block sample, plus one re-spelled delete that only the second look catches.

A plugin's hooks can be switched off by a determined agent. The `--managed` forms close that on macOS: they install a root-owned copy that no session can turn off. They need your password and your own terminal, not a Claude session. See [managed/](../managed/).

**Much faster guards:** `bash setup.sh fast` puts the compiled program in the installed plugin, and `bash setup.sh fast --off` takes it out. [What it does and how it is checked](fast.md).

Three more commands, all read-only:

- `bash setup.sh doctor` prints every place a guard is wired, each hook's timeout and failure setting, and flags a guard that runs twice or a missing file.
- `bash setup.sh selftest` runs the self-test alone.
- `bash setup.sh replay --days 7` runs the guards over your own recent commands and prints how many each would have blocked, so you can see the cost before you switch them on. It covers the whole of every session active in those days, and prints nothing until it has finished: allow a few minutes for every thousand commands, longer on a busy machine. It prints counts only, never a command, and leaves out the few extra blocks that come from the second, plain-spelling look. `--unattended` counts with the stricter rules for unattended runs.

If you installed with Claude Code's own commands, `bash setup.sh check` runs the doctor and the self-test on that copy. `setup.sh` and `replay` look in `~/.claude`, and do not follow `CLAUDE_CONFIG_DIR`.

Claude can also [install it and walk you through the settings](setup-with-claude.md). This project was called `claude-safety-guards` until December 2026: [how to move](moving-from-claude-safety-guards.md). Coming from the older `claude-setup` plugin: [how to move](moving-from-claude-setup.md).

There is no warn-only mode yet, one that logs what it would block and blocks nothing. [The design for one](trial-mode.md) is written; until it is built, `replay` is the way to see the cost first.

## Settings

Copy `config.example.json` to `~/.config/claude-safety/config.json` and edit it. It holds:

- the folders that must never be deleted, and where deletes are fine
- your agent's control files, and secret file patterns
- the hosts data may be sent to
- the folders iCloud syncs
- the credential files an agent must not read (`credential_paths`; `[]` switches `credential-guard` off)

The example allows no upload hosts. Add one only when the agent genuinely needs to send data there, because a code-hosting or package API also accepts uploads: allowing `api.github.com` lets an agent post any file to a public gist. Every key and its default is in [CONTRACT.md](../CONTRACT.md).

**Letting one command through.** A blocked command can be re-run with the prefix `CLAUDE_GUARD_OVERRIDE='why' `, and the reason is logged. Be clear about what this is: Claude writes the commands, so it can add the prefix too. It's a logged speed bump that makes the agent stop and state a reason, not a lock. It is never accepted for the agent's own settings, hooks or instructions (config-guard), or for the hard floors (protected folders, disks, backups).

**Unattended runs.** Set `CLAUDE_SAFETY_UNATTENDED=1` for scheduled and headless runs. All overrides are refused there, because nobody is present to mean them.
