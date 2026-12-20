# Moving from claude-safety-guards

[Back to the README](../README.md)

Swarm Protect was called `claude-safety-guards` until December 2026. It is the same project with the same guards. GitHub redirects the old address to the new one, so old links and clones keep working, and a plugin installed under the old name keeps running.

To move, run these in your own terminal while no unattended session is running, because nothing is guarded between the first command and the restart unless you have the managed install:

```bash
claude plugin uninstall safety@claude-safety-guards --keep-data
claude plugin marketplace remove claude-safety-guards
claude plugin marketplace add marliechorgan/swarm-protect
claude plugin install safety@swarm-protect
```

Then restart Claude Code. Remove the old one first: with both installed, every guard runs twice. `bash setup.sh doctor` shows that as `TWICE`.

**What carries over**

- Your settings in `~/.config/claude-safety/config.json`, and the `CLAUDE_SAFETY_*` and `CLAUDE_GUARD_OVERRIDE` variables. None of these names changed.
- The managed install on macOS. It does not use the project's name and goes on working through the move.

**What does not**

- The log of blocks starts again. Claude Code keeps it in a folder named after the plugin and its marketplace, now `~/.claude/plugins/data/safety-swarm-protect`. `--keep-data` leaves the old one in `~/.claude/plugins/data/safety-claude-safety-guards`; without it, the old log is deleted.
- If you kept a `config.json` in that old data folder instead of in `~/.config/claude-safety`, copy it across.
