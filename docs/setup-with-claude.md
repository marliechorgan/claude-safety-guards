# Let Claude set it up for you

[Back to the README](../README.md)

Paste this into Claude Code:

> Set up github.com/marliechorgan/claude-safety-guards for me, following docs/setup-with-claude.md in that repo, and walk me through the settings.

**If you are Claude, doing this for someone:** follow these steps in order, and show the person what you're about to change before each step that edits their files.

1. Ask whether any of their own scripts or agents edit files under `~/.claude` (settings, hooks, skills). Once these guards are on, agents can't edit those, so tell them which of their workflows that would stop.
2. Install the plugin with the CLI:
   ```bash
   claude plugin marketplace add marliechorgan/claude-safety-guards
   claude plugin install safety@claude-safety-guards
   ```
   The plugin loads when Claude Code next starts, so do step 3 in this session, before the restart: afterwards the guards will stop an agent editing that file.
3. Ask which folders must never be deleted or overwritten, and write them to `~/.config/claude-safety/config.json`, starting from [config.example.json](../config.example.json). The defaults already protect the home folder, `~/.ssh`, `~/.aws`, `~/.config`, `~/Documents`, `~/Desktop` and `~/.claude`.
4. Tell them to restart Claude Code so the plugin loads, and that [managed/README.md](../managed/README.md) explains the managed install that makes the guards impossible to switch off (it needs admin rights, so they run it themselves).
