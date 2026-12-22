# Managed install (macOS)

Root-owned copies of this plugin's guards, loaded from macOS managed settings, so that no Claude
Code session can switch them off, edit them, or steer the environment they run in.

**This needs administrator rights.** The install writes files under a system folder that only an
admin can write, and it calls `sudo` for those steps itself. Run it from your own terminal, not
from inside a Claude session — a session cannot run `sudo`, and the installer refuses to run in one.

## Why

A plugin's hooks live in a settings file, and a session can start a child `claude` that loads none
of them:

- `--settings '{"disableAllHooks":true}'` turns every hook off;
- `--setting-sources project` (or any source list without `user`) drops your user settings;
- restricted or minimal launch modes load a reduced set.

macOS **managed settings** are different: Claude Code applies them on every launch, and a session
cannot turn them off from inside. `disableAllHooks` does not reach a managed hook. Putting the
guards there means they run whatever flags the child was started with.

There is a second gap this closes. A hook inherits the environment of the session that runs it, and
a session that launches a child chooses that environment. A guard can be steered by a different
`python3` early on `PATH`, a `HOME` that moves the protected folders, `BASH_ENV`/`ENV` code that
runs first, `PYTHONPATH` or a hostile current directory that shadows the standard library, or an
exported shell function. The launcher (`managed-guard`) rebuilds the environment from nothing
(`env -i`) with only a short allowlist, pins the interpreter and `HOME`, runs from a root-owned
folder, and forces git's per-command config, so none of those tricks reach the guard.

## What gets installed

Everything below is `root:wheel` and not writable by you.

| Path | What |
|---|---|
| `/Library/Application Support/ClaudeCode/managed-settings.json` | This folder's `managed-settings.json`: the guard hooks, in exec form, with the same matchers as the plugin's own `hooks/hooks.json` |
| or `/Library/Application Support/ClaudeCode/managed-settings.d/50-claude-safety.json` | The same file as a drop-in, when `managed-settings.json` is already another policy (see below) |
| `/Library/Application Support/ClaudeCode/claude-safety/managed-guard` | Rendered from `managed-guard.template`: runs the guards under `env -i` with an allowlist, `PATH` pinned to the Command Line Tools Python and the system folders, `HOME` baked in, `bash -p` |
| `/Library/Application Support/ClaudeCode/claude-safety/guards/` | Copies of `judge.py`, `guard-run.sh` and each guard the settings file names |
| `/Library/Application Support/ClaudeCode/claude-safety/lib/` | A copy of every `lib/*.py`: the settings reader, `unmask.py` for the second look at a command's plain spelling, and `record.py` for the log rows |
| `/Library/Application Support/ClaudeCode/claude-safety/config.json` | The config baked in at install time (`~/.config/claude-safety/config.json` if you have one, else the plugin's `config.example.json`) |
| `/Library/Application Support/ClaudeCode/claude-safety/VERSION` | The release, which the managed copy's log rows name |

With the plugin on as well, both copies judge every call and a call needs both to allow it. That
costs about twice the processor time. To run only the managed copy, check that it works
(`./install.sh --verify`, then `/status` names the managed settings file as the source), then turn the plugin off:
`claude plugin disable safety@swarm-protect`. Neither copy ever stands down by itself: Claude Code
ignores this file when your organisation's server or a device-management profile sends a policy, and
then only the plugin's hooks run.
The managed copies log to `~/.local/state/claude-safety/managed/`, apart from the plugin's own log,
so neither set of counts doubles.

## When a managed policy is already there

If `/Library/Application Support/ClaudeCode/managed-settings.json` already exists and is not this package's (a policy your company deploys, or another tool's), the installer leaves it exactly as it is and puts the guard hooks beside it as `managed-settings.d/50-claude-safety.json`. Claude Code reads the main file and then every `*.json` drop-in in that folder and merges them into one policy, and lists such as hooks combine, so both sets of hooks run. An install already in place stays where it is on every update. `--verify` checks the drop-in folder and every file in it is root-owned (any of them can change the policy), says if the package is installed twice, and fails if any managed file sets `disableAllHooks`, which would switch these guards off. `--uninstall` removes only this package's own file.

## Use

The one-command route, from the plugin folder (a clone, or the installed copy):

```bash
bash setup.sh install --managed     # plugin, then this installer, then the doctor and the self-test
bash setup.sh update --managed      # fetch the latest plugin, re-install the managed copy, re-check
bash setup.sh uninstall --managed   # remove the managed copy, then the plugin
```

Or this installer on its own. Every form except `--uninstall` ends in the self-test: each
installed guard copy is handed one harmless and one must-block sample.

```bash
cd managed
./install.sh --dry-run    # build and smoke-test everything in a temp dir; no sudo, changes nothing
./install.sh              # install or update; shows the plan, asks, then uses sudo
./install.sh --separate-guards   # and --one-program: see below
./canary.sh               # acceptance test: a few short headless runs, one per launch route
./install.sh --verify     # any time: ownership, drift from the plugin, smoke test; no sudo
./install.sh --uninstall  # asks, then uses sudo
```

`--dry-run` and `--verify` only read, so they are safe to run any time. Installing and uninstalling
need your password.

**After you edit a guard, re-run `./install.sh`.** Until then the managed copy keeps the old
version, and `--verify` names the guards that have drifted.

## Back to the separate guards

Since 0.7.0 one program, `judge.py`, runs all the guards for a call. If that program is ever at fault, for instance because every command is refused, go back to one program per guard, as before 0.7.0:

```bash
cd managed && ./install.sh --separate-guards
```

It asks for your password, and it does not go through Claude Code, so it also works while every command is being refused. It first tries the separate guards from the installed folder, and changes nothing if they do not answer. Then it writes this package's settings file and nothing else, in one step. It ends by showing one allowed and one refused command, the version, and which of the two is live. `./install.sh --one-program` goes the other way, a later install keeps the form you chose, and `--verify` names it.

Open sessions keep the form they started with until you restart them. Both work: the installed copy answers both kinds of hook, also while an update is running.

This helps against a fault in `judge.py`. It does not help against a rule that refuses too much, because both forms run the same guards: change the settings for that, or install an older release from its own folder and restart your open sessions.

## What to know before installing

- **The guards must stay compatible with the system Python.** The launcher pins
  `/Library/Developer/CommandLineTools/usr/bin/python3` (3.9) because it is root-owned. A guard
  that needs a newer Python would fail in the managed copy; the install smoke test catches that
  before anything goes live.
- **If the Command Line Tools are missing** (a macOS upgrade can remove them), the managed copies
  stop running and every tool call they guard is refused with an error naming the fix
  (`xcode-select --install`), because each hook sets `"onFailure": "block"`. The plugin's own
  copies are unaffected.
- **A guard that fails or times out blocks the call.** Each hook sets `"onFailure": "block"`
  (Claude Code 2.1.295 or later). Without it, Claude Code's documented behaviour is to let the call
  through.
- **Managed settings can also loosen, not only tighten.** If a host that embeds Claude Code passes
  its own policy and you install a managed file, the host's policy may be dropped. If you run Code
  inside such a host, check `/status` before and after installing.
- The installer verifies ownership and mode from `/Library` down, and re-checks on `--verify`. The
  logs it writes are under your home, so they are evidence, not proof.

## Not covered

- Only Claude Code reads these settings. Other agents on the machine do not.
- The client that enforces the hooks lives in user-writable paths, so a session that can run a
  different build of the client is outside what a managed policy can reach.
- This is a macOS mechanism. The equivalent on other systems is a managed settings file in the
  platform's own system location; this installer does not write those.

## One user per Mac

The installer bakes in the home folder of the admin who runs it (for the config file and the log folder). Managed settings apply to every account on the Mac, so on a shared Mac the guards judge paths against that one home folder. Install it on single-user machines, or adjust `claude-safety/config.json` after installing.

