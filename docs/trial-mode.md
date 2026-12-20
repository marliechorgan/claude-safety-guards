# Trial mode: a design

[Back to the README](../README.md)

**Not built.** This page says how a warn-only week would work, so it can be argued with before anyone writes it.

## What it is for

A guard that refuses ordinary work gets switched off. `setup.sh replay` shows the cost on past commands; a trial shows it on live ones. For a week the guards judge every call exactly as they do now, write down what they would have blocked, and block nothing.

**During the trial you are not protected.** The install command, every new session and the report all say so.

## Turning it on

```bash
bash setup.sh install --trial        # a new install, 7 days
bash setup.sh trial --start          # an existing one
```

Both write one key to `~/.config/claude-safety/config.json`: `"trial": {"started": "2026-12-20", "days": 7}`. A missing, misspelt or unreadable key means blocking.

**It must never be an environment variable.** An agent chooses the environment of any child session it starts, so a variable would be an off switch in its hands. Three rules follow:

- The settings reader accepts a different file through `CLAUDE_SAFETY_CONFIG` and `CLAUDE_PLUGIN_DATA`. The `trial` key is ignored in those files. It counts only in the default file, with the home folder taken from the system's user record, not from `$HOME`.
- While the guards are blocking, `config-guard` already refuses any write it sees to that file, with no override. It gains one rule: refuse a command that runs `setup.sh` with `--trial` or `trial --start`. Those two also refuse to run inside a Claude session, as the managed installer does.
- The managed copy has no trial mode and ignores the key. `install --managed --trial` is an error.

What is left is the gap the plugin has today: a script the agent writes and runs is not read, so a determined agent could still change the file. The managed install is the answer to that, with or without a trial.

## What happens to each verdict

`guard-run.sh` is the one place every guard's answer passes through, so the change is made there and no guard is touched.

| Verdict | In the trial |
|---|---|
| Block or ask | Logged as `would-block`, then allowed. Claude is told nothing, so its behaviour stays what it would have been |
| **Hard floor** (protected folders, disks, backups, the agent's own rules) | Also logged and allowed, marked `floor`, and listed first in the report |
| Out of time (`TOO_COMPLEX`) | Logged and allowed, counted apart: it measures a slow machine, not a risky command |
| Guard file missing or damaged | Logged and allowed, and shown at the next session start |
| The wrapper itself crashes or passes the hook's time limit | Still blocked. Claude Code does that, from the plugin's `onFailure` setting, before any of this code can decide |

`ingress-guard` never blocks, so it works as usual.

Letting hard floors through is the uncomfortable part. The other choice is to keep them blocking during the trial. That protects more, but then "blocks nothing" is false, and the first surprise of the week is a refusal. This design keeps the promise simple and puts the warning in front of the person instead.

## Seeing the week

At the start of each session the person sees one line: `Safety guards: trial, day 3 of 7. Nothing is being blocked. 12 commands would have been.`

`bash setup.sh trial` prints the report at any time. With invented numbers:

```text
Trial: day 7 of 7. Nothing was blocked.
Would have been blocked: 9 of 412 distinct commands
  hard floors    1   command-guard 1
  other blocks   8   command-guard 5, git-guard 2, egress-guard 1
  out of time    0
To see them: bash setup.sh trial --list
```

Counts only by default, like `replay`. `--list` adds each command from the log, shortened and with secrets redacted, beside the setting that would allow it. A command tried five times counts once. The wrapper would need to count allowed commands too, which it does not log today: a number only, never the text.

## Switching to blocking

```bash
bash setup.sh trial --end
```

1. It prints the report.
2. It prints every setting that differs from the default and asks for a yes. `config-guard` was only warning all week, so this is the moment to notice a setting the agent changed.
3. It removes the key and runs the self-test. The guards read the file on every call, so blocking starts at once, in open sessions too.

**Nothing flips by itself.** When the days run out the guards keep warning, and the session line changes to `The trial ended on 27 December. Still blocking nothing. Run: bash setup.sh trial --end`. Blocking that began overnight, in the middle of an unattended run, would be the worst first impression. The cost is that someone can ignore the line for months.

## Tests it needs before it ships

Each must fail on a version with the matching mistake planted in it.

- The key in a file named by `CLAUDE_SAFETY_CONFIG`, or with `HOME` moved: still blocks.
- The key misspelt, or the file broken: still blocks.
- The managed copy with the key present: still blocks.
- A Write, a shell redirect and `setup.sh trial --start` from a session, with the guards blocking: all refused.
- Every must-block case in `tests/`, in the trial: exit 0, nothing printed, exactly one `would-block` row.
