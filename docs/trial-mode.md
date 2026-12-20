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

One gap stays, the same one the plugin has today: a script the agent writes and then runs is not read, so a determined agent could still change the file. The managed install closes it.

## What happens to each verdict

`guard-run.sh` is the one place every guard's answer passes through, so the change is made there and no guard is touched. The log keeps the real verdict; one extra field, `enforced`, says whether it was acted on.

| Verdict | In the trial |
|---|---|
| Block or ask | Logged as it is today, with `enforced: false`, then allowed. Claude is told nothing, so it behaves as it would with no guards |
| **Hard floor** (protected folders, disks, backups, the agent's own rules) | Also logged and allowed. The report knows a floor by its guard and class, and lists floors first |
| Out of time (`TOO_COMPLEX`) | Logged and allowed, counted apart: it usually means a slow machine, not a risky command |
| Guard file missing or damaged | Logged and allowed, and shown at the next session start |
| The wrapper itself crashes or passes the hook's time limit | Still blocked. Claude Code does that, from the plugin's `onFailure` setting, before any of this code can decide |

`ingress-guard` never blocks, so it works as usual.

**The open question is the hard floors.** Keeping them blocking would protect more, but "blocks nothing" would be false. This design keeps the promise simple and puts the warning in front of the person.

## Seeing the week

At the start of each session the person sees one line: `Safety guards: trial, day 3 of 7. Nothing is being blocked. 12 commands would have been.`

`bash setup.sh trial` prints the report at any time. With invented numbers:

```text
Trial: day 7 of 7. Nothing was blocked.
Would have been blocked: 9 of 640 distinct commands
  hard floors    1   command-guard 1
  other blocks   8   command-guard 5, git-guard 2, egress-guard 1
  out of time    0
To see them: bash setup.sh trial --list
```

Counts only by default, like `replay`. `--list` adds each blocked command, shortened and with secrets redacted, beside the setting that would allow it.

**The report has no log of its own.** It reads the guards' ordinary log and keeps the rows with `enforced: false`. That log has rows only for refusals today. A planned change gives it what the report needs: a row for every call, with no command text on allowed ones; a separate outcome for running out of time; a salted hash that groups five tries at one command; and the call's own id, so that a call two guards object to counts once.

So trial mode adds one field and one reader, and should be built after that log, not beside it. While nothing is blocked the agent could also write to the log, so the report is a guide for an honest week, not evidence against a hostile agent.

## Switching to blocking

```bash
bash setup.sh trial --end
```

1. It prints the report.
2. It prints every setting that differs from the default and asks for a yes. `config-guard` was only warning all week, so this is the moment to notice a setting the agent changed.
3. It removes the key and runs the self-test. The guards read the file on every call, so blocking starts at once, in open sessions too.

**Nothing flips by itself.** When the days run out the guards keep warning, and the session line changes to `The trial ended on 27 December. Still blocking nothing. Run: bash setup.sh trial --end`. Blocking should not begin overnight in the middle of an unattended run. The cost is that someone can ignore the line for months.

## Tests it needs before it ships

Each must fail on a version with the matching mistake planted in it.

- The key in a file named by `CLAUDE_SAFETY_CONFIG`, or with `HOME` moved: still blocks.
- The key misspelt, or the file broken: still blocks.
- The managed copy with the key present: still blocks.
- A Write, a shell redirect and `setup.sh trial --start` from a session, with the guards blocking: all refused.
- Every must-block case in `tests/`, in the trial: exit 0, nothing printed, the same `outcome` in the log as when blocking, and `enforced: false`.
- The report on a log with a repeated command, a call two guards object to, and a time refusal: each counted once, under the right line.
