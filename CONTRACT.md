# Guard contract (rev 1)

Every guard in this plugin follows this contract, so the wrapper, the tests and the installer can treat them alike.

## Input and output

- A guard is an executable script run by Claude Code as a hook. It reads the hook's JSON payload on stdin (`tool_name`, `tool_input`, `cwd`, and for PostToolUse `tool_response`).
- **Allow:** exit 0, print nothing.
- **Block:** exit 2, and print to stderr one message that starts `BLOCKED by <guard-name>` followed by the class in brackets, what was refused and why, then a line starting `DO THIS INSTEAD:` with a safe alternative. Claude reads this message, so write it for Claude.
- **Uncertain about a command:** fail open (exit 0). A guard that blocks everything it cannot parse gets switched off. The wrapper, not the guard, fails closed when the guard itself is missing or damaged. The exceptions are the time and size budget below, the two refusals of the plain-spelling second pass, a tool call the guard cannot read at all (`[UNREADABLE]`: Claude Code always sends readable ones) and a command nested too deeply to judge.
- Any other exit code is a **break**. The wrapper records it. `judge.py` turns a break into a refusal itself. Every shipped hook also sets `"onFailure": "block"`, so on Claude Code 2.1.295 or later a break, a guard that cannot start and a hook that times out all block the call. Without that setting (an older Claude Code, or a hook wired by hand without it) Claude Code treats a break as non-blocking, so the guard protected nothing.
- Stdlib only: bash 3.2 and python3. Call python as `python3 -I -S` so nothing in the current directory, `PYTHONPATH` or a user site can shadow a module. No network, no writes outside the log directory.

## Time and size budget

- Without `"onFailure": "block"`, Claude Code lets a command run when its hook passes the hook timeout, and a short command can be shaped to make a parser slow, so a timeout is a bypass anyone can force. A guard therefore judges in a child process and stops it after 5 s; a Bash command over 256 KB (262,144 bytes) is not read at all. Either way the guard **blocks** with class `TOO_COMPLEX` and a `DO THIS INSTEAD:` line (split the command, or ask the person to run it). No override applies.
- Trade-off, in one line: this is the one place the guards fail closed, because a timeout is attacker-forceable while an honest command almost never comes near 5 s or 256 KB.
- A value a command builds in a variable (`a=$a$a`) is followed up to 256 KB per word; past that it is unknown, exactly as a `$(...)` result is, and all expansions in one command together may take in 16 MB before the command is refused as `TOO_COMPLEX`.
- `ingress-guard` never blocks: past its budget it passes the result through with a note that it went unscanned.
- Tests may lower the two limits with `CLAUDE_SAFETY_BUDGET_SECONDS` and `CLAUDE_SAFETY_MAX_INPUT_BYTES`; a value above the default is ignored, so the environment can never loosen a guard.
- Tests may also set `CLAUDE_SAFETY_TEST_DELAY_SECONDS`, which makes the judging child wait that long (60 s at most) before it judges, so a case can run past a lowered budget on any machine. The wait happens only inside the child the parent is timing, so it can make a guard block and never allow.
- `command-guard` also refuses, as `UNCHECKED`, a command that names a protected path when the guard itself raises an error while judging it, because input can be shaped to raise one. Any other command still fails open on such an error.

## Plain-spelling second pass

- When a guard allows a Bash command as written (exit 0, and no deny, block or ask in its JSON output), `guards/guard-run.sh` asks `lib/unmask.py` for the command's plain spelling and runs the same guard on that too. A command is blocked if the guard blocks it as written or blocks its plain spelling. The pass can add a block and never removes one: after a block, an ask or a break on the first run there is no second run, and if the second run allows, the first result stands. If the second run asks, the ask is passed on. If it breaks (any exit code but 0 and 2), nobody has judged the plain spelling: the command is refused and a `break` is logged.
- It runs only for the Bash and Monitor tools (a Monitor call's `command`; a WebSocket watch has none), and not for a result coming back from a tool (a payload with `tool_response`, or `hook_event_name` set to `PostToolUse`).
- The library is called as `python3 -I -S <plugin root>/lib/unmask.py --payload <file>`, where the file holds the hook payload exactly as Claude Code sent it. It prints nothing, or one line of JSON: the same payload with only `tool_input.command` replaced by the plain spelling. It reads text and never runs, imports or opens anything in it. A payload with bytes that are not valid UTF-8 is read leniently, by the library and by the wrapper when it checks the library's output. The wrapper uses the output only if it is that payload with a different, non-empty command; anything else is treated as nothing to see.
- Exit codes of the library:
  - **0 with no output:** nothing to see through, or the text cannot be split into words at all (a line with an unclosed quote or `$(`, which bash and zsh both refuse to run): unsure allows, as for the guards.
  - **3 with no output:** it gave up. Causes: its work budget (including a loop or brace product, or a script handed to a shell, that is too large), a command over 256 KB, nesting or a decoded text over its limit, a NUL character in the command, a payload over 8 MiB, or its own limit of 1 second of processor time (time spent waiting for a busy machine is not counted). The wrapper refuses with `BLOCKED by <guard-name> [TOO_COMPLEX]` and a `DO THIS INSTEAD:` line, and does not run the guard a second time. A command must not get past the second look by being costly to read. No override applies.
  - **ended by a signal** (stopped by the wrapper at its time limit, or killed from outside, as a machine short of memory does): it never answered, so the wrapper refuses as for 3.
  - **any other code:** it broke, so nobody looked for a disguise: the command is refused, and one `break` row is written (see Logging).
- A command the library cannot fully read is not "nothing to see" for that reason alone, because a shell would still run the part it can read. The library reads what the shells read: a lone trailing backslash, a trailing `&&`, `||` or `|` with nothing after it, and a here-document with no end line are tolerated; bash and zsh extended globs (`+(a|b)`, `@(..)`, `?(..)`, `*(..)`, `!(..)`) are one word, kept as written. A statement it cannot read, at the top level or inside any body (a subshell, a `{ }` group, a `case` arm, `if`, a loop, a function), is kept exactly as written; reading goes on at the next `;`, `&` or newline outside quotes and parentheses, or at the body's own closing `)` or `;;`, and the plain spelling is the readable statements re-spelled and the unread ones as written, in order. The lines before a line with an unclosed quote or `$(` are read; that line and the rest are kept as written.
- Limits of the library: brace expansion up to 4,096 words, paid from the work budget; text handed to a shell (`bash <<EOF`, `bash -c`, `$(...)`) or decoded from base64 or similar is read up to 256 KB. Words it cannot resolve (a file's contents, a variable the command does not set, arithmetic) stay as written.
- How the plain spelling is written: the body of an `EXIT` (or `0`) trap comes after the last statement of its shell; the body of any other trap is written where it is set, inside `( )`. A `$NAME` followed by a quote and more name text in a re-spelled word is written `${NAME}`, so dropping the quote cannot turn it into another variable's name.
- The wrapper starts the library when the command may be written in a disguise it can see through, decided by a text test with no extra process and no pattern replacement over the command (so a long command cannot slow it). It starts it for: any backslash or quote in the command as sent; a brace, bracket, parenthesis, pipe, redirection, `;`, `!`, `#`, `*`, `?` or backtick; a lone `&`; a trailing `&&` or `||`; a `$` followed by anything but a plain name, and `$IFS`; an assignment word; a wrapper such as `sudo` or `env`, a shell, `eval`, `coproc`, `trap`, `awk`, `sed`, `xargs` or `perl` as a word; any payload over 4,096 characters; a second `command` or `tool_name` key; a tool name that cannot be read as a plain word. A command made only of plain words is never sent, and costs one text test. `tests/test_precheck_sound.py` checks that this shortcut skips no command the library rewrites among: the case files, every disguise stage, wrapper forms, every word in the library's own word lists placed in front of a command, and a seeded fuzz of at least 20,000 commands made of the characters and words the shortcut calls plain. It is a test over those inputs, not a proof; a word the library learns to look through must be added to the shortcut, and the test fails until it is.
- A refusal from the plain spelling starts with one extra line, `Judged as (disguise removed): <plain spelling>` (first 300 characters, secrets redacted the way the ledger does), then the guard's own stdout, stderr and exit code for that plain command. This holds for an ask too.
- The override prefix `CLAUDE_GUARD_OVERRIDE=<one shell word>` followed by whitespace stays at the start of a non-empty plain spelling, byte for byte, so the second run honours or refuses the override exactly as the first did. Overrides are still refused in unattended mode.
- If `lib/unmask.py` is missing, behaviour is as before the pass existed. If it is there but empty, or does not end on a `# guard-end` line (cut short), a command that would have been sent to it is refused as `BLOCKED by guard-run [library-incomplete]`, with a `DO THIS INSTEAD:` line to reinstall the plugin. Ordinary commands never read the library and are not affected.
- Time: the wrapper aims to decide before Claude Code stops waiting for the hook. The hook command tells it how long that is, with `--hook-timeout N` after the guard's path, where N is the hook's own `timeout`; the shipped hooks set both to 30 (`tests/test_setup.py` fails if they differ). Its limit is N less 5 seconds (N less 1 when N is under 20). Without the option, or with anything but a number from 1 to 999 written without a leading zero, it assumes 10 and so a limit of 9. The environment cannot set it, and `setup.sh doctor` flags a hook that tells the wrapper more than its own timeout. The length is for a busy machine: an ordinary command waits only as long as its checks take. It counts from its own start, whatever `SECONDS` the environment holds, and counts the time already spent in whole seconds rounded up. The library starts beside the first guard run, not after it, so the two waits are not added up; its answer is read only if that run allows, and if that run blocks, asks or breaks the library is stopped. It may run until 1 second before the limit, and is then stopped. Its own limit on work is in processor time, so a busy machine does not count against a command while a costly command still stops early. The second guard run is stopped at the same moment. It is told to judge within 1 second less than it has, at most 5, passed to the guard as `CLAUDE_SAFETY_BUDGET_SECONDS` (a lower value already set is kept). If the library has not answered by then, or no time is left for the guard once a plain spelling exists, or either has to be stopped, the command is refused as `TOO_COMPLEX`: a slow first run, or a library made to hang, must not be a way past the second look. A library that had already answered "nothing to see" when a slow first run allowed is used: that check was done, not skipped. The wrapper does not cut the first guard run short: the guard stops its own judging after 5 seconds, but on a machine too busy even to start it, the hook's timeout ends the call, and `"onFailure": "block"` makes that a refusal (one the logs do not show).
- The second guard run writes no log rows of its own: it runs with its log folder pointed at a throwaway folder, so a guard's override row is written once, by the first run.
- Nothing in the environment turns the pass off or points it at another library: the wrapper finds `lib/unmask.py` only from its own location.

## One program for several guards

`guards/judge.py` judges one call with every guard named in the hook, in one program. The shipped hooks before a call run it; `guards/guard-run.sh` runs one guard, still serves the hook after a web call, and still works for a hook wired by hand. This section says what `judge.py` does; where it says nothing, it does what the rest of this contract says of the wrapper.

```bash
python3 -I -S guards/judge.py command-guard.sh git-guard.sh < payload
```

- **How a guard is run.** `judge.py` takes the Python out of the guard's `.sh` file when the call is judged, unchanged, and runs it in a forked child with the payload on descriptor 3. It does the shell part's work itself (reading settings into the guard's variables), so it knows the shape of each guard's shell part: a guard whose launch line sets a variable it does not know, that is not executable, not whole, or has anything after its Python is refused as `[guard-absent]`. `tests/test_judge.py` holds a hash of each shell part and fails when one changes. The library is run once and its answer is used for every guard that allowed. Compiled code is never stored or read from a stored copy: that would be one more file an agent could change.
- **Exit codes.** Only 0 and 2. If any guard blocks: 2, with the message of every guard that blocked. Else, if any asks: 0 and the first ask. Else 0. A guard that breaks (any other exit code, a signal, output that is not one JSON object) is a refusal by name, `BLOCKED by judge [guard-broke]`, with the end of its error and how to repair the install; the other guards still judge and their blocks are shown beside it. So is a missing guard, a missing or cut-off library when the command needs it (`guard-run.sh` skips the second look when the file is missing), a settings reader that does not load, plugin files or settings that change or go away while the call is judged, an empty payload, a stop signal, and an error in `judge.py` itself. None of these depends on the hook's `onFailure`. A copy of `judge.py` cut off between two lines refuses too, because the file only ever leaves through its last lines.
- **A second look that broke is a refusal.** A library that ends with any code but 0, or a guard that breaks on the plain spelling, is refused as `[second-look-broke]` (or `[TOO_COMPLEX]` when it reached a limit), with a `break` row for each guard concerned. The first look's allow does not stand: nobody has looked for the disguise.
- **Time.** Time on the clock is never a reason to refuse. Each guard run and the library may use 20 seconds of processor time, ten times the slowest honest command measured; what reaches it is ended by the system, even inside one long call, and the command is refused as `[TOO_COMPLEX]` by name. `judge.py` sets that limit on the child and moves the guard's own 5 second timer, and the library's 1 second one, out of the way; neither file is changed. The shipped hooks that run it set no `timeout`, so Claude Code's default of 600 seconds applies. One backstop, 570 seconds after the start, refuses by name a guard that hangs without working. Tests lower the two limits with `CLAUDE_SAFETY_CPU_SECONDS` and `CLAUDE_SAFETY_BACKSTOP_SECONDS`; nothing can raise them. A `CLAUDE_SAFETY_BUDGET_SECONDS` in the environment keeps the guards' own clock timer, so it can still only make them stricter.
- **No files.** Children are reached through pipes. No temp folder is used, so a full disk or a missing `TMPDIR` changes no answer.
- **Rows.** The same files and fields as below, one row per guard, written by a detached process after the answer is out: an allowed call does not wait for it, and any other waits 3 seconds at most. Before judging, one line goes to `started-YYYY-MM-DD.jsonl`: `ts`, `tool_use_id`, `session_id`, `event`, `tool` and the guards' names. A process killed outright writes nothing more, so a start with no row in `calls-*.jsonl` is a call that was killed, not one that was answered. When `judge.py` itself decides for a missing library the row's `guard` is `judge.py`.
- **Trying a release.** `judge.py` has no mode in which it records without deciding. `test-kit/shadow-hook.sh` has another copy judge some calls beside the live hooks, from a hook of your own, and throws the answer away; `setup.sh doctor` reports such a hook as `SHADOW` and does not count its guards as wired.
- **Licence.** `command-guard.sh` is AGPL-3.0-or-later and `judge.py` is MIT. `judge.py` holds none of its code (tested); it reads the installed file and runs it.

## One copy runs

On macOS the plugin's `judge.py` and `guard-run.sh` stand down (exit 0, nothing printed, a `stood-down` row per guard in `calls-*.jsonl`) when the root-owned managed copy will judge the same call the same way. The check is `lib/onecopy.py`, used by both. It rests only on root-owned files: every managed guard this hook runs, the same runner (`judge.py` or `guard-run.sh`) and every `lib/*.py` are owned by root, not links, not writable by group or others (nor are their folders), and byte for byte this copy's; a root-owned managed settings file wires the managed launcher with the same runner and each of these guards' names, for this payload's `hook_event_name` and `tool_name`, and last changed before the session's transcript file was created; no managed file sets `disableAllHooks`; the settings file this copy would read holds the same JSON as the managed `config.json`; and the session's `HOME` and `TMPDIR` are the ones the launcher gives the managed copy. Anything it cannot check, or any error, runs the guard. The environment can only make this copy run (a different `HOME`, `TMPDIR` or settings file); it can make it stand down only where the managed copy would judge the call the same way. The managed copy never stands down.

## Configuration

Read settings through `lib/safety-config.py`:

```bash
CFG="$(dirname "$0")/../lib/safety-config.py"
python3 -I -S "$CFG" get protected_paths      # one expanded absolute path per line
python3 -I -S "$CFG" get unattended           # prints 1 or 0
```

It reads the first file that exists of `$CLAUDE_SAFETY_CONFIG`, `$CLAUDE_PLUGIN_DATA/config.json`, `~/.config/claude-safety/config.json`, and falls back to built-in defaults. Keys:

| Key | Meaning | Default |
|---|---|---|
| `protected_paths` | Never deleted, moved over, truncated or overwritten by an agent | `~`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config`, `~/Documents`, `~/Desktop`, `~/Library`, `~/.claude` |
| `delete_allowed_roots` | Where destructive deletes may land | the session `cwd`, `$TMPDIR`, `/tmp`, `/private/tmp` |
| `control_files` | The agent's own rules: never written by the agent | `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude/CLAUDE.md`, `~/.claude/hooks`, `~/.claude/agents`, `~/.claude/skills`, `~/.claude/plugins` (so the guards themselves can't be edited), `~/.config/claude-safety` (their settings), `~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshenv`, `~/.zprofile`, `~/.ssh`, `~/.gnupg`, `~/.gitconfig`, `~/.config/git`, `~/.config/fish`, `~/.config/gh/hosts.yml`, and in any project `.claude/settings.json`, `.claude/settings.local.json`, `.git/hooks`, `.git/config` |
| `secret_patterns` | Files the agent must not write (reading is not blocked; keep secrets out of the project) | `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `.netrc`, `.npmrc`, `.pypirc`, `credentials*`, `*.p12`, `*.pfx`, `*.jks`, `*.kdbx`, `*.keychain-db`, `*.ovpn`, `secring*` |
| `egress_allowed_hosts` | Hosts an agent may send data to | `[]` |
| `allow_force_with_lease` | Whether `git-guard` lets `git push --force-with-lease` through. Set `false` where no agent may rewrite a pushed branch at all | `true` |
| `icloud_paths` | Folders synced by iCloud, where a recursive search must not go unless it keeps out of them (`icloud-walk-guard`; macOS only) | `~/Desktop`, `~/Documents`, `~/Library/Mobile Documents` |
| `credential_paths` | Files the agent must not read or copy (`credential-guard`). Each entry is `folder/name`: a read of the folder itself, or of anything whose first name below the folder matches `name`, is blocked (the home folder and folders above it are never protected as a whole). An entry starting with `!` exempts a name in its folder; an extension pattern such as `!~/.ssh/*.pub` exempts that file type at any depth. `[]` switches the guard off. A list you set replaces the default, so copy the default and add to it | private keys: `~/.ssh/*` except `config`, `config.d`, `*known_hosts*`, `authorized_keys`, `allowed_signers`, `environment`, `rc`, `*.pub`; `~/.gnupg` private keys (`private-keys-v1.d`, `private-keys*`, `secring*`, `*.key`). Cloud credentials: `~/.aws/credentials`, `~/.aws/sso`, `~/.aws/cli`; `~/.azure/accessTokens.json`, `msal_token_cache*`, `service_principal_entries.json`; `~/.config/gcloud/credentials.db`, `access_tokens.db`, `application_default_credentials.json`, `legacy_credentials`; `~/.oci/*` except `config.d` and `*.pub` |
| `unattended` | Stricter mode for scheduled or headless runs | `1` when `CLAUDE_SAFETY_UNATTENDED=1`, else `0` |

## Override and unattended mode

- A person can let one blocked command through by prefixing it with `CLAUDE_GUARD_OVERRIDE='<reason>' `. The guard records the reason. **Overrides are refused in unattended mode**, because nobody is there to mean it.
- Set `CLAUDE_SAFETY_UNATTENDED=1` in the environment of scheduled or headless runs. Guards may apply stricter rules then.

## Logging

Both runners write their rows with `lib/record.py`. They go to `$CLAUDE_SAFETY_LOG_DIR`, else `$CLAUDE_PLUGIN_DATA`, else `~/.local/state/claude-safety`: a daily `activity-YYYY-MM-DD.tsv` for blocks and breaks (and for an ask the plain-spelling second pass raised), and `ledger.jsonl` with the reason and a redacted subject.

Every call also gets one row in a daily `calls-YYYY-MM-DD.jsonl`, whatever the verdict, so rates have a total. It never holds the command or any text of it, allowed or not. Fields:

| Field | Meaning |
|---|---|
| `ts`, `guard`, `rc`, `tool`, `cwd`, `unattended` | As in `ledger.jsonl` |
| `outcome` | `allow`, `block` (a guard's own reason), `refuse-time` (any `[TOO_COMPLEX]` refusal, the guard's or the wrapper's), `refuse-integrity` (guard missing or damaged, no payload, library incomplete), `ask`, `break`, or `stopped` (the wrapper was ended by `TERM`, `HUP` or `INT`, as a hook stopped at its timeout may be; how Claude Code stops one is not documented, and a `SIGKILL` cannot be recorded) |
| `class` | The bracketed class of the reason (`DELETE`, `TOO_COMPLEX`, ...) when the outcome is not `allow` or `stopped` |
| `session_id`, `tool_use_id`, `event` | From the hook payload, so a row can be joined to the session's transcript and the seven guards' rows for one call grouped |
| `version`, `copy`, `guard_sha` | The release (`plugin.json`, or the `VERSION` file the managed installer writes), `plugin` or `managed`, and the first 12 hex digits of the SHA-256 of the guard file |
| `second_look` | `skipped` (no disguise shape), `not-needed` (the first run decided), `nothing` (no plain spelling), `judged`, `refused` (out of time, stopped, or the library gave up or is damaged), `broke` |
| `ms` | Milliseconds: `first` (the guard's first run), `library_wait` (waiting for the library after it), `second` (the second run), `total` |
| `override` | The command starts with `CLAUDE_GUARD_OVERRIDE=` (whether the guard honoured it is in the guard's own override row) |
| `via` | As in `ledger.jsonl` |

Rows in `ledger.jsonl` carry the same `outcome`, `class`, `session_id`, `tool_use_id`, `event`, `version`, `copy`, `guard_sha` and `ms` beside the fields above; no field changed name or meaning. Writing a row can never hold up or change a call: an allowed call's row is written by a detached process after the wrapper has exited, and that process also removes the call's temp folder. Timings come from the change times of marker files in that folder, so no clock process runs while a call is judged. Any error while writing a row is ignored. The files are not rotated or compressed: about 300 bytes a row, seven rows per shell command with all guards wired. Guards do not write logs themselves, except an override row. A `ledger.jsonl` row carries `"via": "plain"` when the plain-spelling second pass decided: a block or an ask from the plain spelling, or one of its refusals. The daily file keeps its four fields. `[library-incomplete]` is recorded as a `block` by `guard-run.sh`, not as a guard being absent. A library that exits by itself with a code other than 0 or 3 is recorded as one `break` row whose reason begins `the plain-spelling library broke:` and carries the exit code and the library's message, with no `via`; a second guard run that breaks is recorded the same way with a reason beginning `the plain-spelling run broke:`.

## Tests

Each guard ships `tests/<guard-name>.cases.json`: a list of `{"name", "payload", "expect": "allow"|"block", "why"}`. `payload` is the hook JSON. Paths inside use `$HOME` and `$CWD`, which the runner expands to a throwaway directory. Nothing is ever executed: guards judge commands, they never run them. Run everything with:

```bash
python3 tests/run_cases.py            # all guards
python3 tests/run_cases.py command-guard
```

The runners and the library have their own tests. Nothing in a test payload is executed; the guards only read it as text.

```bash
python3 tests/test_judge.py             # judge.py: every case, the same rows as guard-run.sh, every way it can fail
python3 tests/test_guard_run.py         # the wrapper: pass-through, integrity gate, logging, redaction
python3 tests/test_guard_run_plain.py   # the plain-spelling second pass in the wrapper
python3 tests/test_precheck_sound.py    # the wrapper's shortcut skips no tested command the library rewrites
python3 -I -S tests/test_unmask.py      # lib/unmask.py itself (uses the disguise stages in test-kit/disguises.py)
```
