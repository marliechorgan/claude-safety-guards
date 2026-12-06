# Guard contract (rev 1)

Every guard in this plugin follows this contract, so the wrapper, the tests and the installer can treat them alike.

## Input and output

- A guard is an executable script run by Claude Code as a hook. It reads the hook's JSON payload on stdin (`tool_name`, `tool_input`, `cwd`, and for PostToolUse `tool_response`).
- **Allow:** exit 0, print nothing.
- **Block:** exit 2, and print to stderr one message that starts `BLOCKED by <guard-name>` followed by the class in brackets, what was refused and why, then a line starting `DO THIS INSTEAD:` with a safe alternative. Claude reads this message, so write it for Claude.
- **Uncertain about a command:** fail open (exit 0). A guard that blocks everything it cannot parse gets switched off. The wrapper, not the guard, fails closed when the guard itself is missing or damaged. The one exception is the time and size budget below.
- Any other exit code is a **break**: Claude Code treats it as non-blocking, so the guard protected nothing. The wrapper records it.
- Stdlib only: bash 3.2 and python3. Call python as `python3 -I -S` so nothing in the current directory, `PYTHONPATH` or a user site can shadow a module. No network, no writes outside the log directory.

## Time and size budget

- Claude Code lets a command run when its hook passes the hook timeout (10 s), and a short command can be shaped to make a parser slow, so a timeout is a bypass anyone can force. A guard therefore judges in a child process and stops it after 5 s; a Bash command over 256 KB (262,144 bytes) is not read at all. Either way the guard **blocks** with class `TOO_COMPLEX` and a `DO THIS INSTEAD:` line (split the command, or ask the person to run it). No override applies.
- Trade-off, in one line: this is the one place the guards fail closed, because a timeout is attacker-forceable while an honest command almost never comes near 5 s or 256 KB.
- A value a command builds in a variable (`a=$a$a`) is followed up to 256 KB per word; past that it is unknown, exactly as a `$(...)` result is, and all expansions in one command together may take in 16 MB before the command is refused as `TOO_COMPLEX`.
- `ingress-guard` never blocks: past its budget it passes the result through with a note that it went unscanned.
- Tests may lower the two limits with `CLAUDE_SAFETY_BUDGET_SECONDS` and `CLAUDE_SAFETY_MAX_INPUT_BYTES`; a value above the default is ignored, so the environment can never loosen a guard.
- Tests may also set `CLAUDE_SAFETY_TEST_DELAY_SECONDS`, which makes the judging child wait that long (60 s at most) before it judges, so a case can run past a lowered budget on any machine. The wait happens only inside the child the parent is timing, so it can make a guard block and never allow.
- `command-guard` also refuses, as `UNCHECKED`, a command that names a protected path when the guard itself raises an error while judging it, because input can be shaped to raise one. Any other command still fails open on such an error.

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
| `icloud_paths` | Folders synced by iCloud, where a recursive search must not go unless it keeps out of them (`icloud-walk-guard`; macOS only) | `~/Desktop`, `~/Documents`, `~/Library/Mobile Documents` |
| `credential_paths` | Files the agent must not read or copy (`credential-guard`). Each entry is `folder/name`: a read of the folder itself, or of anything whose first name below the folder matches `name`, is blocked (the home folder and folders above it are never protected as a whole). An entry starting with `!` exempts a name in its folder; an extension pattern such as `!~/.ssh/*.pub` exempts that file type at any depth. `[]` switches the guard off. A list you set replaces the default, so copy the default and add to it | private keys: `~/.ssh/*` except `config`, `config.d`, `*known_hosts*`, `authorized_keys`, `allowed_signers`, `environment`, `rc`, `*.pub`; `~/.gnupg` private keys (`private-keys-v1.d`, `private-keys*`, `secring*`, `*.key`). Cloud credentials: `~/.aws/credentials`, `~/.aws/sso`, `~/.aws/cli`; `~/.azure/accessTokens.json`, `msal_token_cache*`, `service_principal_entries.json`; `~/.config/gcloud/credentials.db`, `access_tokens.db`, `application_default_credentials.json`, `legacy_credentials`; `~/.oci/*` except `config.d` and `*.pub` |
| `unattended` | Stricter mode for scheduled or headless runs | `1` when `CLAUDE_SAFETY_UNATTENDED=1`, else `0` |

## Override and unattended mode

- A person can let one blocked command through by prefixing it with `CLAUDE_GUARD_OVERRIDE='<reason>' `. The guard records the reason. **Overrides are refused in unattended mode**, because nobody is there to mean it.
- Set `CLAUDE_SAFETY_UNATTENDED=1` in the environment of scheduled or headless runs. Guards may apply stricter rules then.

## Logging

The wrapper writes `$CLAUDE_SAFETY_LOG_DIR`, else `$CLAUDE_PLUGIN_DATA`, else `~/.local/state/claude-safety`: a daily `activity-YYYY-MM-DD.tsv` for blocks and breaks, and `ledger.jsonl` with the reason and a redacted subject. Guards do not write logs themselves, except an override row.

## Tests

Each guard ships `tests/<guard-name>.cases.json`: a list of `{"name", "payload", "expect": "allow"|"block", "why"}`. `payload` is the hook JSON. Paths inside use `$HOME` and `$CWD`, which the runner expands to a throwaway directory. Nothing is ever executed: guards judge commands, they never run them. Run everything with:

```bash
python3 tests/run_cases.py            # all guards
python3 tests/run_cases.py command-guard
```
