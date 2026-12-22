# How it compares

[Back to the README](../README.md)

From each project's own README and docs, and the Claude Code docs, read on 20 December 2026. This compares what they say, not how they score. For scores side by side, see [laya-guard's benchmark](https://github.com/scs0209/laya-guard/tree/main/bench).

| | This project | [dcg](https://github.com/Dicklesworthstone/destructive_command_guard) | [cc-safety-net](https://github.com/kenryu42/claude-code-safety-net) | Claude Code's own [sandbox](https://code.claude.com/docs/en/sandboxing) and [auto mode](https://code.claude.com/docs/en/permission-modes#what-the-classifier-blocks-by-default) |
|---|---|---|---|---|
| **Covers** | Deletes, git, uploads, private keys, `.env` values, the agent's own rules, open ports, hidden text in web pages, and cloud and database deletes | Deletes, git and disks by default. "50+ Security Packs" you can switch on: "Databases, Kubernetes, Docker, AWS/GCP/Azure, Terraform, and more" | "Destructive commands and access to secrets such as SSH keys and `.env` files", in the shell and in file tools. Rulebooks you can add for Terraform, AWS, gcloud and Azure | Sandbox: limits where shell commands can write and which hosts they reach. Auto mode: a model reviews each action, including force pushes, `git reset --hard`, cloud deletes and `terraform destroy` |
| **Works with** | Claude Code only | Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor and more; also Windows | 16 coding agents, on macOS, Linux and Windows | Claude Code. Sandbox: macOS, Linux and WSL2 |
| **Install** | `claude plugin install safety --marketplace marliechorgan/swarm-protect` | `brew install dicklesworthstone/tap/dcg`, then `dcg install` | `npx -y cc-safety-net@latest install` (Node.js 22 or later) | Built in. The sandbox "is off until you turn it on"; auto mode is the starting mode from 2.1.283 |
| **Can the agent switch it off?** | As a plugin, yes, if it is determined to. With the [managed install](../managed/) (macOS, your admin password), no session can | Its README says "a determined attacker can bypass this hook", and lists `DCG_BYPASS=1` and deleting the hook from the settings file as ways round it | Its policy file is protected from the agent; [its docs](https://ccsafetynet.com/docs/guides/known-limitations) say custom rule files are not | Sandbox: it "isn't a security boundary". Claude can rerun a command outside it, in auto mode without asking you, unless you turn on strict mode |
| **Are its misses published?** | Yes: [every miss on three outside benchmarks](scoreboard.md), and [the known limits](limits.md) | Limits, in its [README](https://github.com/Dicklesworthstone/destructive_command_guard#inherent-limitations); no miss rate there | Limits, [in detail](https://ccsafetynet.com/docs/guides/known-limitations); no miss rate there | Auto mode: yes. Anthropic [reported](https://www.anthropic.com/research/claude-code-auto-mode) in March 2026 that it missed 17% of 52 real overeager actions |

**Pick one of the others** if you use an agent other than Claude Code. **Pick this one** if you want uploads to unlisted hosts refused by default, or guards that an unattended session cannot switch off.

Any hook can be put in managed settings by hand; what this project adds is the installer and the checks around it. These layers also stack: auto mode and the sandbox can stay on.
