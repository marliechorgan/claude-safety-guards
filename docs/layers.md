# How to set it up well: the layers

[Back to the README](../README.md)

<img src="img/swarm.svg" width="100%" alt="You give a job to a lead agent, which briefs three workers. A fresh checker that did not do the work passes it to you or sends it back. Swarm Protect stands around all of them, between the agents and your files, git history, keys and network.">

Swarm Protect is the part that stops an agent. A written way of working, and checks by something that didn't do the work, are yours to bring; [claude-setup](https://github.com/marliechorgan/claude-setup) has skills for both.

No single control is enough. These are the layers, weakest first, and what each one is actually good for.

**1. Permission allow and deny lists match text, so they are easy to get round.** `Bash(rm -rf /)` in a deny list does nothing about `rm -fr ~`, `rm -rf $HOME` or `bash -c "rm -rf ~"`. Use them for convenience (fewer prompts), not as the safety boundary.

**2. Auto mode's classifier is a model.** It catches a lot, including things no pattern can, and it is a good second opinion. But it is not deterministic, so it can't be the only line.

**3. Hooks that judge the effect, not the words.** A guard should work out what a command would *do* (which file it would delete, where data would go) and decide on that. That's what these guards do: they unwrap `sh -c`, follow variables and `cd`, and treat every way of destroying a file as one thing.

**4. A guard that breaks must not fail silently.** In Claude Code a hook that crashes (any exit code other than 2) is non-blocking: the command runs and nothing tells you the guard is broken. A guard file caught half-written allows everything. `judge.py`, which runs the guards here, refuses when a guard is missing, damaged, crashes or hangs, says which one and how to repair it, and logs it as a "break" so you can see it. Every hook here also sets `"onFailure": "block"` (Claude Code 2.1.295 or later), so a crash, a guard that cannot start or a hook that times out blocks the call instead of letting it through.

**5. The agent can switch hooks off, unless they're managed.** A session can start a child `claude` that doesn't load your user settings (`--setting-sources`), pass `--settings '{"disableAllHooks":true}'`, or simply edit `~/.claude/settings.json`. Claude Code's docs say **managed settings** still apply in all those cases, and a hook also inherits whatever environment it's started with (a fake `python3` on `PATH`, `BASH_ENV`, `PYTHONPATH`). On macOS, [managed/](../managed/) installs these guards as managed settings with admin rights and runs them through a launcher that clears those variables. `config-guard` also stops the agent editing the settings files in the first place.

**6. Keep secrets out of files the agent reads.** `credential-guard` refuses to show a `.env`, but a program the agent runs can still print what it loaded. Keep keys in the macOS Keychain or a password manager and load them into the environment of the process that needs them, never into a prompt. For signing an agent into websites, 1Password's agentic autofill fills the page without the password ever reaching the model (see the `browser-automation` skill in [claude-setup](https://github.com/marliechorgan/claude-setup)).

**7. Split identities in the browser.** An agent holding your logged-in cookies that reads an untrusted web page is the exact shape of prompt-injection attacks on AI browsers. Use a separate, logged-out browser for general browsing and research, and your real profile only for specific tasks on sites you know.

**8. Be stricter when nobody's watching.** Set `CLAUDE_SAFETY_UNATTENDED=1` for scheduled and headless runs. Overrides are refused there, because nobody is present to mean them.

**9. Test your guards like an attacker, and for over-blocking.** A guard that passes its own tests can still miss a reshaped command, and a guard that blocks ordinary work gets switched off by its owner. The [test kit](../test-kit/) probes any guard with dozens of disguised forms (reporting HOLES and OVER-BLOCKS), and replays your own past commands through an old and a new version so you can see what a change would have blocked.

**10. Know what guards can't do.** An agent that can write and run code can in principle do anything your user account can; guards raise the cost and catch the common and the accidental. For untrusted work (a stranger's repository, a scraped page you'll act on), use a container or a separate machine account. When you clone someone else's repo, rename its `CLAUDE.md`, `AGENTS.md` and `.claude/` before working in it (the `oss-contribute` skill in [claude-setup](https://github.com/marliechorgan/claude-setup) does this), because they load as instructions.
