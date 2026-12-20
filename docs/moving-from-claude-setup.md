# Moving from claude-setup

[Back to the README](../README.md)

The guards used to live in [claude-setup](https://github.com/marliechorgan/claude-setup). If you installed them from there, your settings in `~/.config/claude-safety` carry over; only the install changes:

```bash
claude plugin uninstall safety@claude-setup
claude plugin marketplace add marliechorgan/claude-safety-guards
claude plugin install safety@claude-safety-guards
```

If you use the managed install, run `./install.sh --verify` from a fresh clone's `managed/` folder afterwards.

Looking for skills and agents rather than guards? They're in [claude-setup](https://github.com/marliechorgan/claude-setup).
