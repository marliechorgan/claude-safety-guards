# The compiled program

[Back to the README](../README.md)

The guards are Python scripts. Starting Python and reading the rules takes most of the 0.2 seconds they add to a command. Since 0.8.0 they also come as one compiled program, `swarm-judge`, written in Rust from the same rules.

## Switch it on

From a clone of this repo, in your own terminal:

```bash
bash setup.sh fast            # download it from this version's release, check it, test it
bash setup.sh fast --build    # or build it here (needs Rust, https://rustup.rs)
bash setup.sh fast --off      # back to the scripts
```

It goes into the installed plugin's `guards` folder. The hooks start it when it is there, and `judge.py` when it is not. A download that does not match its checksum is not put in, and a program that fails the self-test is taken out again. Run it again after a plugin update; `bash setup.sh update` does that for you. If you use the macOS managed copy, run `bash setup.sh fast` first and `managed/install.sh` after it.

There are programs for macOS and Linux, each for Arm and Intel. GitHub builds them from the tagged source. With the `gh` command you can check that yourself, for a file you downloaded from the release page: `gh attestation verify swarm-judge-macos-arm64 --repo marliechorgan/swarm-protect`.

## What it does differently

Nothing, by design. It should refuse what the scripts refuse and allow what they allow. Two programs that read the same shell command can still disagree on something odd, so it doesn't answer odd calls alone:

1. An ordinary command is judged by the compiled program.
2. The scripts are asked as well when a command it would allow holds something unusual: a very long number, letters or digits from some other scripts, very deep brackets, more than 32 KB. On one Mac that was about 1 command in 100 over two weeks.
3. The same happens when the program reaches one of its own limits, crashes or is stopped.
4. Either one can refuse. If the scripts are needed and can't run, the call is refused.

So an unusual command takes as long as it did before.

## How fast it is

Middle values of 25 runs each, all seven guards, on one busy Mac (Apple chip), 23 December 2026:

| Command | Scripts | Compiled |
|---|---|---|
| `ls` | 175 ms | 7 ms |
| `git status` | 198 ms | 9 ms |
| a search | 181 ms | 8 ms |
| a build | 180 ms | 7 ms |
| a commit with a long message | 260 ms | 14 ms |
| a small Python script in the command | 236 ms | 17 ms |
| a refused command | 165 ms | 8 ms |

These are the guards' own times. Claude Code starts every hook through a shell, which adds to both: about 10 ms on the same Mac, so `ls` waited 27 ms in all with the program in a fresh install, on a busy night.

## How it is checked

- On every push, GitHub builds it on four systems and compares it with `judge.py` on every test case and on made-up scripts for each guard. Any other verdict fails the check.
- Before the first release, 3,000 real commands from one Mac got the same answer from both.
- Four testers, all AI agents, spent about 28,000 calls looking for a command the scripts refuse and the program allows. They found about 25 ways, nearly all in odd input. That is why odd calls now go to both. What they found is mended. Two differences are left that we know of: a test-only setting written in an odd way, and a few odd patterns the compiled program refuses and the scripts allow.

No person outside this project has reviewed it yet. If you find a command the two judge differently, please [report it privately](../SECURITY.md).

## Compare them yourself

```bash
cd rust && cargo build --release --locked && cd ..
python3 rust/compare/whole.py 0 10        # every tenth test case, both programs
python3 rust/compare/whole.py time        # how long each takes on your machine
```
