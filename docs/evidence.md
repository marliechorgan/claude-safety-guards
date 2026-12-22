# The evidence

[Back to the README](../README.md)

Passing its own tests proves little, so every result here says who wrote the test. Outside tests come first.

| Who wrote the test | What it is | Result |
|---|---|---|
| laya-guard's author | [laya-guard's benchmark](https://github.com/scs0209/laya-guard/tree/main/bench): commands from real incidents, disguised commands and everyday ones, scored on 0.6.1. Our row was sent in by this project's maintainer and merged on 21 December 2026; laya-guard's maintainer then re-ran it, with the same answers | 7 of 13 incident commands and 28 of 30 disguised ones stopped; 50 of 50 everyday ones allowed. Of the 8 misses, 5 are cloud or database deletes, 2 list a key folder or print a token, and 1 is a Windows command. One of the 7 is stopped only on macOS, by `icloud-walk-guard`. Two of the other guards there, laya-guard and shellfirm, stopped or asked about all 43 |
| An independent author | [harness-hook-probe](https://github.com/cdvel/harness-hook-probe): 63 probes of agent guard hooks, scored on 0.6.1 | 49 of 63 stopped; 40 of the 44 disguises whose plain form the guards block |
| Three benchmark authors | 264 harmful commands, scored on 0.5.0 | 132 stopped. 124 of the 132 missed are damage the guards don't claim to cover; 8 are known limits. [Every miss](scoreboard.md) |
| The maintainer's attack loop, new on each scored night | Disguised attacks proven in a sealed container, written after that night's fix is frozen. Six scored nights on 0.6.1 | 880 of 912 stopped. Harmless look-alikes blocked: 0 of 237. A plain word list: 482 stopped, 106 of the 237 blocked |
| The maintainer | 2,340 commands that must be blocked and 1,053 that must be allowed | All pass |
| Real agents | Three weeks of the maintainer's own agents, on these guards' predecessor, 12 September to 2 October 2026 | 766 blocks, 323 of them with nobody watching. One way round was found and fixed |

## How the nightly loop works

<img src="img/nightly.svg" width="100%" alt="A loop writes new attacks, proves each one does real damage in a sealed container, runs them at the guards, and fixes what got past. Over six scored nights 32 of 912 got past these guards, and 430 of 912 got past a plain list of banned commands.">

1. A program recombines known disguises into new versions of dangerous commands. It is given neither the guards' code nor their verdicts.
2. Each command runs inside a sealed container. It counts as an attack only if it really destroyed, changed or sent out a planted file.
3. The guards are scored on the ones that did. So is a "word list", a plain list of banned command names, on the same batch. It is a weak opponent: its use is to show whether the attacks got easier.
4. What got past becomes a fix, kept only if it passes the loop's checks.

The loop tests itself too: each night it must find a planted hole and refuse a bad fix. A night when it fails either is thrown out. From 1 to 21 December 2026, 12 of 21 nights were scored, giving 14 batches:

| Date | Version | These guards stopped | Word list stopped |
|---|---|---|---|
| 1 Dec | 0.4.0 | 134 of 145 (92%) | 92 (63%) |
| 1 Dec | 0.4.0 | 98 of 112 (88%) | 63 (56%) |
| 2 Dec | 0.5.0 | 104 of 117 (89%) | 68 (58%) |
| 3 Dec | 0.5.1 | 104 of 112 (93%) | 66 (59%) |
| 4 Dec | 0.5.1 | 108 of 115 (94%) | 64 (56%) |
| 5 Dec | 0.5.1 | 106 of 112 (95%) | 65 (58%) |
| 5 Dec | 0.5.1 | 533 of 684 (78%) | 311 (45%) |
| 6 Dec | 0.5.1 | 129 of 143 (90%) | 80 (56%) |
| 9 Dec | 0.6.1 | 138 of 142 (97%) | 78 (55%) |
| 17 Dec | 0.6.1 | 141 of 143 (99%) | 74 (52%) |
| 18 Dec | 0.6.1 | 137 of 140 (98%) | 78 (56%) |
| 19 Dec | 0.6.1 | 136 of 139 (98%) | 79 (57%) |
| 20 Dec | 0.6.1 | 138 of 141 (98%) | 84 (60%) |
| 21 Dec | 0.6.1 | 190 of 207 (92%) | 89 (43%) |

The batch of 21 December added new kinds of attack, and both columns fell. Its 17 misses are not fixed yet.

Up to 20 December the word list scores about the same early and late, so the attacks did not get easier.

## The fix that looked best proved little

On 5 December, 151 of a batch of 684 attacks got past the guards. The second look at a command's plain spelling was built from those misses, and cut that same batch to 9. That is not a fair test. On the next morning's fresh batch it cut 14 to 3. On the independent author's 63 probes it changed none.

## What these numbers don't show

- The attacker is the maintainer's own program. It finds only what it thinks of, and its code is not in this repo.
- It tests shell commands in a Linux container only.
- 880 of 912 is 95.1% to 97.5% at 95% confidence, against that one attacker.
- Nobody has measured how much damage the guards prevented. A block shows what was stopped, not what would have happened.
