# rugty: find the rules you forgot

Crust proves the rules you write. [It cannot tell you about a rule you forgot](../../docs/write-a-program.md#ids-in-any-order-with-mark).
rugty helps you find some of them. It deletes one `require` at a time and proves the program again.
If Crust still says PROVED, no rule covers that check. That is a **rule gap**.

A rule gap is a missing rule, not a bug. The check is still in your program and still works. But if a later edit
removed it, the proof would not notice.

## 60-second quickstart

From the root of a Crust checkout, with Python 3.10 or newer:

```sh
python3 -m pip install z3-solver==5.5.0
python3 tools/rugty/rugty.py check examples/programs/key_vault.crust
```

```
GAP              key_vault.crust:22  rotate: owner == vault.owner
                 still PROVED without this check, so no stated rule covers it
                 add to rotate (verified): ensure owner == old(vault.owner);
CAUGHT           key_vault.crust:23  rotate: epoch == vault.epoch
                 caught by rotate: once epoch per vault

Whole checks: 1 of 2 caught, 1 rule gaps, 0 waived, 0 timeouts, 0 errors
```

Add the suggested line to `rotate`, run it again, and both checks are caught.

## Use it

```sh
python3 tools/rugty/rugty.py check FILE.crust [--json OUT] [--jobs N] [--timeout S]
```

| Option | Meaning |
| --- | --- |
| `--json OUT` | Write a receipt: Crust commit, Z3 version, source SHA-256, every result and the limits |
| `--jobs N` | Proofs at a time. The default is 1. More jobs than cores can cause timeouts |
| `--timeout S` | Seconds for each proof. The default is 300 |

| Result | Meaning |
| --- | --- |
| `CAUGHT` | Without the check, the prover found an input that breaks a rule |
| `GAP` | Without the check, the program is still PROVED |
| `TIMEOUT` | The proof did not finish. Never counted as caught |
| `ERROR` | Anything else, including a proof that could not be decided. Never counted as caught |

| Exit code | Meaning |
| --- | --- |
| 0 | No gaps |
| 1 | Gaps found, even if other checks timed out |
| 2 | Could not check: the unchanged program is not PROVED, or a check ended in TIMEOUT or ERROR |

**Parts of `&&`.** For `require a && b;` rugty deletes the whole line, and also drops each part on its own. Parts have
their own score, because a line can be caught while one half of it is a gap.

**Suggestions.** A rule is shown as verified only if the program plus the rule is PROVED, and the program without the
check plus the rule is BROKEN by that rule. Otherwise the report says "no verified suggestion", and the receipt lists what
was tried. Read a suggestion before you use it: you decide what the program should promise.

**Waivers.** If a check needs no rule, say why on the same line:

```
require amount > 0; // rugty: ok paying zero is harmless
```

It is still tested and still listed, as waived. A waiver without a reason is ignored, and a waiver does not excuse a
TIMEOUT or an ERROR.

## Results for the examples

Measured at commit d89e4f2 with Z3 5.5.0. No run timed out or failed. **These are not bugs.** Every one of these checks is in the
shipped programs. The table shows which of them no stated rule would miss if a later edit removed them.

| Program | Checks | Caught | Rule gaps | Lines with a gap | Parts of `&&` caught | Verified suggestions |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| [escrow](../../examples/programs/escrow.crust) | 6 | 1 | 5 | 16, 28, 29, 37, 38 | - | 5 of 5 |
| [token_escrow](../../examples/programs/token_escrow.crust) | 5 | 2 | 3 | 16, 29, 39 | 2 of 4 | 5 of 5 |
| [agent_budget](../../examples/programs/agent_budget.crust) | 5 | 2 | 3 | 25, 26, 34 | - | 3 of 3 |
| [pay_once](../../examples/programs/pay_once.crust) | 2 | 0 | 2 | 24, 25 | - | 0 of 2 |
| [key_vault](../../examples/programs/key_vault.crust) | 2 | 1 | 1 | 22 | - | 1 of 1 |
| [piggy_bank](../../examples/programs/piggy_bank.crust) | 1 | 1 | 0 | none | - | 0 of 0 |
| [swap_pool](../../examples/programs/swap_pool.crust) | 3 | 2 | 1 | 23 | 3 of 4 | 1 of 2 |
| [task_status](../../examples/programs/task_status.crust) | 14 | 7 | 7 | 37, 48, 58, 68, 78, 88, 98 | - | 7 of 7 |
| [ticket_reservation](../../examples/programs/ticket_reservation.crust) | 10 | 2 | 8 | 27, 35, 36, 43, 44, 52, 53, 60 | - | 5 of 8 |
| [set_scoreboard](../../examples/programs/set_scoreboard/set_scoreboard.crust) | 3 | 2 | 1 | 23 | - | 1 of 1 |
| [rescue_refund](../../examples/programs/rescue_refund.crust) | 11 | 5 | 6 | 61, 76, 77, 100, 101, 104 | - | 4 of 6 |
| [shrincs_signer](../../examples/programs/shrincs_signer.crust) | 23 | 7 | 16 | 66, 67, 69, 81, 82, 83, 97, 98, 100, 102, 118, 119, 126, 134, 142, 150 | - | 15 of 16 |
| [launch_curve](../../examples/programs/launch_curve.crust) | 12 | 5 | 7 | 52, 57, 72, 92, 94, 102, 104 | 3 of 6 | 8 of 10 |
| **Total** | **97** | **37** | **60** | | **8 of 14** | **55 of 66** |

Suggestions are counted for whole checks and parts together. Where there is none, the usual reason is that something else
already ensures the same thing. For example, two checks in `rescue_refund` cover for each other, and Crust's overflow checks
cover three in `ticket_reservation`.

To measure all of them again:

```sh
mkdir -p /tmp/rugty-results
for f in examples/programs/*.crust examples/programs/set_scoreboard/set_scoreboard.crust; do
  python3 tools/rugty/rugty.py check "$f" --jobs 4 --timeout 600 --json "/tmp/rugty-results/$(basename "$f" .crust).json"
done
```

Most programs take from a second to a few minutes. `launch_curve` took 35 minutes with two jobs.

## Why it matters

[`demo/stranger.py`](demo/stranger.py) runs in a local Solana VM, with no network, wallet or real key:

```sh
python3 -m pip install z3-solver==5.5.0 solders==0.29.0
python3 tools/rugty/demo/stranger.py
```

1. It deletes the buyer and seller checks from `release` in a copy of the shipped escrow. Crust still says PROVED, 9 of 9 rules.
2. In the VM, a stranger calls `release` on that copy and receives the buyer's 2 SOL. The shipped escrow refuses the same call.
3. It deletes the same checks from [`demo/escrow_covered.crust`](demo/escrow_covered.crust), which has five added rules. Crust says BROKEN.

| | Whole checks caught | Rules proved |
| --- | ---: | ---: |
| `escrow.crust` | 1 of 6 | 9 of 9 |
| `escrow_covered.crust` | 6 of 6 | 14 of 14 |

## Limitations

- **A full score does not mean the program is safe.** rugty tests only checks that exist. It cannot see a `require` that nobody wrote.
- A gap does not mean the program is unsafe. Some gaps are fine: two checks may cover for each other, or a rule may not be worth stating.
- It only removes `require` statements and parts of a top-level `&&`. It does not change amounts, accounts, `send` lines or
  the checks Crust adds itself.
- CAUGHT means that some rule noticed. It does not mean that the rule says everything it should.
- Suggestions come from a simple rewrite of the check. If a field changes both before and after the check, or the prover cannot
  decide, there is none. In `pay_once.crust`, which uses `mark`, the prover refuses the tested rules without
  finding a breaking input, so they are not shown.
- It proves the default build: both networks, without `--optimize`. Programs that import with `use crate::` are not supported.
- Every verdict has the [limits of Crust's prover](../../docs/write-a-program.md#what-is-proved). This is not a security audit.

## Related work

Removing or changing code to test a specification is an established idea. Certora's
[Gambit](https://docs.certora.com/en/latest/docs/gambit/index.html) does it for Solidity and
[MutDafny](https://arxiv.org/abs/2511.15403) for Dafny. rugty applies a narrow form of it to `require` checks in Crust.
[`tools/negative_tests.py`](../negative_tests.py) is the companion for broken variants that you write by hand.

## Tests

```sh
python3 -m unittest -v tests.test_rugty
```

Tests that need `z3-solver` or `solders` are skipped, and reported as skipped, when those are not installed.
