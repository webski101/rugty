# rugty

**Find the safety rules your [Crust](https://github.com/Solizardking/Crust) program forgot to state.**

Crust proves the rules you write. It cannot tell you about a rule you forgot. rugty helps you find some of them:

1. It deletes one `require` at a time and asks Crust to prove the program again.
2. If Crust still says PROVED, no rule covers that check. That is a **rule gap**.
3. It suggests the missing rule, and shows it as verified only after Crust's own prover confirms it.

```
GAP              key_vault.crust:22  rotate: owner == vault.owner
                 still PROVED without this check, so no stated rule covers it
                 add to rotate (verified): ensure owner == old(vault.owner);
CAUGHT           key_vault.crust:23  rotate: epoch == vault.epoch
                 caught by rotate: once epoch per vault
```

A rule gap is a missing rule, not a bug. The check still works. But if a later edit removed it, the proof would not notice.

## Run it

rugty uses Crust's parser and prover, so it runs inside a Crust checkout. You need Git and Python 3.10 or newer.

```sh
git clone https://github.com/Solizardking/Crust
git clone https://github.com/webski101/rugty
cd Crust
git checkout d89e4f2
cp -r ../rugty/tools/rugty tools/
cp ../rugty/tests/test_rugty.py tests/

python3 -m venv ../rugty-venv
. ../rugty-venv/bin/activate
python3 -m pip install z3-solver==5.5.0 solders==0.29.0

python3 tools/rugty/rugty.py check examples/programs/key_vault.crust
```

It exits with 1 when it finds gaps, 0 when there are none, and 2 when it could not check.

## What it found in Crust's examples

Measured at Crust commit d89e4f2 with Z3 5.5.0. No run timed out or failed.

| | Checks | Caught | Rule gaps |
| --- | ---: | ---: | ---: |
| All 13 example programs, whole `require` lines | 97 | 37 | 60 |
| Halves of `a && b` checks, counted separately | 14 | 8 | 6 |

55 of the 66 gaps have a verified suggestion. **These are not bugs in the examples:** every one of these checks is in the
shipped programs. See the [results for each program](tools/rugty/README.md#results-for-the-examples).

## Why it matters

The demo deletes the buyer and seller checks from `release` in a copy of Crust's example escrow. Crust still says PROVED, and in a
local test VM a stranger receives the buyer's 2 SOL. With five added rules, Crust calls that same edit BROKEN. The shipped escrow
has both checks and refuses the stranger.

```sh
python3 tools/rugty/demo/stranger.py
```

It runs on your machine only, with no network, wallet or real key.

## Limits

- **A full score does not mean the program is safe.** rugty tests only checks that exist. It cannot see one that nobody wrote.
- Some gaps are fine. Two checks may cover for each other, or a rule may not be worth stating.
- It is an automated check, not a security audit.

The [full guide](tools/rugty/README.md) has every option, waivers, the JSON receipt and all the limits.

## About

Proposed to Crust in [#1182](https://github.com/Solizardking/Crust/issues/1182). It is not part of Crust. Similar tools exist for other languages,
such as Certora's [Gambit](https://docs.certora.com/en/latest/docs/gambit/index.html) for Solidity.

Written with AI assistance (Claude Code).

## License

[Apache 2.0](LICENSE), the same license as Crust's open source part. [`escrow_covered.crust`](tools/rugty/demo/escrow_covered.crust) is a
changed copy of one of Crust's examples. [NOTICE](NOTICE) has the details.
