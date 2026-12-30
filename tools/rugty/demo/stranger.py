#!/usr/bin/env python3
"""Why a rule gap matters, on this machine only: no network, wallet or real key.

    python3 tools/rugty/demo/stranger.py

1. Take the shipped escrow and delete the two checks in ``release``. Crust still says PROVED.
2. Run that edited copy in a local Solana VM. A stranger releases the deal to themselves.
3. Delete the same two checks from the copy with the added rules. Crust says BROKEN.

The shipped escrow has both checks. Step 2 also shows that it refuses the same call.
Needs z3-solver==5.5.0 and solders==0.29.0. Exit code 0 only if every step went as described.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "sdk/python"), str(HERE.parent)]

from crust_sdk import LocalVm, NotProved, prove  # noqa: E402
import rugty  # noqa: E402

SOL = 10**9
CHECKS = ("buyer == deal.buyer", "seller == deal.seller")


def without_release_checks(path):
    """The program without the buyer and seller checks in ``release``."""
    source = path.read_bytes().decode("utf-8")
    checks = [c for c in rugty.find_checks(source)[0] if c.instruction == "release" and c.text in CHECKS]
    assert len(checks) == 2
    for check in checks:
        source = check.remove(source)  # the length does not change, so the other position still holds
    return source


def stranger_calls_release(build):
    """A buyer pays 2 SOL into a deal, then a stranger calls ``release`` and names themselves as both sides."""
    vm = LocalVm(build)
    app, buyer, seller, stranger = vm.app, vm.wallet("buyer"), vm.wallet("seller"), vm.wallet("stranger")
    friend, deal = vm.wallet("stranger's second wallet"), vm.address("deal")
    paid = vm.send(app.create("Deal", deal, payer=buyer),
                   app.instruction("open", {"deal": deal, "buyer": buyer}, {"seller": seller, "amount": 2 * SOL}))
    assert paid.ok, paid.error
    before = vm.lamports(friend), vm.lamports(seller)
    result = vm.send(app.instruction("release", {"deal": deal, "buyer": stranger, "seller": friend}))
    return result, vm.lamports(friend) - before[0], vm.lamports(seller) - before[1]


def run(say=print):
    shipped, covered = ROOT / "examples/programs/escrow.crust", HERE / "escrow_covered.crust"

    say("The shipped escrow, with both checks")
    build = prove(shipped)
    say(f"  Crust: PROVED, {len(build.receipt['rules'])} of {len(build.receipt['rules'])} rules")
    result, got, _ = stranger_calls_release(build)
    assert not result.ok and got == 0
    say(f"  a stranger calls release: refused, {result.error}")

    say("The same escrow with the buyer and seller checks deleted from release")
    build = prove(without_release_checks(shipped))  # raises NotProved if a rule covered them
    say(f"  Crust: still PROVED, {len(build.receipt['rules'])} of {len(build.receipt['rules'])} rules")
    result, got, seller_got = stranger_calls_release(build)
    assert result.ok and got == 2 * SOL and seller_got == 0, result.error
    say(f"  a stranger calls release: accepted. Their wallet has {got / SOL} SOL more, the seller has {seller_got / SOL}")

    say("The copy with the added rules")
    build = prove(covered)
    say(f"  with both checks: PROVED, {len(build.receipt['rules'])} of {len(build.receipt['rules'])} rules")
    try:
        prove(without_release_checks(covered))
    except NotProved as error:
        broken = [f"{r['instruction']}: {r['rule']}" for r in error.receipt["rules"] if r["status"] == "broken"]
    else:
        raise AssertionError("the added rules did not notice the deleted checks")
    assert broken == ["release: ensure buyer == old(deal.buyer)", "release: ensure seller == old(deal.seller)"], broken
    say("  without them: BROKEN")
    for rule in broken:
        say(f"    {rule}")


if __name__ == "__main__":
    run()
