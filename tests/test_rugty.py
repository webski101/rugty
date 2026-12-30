"""Tests for tools/rugty/rugty.py.

Most use a stub in place of the prover and run in milliseconds. The classes marked with
``needs_z3`` prove real programs: the baseline takes about a minute on four cores.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


rugty = load("rugty", ROOT / "tools/rugty/rugty.py")
EXAMPLES = ROOT / "examples/programs"
COVERED = ROOT / "tools/rugty/demo/escrow_covered.crust"
needs_z3 = unittest.skipUnless(importlib.util.find_spec("z3"), "needs z3-solver")
needs_vm = unittest.skipUnless(importlib.util.find_spec("solders"), "needs solders")
JOBS = min(4, os.cpu_count() or 1)

PROVED, BROKEN = {"verdict": "proved"}, {"verdict": "broken", "broken": ["tip: some rule"]}

JAR = """program jar;
account Jar { owner: key, total: u64, cap: u64, always owner == old(owner); }
instruction tip(jar: mut Jar, owner: signer, amount: u64, limited: u64) {
    require owner == jar.owner && // who
        amount > 0
        && jar.total <= jar.cap;
    let next = jar.total + amount;
    if limited == 1 {
        let room = jar.cap - jar.total;
        require amount <= room;
    } else {
        require amount < 9;   // require this is only a comment;
    }
    jar.total = next;
    require jar.total <= jar.cap;
    ensure jar.total == old(jar.total) + amount;
}
"""
SMALL = """program small;
account Jar { total: u64, }
instruction tip(jar: mut Jar, amount: u64) {
    require amount > 0;%s
    jar.total = jar.total + amount;
}
"""


def check(source, prove, **options):
    return rugty.check_source(source, prove=prove, **options)


class FindChecks(unittest.TestCase):
    def setUp(self):
        self.checks = rugty.find_checks(JAR)[0]

    def test_every_require_and_every_part(self):
        self.assertEqual([(c.line, c.text, c.part) for c in self.checks], [
            (4, "owner == jar.owner && amount > 0 && jar.total <= jar.cap", None),
            (4, "owner == jar.owner", (1, 3)), (5, "amount > 0", (2, 3)), (6, "jar.total <= jar.cap", (3, 3)),
            (10, "amount <= room", None), (12, "amount < 9", None), (15, "jar.total <= jar.cap", None)])

    def test_removing_keeps_line_numbers_and_everything_else(self):
        for c in self.checks:
            gone = c.remove(JAR)
            self.assertEqual(gone.count("\n"), JAR.count("\n"))
            self.assertEqual((gone[:c.start], gone[len(gone) - len(JAR) + c.end:]), (JAR[:c.start], JAR[c.end:]))
            left = rugty.find_checks(gone)[0]
            whole = sum(not x.part for x in left)
            self.assertEqual(whole, 4 if c.part else 3)
        self.assertIn("require true", self.checks[1].remove(JAR))

    def test_or_and_negation_are_not_split(self):
        for text, parts in (("a > 0 || b > 0", 0), ("!(a > 0 && b > 0)", 0), ("(a > 0 && b > 0) || a == 7", 0),
                            ("(a > 0 && b > 0) && (a > 1 || b > 1)", 3), ("((a > 0)) && b > 0", 2)):
            source = f"program p;\ninstruction i(who: signer, a: u64, b: u64) {{ require {text}; }}"
            found = rugty.find_checks(source)[0]
            self.assertEqual(sum(c.part is not None for c in found), parts, text)
            for c in found:
                rugty.find_checks(c.remove(source))  # still parses

    def test_windows_line_endings(self):
        source = JAR.replace("\n", "\r\n")
        self.assertEqual([c.line for c in rugty.find_checks(source)[0]], [c.line for c in self.checks])
        for c in rugty.find_checks(source)[0]:
            self.assertEqual(c.remove(source).count("\r\n"), JAR.count("\n"))

    def test_candidate_rules(self):
        first, who, _, _, nested, other, after = [c.candidates for c in self.checks]
        self.assertEqual(first[0], "owner == old(jar.owner) && amount > 0 && old(jar.total) <= old(jar.cap)")
        self.assertEqual(who, ["owner == old(jar.owner)", "owner == jar.owner"])
        # A rule cannot stand inside an if, or see what was declared there.
        self.assertEqual(nested[0], "!(limited == 1) || amount <= (old(jar.cap) - old(jar.total))")
        self.assertEqual(other, ["(limited == 1) || amount < 9"])
        # jar.total had already changed when this check ran, jar.cap had not.
        self.assertEqual(after, ["jar.total <= old(jar.cap)", "jar.total <= jar.cap"])

    def test_the_example_from_the_proposal(self):
        source = (EXAMPLES / "escrow.crust").read_text(encoding="utf-8")
        found = next(c for c in rugty.find_checks(source)[0] if c.line == 29)
        self.assertEqual((found.instruction, found.candidates[0]), ("release", "seller == old(deal.seller)"))
        added = rugty.add_rule(source, found, found.candidates[0])
        self.assertEqual(added.count("\n"), source.count("\n"))
        rules = rugty._Finder(added).program.instructions[1].ensures
        self.assertEqual(rules[-1].text, "seller == old(deal.seller)")


class Labels(unittest.TestCase):
    def receipt(self, rule, data="proved", status="not proved"):
        return {"status": status, "bytes": {"status": data, "reason": "b"},
                "rules": [{"instruction": "i", "rule": "r", "status": rule, "reason": "why"}]}

    def test_only_a_breaking_input_counts(self):
        self.assertEqual(rugty.verdict_of(self.receipt("proved", status="proved")), {"verdict": "proved"})
        self.assertEqual(rugty.verdict_of(self.receipt("broken")), {"verdict": "broken", "broken": ["i: r"]})
        self.assertEqual(rugty.verdict_of(self.receipt("not proved"))["verdict"], "undecided")
        self.assertEqual(rugty.verdict_of(self.receipt("broken", data="not proved"))["verdict"], "undecided")

    def result(self, verdict):
        results, _ = check(SMALL % "", lambda source, _: PROVED if "require" in source else verdict)
        return results[0], rugty.exit_code(results)

    def test_labels_and_exit_codes(self):
        for verdict, label, code in ((PROVED, "GAP", 1), (BROKEN, "CAUGHT", 0),
                                     ({"verdict": "timeout", "detail": "slow"}, "TIMEOUT", 2),
                                     ({"verdict": "undecided", "detail": "?"}, "ERROR", 2),
                                     ({"verdict": "error", "detail": "boom"}, "ERROR", 2)):
            row, got = self.result(verdict)
            self.assertEqual((row["result"], got), (label, code))
            self.assertEqual(rugty.tally([row])["caught"], int(label == "CAUGHT"))

    def test_a_gap_wins_over_a_timeout(self):
        rows = [{"result": r, "waived": None} for r in ("GAP", "TIMEOUT", "CAUGHT")]
        self.assertEqual(rugty.exit_code(rows), 1)

    def test_the_unchanged_program_must_prove(self):
        for verdict in (BROKEN, {"verdict": "timeout", "detail": "slow"}, {"verdict": "error", "detail": "boom"}):
            with self.assertRaises(rugty.CannotCheck):
                check(SMALL % "", lambda *_: verdict)
        with self.assertRaisesRegex(rugty.CannotCheck, "does not compile"):
            check("program", lambda *_: PROVED)

    def test_a_slow_proof_is_stopped(self):
        self.assertEqual(rugty.prove_in_process(SMALL % "", 0.01)["verdict"], "timeout")

    def test_a_crashed_prover_is_an_error(self):
        with mock.patch.object(rugty.sys, "executable", "/bin/false"):
            self.assertEqual(rugty.prove_in_process(SMALL % "", 60)["verdict"], "error")


class Suggestions(unittest.TestCase):
    """The two verdicts a suggestion needs, with a stub that knows which of the four programs it was given."""

    def suggest(self, original, removed):
        def prove(source, _):
            rule, has = "ensure" in source, "require" in source
            return PROVED if not rule else original if has else removed
        row = check(SMALL % "", prove)[0][0]
        self.assertEqual(row["result"], "GAP")
        return row

    def test_verified(self):
        row = self.suggest(PROVED, {"verdict": "broken", "broken": ["tip: ensure amount > 0"]})
        self.assertEqual(row["suggestion"], "ensure amount > 0;")

    def test_anything_less_is_not_shown(self):
        good = {"verdict": "broken", "broken": ["tip: ensure amount > 0"]}
        slow = {"verdict": "timeout", "detail": "slow"}
        for original, removed in ((BROKEN, good), (slow, good), (PROVED, PROVED), (PROVED, slow),
                                  (PROVED, {"verdict": "undecided", "detail": "?"}), (PROVED, BROKEN)):
            row = self.suggest(original, removed)
            self.assertIsNone(row["suggestion"])
            self.assertIn("no verified suggestion", rugty.report("small.crust", [row], []))
            self.assertFalse(row["tried"][0]["verified"])
            self.assertTrue(row["tried"][0]["reason"])


class Waivers(unittest.TestCase):
    def run_with(self, comment, verdict=PROVED):
        return check(SMALL % comment, lambda source, _: PROVED if "require" in source.split("//")[0] else verdict)

    def test_waived_is_reported_and_not_counted_as_caught(self):
        results, notes = self.run_with("  // rugty: ok zero tips are harmless")
        self.assertEqual((results[0]["result"], results[0]["waived"]), ("GAP", "zero tips are harmless"))
        self.assertEqual(rugty.exit_code(results), 0)
        total = rugty.tally(results)
        self.assertEqual((total["caught"], total["gaps"], total["waived_gaps"]), (0, 0, 1))
        text = rugty.report("small.crust", results, notes)
        self.assertIn("GAP (waived)", text)
        self.assertIn("waived: zero tips are harmless", text)

    def test_a_reason_is_needed(self):
        results, notes = self.run_with("  // rugty: ok")
        self.assertIsNone(results[0]["waived"])
        self.assertEqual(rugty.exit_code(results), 1)
        self.assertIn("needs a reason", notes[0])

    def test_a_waiver_does_not_excuse_a_timeout(self):
        results, _ = self.run_with("  // rugty: ok why not", {"verdict": "timeout", "detail": "slow"})
        self.assertEqual(rugty.exit_code(results), 2)

    def test_a_waiver_that_is_not_needed_is_pointed_out(self):
        results, notes = self.run_with("  // rugty: ok why not", BROKEN)
        self.assertEqual(rugty.exit_code(results), 0)
        self.assertIn("already covers", notes[0])

    def test_only_a_comment_on_the_line_itself_counts(self):
        self.assertIsNone(self.run_with("\n    // rugty: ok not on the line")[0][0]["waived"])

    def test_last_line_of_a_long_require(self):
        source = JAR.replace("&& jar.total <= jar.cap;", "&& jar.total <= jar.cap; // rugty: ok all of it")
        self.assertEqual([c.waived for c in rugty.find_checks(source)[0]], ["all of it"] * 4 + [None] * 3)


class CommandLine(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = rugty.main([str(a) for a in argv])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def test_could_not_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp, "r.json")
            code, _, err = self.run_main("check", Path(tmp, "missing.crust"), "--json", receipt)
            self.assertEqual(code, 2)
            self.assertIn("cannot read", err)
            row = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual((row["status"], row["exit_code"]), ("could not check", 2))
            self.assertIn("cannot read", row["error"])
        for bad in ([], ["check"], ["check", "x", "--jobs", "0"], ["check", "x", "--timeout", "-1"],
                    ["check", "x", "--timeout", "nan"]):
            self.assertEqual(self.run_main(*bad)[0], 2, bad)

    @needs_z3
    def test_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, receipt = Path(tmp, "small.crust"), Path(tmp, "r.json")
            source.write_bytes((SMALL % "").encode())
            code, out, _ = self.run_main("check", source, "--json", receipt)
            row = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual((code, row["exit_code"], row["status"]), (1, 1, "gaps found"))
        self.assertEqual(row["source_sha256"], hashlib.sha256((SMALL % "").encode()).hexdigest())
        self.assertEqual(set(row["toolchain"]), {"crust", "compiler_sha256", "z3"})
        self.assertTrue(row["toolchain"]["z3"])
        self.assertIn("crust_commit", row)
        self.assertEqual(row["results"][0]["suggestion"], "ensure amount > 0;")
        self.assertEqual(row["limits"], rugty.LIMITS)
        self.assertIn("add to tip (verified): ensure amount > 0;", out)


@needs_z3
class RealProver(unittest.TestCase):
    def test_a_check_inside_an_if(self):
        source = ("program p;\naccount J { cap: u64, n: u64, }\n"
                  "instruction i(j: mut J, a: u64, on: u64) {\n"
                  "    if on == 1 {\n        let room = j.cap;\n        require a <= room;\n    }\n    j.n = a;\n}\n")
        results, _ = rugty.check_source(source, JOBS)
        self.assertEqual([(r["line"], r["result"], r["suggestion"]) for r in results],
                         [(6, "GAP", "ensure !(on == 1) || a <= old(j.cap);")])

    def test_a_repeated_check_gets_no_suggestion(self):
        source = SMALL % "\n    require amount > 0;"
        results, _ = rugty.check_source(source, JOBS)
        self.assertEqual([(r["result"], r["suggestion"]) for r in results], [("GAP", None)] * 2)
        self.assertIn("already ensures", results[0]["tried"][0]["reason"])


@needs_z3
class Baseline(unittest.TestCase):
    """Whole require lines deleted from the examples, measured at d89e4f2."""
    GAPS = {"escrow": [16, 28, 29, 37, 38], "token_escrow": [16, 29, 39], "agent_budget": [25, 26, 34],
            "pay_once": [24, 25], "key_vault": [22], "piggy_bank": []}

    def test_21_checks_7_caught_14_gaps(self):
        whole, seen = [], {}
        for name in self.GAPS:
            source = (EXAMPLES / f"{name}.crust").read_bytes().decode()
            results, _ = rugty.check_source(source, JOBS, suggest=False)
            rows = [r for r in results if not r["part"]]
            seen[name] = [r["line"] for r in rows if r["result"] == "GAP"]
            whole += rows
        self.assertEqual(seen, self.GAPS)
        total = rugty.tally(whole)
        self.assertEqual((total["checks"], total["caught"], total["gaps"], total["timeouts"], total["errors"]),
                         (21, 7, 14, 0, 0))


@needs_z3
class Demo(unittest.TestCase):
    def test_the_copy_changes_only_the_rules(self):
        code = lambda path: [line for line in path.read_text(encoding="utf-8").splitlines()
                             if line.split("//")[0].strip() and "// added" not in line]
        self.assertEqual(code(COVERED), code(EXAMPLES / "escrow.crust"))

    def test_every_check_in_the_copy_is_caught(self):
        results, _ = rugty.check_source(COVERED.read_bytes().decode(), JOBS)
        self.assertEqual([r["result"] for r in results], ["CAUGHT"] * 6)

    @needs_vm
    def test_a_stranger_and_the_added_rules(self):
        said = []
        load("rugty_stranger", ROOT / "tools/rugty/demo/stranger.py").run(said.append)
        self.assertIn("  Crust: still PROVED, 9 of 9 rules", said)
        self.assertIn("  without them: BROKEN", said)


if __name__ == "__main__":
    unittest.main()
