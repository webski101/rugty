#!/usr/bin/env python3
"""rugty: find the safety rules a Crust program forgot to state.

    python3 tools/rugty/rugty.py check FILE.crust [--json OUT] [--jobs N] [--timeout S]

Crust proves the rules you write. It cannot tell you about a rule you forgot. rugty deletes one
``require`` at a time and proves the program again. If it still says PROVED, no stated rule depends
on that check: a rule gap. For ``a && b`` it also drops each part on its own.

    CAUGHT   the prover found an input that breaks a stated rule
    GAP      the program is still PROVED without the check
    TIMEOUT  the proof did not finish in time
    ERROR    anything else, such as a compile error or a proof that could not be decided

Every verdict comes from Crust's own prover. See README.md for what a result does not mean.

Exit codes: 0 no gaps, 1 gaps found, 2 could not check.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "sdk/python", ROOT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from compiler import ast_nodes as A  # noqa: E402
from compiler.errors import CompileError  # noqa: E402
from compiler.program import (Assign, Field, IfStmt, Mark, ModuleResolver, Require, Send, _Parser,  # noqa: E402
                              check_program)

VERSION = "0.1.0"
SCHEMA = "crust/rugty/v1"
CAUGHT, GAP, TIMEOUT, ERROR = "CAUGHT", "GAP", "TIMEOUT", "ERROR"
LIMITS = [
    "A rule gap means that no stated rule covers a check. It does not mean that the program is unsafe.",
    "A full score does not mean that the program is safe. Only checks that exist are tested: a require that "
    "nobody wrote is invisible here.",
    "Only require statements, and the parts of a top-level && in one, are removed. No other change is tried.",
    "A suggestion is a rule that notices this one deletion. Read it before you use it: it may not be the rule you want.",
    "Every verdict comes from Crust's prover and Z3 and has the limits of a crust/program-proof/v1 receipt.",
    "This is an automated check, not a security audit.",
]


# --- finding the checks ---------------------------------------------------

@dataclass
class Check:
    """One thing to remove: a whole ``require``, or one part of an ``a && b``."""
    line: int
    col: int
    instruction: str
    text: str
    start: int                      # what to remove, as offsets into the source
    end: int
    part: tuple = None              # (2, 3) is the second of three parts; None is the whole statement
    waived: str = None
    candidates: list = field(default_factory=list)   # rules to try, best first
    rule_at: int = 0                # where a new rule goes: just before the instruction's closing brace

    def remove(self, source):
        blank = re.sub(r"[^\r\n]", " ", source[self.start:self.end])  # line numbers stay the same
        return source[:self.start] + ("true" if self.part else "") + blank + source[self.end:]


def add_rule(source, check, rule):
    return f"{source[:check.rule_at]} ensure {rule}; {source[check.rule_at:]}"


class _Recorder(_Parser):
    """Crust's own parser. It also remembers which tokens each expression and statement came from."""

    def __init__(self, source):
        super().__init__(source, ModuleResolver())
        self.span, self.statement, self.closing = {}, {}, {}

    def parse_expr(self):
        start = self.pos
        node = super().parse_expr()
        self.span[id(node)] = (start, self.pos)
        return node

    def _parse_compare(self):  # what stands on each side of &&
        start = self.pos
        node = super()._parse_compare()
        self.span[id(node)] = (start, self.pos)
        return node

    def rule(self, node):
        start = self.pos
        super().rule(node)
        self.statement[id(node)] = (start, self.pos)
        return node

    def instruction(self):
        ins = super().instruction()
        self.closing[ins.name] = self.pos - 1
        return ins


def parts_of(expr):
    if isinstance(expr, A.BinOp) and expr.op == "&&":
        return parts_of(expr.left) + parts_of(expr.right)
    return [expr]


class _Finder:
    """Walks the checked program and lists every ``require``, with candidate rules for it."""

    def __init__(self, source):
        self.source, self.parser = source, _Recorder(source)
        self.program = check_program(self.parser.program())
        self.toks, self.checks, self.bad_waivers = self.parser.toks, [], []
        self.line_starts = [0]
        for line in source.split("\n"):
            self.line_starts.append(self.line_starts[-1] + len(line) + 1)
        self.waivers = self.find_waivers()
        for ins in self.program.instructions:
            self.ins, self.kinds = ins, {name: kind for name, kind, _ in ins.accounts}
            self.walk(ins.body, set(), {}, [])
        whole = [c for c in self.checks if not c.part]
        if len(whole) != len(self.program.requires):
            raise AssertionError(f"found {len(whole)} of {len(self.program.requires)} require statements")

    def start(self, i):
        return self.line_starts[self.toks[i].line - 1] + self.toks[i].col - 1

    def stop(self, i):
        return self.start(i) + len(self.toks[i].text)

    def find_waivers(self):
        """{line: reason}. After the last token of a line there can only be space and a comment."""
        last = {t.line: i for i, t in enumerate(self.toks) if t.kind != "EOF"}
        out = {}
        for line, i in last.items():
            tail = self.source[self.stop(i):self.line_starts[line]].strip()
            found = re.fullmatch(r"//\s*rugty:\s*ok\b\s*(.*)", tail)
            if found and found[1].strip():
                out[line] = found[1].strip()
            elif found:
                self.bad_waivers.append(line)
        return out

    def walk(self, body, written, local, guards):
        """``written``: fields changed so far. ``local``: lets of nested blocks. ``guards``: the ifs around us."""
        for s in body:
            if isinstance(s, Require):
                self.add(s, written, local, guards)
            elif isinstance(s, IfStmt):
                before, inner = set(written), set()
                for block, holds in ((s.then, True), (s.otherwise, False)):
                    after = set(before)
                    self.walk(block, after, dict(local), [*guards, (s.cond, holds, before, dict(local))])
                    inner |= after
                written |= inner
            elif isinstance(s, A.Let) and guards:
                local[s.name] = (s.expr, set(written), dict(local))
            elif isinstance(s, Assign):
                written.add((s.target.account, s.target.name))
            elif isinstance(s, Mark):
                written.add((s.payer, "lamports"))
            elif isinstance(s, Send):
                for name in (s.source, s.target):
                    written |= {(name, f) for f in ("lamports", "available", "amount")
                                if f != "amount" or self.kinds[name] == "mut_tokens"}
                if s.amount is None:
                    written.add((s.source, "*"))

    def add(self, node, written, local, guards):
        first, end = self.parser.statement[id(node)]
        rule_at = self.start(self.parser.closing[self.ins.name])
        lines = range(self.toks[first].line, self.toks[end - 1].line + 1)
        waived = next((self.waivers[n] for n in lines if n in self.waivers), None)

        def check(expr, text, span, part=None):
            rules = []
            for keep_old in (True, False):
                rule = self.as_rule(expr, written, local, guards, keep_old)
                if rule not in rules:
                    rules.append(rule)
            at = self.toks[span[0]]
            self.checks.append(Check(at.line, at.col, self.ins.name, text, self.start(span[0]), self.stop(span[1] - 1),
                                     part, waived, rules, rule_at))
        check(node.expr, node.text, (first, end))
        parts = parts_of(node.expr)
        for i, expr in enumerate(parts if len(parts) > 1 else []):
            span = self.parser.span[id(expr)]
            check(expr, self.render(span, lambda *f: ".".join(f), {}), span, (i + 1, len(parts)))

    # --- turning a check into a rule ---

    def as_rule(self, expr, written, local, guards, keep_old):
        """The same condition, said about the end of the instruction instead of the middle.

        ``old(x.f)`` stands for a field that had not changed yet when the check ran. This is only a
        guess at a rule. The prover decides whether it is shown.
        """
        text = self.translate(expr, written, local, keep_old)
        if not guards:
            return text
        out = []
        for cond, holds, then_written, then_local in guards:
            when = self.translate(cond, then_written, then_local, keep_old)
            out.append(f"!({when})" if holds else f"({when})")
        return " || ".join([*out, f"({text})" if isinstance(expr, A.BinOp) and expr.op in ("&&", "||") else text])

    def translate(self, expr, written, local, keep_old):
        def field_text(account, name):
            kind = self.kinds.get(account)
            fixed = name == "address" or kind not in ("mut", "payer", "wallet", "mut_tokens") or (
                kind == "mut_tokens" and name in ("owner", "mint"))
            changed = {(account, name), (account, "*")} & written
            return f"old({account}.{name})" if keep_old and not fixed and not changed else f"{account}.{name}"
        names = {n: self.translate(*let, keep_old) for n, let in local.items()}
        names = {n: text if isinstance(local[n][0], (A.Ident, A.IntLit, A.Call, Field)) else f"({text})"
                 for n, text in names.items()}
        return self.render(self.parser.span[id(expr)], field_text, names)

    def render(self, span, field_text, names):
        """The tokens as text, on one line and without comments."""
        out, i = "", span[0]
        while i < span[1]:
            t, step = self.toks[i], 1
            text = t.text
            if t.kind == "IDENT" and self.toks[i + 1].text == "." and i + 2 < span[1]:
                text, step = field_text(t.text, self.toks[i + 2].text), 3
            elif t.kind == "IDENT" and self.toks[i + 1].text != "(":
                text = names.get(t.text, text)
            gap = i > span[0] and self.start(i) > self.stop(i - 1)
            out, i = out + " " * gap + text, i + step
        return out


def find_checks(source):
    """Every check in source order, and the lines with a waiver that gives no reason."""
    found = _Finder(source)
    return found.checks, found.bad_waivers


# --- proving --------------------------------------------------------------

def verdict_of(receipt):
    """One word for a crust/program-proof/v1 receipt. ``broken`` needs an input that breaks a rule."""
    if receipt["status"] == "proved":
        return {"verdict": "proved"}
    broken = [f"{r['instruction']}: {r['rule']}" for r in receipt["rules"] if r["status"] == "broken"]
    if receipt["bytes"]["status"] == "proved" and broken:
        return {"verdict": "broken", "broken": broken}
    failed = [r for r in (receipt["bytes"], *receipt["rules"]) if r["status"] != "proved"]
    return {"verdict": "undecided", "detail": "not proved, and no breaking input: " + str(failed[0].get("reason"))}


def worker():
    """Prove the program on standard input. A separate process, so that a proof can be stopped."""
    from crust_sdk.programs import NotProved, prove
    source = sys.stdin.buffer.read().decode("utf-8")
    try:
        out = verdict_of(prove(source).receipt)
    except NotProved as error:
        out = verdict_of(error.receipt)
    except CompileError as error:
        out = {"verdict": "error", "detail": "does not compile: " + error.format()}
    except Exception as error:  # reported as ERROR, never as a verdict
        out = {"verdict": "error", "detail": f"{type(error).__name__}: {error}"}
    print(json.dumps(out))


def prove_in_process(source, timeout):
    """{"verdict": "proved" | "broken" | "undecided" | "timeout" | "error", ...}"""
    try:
        run = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--worker"], input=source.encode(),
                             capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"verdict": "timeout", "detail": f"no answer after {timeout:g} seconds"}
    try:
        return json.loads(run.stdout.decode().splitlines()[-1])
    except (IndexError, ValueError):
        tail = run.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no output"]
        return {"verdict": "error", "detail": f"the prover stopped with code {run.returncode}: {tail[0]}"}


LABELS = {"proved": GAP, "broken": CAUGHT, "timeout": TIMEOUT}


# --- the check ------------------------------------------------------------

class CannotCheck(Exception):
    pass


def judge_rule(check, rule, original, removed):
    """(verified, reason). ``original`` and ``removed`` are the two verdicts with the rule added."""
    if original["verdict"] != "proved":
        return False, f"the rule does not prove with the check in place: {original['verdict']}"
    if removed["verdict"] == "proved":
        return False, ("the rule holds even without the check, so something else, such as another check or Crust's "
                       "overflow checks, already ensures it")
    if removed["verdict"] == "undecided":
        return False, ("the tested rule holds with the check, and without it the prover found neither a proof nor "
                       "a breaking input")
    if removed["verdict"] != "broken":
        return False, f"testing the rule without the check gave: {removed['verdict']}"
    if f"{check.instruction}: ensure {rule}" not in removed["broken"]:
        return False, "without the check, a different rule broke"
    return True, None


def check_source(source, jobs=1, timeout=300, prove=prove_in_process, suggest=True, say=lambda text: None):
    """(results, notes). Raises CannotCheck if the unchanged program is not proved."""
    try:
        checks, bad_waivers = find_checks(source)
    except CompileError as error:
        raise CannotCheck("the program does not compile: " + error.format()) from None
    memo = {}
    with ThreadPoolExecutor(jobs) as pool:
        def ask(text):
            if text not in memo:
                memo[text] = pool.submit(prove, text, timeout)
            return memo[text]
        say("proving the unchanged program")
        base = ask(source).result()
        if base["verdict"] != "proved":
            why = "; ".join(base.get("broken", [])) or base.get("detail", "")
            raise CannotCheck(f"the unchanged program is not PROVED ({base['verdict']}): {why}")
        say(f"proving it again without each of {len(checks)} checks")
        verdicts = [ask(c.remove(source)) for c in checks]
        results = []
        for c, verdict in zip(checks, verdicts):
            verdict = verdict.result()
            results.append({
                "line": c.line, "col": c.col, "instruction": c.instruction, "check": c.text,
                "part": f"{c.part[0]} of {c.part[1]}" if c.part else None,
                "result": LABELS.get(verdict["verdict"], ERROR),
                "waived": c.waived, "broken_rules": verdict.get("broken", []), "detail": verdict.get("detail"),
                "suggestion": None, "tried": []})
        gaps = [(c, r) for c, r in zip(checks, results) if r["result"] == GAP] if suggest else []
        for turn in range(2):
            asked = []
            for c, r in gaps:
                if not r["suggestion"] and turn < len(c.candidates):
                    rule = c.candidates[turn]
                    asked.append((c, r, rule, ask(add_rule(source, c, rule)),
                                  ask(c.remove(add_rule(source, c, rule)))))
            if asked:
                say(f"testing {len(asked)} suggested rules")
            for c, r, rule, original, removed in asked:
                verified, reason = judge_rule(c, rule, original.result(), removed.result())
                r["tried"].append({"rule": f"ensure {rule};", "verified": verified, "reason": reason})
                if verified:
                    r["suggestion"] = f"ensure {rule};"
    notes = [f"line {n}: 'rugty: ok' needs a reason, so it was ignored" for n in bad_waivers]
    notes += [f"line {r['line']}: waived, but a rule already covers it" for r in results
              if r["waived"] and r["result"] == CAUGHT]
    return results, notes


def tally(results):
    """Waived gaps are counted on their own: not as gaps, and never as caught."""
    count = lambda label, waived=False: sum(r["result"] == label and (label != GAP or bool(r["waived"]) == waived)
                                            for r in results)
    return {"checks": len(results), "caught": count(CAUGHT), "gaps": count(GAP), "waived_gaps": count(GAP, True),
            "timeouts": count(TIMEOUT), "errors": count(ERROR)}


def exit_code(results):
    total = tally(results)
    return 1 if total["gaps"] else 2 if total["timeouts"] or total["errors"] else 0


def provenance():
    """The Crust commit and Z3 version. None for what could not be found out."""
    def git(*args):
        try:
            run = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
            return run.stdout.strip() if run.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    from compiler.version import toolchain
    changed = git("status", "--porcelain", "--", "compiler", "verify", "stdlib", "sdk/python/crust_sdk")
    return {"crust_commit": git("rev-parse", "HEAD"), "crust_modified": None if changed is None else bool(changed),
            "toolchain": toolchain()}


def report(filename, results, notes):
    out = []
    for r in results:
        what = f"part {r['part']}: {r['check']}" if r["part"] else r["check"]
        out.append(f"{r['result'] + (' (waived)' if r['waived'] else ''):16} {filename}:{r['line']}  {r['instruction']}: {what}")
        pad = " " * 17
        if r["waived"]:
            out.append(f"{pad}waived: {r['waived']}")
        if r["result"] == GAP:
            out.append(f"{pad}still PROVED without this check, so no stated rule covers it")
            out.append(f"{pad}add to {r['instruction']} (verified): {r['suggestion']}" if r["suggestion"]
                       else f"{pad}no verified suggestion" + (f" ({r['tried'][0]['reason']})" if r["tried"] else ""))
        elif r["result"] == CAUGHT:
            out.append(f"{pad}caught by {r['broken_rules'][0]}")
        else:
            out.append(f"{pad}not checked: {r['detail']}")
    out += [f"note: {n}" for n in notes] + [""]
    if not results:
        out.append("No require statements, so there was nothing to test.")
    for title, rows in (("Whole checks", [r for r in results if not r["part"]]),
                        ("Parts of &&", [r for r in results if r["part"]])):
        if rows:
            t = tally(rows)
            out.append(f"{title}: {t['caught']} of {t['checks']} caught, {t['gaps']} rule gaps, {t['waived_gaps']} waived, "
                       f"{t['timeouts']} timeouts, {t['errors']} errors")
    out.append("A rule gap is a missing rule, not a bug. A full score does not mean the program is safe.")
    return "\n".join(out)


def cmd_check(args):
    path, start = Path(args.file), time.time()
    row = {"schema": SCHEMA, "rugty": VERSION, "file": path.name, "source_sha256": None,
           "settings": {"jobs": args.jobs, "timeout_seconds": args.timeout, "network": "both"},
           "status": "could not check", "error": None, "results": [], "notes": [], "limits": LIMITS}
    code = 2
    try:
        try:
            raw = path.read_bytes()
            source = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise CannotCheck(f"cannot read {path}: {error}") from None
        row["source_sha256"] = hashlib.sha256(raw).hexdigest()
        try:
            import z3  # noqa: F401
        except ImportError:
            raise CannotCheck("Z3 is missing. Run: python3 -m pip install z3-solver==5.5.0") from None
        row.update(provenance())
        say = lambda text: print(f"rugty: {text}...", file=sys.stderr, flush=True)
        results, notes = check_source(source, args.jobs, args.timeout, say=say)
        code = exit_code(results)
        row.update(status={0: "no gaps", 1: "gaps found", 2: "could not check"}[code], results=results, notes=notes,
                   score={"whole": tally([r for r in results if not r["part"]]),
                          "parts": tally([r for r in results if r["part"]])})
        print(report(path.name, results, notes))
    except CannotCheck as error:
        row["error"] = str(error)
        print(f"rugty: could not check {path.name}: {error}", file=sys.stderr)
    row["exit_code"], row["seconds"] = code, round(time.time() - start, 1)
    if args.json:
        try:
            Path(args.json).write_text(json.dumps(row, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"rugty: cannot write {args.json}: {error}", file=sys.stderr)
            return 2
    return code


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--worker"]:
        return worker()
    def positive(kind):
        def parse(text):
            value = kind(text)
            if not 0 < value < 10**6:
                raise argparse.ArgumentTypeError("must be above zero")
            return value
        return parse
    parser = argparse.ArgumentParser(prog="rugty", description="Find the safety rules a Crust program forgot to state.",
                                     epilog="Exit codes: 0 no gaps, 1 gaps found, 2 could not check.")
    check = parser.add_subparsers(dest="command", required=True).add_parser("check", help="check one program")
    check.add_argument("file", metavar="FILE.crust")
    check.add_argument("--json", metavar="OUT", help="write a receipt")
    check.add_argument("--jobs", type=positive(int), default=1, metavar="N", help="proofs at a time (default 1)")
    check.add_argument("--timeout", type=positive(float), default=300, metavar="S", help="seconds for each proof (default 300)")
    return cmd_check(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
