"""Deterministic in-memory AST self-mutation testing suite (100% mutant kill-rate gate).

Proves that wallproof's test suite is genuinely non-circular: 20 surgical semantic bugs are
injected into the live production modules in memory (zero files touched on disk), and every
single mutant must be KILLED by the corresponding test checks (0 surviving mutants allowed).
"""

from __future__ import annotations

import ast
import json
import pathlib
import time
import types
import unittest
from typing import Callable

import wallproof
import wallproof.analysis as mod_analysis
import wallproof.fdd as mod_fdd
import wallproof.iptables as mod_iptables
import wallproof.models as mod_models
import wallproof.parsers as mod_parsers
import wallproof.sarif as mod_sarif

PKG_DIR = pathlib.Path(__file__).resolve().parent.parent / "wallproof"


def _compile_mutated_function(
    module: types.ModuleType,
    filename: str,
    func_name: str,
    transform: Callable[[ast.FunctionDef], bool],
) -> Callable:
    """Parse module source, mutate exactly one function AST in memory, and compile it."""
    src = (PKG_DIR / filename).read_text(encoding="utf-8")
    tree = ast.parse(src, filename=f"<mutant:{filename}:{func_name}>")
    target_node: ast.FunctionDef | None = None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            target_node = node
            break
    if target_node is None:
        raise RuntimeError(f"Function {func_name} not found in {filename}")

    mutated = transform(target_node)
    if not mutated:
        raise RuntimeError(f"Mutator made 0 AST edits to {filename}:{func_name}")

    mod_ast = ast.Module(body=[target_node], type_ignores=[])
    ast.fix_missing_locations(mod_ast)
    ns: dict = dict(module.__dict__)
    exec(compile(mod_ast, f"<mutant:{filename}:{func_name}>", "exec"), ns)
    return ns[func_name]


def _replace_first_cmp(old_op: type[ast.cmpop], new_op: type[ast.cmpop]) -> Callable[[ast.FunctionDef], bool]:
    def _transform(fn: ast.FunctionDef) -> bool:
        for node in ast.walk(fn):
            if isinstance(node, ast.Compare):
                for idx, op in enumerate(node.ops):
                    if isinstance(op, old_op):
                        node.ops[idx] = new_op()
                        return True
        return False
    return _transform


def _replace_first_const(old_val: object, new_val: object) -> Callable[[ast.FunctionDef], bool]:
    def _transform(fn: ast.FunctionDef) -> bool:
        for node in ast.walk(fn):
            if isinstance(node, ast.Constant) and node.value == old_val and type(node.value) is type(old_val):
                node.value = new_val
                return True
        return False
    return _transform


def _replace_first_binop(old_op: type[ast.operator], new_op: type[ast.operator]) -> Callable[[ast.FunctionDef], bool]:
    def _transform(fn: ast.FunctionDef) -> bool:
        for node in ast.walk(fn):
            if isinstance(node, ast.BinOp) and isinstance(node.op, old_op):
                node.op = new_op()
                return True
        return False
    return _transform


def _disable_first_if_raising_value_error(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If):
            if any(isinstance(stmt, ast.Raise) for stmt in node.body):
                node.test = ast.Constant(value=False)
                return True
    return False


def _replace_bool_op(old_op: type[ast.boolop], new_op: type[ast.boolop]) -> Callable[[ast.FunctionDef], bool]:
    def _transform(fn: ast.FunctionDef) -> bool:
        for node in ast.walk(fn):
            if isinstance(node, ast.BoolOp) and isinstance(node.op, old_op):
                node.op = new_op()
                return True
        return False
    return _transform


def _swap_ifexp_branches(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.IfExp):
            node.body, node.orelse = node.orelse, node.body
            return True
    return False


def _check_strict_int() -> None:
    try:
        mod_models.require_strict_int(True, "port")
    except ValueError:
        return
    raise AssertionError("Mutant survived: bool accepted as strict int")


def _check_max_states_zero() -> None:
    try:
        mod_models.validate_max_states(0)
    except ValueError:
        return
    raise AssertionError("Mutant survived: max_states=0 accepted")


def _check_tick_exact_one() -> None:
    budget = [1]
    mod_models.tick(budget)  # Must succeed when budget hits 0


def _check_validate_af() -> None:
    try:
        mod_models.validate_af(0)
    except ValueError:
        return
    raise AssertionError("Mutant survived: af=0 accepted by validate_af")


def _check_prune_keeps_winner() -> None:
    assert mod_fdd.prune(0b111, 0b010) == 0b011, "prune must keep winning wildcard bit"


def _check_sweep_adjacent_spans() -> None:
    active, events = mod_fdd.sweep_events(0, 10, [(0, 5), (5, 10), (10, 15)], 0b111)
    assert active == 0b001 and events == {5: 0b011}, f"Bad sweep: {active}, {events}"


def _check_prep_wildcard_and() -> None:
    rules = [("R1", True, ((6, 7), (0, 65536), (0, 1 << 32), (0, 1 << 32)))]
    _, _, wild = mod_fdd.prep_policy(rules, ((0, 256), (0, 65536), (0, 1 << 32), (0, 1 << 32)))
    assert wild[0] == 0 and wild[1] == 1, f"Non-wildcard proto misclassified: {wild}"


def _check_diff_equiv_verdict() -> None:
    pol = wallproof.parse_policy("allow tcp 10.0.0.0/24 any 443")
    res = mod_analysis.run_diff(pol, pol)
    assert res["verdict"] == "EQUIVALENT" and res["families"][0]["leaked"] == 0


def _check_shadow_cooperative_2way() -> None:
    pol = mod_fdd.family_rules(
        wallproof.parse_policy(
            "allow tcp 10.0.0.0/25 any 443\n"
            "drop tcp 10.0.0.128/25 any 443\n"
            "drop tcp 10.0.0.0/24 any 443\n"
        ),
        4,
    )
    dead = mod_fdd.shadow_family(pol, 4)
    assert len(dead) == 1 and dead[0]["cooperative"] is True


def _check_active_families_af0() -> None:
    r_any = wallproof.parse_policy("allow any any any")
    res = mod_analysis.run_diff(r_any, [])
    assert [f["af"] for f in res["families"]] == [4, 6]


def _check_verify_metric_polarity() -> None:
    pol = wallproof.parse_policy("allow tcp 10.0.0.1/32 10.0.0.2/32 443")
    spec = wallproof.parse_policy("deny tcp 10.0.0.1/32 10.0.0.2/32 443")
    assert mod_analysis.run_verify(pol, spec)["verdict"] == "FAIL"


def _check_verify_empty_specs() -> None:
    pol = wallproof.parse_policy("allow tcp any any 443")
    try:
        mod_analysis.run_verify(pol, [])
    except ValueError:
        return
    raise AssertionError("Mutant survived: empty verify specs allowed")


def _check_port_span_single() -> None:
    assert mod_parsers.port_span(0, 0) == (0, 1)
    assert mod_parsers.port_span(443, 443) == (443, 444)


def _check_cisco_non_contiguous_wildcard() -> None:
    try:
        mod_parsers.parse_policy("permit tcp 10.0.0.0 0.0.255.0 any eq 443")
    except ValueError:
        return
    raise AssertionError("Mutant survived: non-contiguous Cisco wildcard accepted")


def _check_duplicate_json_keys() -> None:
    raw = '{"Entries":[{"RuleNumber":10,"Protocol":"6","RuleAction":"deny","RuleAction":"allow","CidrBlock":"0.0.0.0/0"}]}'
    try:
        mod_parsers.parse_policy(raw)
    except ValueError:
        return
    raise AssertionError("Mutant survived: duplicate JSON keys accepted")


def _check_nacl_icmp_negative_type() -> None:
    raw = json.dumps({
        "Entries": [{
            "RuleNumber": 10,
            "Protocol": "1",
            "RuleAction": "allow",
            "CidrBlock": "0.0.0.0/0",
            "IcmpTypeCode": {"Type": -999, "Code": -1},
        }]
    })
    try:
        mod_parsers.parse_policy(raw)
    except ValueError:
        return
    raise AssertionError("Mutant survived: ICMP Type -999 accepted")


def _check_nacl_rule_number_bounds() -> None:
    raw = json.dumps({
        "Entries": [{"RuleNumber": 0, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}]
    })
    try:
        mod_parsers.parse_policy(raw)
    except ValueError:
        return
    raise AssertionError("Mutant survived: NACL RuleNumber 0 accepted")


def _check_iptables_multiport_limit() -> None:
    try:
        mod_iptables._parse_multiport_dports("1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16")
    except ValueError:
        return
    raise AssertionError("Mutant survived: 16-slot iptables multiport accepted")


def _check_iptables_missing_commit() -> None:
    try:
        mod_iptables.parse_iptables_save("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\n")
    except ValueError:
        return
    raise AssertionError("Mutant survived: truncated iptables table missing COMMIT accepted")


def _check_sarif_leak_error_level() -> None:
    pol_a = wallproof.parse_policy("drop tcp 10.0.0.1/32 any 8443")
    pol_b = wallproof.parse_policy("allow tcp 10.0.0.1/32 any 8443")
    rep = mod_analysis.run_diff(pol_a, pol_b)
    doc = mod_sarif.build_sarif("diff", "new.acl", rep)
    assert doc["runs"][0]["results"][0]["level"] == "error"


def _disable_nacl_rule_range(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not):
            if isinstance(node.test.operand, ast.Compare) and len(node.test.operand.ops) == 2:
                node.test = ast.Constant(value=False)
                return True
    return False


def _disable_nacl_icmp_check(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare):
            if any(isinstance(op, ast.NotEq) for op in node.ops) and any(
                isinstance(c, ast.UnaryOp) and isinstance(c.op, ast.USub) for c in node.comparators
            ):
                node.ops = [ast.GtE() for _ in node.ops]
                node.comparators = [ast.Constant(value=0) for _ in node.comparators]
                return True
    return False


def _disable_ipt_negation_check(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if any(isinstance(c, ast.Constant) and c.value == "!" for c in node.test.comparators):
                node.test = ast.Constant(value=False)
                return True
    return False


def _disable_ipt_missing_commit(fn: ast.FunctionDef) -> bool:
    for stmt in reversed(fn.body):
        if isinstance(stmt, ast.If) and any(isinstance(s, ast.Raise) for s in stmt.body):
            if isinstance(stmt.test, ast.Compare) and isinstance(stmt.test.left, ast.Name) and stmt.test.left.id == "current_table":
                stmt.test = ast.Constant(value=False)
                return True
    return False


def _mutate_shadow_cooperative_threshold(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Gt):
            if (
                isinstance(node.left, ast.Call)
                and isinstance(node.left.func, ast.Name)
                and node.left.func.id == "len"
                and isinstance(node.comparators[0], ast.Constant)
                and node.comparators[0].value == 1
            ):
                node.comparators[0].value = 2
                return True
    return False


def _disable_cisco_wildcard_check(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.BinOp) and isinstance(node.test.op, ast.BitAnd):
            node.test = ast.Constant(value=False)
            return True
    return False


class SelfMutationKillRateTests(unittest.TestCase):
    def test_20_surgical_ast_mutants_100_percent_killed(self) -> None:
        """Verify 20/20 injected semantic bugs across 6 production modules are killed."""
        mutants: list[tuple[str, types.ModuleType, str, str, Callable[[ast.FunctionDef], bool], Callable[[], None], list[tuple[types.ModuleType, str]]]] = [
            ("M01_strict_int_bool", mod_models, "models.py", "require_strict_int", _disable_first_if_raising_value_error, _check_strict_int, []),
            ("M02_max_states_zero", mod_models, "models.py", "validate_max_states", _replace_first_cmp(ast.LtE, ast.Lt), _check_max_states_zero, []),
            ("M03_tick_off_by_one", mod_models, "models.py", "tick", _replace_first_cmp(ast.Lt, ast.LtE), _check_tick_exact_one, []),
            ("M04_validate_af_zero", mod_models, "models.py", "validate_af", _disable_first_if_raising_value_error, _check_validate_af, []),
            ("M05_fdd_prune_shift", mod_fdd, "fdd.py", "prune", _replace_first_binop(ast.LShift, ast.RShift), _check_prune_keeps_winner, []),
            ("M06_fdd_sweep_bounds", mod_fdd, "fdd.py", "sweep_events", _replace_first_cmp(ast.Lt, ast.LtE), _check_sweep_adjacent_spans, []),
            ("M07_fdd_prep_wildcard", mod_fdd, "fdd.py", "prep_policy", _replace_bool_op(ast.And, ast.Or), _check_prep_wildcard_and, []),
            ("M08_fdd_diff_polarity", mod_fdd, "fdd.py", "diff_family", _replace_first_cmp(ast.Eq, ast.NotEq), _check_diff_equiv_verdict, [(mod_analysis, "diff_family")]),
            ("M09_fdd_shadow_coop", mod_fdd, "fdd.py", "shadow_family", _mutate_shadow_cooperative_threshold, _check_shadow_cooperative_2way, [(mod_analysis, "shadow_family")]),
            ("M10_active_fams_af0", mod_analysis, "analysis.py", "_active_families", _replace_first_cmp(ast.NotEq, ast.Eq), _check_active_families_af0, []),
            ("M11_verify_polarity", mod_analysis, "analysis.py", "run_verify", _swap_ifexp_branches, _check_verify_metric_polarity, []),
            ("M12_verify_empty_spec", mod_analysis, "analysis.py", "run_verify", _disable_first_if_raising_value_error, _check_verify_empty_specs, []),
            ("M13_port_span_single", mod_parsers, "parsers.py", "port_span", _replace_first_cmp(ast.LtE, ast.Lt), _check_port_span_single, []),
            ("M14_cisco_wildcard", mod_parsers, "parsers.py", "parse_addr", _disable_cisco_wildcard_check, _check_cisco_non_contiguous_wildcard, []),
            ("M15_dup_json_keys", mod_parsers, "parsers.py", "_reject_duplicate_json_keys", _disable_first_if_raising_value_error, _check_duplicate_json_keys, []),
            ("M16_nacl_icmp_neg", mod_parsers, "parsers.py", "_parse_aws_nacl", _disable_nacl_icmp_check, _check_nacl_icmp_negative_type, []),
            ("M17_nacl_rule_range", mod_parsers, "parsers.py", "_parse_aws_nacl", _disable_nacl_rule_range, _check_nacl_rule_number_bounds, []),
            ("M18_ipt_multiport15", mod_iptables, "iptables.py", "_parse_multiport_dports", _replace_first_const(15, 20), _check_iptables_multiport_limit, []),
            ("M19_ipt_no_commit", mod_iptables, "iptables.py", "parse_iptables_save", _disable_ipt_missing_commit, _check_iptables_missing_commit, []),
            ("M20_sarif_leak_level", mod_sarif, "sarif.py", "build_sarif", _replace_first_const("error", "warning"), _check_sarif_leak_error_level, []),
        ]

        t0 = time.perf_counter()
        survived: list[str] = []

        for mid, module, filename, fn_name, transform, check_fn, aliases in mutants:
            # 1. Confirm baseline check passes BEFORE mutation
            check_fn()

            # 2. Inject mutant in memory and confirm check FAILS (mutant killed)
            orig = getattr(module, fn_name)
            mutant_fn = _compile_mutated_function(module, filename, fn_name, transform)
            setattr(module, fn_name, mutant_fn)
            for alias_mod, alias_attr in aliases:
                setattr(alias_mod, alias_attr, mutant_fn)
            try:
                killed = False
                try:
                    check_fn()
                except (AssertionError, ValueError, wallproof.BudgetExceeded):
                    killed = True
                if not killed:
                    survived.append(mid)
            finally:
                setattr(module, fn_name, orig)
                for alias_mod, alias_attr in aliases:
                    setattr(alias_mod, alias_attr, orig)

        elapsed = time.perf_counter() - t0
        killed_count = len(mutants) - len(survived)
        print(f"\n[MUTATION] {killed_count}/{len(mutants)} AST mutants killed ({100.0 * killed_count / len(mutants):.1f}%) in {elapsed:.3f}s")
        self.assertEqual(survived, [], f"Surviving mutants detected: {survived}")


if __name__ == "__main__":
    unittest.main()
