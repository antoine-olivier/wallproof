"""Deterministic in-memory AST self-mutation testing suite (100% real-suite kill-rate gate).

Proves that wallproof's REAL test suite (zero private helper checks) is genuinely non-circular:
24 surgical semantic bugs are injected across ALL 8 production modules in memory (zero files
touched on disk), and every single mutant must be KILLED by real `unittest.TestCase` methods
dynamically loaded from the main test suite (0 surviving mutants allowed).
"""

from __future__ import annotations

import ast
import importlib
import pathlib
import time
import types
import unittest
from typing import Callable

import wallproof
import wallproof.analysis as mod_analysis
import wallproof.cli as mod_cli
import wallproof.fdd as mod_fdd
import wallproof.iptables as mod_iptables
import wallproof.models as mod_models
import wallproof.parsers as mod_parsers
import wallproof.sarif as mod_sarif
import wallproof.svg as mod_svg

PKG_DIR = pathlib.Path(__file__).resolve().parent.parent / "wallproof"
_WALLPROOF_MODULES: tuple[types.ModuleType, ...] = (
    wallproof,
    mod_models,
    mod_fdd,
    mod_analysis,
    mod_parsers,
    mod_iptables,
    mod_sarif,
    mod_svg,
    mod_cli,
)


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


def _run_real_test(module_name: str, class_name: str, method_name: str) -> bool:
    """Execute one real unittest method from wallproof's suite and return True iff it passed."""
    test_mod = importlib.import_module(module_name)
    test_cls = getattr(test_mod, class_name)
    suite = unittest.TestSuite([test_cls(method_name)])
    result = unittest.TestResult()
    suite.run(result)
    return result.wasSuccessful()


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


def _mutate_active_families_miss_af0(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.NotEq):
            node.ops[0] = ast.Eq()
            node.comparators[0] = ast.Constant(value=6)
            return True
    return False


def _disable_shadow_uncovered_abort(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.UnaryOp)
            and isinstance(node.test.op, ast.Not)
            and isinstance(node.test.operand, ast.Name)
            and node.test.operand.id == "covered"
        ):
            node.test = ast.Constant(value=False)
            return True
    return False


def _swap_verify_violation_polarity(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "violations":
            if isinstance(node.value, ast.IfExp):
                node.value.body, node.value.orelse = node.value.orelse, node.value.body
                return True
    return False


def _disable_nacl_rule_range(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not):
            if isinstance(node.test.operand, ast.Compare) and len(node.test.operand.ops) == 2:
                node.test = ast.Constant(value=False)
                return True
    return False


def _disable_nacl_icmp_check(fn: ast.FunctionDef) -> bool:
    mutated = False
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare):
            if any(isinstance(op, ast.NotEq) for op in node.ops) and any(
                isinstance(c, ast.UnaryOp) and isinstance(c.op, ast.USub) for c in node.comparators
            ):
                node.ops = [ast.GtE() for _ in node.ops]
                node.comparators = [ast.Constant(value=0) for _ in node.comparators]
                mutated = True
    return mutated


def _disable_ipt_missing_commit(fn: ast.FunctionDef) -> bool:
    for stmt in reversed(fn.body):
        if isinstance(stmt, ast.If) and any(isinstance(s, ast.Raise) for s in stmt.body):
            if (
                isinstance(stmt.test, ast.Compare)
                and isinstance(stmt.test.left, ast.Name)
                and stmt.test.left.id == "current_table"
            ):
                stmt.test = ast.Constant(value=False)
                return True
    return False


def _disable_ipt_unknown_chain(fn: ast.FunctionDef) -> bool:
    for stmt in reversed(fn.body):
        if isinstance(stmt, ast.If) and any(isinstance(s, ast.Raise) for s in stmt.body):
            if (
                isinstance(stmt.test, ast.UnaryOp)
                and isinstance(stmt.test.op, ast.Not)
                and isinstance(stmt.test.operand, ast.Name)
                and stmt.test.operand.id == "target_chain_seen"
            ):
                stmt.test = ast.Constant(value=False)
                return True
    return False


def _disable_cisco_wildcard_check(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.BinOp) and isinstance(node.test.op, ast.BitAnd):
            node.test = ast.Constant(value=False)
            return True
    return False


def _disable_svg_html_escape(fn: ast.FunctionDef) -> bool:
    class _StripEscape(ast.NodeTransformer):
        changed = False

        def visit_Call(self, node: ast.Call) -> ast.AST:
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "escape"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "html"
                and node.args
            ):
                self.changed = True
                return node.args[0]
            return self.generic_visit(node)

    visitor = _StripEscape()
    visitor.visit(fn)
    return visitor.changed


def _break_svg_egress_axis(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "cidr_axis" and isinstance(node.value, ast.IfExp):
                    node.value = ast.Constant(value=2)
                    return True
    return False


def _invert_cli_diff_exit_code(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "exit_code":
                    for sub in ast.walk(node.value):
                        if isinstance(sub, ast.Compare) and any(
                            isinstance(c, ast.Constant) and c.value == "EQUIVALENT" for c in sub.comparators
                        ):
                            sub.ops = [ast.Eq()]
                            return True
    return False


def _disable_cli_chain_requires_iptables(fn: ast.FunctionDef) -> bool:
    mutated = False
    for node in ast.walk(fn):
        if isinstance(node, ast.If):
            for stmt in node.body:
                if isinstance(stmt, ast.Raise) and isinstance(stmt.exc, ast.Call):
                    if stmt.exc.args and isinstance(stmt.exc.args[0], ast.Constant):
                        if "requires an iptables-save" in str(stmt.exc.args[0].value):
                            node.test = ast.Constant(value=False)
                            mutated = True
    return mutated


class SelfMutationKillRateTests(unittest.TestCase):
    def test_24_surgical_ast_mutants_across_all_8_modules_killed_by_real_suite(self) -> None:
        """Verify 24/24 injected semantic bugs across ALL 8 production modules are killed by real tests."""
        mutants: list[
            tuple[
                str,
                types.ModuleType,
                str,
                str,
                Callable[[ast.FunctionDef], bool],
                str,
                str,
                str,
            ]
        ] = [
            # models.py (3)
            ("M01_models_strict_int", mod_models, "models.py", "require_strict_int",
             _disable_first_if_raising_value_error,
             "tests.test_precision_hostile", "MalformedInputContractTests",
             "test_aws_json_rejects_bool_and_float_integers"),
            ("M02_models_max_states", mod_models, "models.py", "validate_max_states",
             _replace_first_cmp(ast.LtE, ast.Lt),
             "tests.test_precision_hostile", "MalformedInputContractTests",
             "test_cli_and_api_reject_non_positive_max_states_and_non_bool_defaults"),
            ("M03_models_tick_bound", mod_models, "models.py", "tick",
             _replace_first_cmp(ast.Lt, ast.LtE),
             "tests.test_precision_hostile", "HugeInputAndScaleContractTests",
             "test_audit_p1_tick_exact_boundary_and_bounded_file_read"),
            # fdd.py (4)
            ("M04_fdd_prune_shift", mod_fdd, "fdd.py", "prune",
             _replace_first_binop(ast.LShift, ast.RShift),
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_leaf_prune_popcount_at_most_one_invariant"),
            ("M05_fdd_sweep_start", mod_fdd, "fdd.py", "sweep_events",
             _replace_first_cmp(ast.LtE, ast.Lt),
             "tests.test_wallproof_hostile", "DualStackIPv6AndShadowingTests",
             "test_ipv6_full_space_boundaries"),
            ("M06_fdd_prep_wildcard", mod_fdd, "fdd.py", "prep_policy",
             _replace_bool_op(ast.And, ast.Or),
             "tests.test_wallproof_hostile", "EquivalenceAlgebraAndInvariantsTests",
             "test_rule_reordering_overlapping_opposite_action_detected"),
            ("M07_fdd_shadow_gap", mod_fdd, "fdd.py", "shadow_family",
             _disable_shadow_uncovered_abort,
             "tests.test_wallproof_hostile", "DualStackIPv6AndShadowingTests",
             "test_shadow_almost_covered_single_host_gap_not_dead"),
            # analysis.py (3)
            ("M08_analysis_af0", mod_analysis, "analysis.py", "_active_families",
             _mutate_active_families_miss_af0,
             "tests.test_wallproof_hostile", "VerifierHardeningAndInvariantsTests",
             "test_p0_af0_diff_transitivity_and_congruence"),
            ("M09_analysis_verify_pol", mod_analysis, "analysis.py", "run_verify",
             _swap_verify_violation_polarity,
             "tests.test_wallproof_hostile", "VerifierHardeningAndInvariantsTests",
             "test_verify_bundled_invariants_pass_old_and_fail_new"),
            ("M10_analysis_empty_spec", mod_analysis, "analysis.py", "run_verify",
             _disable_first_if_raising_value_error,
             "tests.test_precision_hostile", "EmptyInputContractTests",
             "test_empty_verify_specs_fails_loudly_to_prevent_vacuous_pass"),
            # parsers.py (5)
            ("M11_parsers_port_span", mod_parsers, "parsers.py", "port_span",
             _replace_first_cmp(ast.LtE, ast.Lt),
             "tests.test_wallproof_hostile", "CiscoIOSHostileParserTests",
             "test_cisco_port_boundaries_0_and_65535"),
            ("M12_parsers_wildcard", mod_parsers, "parsers.py", "parse_addr",
             _disable_cisco_wildcard_check,
             "tests.test_wallproof_hostile", "CiscoIOSHostileParserTests",
             "test_cisco_rejects_non_contiguous_wildcards"),
            ("M13_parsers_dup_json", mod_parsers, "parsers.py", "_reject_duplicate_json_keys",
             _disable_first_if_raising_value_error,
             "tests.test_precision_hostile", "AmbiguousInputContractTests",
             "test_aws_json_rejects_duplicate_keys_anti_smuggling"),
            ("M14_parsers_nacl_icmp", mod_parsers, "parsers.py", "_parse_aws_nacl",
             _disable_nacl_icmp_check,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_r5_p1_icmp_negative_type_and_explicit_full_range_ports_rejected"),
            ("M15_parsers_nacl_range", mod_parsers, "parsers.py", "_parse_aws_nacl",
             _disable_nacl_rule_range,
             "tests.test_precision_hostile", "MalformedInputContractTests",
             "test_aws_nacl_rejects_out_of_range_rule_numbers"),
            # iptables.py (3)
            ("M16_ipt_multiport15", mod_iptables, "iptables.py", "_parse_multiport_dports",
             _replace_first_const(15, 20),
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_iptables_rejects_stateful_negation_nat_truncation_and_malformed"),
            ("M17_ipt_no_commit", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_missing_commit,
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_iptables_rejects_stateful_negation_nat_truncation_and_malformed"),
            ("M18_ipt_unknown_chain", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_unknown_chain,
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_r7_p0_iptables_unknown_chain_fails_closed"),
            # sarif.py (2)
            ("M19_sarif_leak_level", mod_sarif, "sarif.py", "build_sarif",
             _replace_first_const("error", "warning"),
             "tests.test_iptables_and_sarif", "Sarif210OutputContractTests",
             "test_r7_p1_sarif_demo_shadow_file_uri_encoding_and_type_guards"),
            ("M20_sarif_empty_uri", mod_sarif, "sarif.py", "_normalize_uri",
             _disable_first_if_raising_value_error,
             "tests.test_iptables_and_sarif", "Sarif210OutputContractTests",
             "test_r7_p1_sarif_demo_shadow_file_uri_encoding_and_type_guards"),
            # svg.py (2)
            ("M21_svg_xss_escape", mod_svg, "svg.py", "_svg_text",
             _disable_svg_html_escape,
             "tests.test_wallproof_hostile", "SvgSecurityDeterminismAndCliTests",
             "test_svg_escapes_html_and_xss_in_rule_ids"),
            ("M22_svg_egress_axis", mod_svg, "svg.py", "render_svg",
             _break_svg_egress_axis,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags"),
            # cli.py (2)
            ("M23_cli_diff_exit", mod_cli, "cli.py", "main",
             _invert_cli_diff_exit_code,
             "tests.test_wallproof_hostile", "SvgSecurityDeterminismAndCliTests",
             "test_cli_diff_equivalent_exit_0_and_not_equivalent_exit_1"),
            ("M24_cli_chain_guard", mod_cli, "cli.py", "main",
             _disable_cli_chain_requires_iptables,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags"),
        ]

        covered_modules = {filename for _, _, filename, _, _, _, _, _ in mutants}
        expected_modules = {
            "models.py", "fdd.py", "analysis.py", "parsers.py",
            "iptables.py", "sarif.py", "svg.py", "cli.py",
        }
        self.assertEqual(covered_modules, expected_modules, "All 8 production modules must be mutated")

        t0 = time.perf_counter()
        survived: list[str] = []

        for mid, module, filename, fn_name, transform, t_mod, t_cls, t_meth in mutants:
            # 1. Confirm the REAL test method passes BEFORE mutation
            self.assertTrue(
                _run_real_test(t_mod, t_cls, t_meth),
                f"Baseline real test {t_cls}.{t_meth} failed before mutating {mid}",
            )

            # 2. Inject mutant in memory across ALL module aliases and verify REAL test FAILS
            orig = getattr(module, fn_name)
            mutant_fn = _compile_mutated_function(module, filename, fn_name, transform)
            patched: list[tuple[types.ModuleType, str]] = []
            for mod in _WALLPROOF_MODULES:
                for attr, val in list(vars(mod).items()):
                    if val is orig:
                        setattr(mod, attr, mutant_fn)
                        patched.append((mod, attr))
            try:
                if _run_real_test(t_mod, t_cls, t_meth):
                    survived.append(mid)
            finally:
                for mod, attr in patched:
                    setattr(mod, attr, orig)

        elapsed = time.perf_counter() - t0
        killed_count = len(mutants) - len(survived)
        print(
            f"\n[MUTATION] {killed_count}/{len(mutants)} real-suite AST mutants killed "
            f"across {len(covered_modules)} modules ({100.0 * killed_count / len(mutants):.1f}%) in {elapsed:.3f}s"
        )
        self.assertEqual(survived, [], f"Surviving mutants detected: {survived}")


if __name__ == "__main__":
    unittest.main()
