"""Deterministic in-memory AST self-mutation testing suite (100% real-suite kill-rate gate).

Verifies non-circular fault detection across wallproof's REAL test suite (zero private helpers):
54 surgical semantic bugs are injected across ALL 8 production modules in memory (zero files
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


def _drop_prune_shift_by_one(fn: ast.FunctionDef) -> bool:
    """Off-by-one prune bug: change `(first_wild_bit << 1) - 1` to `first_wild_bit - 1`."""
    class _DropShift(ast.NodeTransformer):
        changed = False

        def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
            if isinstance(node.op, ast.LShift) and isinstance(node.right, ast.Constant) and node.right.value == 1:
                self.changed = True
                return node.left
            return self.generic_visit(node)

    visitor = _DropShift()
    visitor.visit(fn)
    return visitor.changed


def _mutate_sweep_start_lte(fn: ast.FunctionDef) -> bool:
    mutated = False
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Name)
            and node.left.id == "start"
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.LtE)
        ):
            node.ops[0] = ast.Lt()
            mutated = True
    return mutated


def _invert_diff_family_dec_b(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "dec_b":
            node.test = ast.UnaryOp(op=ast.Not(), operand=ast.Name(id="dec_b", ctx=ast.Load()))
            return True
    return False


def _disable_collect_budget_tick(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.FunctionDef) and node.name == "collect":
            for idx, stmt in enumerate(node.body):
                if (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id == "tick"
                ):
                    node.body[idx] = ast.Pass()
                    return True
    return False


def _disable_leak_truncated_flag(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "leak_truncated"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is True
                ):
                    node.value = ast.Constant(value=False)
                    return True
    return False


def _mutate_active_families_miss_af0(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.NotEq)
            and isinstance(node.comparators[0], ast.Constant)
            and node.comparators[0].value == 4
        ):
            node.ops[0] = ast.Eq()
            node.comparators[0] = ast.Constant(value=6)
            return True
    return False


def _break_run_diff_egress_axis(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "cidr_axis" and isinstance(node.value, ast.IfExp):
                    node.value = ast.Constant(value=2)
                    return True
    return False


def _disable_shadow_ipt_policy_skip(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and any(isinstance(s, ast.Continue) for s in node.body):
            for sub in ast.walk(node.test):
                if isinstance(sub, ast.Name) and sub.id == "builtin_ipt_policies":
                    node.test = ast.Constant(value=False)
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


def _drop_verify_leaf_budget_floor(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "remaining_states":
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id == "max":
                if len(node.value.args) == 2:
                    node.value = node.value.args[1]
                    return True
    return False


def _disable_net_range_hostmask_guard(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.BinOp) and isinstance(node.test.op, ast.BitAnd):
            node.test = ast.Constant(value=False)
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


def _disable_sg_dynamic_ref_reject(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and any(
            isinstance(s, ast.Raise)
            and isinstance(s.exc, ast.Call)
            and s.exc.args
            and "dynamic AWS SG" in ast.dump(s.exc.args[0])
            for s in node.body
        ):
            node.test = ast.Constant(value=False)
            return True
    return False


def _disable_cisco_seq_sort(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If):
            for idx, stmt in enumerate(node.body):
                if (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Attribute)
                    and stmt.value.func.attr == "sort"
                ):
                    node.body[idx] = ast.Pass()
                    return True
    return False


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
            if any(isinstance(n, ast.Name) and n.id == "target_chain_seen" for n in ast.walk(stmt.test)):
                stmt.test = ast.Constant(value=False)
                return True
    return False


def _disable_ipt_undeclared_append_chain(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If):
            for stmt in node.body:
                if isinstance(stmt, ast.Raise) and "undeclared chain" in ast.dump(stmt):
                    node.test = ast.Constant(value=False)
                    return True
    return False


def _disable_ipt_table_af_propagation(fn: ast.FunctionDef) -> bool:
    for stmt in reversed(fn.body):
        if (
            isinstance(stmt, ast.If)
            and isinstance(stmt.test, ast.Compare)
            and isinstance(stmt.test.left, ast.Name)
            and stmt.test.left.id == "table_af"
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


def _disable_active_families_default_check(fn: ast.FunctionDef) -> bool:
    """Disable `def_a != def_b` check in `_active_families` so IPv6 is skipped on asymmetric defaults."""
    for node in ast.walk(fn):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) == 2:
            node.values[1] = ast.Constant(value=False)
            return True
    return False


def _disable_strict_line_sep_check(fn: ast.FunctionDef) -> bool:
    """Disable the entire forbidden control/line-separator loop in `split_strict_lines`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.For) and isinstance(node.iter, ast.Name) and node.iter.id == "normalized":
            node.body = [ast.Pass()]
            return True
    return False


def _disable_cli_output_collision(fn: ast.FunctionDef) -> bool:
    """Disable CLI input/output path collision check in `_validate_output_paths`."""
    fn.body = [ast.Pass()]
    return True


def _disable_dual_cidr_guard(fn: ast.FunctionDef) -> bool:
    """Disable `if has_v4 and has_v6` dual-CIDR guard in `_extract_single_cidr`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.And):
            names = {v.id for v in node.test.values if isinstance(v, ast.Name)}
            if names == {"has_v4", "has_v6"}:
                node.test = ast.Constant(value=False)
                return True
    return False


def _disable_iptables_unquoted_quote_guard(fn: ast.FunctionDef) -> bool:
    """Disable unquoted backslash/single-quote rejection in `_tokenize_iptables_line`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if isinstance(node.test.left, ast.Name) and node.test.left.id == "ch":
                if any(isinstance(op, ast.In) for op in node.test.ops):
                    node.test = ast.Constant(value=False)
                    return True
    return False


def _disable_svg_truncated_unknown_cell(fn: ast.FunctionDef) -> bool:
    """Disable marking uncovered cells as `'unknown'` when `r_af in truncated_afs` in `render_svg`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if isinstance(node.test.left, ast.Name) and node.test.left.id == "r_af":
                if any(isinstance(c, ast.Name) and c.id == "truncated_afs" for c in node.test.comparators):
                    node.test = ast.Constant(value=False)
                    return True
    return False


def _disable_cli_samefile_guard(fn: ast.FunctionDef) -> bool:
    """Disable `os.path.samefile` fallback in `_same_file_or_path` (leaving hardlinks uncaught)."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Try):
            node.body = [ast.Return(value=ast.Constant(value=False))]
            return True
    return False


def _weaken_nacl_egress_bool_check(fn: ast.FunctionDef) -> bool:
    """Replace `require_strict_bool(entry['Egress'], 'Egress')` with `bool(entry['Egress'])`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "require_strict_bool":
            if len(node.args) == 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == "Egress":
                node.func = ast.Name(id="bool", ctx=ast.Load())
                node.args = [node.args[0]]
                return True
    return False


def _disable_unicode_ws_guard(fn: ast.FunctionDef) -> bool:
    """Disable `ch.isspace()` non-ASCII whitespace check inside `split_strict_lines` (allows NBSP \\u00a0)."""
    for node in ast.walk(fn):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            for idx, val in enumerate(node.values):
                if isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute) and val.func.attr == "isspace":
                    node.values[idx] = ast.Constant(value=False)
                    return True
    return False


def _disable_svg_tight_maybe(fn: ast.FunctionDef) -> bool:
    """Disable `tight_maybe` upgrade when `leaked_cidrs_truncated` is True in `render_svg`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant) and node.value == "tight_maybe":
            node.value = "tight"
            return True
    return False


def _disable_cli_win_trailing_dot_strip(fn: ast.FunctionDef) -> bool:
    """Disable Windows trailing dot/space normalization inside `_canonical_path_key`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if any(isinstance(c, ast.Constant) and c.value == "nt" for c in node.test.comparators):
                node.test = ast.Constant(value=False)
                return True
    return False


def _disable_ipt_non_comment_quote_guard(fn: ast.FunctionDef) -> bool:
    """Disable per-token non---comment quote rejection loop on -A rules inside `parse_iptables_save`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.For) and isinstance(node.iter, ast.Call):
            if isinstance(node.iter.func, ast.Name) and node.iter.func.id == "zip":
                if any(isinstance(n, ast.Name) and n.id == "quoted" for n in ast.walk(node.iter)):
                    node.body = [ast.Pass()]
                    return True
    return False


def _disable_analysis_af0_ipt_policy_guard(fn: ast.FunctionDef) -> bool:
    """Weaken `is_terminal_for_af` in `run_shadow` so forged IPT:INPUT:POLICY is skipped."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "is_terminal_for_af":
                    if isinstance(node.value, ast.BoolOp) and len(node.value.values) >= 3:
                        node.value = node.value.values[2]
                        return True
    return False


def _disable_ipt_reserved_target_chain_guard(fn: ast.FunctionDef) -> bool:
    """Disable `_IPT_RESERVED_TARGETS` check in `parse_iptables_save` (allows custom :DROP chain)."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and any(
            isinstance(c, ast.Name) and c.id == "_IPT_RESERVED_TARGETS" for c in node.comparators
        ):
            node.ops = [ast.In()]
            node.comparators = [ast.Tuple(elts=[], ctx=ast.Load())]
            return True
    return False


def _disable_svg_global_unique_check(fn: ast.FunctionDef) -> bool:
    """Disable `if cand not in used:` global collision check in `_disambiguate_labels`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if isinstance(node.test.left, ast.Name) and node.test.left.id == "cand":
                node.test = ast.Constant(value=True)
                return True
    return False


def _disable_port_ascii_guard(fn: ast.FunctionDef) -> bool:
    """Disable `not token.isascii()` guard in `_port_number` so Kelvin sign `isa\\u212amp` folds to isakmp."""
    for node in ast.walk(fn):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            for idx, val in enumerate(node.values):
                if (
                    isinstance(val, ast.UnaryOp)
                    and isinstance(val.op, ast.Not)
                    and isinstance(val.operand, ast.Call)
                    and isinstance(val.operand.func, ast.Attribute)
                    and val.operand.func.attr == "isascii"
                ):
                    node.values[idx] = ast.Constant(value=False)
                    return True
    return False


def _disable_ipt_banner_family_detect(fn: ast.FunctionDef) -> bool:
    """Disable `# Generated by iptables-save / ip6tables-save` banner inference in `parse_iptables_save`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "banner":
            node.test = ast.Constant(value=False)
            return True
    return False


def _disable_svg_crlf_normalize(fn: ast.FunctionDef) -> bool:
    """Disable CRLF/newline normalization in `_svg_text` so raw CR/LF bytes leak into SVG."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "normalized":
                    node.value = ast.Name(id="body", ctx=ast.Load())
                    return True
    return False


def _break_svg_disambig_suffix_strip(fn: ast.FunctionDef) -> bool:
    """Break suffix stripping in `_disambiguate_labels` so `bases.append(raw)` re-introduces `/128/128`."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "append":
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "bases"
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Subscript)
            ):
                node.args[0] = ast.Name(id="raw", ctx=ast.Load())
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
    def test_surgical_ast_mutants_across_all_8_modules_killed_by_real_suite(self) -> None:
        """Verify 54/54 injected semantic bugs across ALL 8 production modules are killed by real tests."""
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
            # fdd.py (7)
            ("M04_fdd_prune_off_by_one", mod_fdd, "fdd.py", "prune",
             _drop_prune_shift_by_one,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_leaf_prune_popcount_at_most_one_invariant"),
            ("M05_fdd_sweep_start", mod_fdd, "fdd.py", "sweep_events",
             _mutate_sweep_start_lte,
             "tests.test_wallproof_hostile", "DualStackIPv6AndShadowingTests",
             "test_ipv6_full_space_boundaries"),
            ("M06_fdd_prep_wildcard", mod_fdd, "fdd.py", "prep_policy",
             _replace_bool_op(ast.And, ast.Or),
             "tests.test_wallproof_hostile", "DualStackIPv6AndShadowingTests",
             "test_ipv6_full_space_boundaries"),
            ("M07_fdd_diff_polarity", mod_fdd, "fdd.py", "diff_family",
             _invert_diff_family_dec_b,
             "tests.test_wallproof_hostile", "EquivalenceAlgebraAndInvariantsTests",
             "test_rule_reordering_overlapping_opposite_action_detected"),
            ("M08_fdd_collect_budget", mod_fdd, "fdd.py", "diff_family",
             _disable_collect_budget_tick,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_10_p0_diff_family_dos_budget_enforced_and_linear_bigints"),
            ("M09_fdd_shadow_gap", mod_fdd, "fdd.py", "shadow_family",
             _disable_shadow_uncovered_abort,
             "tests.test_wallproof_hostile", "DualStackIPv6AndShadowingTests",
             "test_shadow_almost_covered_single_host_gap_not_dead"),
            ("M10_fdd_leak_truncated", mod_fdd, "fdd.py", "diff_family",
             _disable_leak_truncated_flag,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_10_p1_truncation_flags_svg_8rows_ipv6_ellipsis_dual_volumes_and_empty_box_guard"),
            # analysis.py (5)
            ("M11_analysis_af0", mod_analysis, "analysis.py", "_active_families",
             _mutate_active_families_miss_af0,
             "tests.test_wallproof_hostile", "VerifierHardeningAndInvariantsTests",
             "test_p0_af0_diff_transitivity_and_congruence"),
            ("M12_analysis_egress_axis", mod_analysis, "analysis.py", "run_diff",
             _break_run_diff_egress_axis,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags"),
            ("M13_analysis_ipt_policy", mod_analysis, "analysis.py", "run_shadow",
             _disable_shadow_ipt_policy_skip,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_10_p1_shadow_excludes_ipt_policy_leading_zeros_bare_deny_and_aws_strictness"),
            ("M14_analysis_verify_pol", mod_analysis, "analysis.py", "run_verify",
             _swap_verify_violation_polarity,
             "tests.test_wallproof_hostile", "VerifierHardeningAndInvariantsTests",
             "test_verify_bundled_invariants_pass_old_and_fail_new"),
            ("M15_analysis_empty_spec", mod_analysis, "analysis.py", "run_verify",
             _disable_first_if_raising_value_error,
             "tests.test_precision_hostile", "EmptyInputContractTests",
             "test_empty_verify_specs_fails_loudly_to_prevent_vacuous_pass"),
            ("M35_analysis_verify_budget", mod_analysis, "analysis.py", "run_verify",
             _drop_verify_leaf_budget_floor,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_10_p2_version_sarif_metadata_cisco_ports_cli_guards_and_direct_span_validation"),
            # parsers.py (8)
            ("M16_parsers_hostmask", mod_parsers, "parsers.py", "net_range",
             _disable_net_range_hostmask_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_10_p0_inverted_ipv4_hostmasks_rejected_and_iptables_netmasks_accepted"),
            ("M17_parsers_port_span", mod_parsers, "parsers.py", "port_span",
             _replace_first_cmp(ast.LtE, ast.Lt),
             "tests.test_wallproof_hostile", "CiscoIOSHostileParserTests",
             "test_cisco_port_boundaries_0_and_65535"),
            ("M18_parsers_wildcard", mod_parsers, "parsers.py", "parse_addr",
             _disable_cisco_wildcard_check,
             "tests.test_wallproof_hostile", "CiscoIOSHostileParserTests",
             "test_cisco_rejects_non_contiguous_wildcards"),
            ("M19_parsers_dup_json", mod_parsers, "parsers.py", "_reject_duplicate_json_keys",
             _disable_first_if_raising_value_error,
             "tests.test_precision_hostile", "AmbiguousInputContractTests",
             "test_aws_json_rejects_duplicate_keys_anti_smuggling"),
            ("M20_parsers_nacl_icmp", mod_parsers, "parsers.py", "_parse_aws_nacl",
             _disable_nacl_icmp_check,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_r5_p1_icmp_negative_type_and_explicit_full_range_ports_rejected"),
            ("M21_parsers_nacl_range", mod_parsers, "parsers.py", "_parse_aws_nacl",
             _disable_nacl_rule_range,
             "tests.test_precision_hostile", "MalformedInputContractTests",
             "test_aws_nacl_rejects_out_of_range_rule_numbers"),
            ("M22_parsers_sg_dynref", mod_parsers, "parsers.py", "_parse_aws_sg",
             _disable_sg_dynamic_ref_reject,
             "tests.test_wallproof_hostile", "AwsJsonAndCrossVendorTests",
             "test_aws_sg_rejects_dynamic_group_and_prefix_list"),
            ("M23_parsers_cisco_sort", mod_parsers, "parsers.py", "_flush_cisco_block",
             _disable_cisco_seq_sort,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_audit_p0_cisco_block_af_sequence_sorting_and_multi_acl_rejected"),
            # iptables.py (5)
            ("M24_ipt_multiport15", mod_iptables, "iptables.py", "_parse_multiport_dports",
             _replace_first_const(15, 20),
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_iptables_rejects_stateful_negation_nat_truncation_and_malformed"),
            ("M25_ipt_no_commit", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_missing_commit,
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_iptables_rejects_stateful_negation_nat_truncation_and_malformed"),
            ("M26_ipt_unknown_chain", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_unknown_chain,
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_r7_p0_iptables_unknown_chain_fails_closed"),
            ("M27_ipt_undeclared_chain", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_undeclared_append_chain,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_10_p0_iptables_undeclared_chain_custom_policy_and_dup_module_rejected"),
            ("M28_ipt_table_af_prop", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_table_af_propagation,
             "tests.test_iptables_and_sarif", "LinuxIptablesSaveParserTests",
             "test_r7_p0_iptables_table_af_propagates_to_addressless_rules_and_shadow"),
            # sarif.py (2)
            ("M29_sarif_leak_level", mod_sarif, "sarif.py", "build_sarif",
             _replace_first_const("error", "warning"),
             "tests.test_iptables_and_sarif", "Sarif210OutputContractTests",
             "test_r7_p1_sarif_demo_shadow_file_uri_encoding_and_type_guards"),
            ("M30_sarif_empty_uri", mod_sarif, "sarif.py", "_normalize_uri",
             _disable_first_if_raising_value_error,
             "tests.test_iptables_and_sarif", "Sarif210OutputContractTests",
             "test_r7_p1_sarif_demo_shadow_file_uri_encoding_and_type_guards"),
            # svg.py (2)
            ("M31_svg_xss_escape", mod_svg, "svg.py", "_svg_text",
             _disable_svg_html_escape,
             "tests.test_wallproof_hostile", "SvgSecurityDeterminismAndCliTests",
             "test_svg_escapes_html_and_xss_in_rule_ids"),
            ("M32_svg_egress_axis", mod_svg, "svg.py", "render_svg",
             _break_svg_egress_axis,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags"),
            # cli.py (2)
            ("M33_cli_diff_exit", mod_cli, "cli.py", "main",
             _invert_cli_diff_exit_code,
             "tests.test_wallproof_hostile", "SvgSecurityDeterminismAndCliTests",
             "test_cli_diff_equivalent_exit_0_and_not_equivalent_exit_1"),
            ("M34_cli_chain_guard", mod_cli, "cli.py", "main",
             _disable_cli_chain_requires_iptables,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags"),
            ("M36_analysis_default_ipv6", mod_analysis, "analysis.py", "_active_families",
             _disable_active_families_default_check,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v4_p0_asymmetric_defaults_ipv6_transitivity_and_strict_line_separators"),
            ("M37_models_line_seps", mod_models, "models.py", "split_strict_lines",
             _disable_strict_line_sep_check,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v4_p0_asymmetric_defaults_ipv6_transitivity_and_strict_line_separators"),
            ("M38_cli_output_collision", mod_cli, "cli.py", "_validate_output_paths",
             _disable_cli_output_collision,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v4_p1_svg_overlap_cells_truncation_xml_and_cli_collision_json"),
            ("M39_parsers_dual_cidr", mod_parsers, "parsers.py", "_extract_single_cidr",
             _disable_dual_cidr_guard,
             "tests.test_precision_hostile", "AmbiguousInputContractTests",
             "test_aws_json_rejects_dual_ipv4_and_ipv6_cidr_in_same_entry"),
            ("M40_ipt_tokenizer_quote", mod_iptables, "iptables.py", "_tokenize_iptables_line",
             _disable_iptables_unquoted_quote_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v5_p1_iptables_strict_tokenizer_and_reject_with_semantics"),
            ("M41_svg_trunc_unknown", mod_svg, "svg.py", "render_svg",
             _disable_svg_truncated_unknown_cell,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v5_p1_svg_truncated_unknown_cells_view_count_fit_and_sarif_copy"),
            ("M42_cli_samefile_guard", mod_cli, "cli.py", "_same_file_or_path",
             _disable_cli_samefile_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v5_p1_cli_samefile_shadow_policy_guard_api_parity_and_work_budget"),
            ("M43_parsers_nacl_egress", mod_parsers, "parsers.py", "_parse_aws_nacl",
             _weaken_nacl_egress_bool_check,
             "tests.test_precision_hostile", "MalformedInputContractTests",
             "test_aws_nacl_rejects_string_egress_bool_coercion"),
            ("M44_models_unicode_ws", mod_models, "models.py", "split_strict_lines",
             _disable_unicode_ws_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v6_p0_unicode_whitespace_and_iptables_quoted_directives"),
            ("M45_svg_tight_maybe", mod_svg, "svg.py", "render_svg",
             _disable_svg_tight_maybe,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v6_p1_aws_strict_keys_svg_tight_maybe_disambig_and_cli_win_norm"),
            ("M46_cli_win_trail_dot", mod_cli, "cli.py", "_canonical_path_key",
             _disable_cli_win_trailing_dot_strip,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v6_p1_aws_strict_keys_svg_tight_maybe_disambig_and_cli_win_norm"),
            ("M47_ipt_non_comment_q", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_non_comment_quote_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v7_p1_iptables_quoted_tokens_ordering_and_icmp_af0_rejected"),
            ("M48_svg_double_suffix", mod_svg, "svg.py", "_disambiguate_labels",
             _break_svg_disambig_suffix_strip,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v7_p1_svg_disambig_no_double_suffix_cols_sarif_deepcopy_aws_dyn_and_cli_win"),
            ("M49_ipt_banner_af", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_banner_family_detect,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v8_p0_iptables_banner_family_and_comment_double_flag_guard"),
            ("M50_svg_crlf_norm", mod_svg, "svg.py", "_svg_text",
             _disable_svg_crlf_normalize,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v8_p1_cisco_ascii_aws_meta_null_prep_policy_float_proto_svg_lf_and_sarif"),
            ("M51_analysis_af0_ipt", mod_analysis, "analysis.py", "run_shadow",
             _disable_analysis_af0_ipt_policy_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v9_p0_af0_ipt_policy_chain_comment_and_kelvin_ascii_rejected"),
            ("M52_parsers_ascii_pt", mod_parsers, "parsers.py", "_port_number",
             _disable_port_ascii_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v9_p0_af0_ipt_policy_chain_comment_and_kelvin_ascii_rejected"),
            ("M53_ipt_reserved_ch", mod_iptables, "iptables.py", "parse_iptables_save",
             _disable_ipt_reserved_target_chain_guard,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v10_p1_iptables_banner_reserved_chain_cisco_remark_aws_meta_and_port_ascii"),
            ("M54_svg_global_uniq", mod_svg, "svg.py", "_disambiguate_labels",
             _disable_svg_global_unique_check,
             "tests.test_precision_hostile", "AlgebraicAndPropertyFuzzingTests",
             "test_v10_p1_ipt_provenance_svg_global_unique_compact_shadow_and_sarif_strict"),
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
