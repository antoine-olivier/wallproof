"""Code quality, zero-dependency, and README Claims-to-Tests Matrix enforcement suite.

In Code Olympics Precision lane, "a claim with no test behind it counts against you."
This module mechanically verifies both:
  1. Every production source file stays 100% Python stdlib-only, PEP 8 clean, and Python 3.10+ valid.
  2. Every test method cited in README.md's Claims Matrix and Non-Goals actually exists in tests/.
"""

from __future__ import annotations

import ast
import io
import pathlib
import re
import sys
import tokenize
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = REPO_ROOT / "wallproof"
LAUNCHER = REPO_ROOT / "wallproof.py"
README = REPO_ROOT / "README.md"
TESTS_DIR = REPO_ROOT / "tests"
MAX_LINE_LENGTH = 120


def _production_sources() -> list[pathlib.Path]:
    return [LAUNCHER, *sorted(PKG_DIR.glob("*.py"))]


def _discover_test_methods() -> set[str]:
    names: set[str] = set()
    for test_file in sorted(TESTS_DIR.glob("test_*.py")):
        tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name.startswith("test_"):
                        names.add(item.name)
    return names


class CodeQualityAndClaimsMatrixTests(unittest.TestCase):
    def test_stdlib_only_across_entire_package(self) -> None:
        stdlib = sys.stdlib_module_names
        allowed_local = {"wallproof"}
        sources = _production_sources()
        self.assertGreaterEqual(len(sources), 7, "Expected modular wallproof package + launcher")

        for path in sources:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(root, stdlib | allowed_local, f"Non-stdlib import {root} in {path.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue  # Internal relative package import inside wallproof/
                    root = (node.module or "").split(".")[0]
                    self.assertIn(root, stdlib | allowed_local, f"Non-stdlib import {root} in {path.name}")

    def test_pep8_code_quality_docstrings_and_line_length(self) -> None:
        for path in _production_sources():
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            over_limit = [(i, len(line)) for i, line in enumerate(lines, 1) if len(line) > MAX_LINE_LENGTH]
            self.assertEqual(over_limit, [], f"{path.name} has lines > {MAX_LINE_LENGTH} chars: {over_limit}")

            tree = ast.parse(text, filename=str(path), feature_version=(3, 10))
            self.assertIsNotNone(ast.get_docstring(tree), f"{path.name}: module docstring required")

            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and not node.name.startswith("_"):
                    self.assertIsNotNone(
                        ast.get_docstring(node),
                        f"{path.name}: missing docstring on public {node.name}",
                    )

            e731_lines: list[int] = []
            e401_lines: list[int] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import) and len(node.names) > 1:
                    e401_lines.append(node.lineno)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec"}, f"Forbidden {node.func.id} in {path.name}")
                if isinstance(node, ast.Assign):
                    vals = node.value.elts if isinstance(node.value, ast.Tuple) else [node.value]
                    if any(isinstance(val, ast.Lambda) for val in vals):
                        e731_lines.append(node.lineno)

            self.assertEqual(e401_lines, [], f"{path.name}: PEP 8 E401 multi-import on lines {e401_lines}")
            self.assertEqual(e731_lines, [], f"{path.name}: PEP 8 E731 assigned lambda on lines {e731_lines}")

            semicolons = [
                tok.start[0]
                for tok in tokenize.generate_tokens(io.StringIO(text).readline)
                if tok.type == tokenize.OP and tok.string == ";"
            ]
            self.assertEqual(semicolons, [], f"{path.name}: semicolon statement cramming on lines {semicolons}")

    def test_readme_claims_matrix_every_claim_maps_to_real_passing_test(self) -> None:
        readme_text = README.read_text(encoding="utf-8")
        cited_tests = sorted(set(re.findall(r"`(test_[a-z0-9_]+)`", readme_text)))
        actual_tests = _discover_test_methods()

        self.assertGreaterEqual(
            len(cited_tests),
            30,
            f"Expected >= 30 named tests mapped in README Claims Matrix, found {len(cited_tests)}",
        )
        missing = [name for name in cited_tests if name not in actual_tests]
        self.assertEqual(missing, [], f"Orphaned README claims pointing to non-existent tests: {missing}")

        # Verify numerical headline claims in README match actual suite/mutant counts (prevent stale drift)
        m_tests = re.search(r"\*\*(\d+)\s+deterministic tests\*\*", readme_text)
        self.assertIsNotNone(m_tests, "README must state exact deterministic test count")
        assert m_tests is not None
        self.assertEqual(
            int(m_tests.group(1)),
            len(actual_tests),
            f"README claims {m_tests.group(1)} tests but suite actually defines {len(actual_tests)}",
        )
        mut_src = (TESTS_DIR / "test_mutation_kill.py").read_text(encoding="utf-8")
        actual_mutants = len(re.findall(r'\("M\d+_', mut_src))
        m_muts = re.search(r"\*\*(\d+)/(\d+)\s+in-memory AST self-mutants killed", readme_text)
        self.assertIsNotNone(m_muts, "README must state exact AST self-mutant count")
        assert m_muts is not None
        self.assertEqual(int(m_muts.group(1)), actual_mutants)
        self.assertEqual(int(m_muts.group(2)), actual_mutants)

        # Verify headline oracle (445), algebraic (200), and fuzz (1,500) counts against test AST loop bounds
        def _first_range_arg(filename: str, method_name: str) -> int:
            tree = ast.parse((TESTS_DIR / filename).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == method_name:
                    for sub in ast.walk(node):
                        if (
                            isinstance(sub, ast.Call)
                            and isinstance(sub.func, ast.Name)
                            and sub.func.id == "range"
                            and len(sub.args) == 1
                            and isinstance(sub.args[0], ast.Constant)
                            and type(sub.args[0].value) is int
                        ):
                            return sub.args[0].value
            raise AssertionError(f"range(N) loop not found in {filename}:{method_name}")

        w_200 = _first_range_arg("test_wallproof_hostile.py", "test_oracle_200_random_miniworlds_default_deny")
        w_60 = _first_range_arg("test_wallproof_hostile.py", "test_oracle_60_random_miniworlds_default_allow")
        w_40 = _first_range_arg("test_wallproof_hostile.py", "test_oracle_40_random_miniworlds_asymmetric_defaults")
        w_25 = _first_range_arg("test_wallproof_hostile.py", "test_oracle_any_proto_and_icmp_miniworld")
        w_20 = _first_range_arg("test_wallproof_hostile.py", "test_verify_differential_oracle_20_random_worlds")
        w_100 = _first_range_arg("test_differential_oracle.py", "test_100_random_miniworlds_exact_diff_and_shadow")
        actual_worlds = w_200 + w_60 + w_40 + w_25 + w_20 + w_100
        actual_packets_floor = (w_200 + w_60 + w_40) * 1024 + w_25 * 1088 + w_100 * 8192
        actual_alg = _first_range_arg(
            "test_precision_hostile.py", "test_metamorphic_algebraic_laws_200_seeded_random_policies"
        )
        actual_fuzz = _first_range_arg(
            "test_precision_hostile.py", "test_adversarial_parser_fuzzing_1500_mutated_inputs_never_crash_unhandled"
        )
        m_worlds = re.search(r"\*\*(\d+)\s+brute-forced mini-worlds\*\*", readme_text)
        self.assertIsNotNone(m_worlds)
        assert m_worlds is not None
        self.assertEqual(int(m_worlds.group(1)), actual_worlds)
        m_pkts = re.search(r"over\s+(\d+(?:\.\d+)?)\s+million\s+concrete\s+packets", readme_text)
        self.assertIsNotNone(m_pkts, "README must state exact brute-force packet count in millions")
        assert m_pkts is not None
        claimed_pkts = int(round(float(m_pkts.group(1)) * 1_000_000))
        self.assertLessEqual(claimed_pkts, actual_packets_floor)
        self.assertGreaterEqual(claimed_pkts, actual_packets_floor - 50_000)
        m_alg = re.search(r"\*\*(\d+)\s+seeded algebraic trials\*\*\s+across\s+(\d+)\s+generated policies", readme_text)
        self.assertIsNotNone(m_alg)
        assert m_alg is not None
        self.assertEqual(int(m_alg.group(1)), actual_alg)
        self.assertEqual(int(m_alg.group(2)), actual_alg * 2)
        m_fuzz = re.search(r"\*\*([\d,]+)\s+mutated hostile inputs\*\*", readme_text)
        self.assertIsNotNone(m_fuzz)
        assert m_fuzz is not None
        self.assertEqual(int(m_fuzz.group(1).replace(",", "")), actual_fuzz)

        for section in (
            "### 1. Empty Inputs",
            "### 2. Malformed Inputs",
            "### 3. Ambiguous Inputs",
            "### 4. Huge Inputs and Fail-Closed State Budget",
            "### 5. Non-Circular Oracles",
        ):
            self.assertIn(section, readme_text, f"Missing required Precision Claims Matrix section: {section}")

    def test_test_suite_hygiene_no_sys_path_hacks_or_multi_imports(self) -> None:
        for test_file in sorted(TESTS_DIR.glob("test_*.py")):
            text = test_file.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(test_file), feature_version=(3, 10))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if (
                        node.func.attr == "insert"
                        and isinstance(node.func.value, ast.Attribute)
                        and node.func.value.attr == "path"
                        and isinstance(node.func.value.value, ast.Name)
                        and node.func.value.value.id == "sys"
                    ):
                        self.fail(f"{test_file.name}:{node.lineno}: remove sys.path.insert hack")
            e401 = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Import) and len(n.names) > 1]
            self.assertEqual(e401, [], f"{test_file.name}: PEP 8 E401 multi-import on lines {e401}")


if __name__ == "__main__":
    unittest.main()
