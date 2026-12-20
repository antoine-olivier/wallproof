import ast
import io
import math
import pathlib
import sys
import tokenize
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "wallproof.py"
MAX_SPRINT_LINES = 290
OFFICIAL_HARD_LIMIT = 300
LINE_WRAP_WIDTH = 120


def count_weighted_lines(path: pathlib.Path) -> tuple[int, int, int, list[tuple[int, int]]]:
    weighted = 0
    raw = 0
    max_len = 0
    over_120: list[tuple[int, int]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        raw += 1
        length = len(line)
        max_len = max(max_len, length)
        cost = max(1, math.ceil(length / LINE_WRAP_WIDTH))
        if length > LINE_WRAP_WIDTH:
            over_120.append((lineno, length))
        weighted += cost
    return weighted, raw, max_len, over_120


class SprintBudgetTests(unittest.TestCase):
    def test_single_source_file_and_sprint_line_budget(self) -> None:
        source_files = sorted(
            p for p in REPO_ROOT.rglob("*.py")
            if "tests" not in p.relative_to(REPO_ROOT).parts
            and "__pycache__" not in p.parts
        )
        self.assertEqual(source_files, [SRC], f"Unexpected non-test source files: {source_files}")
        weighted, raw, max_len, over_120 = count_weighted_lines(SRC)
        lines = SRC.read_text(encoding="utf-8").splitlines()
        tree = ast.parse("\n".join(lines))
        breakdown = [
            f"{n.name}={sum(1 for l in lines[n.lineno - 1:n.end_lineno] if l.strip() and not l.strip().startswith('#'))}"
            for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))
        ]
        print(f"\n[SPRINT] {SRC.name}: {weighted} weighted ({raw} raw) / {MAX_SPRINT_LINES} target (hard {OFFICIAL_HARD_LIMIT}), max_len={max_len}")
        print("[BREAKDOWN] " + " ".join(breakdown))
        all_over_120 = [(i, len(l)) for i, l in enumerate(lines, 1) if len(l) > LINE_WRAP_WIDTH]
        self.assertEqual(all_over_120, [], f"Lines (incl. comments) > {LINE_WRAP_WIDTH} chars: {all_over_120}")
        self.assertEqual(over_120, [], f"Lines > {LINE_WRAP_WIDTH} chars: {over_120}")
        self.assertLessEqual(
            weighted,
            MAX_SPRINT_LINES,
            f"Sprint budget exceeded: {weighted} > {MAX_SPRINT_LINES} (hard {OFFICIAL_HARD_LIMIT})",
        )

    def test_stdlib_only(self) -> None:
        stdlib = sys.stdlib_module_names
        tree = ast.parse(SRC.read_text(encoding="utf-8"), filename=str(SRC))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], stdlib)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertIn((node.module or "").split(".")[0], stdlib)

    def test_no_eval_exec_docstrings_or_semicolon_golf(self) -> None:
        text = SRC.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(SRC))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"eval", "exec"})
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.assertIsNone(ast.get_docstring(node))
        semicolons = [
            tok.start[0]
            for tok in tokenize.generate_tokens(io.StringIO(text).readline)
            if tok.type == tokenize.OP and tok.string == ";"
        ]
        self.assertEqual(semicolons, [], f"Semicolon statement cramming detected on lines: {semicolons}")


if __name__ == "__main__":
    unittest.main()
