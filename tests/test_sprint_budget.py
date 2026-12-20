import ast
import io
import math
import pathlib
import sys
import tokenize
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "wallproof.py"
MAX_SPRINT_LINES = 298
OFFICIAL_HARD_LIMIT = 300
LINE_WRAP_WIDTH = 120


def python_code_lines(src: str) -> set[int]:
    """Match official Code Olympics sprint_count.py Python line counting (docstrings free)."""
    tree = ast.parse(src)
    code: set[int] = set()
    skip = (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER)
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type not in skip:
            code.update(range(tok.start[0], tok.end[0] + 1))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if ast.get_docstring(node, clean=False) is not None:
                doc = node.body[0]
                others = {n.lineno for n in ast.walk(tree) if isinstance(n, ast.stmt) and n is not doc}
                code -= set(range(doc.lineno, (doc.end_lineno or doc.lineno) + 1)) - others
    return code


def count_weighted_lines(path: pathlib.Path) -> tuple[int, int, int, list[tuple[int, int]]]:
    src = path.read_text(encoding="utf-8")
    rows = src.splitlines()
    code = python_code_lines(src)
    weighted = 0
    raw = 0
    max_len = 0
    over_120: list[tuple[int, int]] = []
    for lineno in sorted(code):
        if lineno > len(rows) or not rows[lineno - 1].strip():
            continue
        length = len(rows[lineno - 1].rstrip())
        raw += 1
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
        src = SRC.read_text(encoding="utf-8")
        lines = src.splitlines()
        code = python_code_lines(src)
        tree = ast.parse(src, feature_version=(3, 10))
        breakdown = [
            f"{n.name}={sum(1 for k in range(n.lineno, (n.end_lineno or n.lineno) + 1) if k in code)}"
            for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))
        ]
        print(f"\n[SPRINT] {SRC.name}: {weighted} weighted ({raw} raw) / {MAX_SPRINT_LINES} target (hard {OFFICIAL_HARD_LIMIT}), max_len={max_len}")
        print("[BREAKDOWN] " + " ".join(breakdown))
        all_over_120 = [(i, len(l)) for i, l in enumerate(lines, 1) if len(l) > LINE_WRAP_WIDTH]
        self.assertEqual(all_over_120, [], f"Lines (incl. comments/docstrings) > {LINE_WRAP_WIDTH} chars: {all_over_120}")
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

    def test_clean_code_quality_docstrings_no_golf_or_e731(self) -> None:
        text = SRC.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(SRC), feature_version=(3, 10))
        self.assertIsNotNone(ast.get_docstring(tree), "Module docstring required")
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                self.assertIsNotNone(ast.get_docstring(node), f"Missing docstring on {node.name}")
        e731_lines: list[int] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"eval", "exec"})
            if isinstance(node, ast.Assign):
                vals = node.value.elts if isinstance(node.value, ast.Tuple) else [node.value]
                if any(isinstance(v, ast.Lambda) for v in vals):
                    e731_lines.append(node.lineno)
        self.assertEqual(e731_lines, [], f"PEP 8 E731 assigned lambda found on lines: {e731_lines}")
        semicolons = [
            tok.start[0]
            for tok in tokenize.generate_tokens(io.StringIO(text).readline)
            if tok.type == tokenize.OP and tok.string == ";"
        ]
        self.assertEqual(semicolons, [], f"Semicolon statement cramming detected on lines: {semicolons}")


if __name__ == "__main__":
    unittest.main()
