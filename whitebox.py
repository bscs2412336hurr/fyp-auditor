"""whitebox.py - Static white-box analysis helpers (AST control-flow & complexity)."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.IfExp,
    ast.comprehension,
)
TERMINATORS = (ast.Return, ast.Raise, ast.Break, ast.Continue)


def _function_complexity(node: ast.AST) -> int:
    complexity = 1
    for child in ast.walk(node):
        if isinstance(child, BRANCH_NODES):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
    return complexity


def _body_has_dead_code(stmts: list[ast.stmt], rel_file: str, out: list[dict[str, Any]]) -> None:
    terminated = False
    for stmt in stmts:
        if terminated:
            out.append(
                {
                    "file": rel_file,
                    "line": getattr(stmt, "lineno", 1),
                    "severity": "MEDIUM",
                    "check": "UNREACHABLE_PATH",
                    "title": "Unreachable code after control-flow terminator",
                    "detail": "Statements after return/raise/break/continue cannot be covered by white-box path tests.",
                }
            )
            break
        if isinstance(stmt, TERMINATORS):
            terminated = True
        for sub_attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, sub_attr, None)
            if isinstance(sub, list):
                _body_has_dead_code(sub, rel_file, out)
        for handler in getattr(stmt, "handlers", []) or []:
            _body_has_dead_code(handler.body, rel_file, out)


def analyze_python_whitebox(source: str, rel_file: str) -> dict[str, Any]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return {
            "functions": 0,
            "max_complexity": 0,
            "avg_complexity": 0.0,
            "high_complexity_funcs": [],
            "findings": [
                {
                    "file": rel_file,
                    "line": exc.lineno or 1,
                    "severity": "HIGH",
                    "check": "SYNTAX_ERROR",
                    "title": "AST parse failure (blocks white-box CFG)",
                    "detail": exc.msg,
                }
            ],
        }

    findings: list[dict[str, Any]] = []
    _body_has_dead_code(tree.body, rel_file, findings)

    complexities: list[tuple[str, int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cc = _function_complexity(node)
            complexities.append((node.name, cc, node.lineno))
            if cc >= 10:
                findings.append(
                    {
                        "file": rel_file,
                        "line": node.lineno,
                        "severity": "HIGH" if cc >= 15 else "MEDIUM",
                        "check": "HIGH_CYCLOMATIC_COMPLEXITY",
                        "title": f"High cyclomatic complexity ({cc}) in `{node.name}`",
                        "detail": "Requires many independent basis paths; split logic or add targeted unit tests.",
                    }
                )
            for default in (node.args.defaults or []) + [d for d in node.args.kw_defaults if d is not None]:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    findings.append(
                        {
                            "file": rel_file,
                            "line": node.lineno,
                            "severity": "MEDIUM",
                            "check": "MUTABLE_DEFAULT_ARG",
                            "title": f"Mutable default argument in `{node.name}`",
                            "detail": "Shared state across calls causes subtle white-box state-leak bugs.",
                        }
                    )
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Constant) and node.test.value is False:
            findings.append(
                {
                    "file": rel_file,
                    "line": node.lineno,
                    "severity": "LOW",
                    "check": "DEAD_BRANCH",
                    "title": "Constant `if False:` branch",
                    "detail": "False branch is never executed.",
                }
            )

    func_count = len(complexities)
    max_cc = max((c[1] for c in complexities), default=0)
    avg_cc = round(sum(c[1] for c in complexities) / func_count, 2) if func_count else 0.0
    high_funcs = [
        {"name": n, "complexity": cc, "line": ln}
        for n, cc, ln in sorted(complexities, key=lambda x: x[1], reverse=True)[:5]
    ]

    return {
        "functions": func_count,
        "max_complexity": max_cc,
        "avg_complexity": avg_cc,
        "high_complexity_funcs": high_funcs,
        "findings": findings,
    }


def analyze_directory_whitebox(root: Path, skip_tests: bool = True) -> dict[str, Any]:
    skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
    if skip_tests:
        skip_dirs.update({"tests", "test", "test_reports"})

    py_files: list[Path] = []
    for path in root.rglob("*.py"):
        parts = set(path.parts)
        if parts & skip_dirs:
            continue
        if skip_tests and path.name.startswith("test_"):
            continue
        py_files.append(path)

    total_funcs = 0
    max_cc = 0
    cc_sum = 0.0
    all_findings: list[dict[str, Any]] = []
    hotspots: list[dict[str, Any]] = []

    for path in py_files:
        rel = str(path.relative_to(root)).replace("\\", "/")
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        res = analyze_python_whitebox(text, rel)
        total_funcs += res["functions"]
        max_cc = max(max_cc, res["max_complexity"])
        cc_sum += res["avg_complexity"] * res["functions"]
        all_findings.extend(res["findings"])
        for h in res["high_complexity_funcs"]:
            hotspots.append({"file": rel, **h})

    avg_cc = round(cc_sum / total_funcs, 2) if total_funcs else 0.0
    hotspots.sort(key=lambda x: x["complexity"], reverse=True)
    return {
        "python_files": len(py_files),
        "functions": total_funcs,
        "avg_complexity": avg_cc,
        "max_complexity": max_cc,
        "hotspots": hotspots[:8],
        "findings": all_findings,
    }
