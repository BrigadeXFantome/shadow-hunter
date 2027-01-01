#!/usr/bin/env python3
"""ADR-0026 runtime identifier inventory guard.

The brand rename must not change the internal pentx runtime namespace:
environment variable literals, default .pentx state directories, the skill
directory, and the pentx.py entrypoint are recorded here explicitly.
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
SKILL_ROOT = SCRIPTS.parent

BASELINE_ENV_LITERALS = frozenset(
    {
        "PENTX_D3D_OPT_IN",
        "PENTX_DESTRUCTION_POLICY",
        "PENTX_EXECUTION_WORKSPACE",
        "PENTX_FAKE_",
        "PENTX_FIXTURE_",
        "PENTX_GATE_DECISION_BUDGET_MS",
        "PENTX_GRAPH_LOAD_PLAN_BUDGET_MS",
        "PENTX_GRAPH_MAX_MEMORY_MB",
        "PENTX_ISOLATED_IMAGE",
        "PENTX_ISOLATED_RUNTIME",
        "PENTX_LOCAL_PROXY_START_COMMAND",
        "PENTX_NETWORK_PROXY",
        "PENTX_PLANNER_DECISION_BUDGET_MS",
        "PENTX_PROXY_ALLOWED_ENDPOINTS",
        "PENTX_PROXY_ALLOW_LOCAL_WITHOUT_PROXY",
        "PENTX_PROXY_BENCHMARK_TARGET_MS",
        "PENTX_PROXY_PREFLIGHT_EVIDENCE",
        "PENTX_PROXY_PREFLIGHT_INTERACTIVE",
        "PENTX_PROXY_RELAY_HELPER",
        "PENTX_PROXY_RELAY_SHA256",
        "PENTX_PROXY_RUNTIME_DIR",
        "PENTX_PROXY_SOCKET",
        "PENTX_PROXY_START_COMMAND",
        "PENTX_QUASI_REAL_ALLOWED_ROOT",
        "PENTX_QUASI_REAL_GUARD_LOG",
        "PENTX_QUASI_REAL_LAB_PORT",
        "PENTX_QUASI_REAL_OPT_IN",
        "PENTX_QUASI_REAL_REAL_TOOLS",
        "PENTX_QUASI_REAL_SAFE_BIN",
        "PENTX_QUASI_REAL_TOOL_LOG",
        "PENTX_REDACTION_PATTERNS",
        "PENTX_REDACTION_PATTERNS_FILE",
        "PENTX_RISK_POLICY",
        "PENTX_STORAGE_RETENTION_",
        "PENTX_STORAGE_RETENTION_CONFIG",
        "PENTX_WINDOWS_DIR",
        "PENTX_WINDOW_DIR",
    }
)

BASELINE_DOTPENTX_LITERALS = frozenset({".pentx", ".pentx/windows"})
ENV_LITERAL_RE = re.compile(r"^PENTX_[A-Z0-9_]+$")


def _runtime_python_files() -> tuple[Path, ...]:
    return tuple(
        sorted(
            path
            for path in SCRIPTS.rglob("*.py")
            if "tests" not in path.relative_to(SCRIPTS).parts
            and "__pycache__" not in path.parts
        )
    )


def _string_literals() -> list[tuple[Path, str]]:
    literals: list[tuple[Path, str]] = []
    for path in _runtime_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                literals.append((path, node.value))
    return literals


def _python_constant(path: Path, name: str):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
            value = node.value
        if any(isinstance(target, ast.Name) and target.id == name for target in targets):
            return ast.literal_eval(value)
    raise AssertionError(f"constant {name!r} not found in {path}")


class RuntimeIdentifierInventoryTests(unittest.TestCase):
    def test_pentx_environment_literals_are_stable(self):
        env_literals = {
            value
            for _path, value in _string_literals()
            if ENV_LITERAL_RE.fullmatch(value)
        }
        self.assertEqual(env_literals, BASELINE_ENV_LITERALS)

    def test_dot_pentx_state_literals_are_stable(self):
        dot_pentx_literals = {
            value
            for _path, value in _string_literals()
            if value == ".pentx" or value.startswith(".pentx/")
        }
        self.assertEqual(dot_pentx_literals, BASELINE_DOTPENTX_LITERALS)

        lib_dir = SCRIPTS / "lib"
        self.assertEqual(
            _python_constant(lib_dir / "mandate.py", "DEFAULT_KEY_DIR"), ".pentx"
        )
        self.assertEqual(
            _python_constant(lib_dir / "approval_api.py", "DEFAULT_TOKEN_DIR"),
            ".pentx",
        )
        self.assertEqual(
            _python_constant(lib_dir / "destructive_window.py", "DEFAULT_WINDOW_DIR"),
            ".pentx/windows",
        )
        self.assertEqual(
            _python_constant(lib_dir / "storage_retention.py", "ENV_PREFIX"),
            "PENTX_STORAGE_RETENTION_",
        )
        self.assertEqual(
            _python_constant(lib_dir / "storage_retention.py", "CONFIG_PATH_ENV"),
            "PENTX_STORAGE_RETENTION_CONFIG",
        )
        self.assertEqual(
            _python_constant(lib_dir / "execution_backend.py", "_TEST_ENV_PREFIXES"),
            ("PENTX_FAKE_", "PENTX_FIXTURE_"),
        )

    def test_skill_directory_entrypoint_and_cli_name_are_stable(self):
        self.assertEqual(SKILL_ROOT.parts[-3:], ("agent", "skills", "pentx"))
        self.assertTrue((SCRIPTS / "pentx.py").is_file())
        skill_text = (SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertRegex(
            skill_text,
            re.compile(r"\A---\s*\n(?:.*\n)*?name:\s*pentx\s*\n", re.MULTILINE),
        )

    def test_no_stale_pentest_pi_default_is_introduced(self):
        stale = [
            (path.relative_to(SCRIPTS), value)
            for path, value in _string_literals()
            if ".pentest-pi" in value
        ]
        self.assertEqual(stale, [])


if __name__ == "__main__":
    unittest.main()
