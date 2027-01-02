#!/usr/bin/env python3
"""ADR-0027 architecture/import guard for scripts/lib.

Records the six baseline import cycles and the legacy dependency debt as an
explicit allowance. Any new cycle, growth of a recorded cycle, or new core
dependency on legacy/adapters fails the guard.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
LIB_DIR = SCRIPTS / "lib"

BASELINE_MODULE_COUNT = 83
BASELINE_EDGE_COUNT = 261

BASELINE_CYCLES = (
    frozenset({"asset_graph", "graph_events", "graph_loader", "storage_retention"}),
    frozenset(
        {"autonomy_mode", "destructive_window", "mandate", "risk_gate", "scope_versions"}
    ),
    frozenset({"confidence", "graph_ingest"}),
    frozenset({"container_backend", "execution_backend"}),
    frozenset({"ephemeral_attestation", "scope_resolver"}),
    frozenset({"mission_report", "report_gen"}),
)

BASELINE_CYCLE_EDGES = frozenset(
    {
        ("asset_graph", "graph_events"),
        ("graph_events", "asset_graph"),
        ("graph_events", "graph_loader"),
        ("graph_events", "storage_retention"),
        ("graph_loader", "asset_graph"),
        ("graph_loader", "graph_events"),
        ("graph_loader", "storage_retention"),
        ("storage_retention", "graph_events"),
        ("autonomy_mode", "mandate"),
        ("autonomy_mode", "risk_gate"),
        ("destructive_window", "mandate"),
        ("mandate", "risk_gate"),
        ("risk_gate", "autonomy_mode"),
        ("risk_gate", "destructive_window"),
        ("risk_gate", "mandate"),
        ("risk_gate", "scope_versions"),
        ("scope_versions", "mandate"),
        ("confidence", "graph_ingest"),
        ("graph_ingest", "confidence"),
        ("container_backend", "execution_backend"),
        ("execution_backend", "container_backend"),
        ("ephemeral_attestation", "scope_resolver"),
        ("scope_resolver", "ephemeral_attestation"),
        ("mission_report", "report_gen"),
        ("report_gen", "mission_report"),
    }
)

LEGACY_ADAPTER_MODULES = frozenset(
    {
        "owscan_wrapper",
        "pentx_common",
        "tool_manager",
    }
)

BASELINE_CORE_TO_LEGACY_EDGES = frozenset(
    {
        ("action_executor", "pentx_common"),
        ("action_executor", "phase_exploit"),
        ("action_executor", "phase_recon"),
        ("action_executor", "phase_scan"),
        ("action_executor", "phase_vuln"),
        ("graph_ingest", "pentx_common"),
        ("mission", "pentx_common"),
        ("storage_cli", "pentx_common"),
        ("technique_actions", "pentx_common"),
        ("technique_actions", "phase_recon"),
        ("technique_actions", "phase_scan"),
        ("technique_actions", "phase_vuln"),
    }
)


def _is_legacy_module(name: str) -> bool:
    return name.startswith("phase_") or name in LEGACY_ADAPTER_MODULES


def _internal_import_graph() -> dict[str, set[str]]:
    modules = {
        path.stem: path
        for path in sorted(LIB_DIR.glob("*.py"))
        if path.is_file()
    }
    graph: dict[str, set[str]] = {name: set() for name in modules}
    for name, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            targets: list[str] = []
            if isinstance(node, ast.Import):
                targets = [alias.name.split(".", 1)[0] for alias in node.names]
            elif (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module is not None
            ):
                targets = [node.module.split(".", 1)[0]]
            for target in targets:
                if target in modules and target != name:
                    graph[name].add(target)
    return graph


def _cyclic_components(graph: dict[str, set[str]]) -> tuple[frozenset[str], ...]:
    index = 0
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    components: list[frozenset[str]] = []

    def visit(node: str) -> None:
        nonlocal index
        indices[node] = index
        lowlinks[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for target in sorted(graph.get(node, set())):
            if target not in indices:
                visit(target)
                lowlinks[node] = min(lowlinks[node], lowlinks[target])
            elif target in on_stack:
                lowlinks[node] = min(lowlinks[node], indices[target])
        if lowlinks[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            if len(component) > 1:
                components.append(frozenset(component))

    for node in sorted(graph):
        if node not in indices:
            visit(node)
    return tuple(sorted(components, key=lambda item: sorted(item)))


class ArchitectureImportGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.graph = _internal_import_graph()
        cls.edges = frozenset(
            (source, target)
            for source, targets in cls.graph.items()
            for target in targets
        )

    def test_module_and_edge_baseline_do_not_grow(self):
        self.assertEqual(len(self.graph), BASELINE_MODULE_COUNT)
        self.assertLessEqual(
            len(self.edges),
            BASELINE_EDGE_COUNT,
            "new import edges require an explicit ADR-0027 architecture update",
        )

    def test_only_baseline_cycles_and_cycle_edges_are_allowed(self):
        current_cycles = _cyclic_components(self.graph)
        self.assertLessEqual(
            len(current_cycles),
            len(BASELINE_CYCLES),
            f"new import cycle detected: {sorted(sorted(c) for c in current_cycles)}",
        )
        for component in current_cycles:
            with self.subTest(component=sorted(component)):
                self.assertTrue(
                    any(component <= baseline for baseline in BASELINE_CYCLES),
                    f"import cycle grew beyond ADR-0027 baseline: {sorted(component)}",
                )
        current_cycle_edges = frozenset(
            (source, target)
            for source, target in self.edges
            if any(source in cycle and target in cycle for cycle in current_cycles)
        )
        self.assertLessEqual(
            current_cycle_edges,
            BASELINE_CYCLE_EDGES,
            "new dependency edge inside a recorded cycle increases ADR-0027 debt",
        )

    def test_core_domains_do_not_add_legacy_dependencies(self):
        current_core_to_legacy = frozenset(
            (source, target)
            for source, target in self.edges
            if not _is_legacy_module(source) and _is_legacy_module(target)
        )
        self.assertLessEqual(
            current_core_to_legacy,
            BASELINE_CORE_TO_LEGACY_EDGES,
            "core modules must not acquire new dependencies on legacy modules",
        )


if __name__ == "__main__":
    unittest.main()
