#!/usr/bin/env python3
"""Reproducible synthetic asset-graph benchmark with ADR-0012 budgets."""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import platform
import resource
import sys
import tempfile
import time
import tracemalloc
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from asset_graph import AssetGraph, clear_graph_caches
from confidence import ConfidencePolicy, confidence_map_from_graph
from graph_performance import PerformanceBudget, is_termux
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, RiskGate
from target_profile import TargetProfile


BENCHMARK_SCHEMA_VERSION = "1.0"
DEFAULT_NODES = 10000
DEFAULT_EDGES = 50000
DEFAULT_SAMPLES = 20
DEFAULT_WARMUPS = 2
DEFAULT_SEED = 1492
DEFAULT_TIMESTAMP = "2026-12-21T12:00:00Z"


class _BenchmarkState:
    def __init__(self) -> None:
        self.completed_actions: List[str] = []
        self.action_history: List[Dict[str, Any]] = []

    def mark_completed(self, action_id: str) -> None:
        if action_id not in self.completed_actions:
            self.completed_actions.append(action_id)


def _node_payload(
    node_id: str,
    node_type: str,
    timestamp: str,
    *,
    properties: Optional[Dict[str, Any]] = None,
    confidence: float = 0.5,
) -> Dict[str, Any]:
    return {
        "id": node_id,
        "type": node_type,
        "version": 1,
        "confidence": confidence,
        "source": "benchmark",
        "labels": [],
        "properties": dict(properties or {}),
        "created_at": timestamp,
        "updated_at": timestamp,
        "observed_at": timestamp,
        "trust": 0.8 if node_type == "Finding" else 1.0,
        "provenance": [],
        "signals": [],
        "conflict_state": "none",
        "evidence_ids": [],
        "invalidated": False,
        "invalidated_at": "",
        "invalidated_by": "",
        "invalidated_reason": "",
        "superseded_by": "",
    }


def _edge_payload(
    edge_id: str, from_id: str, to_id: str, timestamp: str
) -> Dict[str, Any]:
    return {
        "id": edge_id,
        "from": from_id,
        "to": to_id,
        "type": "related_to",
        "dimension": "contextual",
        "version": 1,
        "confidence": 0.5,
        "source": "benchmark",
        "labels": [],
        "properties": {},
        "created_at": timestamp,
        "updated_at": timestamp,
        "observed_at": timestamp,
        "trust": 1.0,
        "provenance": [],
        "signals": [],
        "conflict_state": "none",
        "evidence_ids": [],
        "invalidated": False,
        "invalidated_at": "",
        "invalidated_by": "",
        "invalidated_reason": "",
        "superseded_by": "",
    }


def _validated_integer(name: str, value: Any, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def synthetic_snapshot(
    node_count: int = DEFAULT_NODES,
    edge_count: int = DEFAULT_EDGES,
    *,
    seed: int = DEFAULT_SEED,
    timestamp: str = DEFAULT_TIMESTAMP,
) -> Dict[str, Any]:
    node_total = _validated_integer("node_count", node_count, 1)
    edge_total = _validated_integer("edge_count", edge_count, 0)
    finding_count = min(32, max(0, node_total // 200))
    nodes: List[Dict[str, Any]] = []
    for index in range(node_total):
        node_id = f"n{index:06d}"
        if index < finding_count:
            nodes.append(
                _node_payload(
                    node_id,
                    "Finding",
                    timestamp,
                    properties={
                        "key": f"bench.example:{443 + index}:sqli:SQLi-{index}",
                    },
                    confidence=0.7,
                )
            )
        else:
            nodes.append(_node_payload(node_id, "Host", timestamp))
    edges: List[Dict[str, Any]] = []
    for index in range(edge_total):
        from_index = (index * 13 + int(seed)) % node_total
        to_index = (index * 7 + from_index + 1) % node_total
        if to_index == from_index and node_total > 1:
            to_index = (from_index + 1) % node_total
        edges.append(
            _edge_payload(
                f"e{index:06d}",
                f"n{from_index:06d}",
                f"n{to_index:06d}",
                timestamp,
            )
        )
    seed_hash = hashlib.sha256(
        f"pentx-graph-benchmark:{seed}:{node_total}:{edge_total}".encode(
            "utf-8"
        )
    ).hexdigest()
    return {
        "schema_version": 1,
        "mission_id": "benchmark-graph",
        "graph_version": 1,
        "last_event_hash": f"sha256:{seed_hash}",
        "policy_version": "1.0",
        "nodes": nodes,
        "edges": edges,
    }


def _finding_fixtures(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for node in snapshot.get("nodes", []):
        if not isinstance(node, dict) or node.get("type") != "Finding":
            continue
        properties = node.get("properties") or {}
        key = properties.get("key") if isinstance(properties, dict) else ""
        if key:
            findings.append(
                {
                    "key": str(key),
                    "host": "bench.example",
                    "port": 443,
                    "category": "sqli",
                    "name": "SQLi",
                    "severity": "High",
                    "status": "Confirmed",
                    "capability": "sqli",
                    "evidence": {},
                }
            )
    return sorted(findings, key=lambda item: str(item["key"]))


def summarize_samples(values: Sequence[float]) -> Dict[str, Any]:
    samples = [max(0.0, float(value)) for value in values]
    if not samples:
        return {
            "samples": 0,
            "min_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "max_ms": 0.0,
            "mean_ms": 0.0,
        }
    ordered = sorted(samples)
    count = len(ordered)
    p50_rank = max(1, int(math.ceil(0.50 * count)))
    p95_rank = max(1, int(math.ceil(0.95 * count)))

    def percentile(rank: int) -> float:
        return ordered[min(count - 1, rank - 1)]

    return {
        "samples": count,
        "min_ms": round(ordered[0], 3),
        "p50_ms": round(percentile(p50_rank), 3),
        "p95_ms": round(percentile(p95_rank), 3),
        "max_ms": round(ordered[-1], 3),
        "mean_ms": round(sum(ordered) / count, 3),
    }


@dataclass
class GraphBenchmarkReport:
    nodes: int
    edges: int
    samples: int
    warmups: int
    seed: int
    environment: Dict[str, Any]
    thresholds: Dict[str, Any]
    metrics: Dict[str, Dict[str, Any]]
    memory: Dict[str, Any]
    failures: List[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures

    @property
    def degraded(self) -> bool:
        return bool(self.failures)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": BENCHMARK_SCHEMA_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat().replace(
                "+00:00", "Z"
            ),
            "fixture": {
                "nodes": int(self.nodes),
                "edges": int(self.edges),
                "seed": int(self.seed),
                "reproducible": True,
            },
            "samples": int(self.samples),
            "warmups": int(self.warmups),
            "environment": dict(self.environment),
            "thresholds": dict(self.thresholds),
            "metrics": {
                name: dict(values) for name, values in self.metrics.items()
            },
            "memory": dict(self.memory),
            "status": "pass" if self.passed else "fail",
            "degraded": self.degraded,
            "failures": list(self.failures),
        }

    def markdown(self) -> str:
        lines = [
            "# Graph Benchmark",
            "",
            f"Synthetic reproducible fixture: **{self.nodes}** nodes / "
            f"**{self.edges}** edges (seed `{self.seed}`), "
            f"{self.samples} samples, {self.warmups} warm-ups.",
            "",
            "| Metric | p50 | p95 | max |",
            "|---|---:|---:|---:|",
        ]
        for name in (
            "cold_load_ms",
            "warm_load_ms",
            "cold_load_plan_ms",
            "warm_load_plan_ms",
            "planner_decision_ms",
            "gate_decision_ms",
        ):
            row = self.metrics.get(name, {})
            lines.append(
                f"| `{name}` | {row.get('p50_ms', 0):.3f} ms | "
                f"{row.get('p95_ms', 0):.3f} ms | "
                f"{row.get('max_ms', 0):.3f} ms |"
            )
        thresholds = self.thresholds
        lines.extend(
            [
                "",
                f"- Graph load+plan budget: `{thresholds.get('graph_load_plan_ms', 0):.0f} ms`",
                f"- Planner decision budget: `{thresholds.get('planner_decision_ms', 0):.0f} ms`",
                f"- Gate decision budget: `{thresholds.get('gate_decision_ms', 0):.0f} ms`",
                f"- Memory peak: `{self.memory.get('peak_mb', 0):.2f} MB` "
                f"(budget `{thresholds.get('max_memory_mb', 0):.0f} MB`)",
                "",
                f"Status: **{'pass' if self.passed else 'fail'}**",
            ]
        )
        if self.failures:
            lines.append("")
            lines.append("Failures:")
            for failure in self.failures:
                lines.append(f"- {failure}")
        lines.append("")
        return "\n".join(lines)


class GraphBenchmarkRunner:
    def __init__(
        self,
        *,
        node_count: int = DEFAULT_NODES,
        edge_count: int = DEFAULT_EDGES,
        samples: int = DEFAULT_SAMPLES,
        warmups: int = DEFAULT_WARMUPS,
        seed: int = DEFAULT_SEED,
        budget: Optional[PerformanceBudget] = None,
        clock: Callable[[], float] = time.perf_counter,
    ):
        self.node_count = _validated_integer("node_count", node_count, 1)
        self.edge_count = _validated_integer("edge_count", edge_count, 0)
        self.samples = _validated_integer("samples", samples, 1)
        self.warmups = _validated_integer("warmups", warmups, 0)
        self.seed = _validated_integer("seed", seed, -(2**63))
        self.budget = budget or PerformanceBudget.from_environment()
        self.clock = clock

    def _snapshot(self) -> Dict[str, Any]:
        return synthetic_snapshot(
            self.node_count, self.edge_count, seed=self.seed
        )

    def _plan(
        self,
        planner: Planner,
        graph: AssetGraph,
        findings: List[Dict[str, Any]],
        *,
        now: str,
        policy: ConfidencePolicy,
    ) -> Any:
        state = _BenchmarkState()
        profile = TargetProfile.infer("https://bench.example", findings)
        confidence = (
            confidence_map_from_graph(
                graph, findings, now=now, policy=policy
            )
            if findings
            else {}
        )
        return planner.plan(
            state,
            findings,
            profile,
            budget=None,
            detection_score={"score": 0.0},
            graph_confidence=confidence,
            graph=graph,
            now=now,
            confidence_policy=policy,
            graph_version=graph.graph_version,
            scope_fingerprint="benchmark",
        )

    def run(self) -> GraphBenchmarkReport:
        snapshot = self._snapshot()
        findings = _finding_fixtures(snapshot)
        policy = ConfidencePolicy()
        planner = Planner()
        now = DEFAULT_TIMESTAMP

        for _ in range(self.warmups):
            graph = AssetGraph.from_snapshot(snapshot)
            self._plan(planner, graph, findings, now=now, policy=policy)
            del graph
        gc.collect()

        cold_load: List[float] = []
        cold_plan: List[float] = []
        cold_total: List[float] = []
        warm_load: List[float] = []
        warm_plan: List[float] = []
        warm_total: List[float] = []
        planner_decision: List[float] = []
        for index in range(self.samples):
            gc.collect()
            clear_graph_caches()
            started = self.clock()
            graph = AssetGraph.from_snapshot(snapshot)
            loaded = self.clock()
            self._plan(planner, graph, findings, now=now, policy=policy)
            planned = self.clock()
            cold_load.append((loaded - started) * 1000.0)
            cold_plan.append((planned - loaded) * 1000.0)
            cold_total.append((planned - started) * 1000.0)
            del graph
            gc.collect()

            warm_started = self.clock()
            warm_graph = AssetGraph.from_snapshot(snapshot)
            warm_loaded = self.clock()
            self._plan(planner, warm_graph, findings, now=now, policy=policy)
            warm_planned = self.clock()
            warm_load.append((warm_loaded - warm_started) * 1000.0)
            warm_plan.append((warm_planned - warm_loaded) * 1000.0)
            warm_total.append((warm_planned - warm_started) * 1000.0)

            decision_state = _BenchmarkState()
            decision_profile = TargetProfile.infer(
                "https://bench.example", findings
            )
            confidence = (
                confidence_map_from_graph(
                    warm_graph, findings, now=now, policy=policy
                )
                if findings
                else {}
            )
            decision_started = self.clock()
            planner.plan(
                decision_state,
                findings,
                decision_profile,
                budget=None,
                detection_score={"score": 0.0},
                graph_confidence=confidence,
                graph=warm_graph,
                now=now,
                confidence_policy=policy,
                graph_version=warm_graph.graph_version,
                scope_fingerprint="benchmark",
            )
            planner_decision.append(
                (self.clock() - decision_started) * 1000.0
            )
            del warm_graph, decision_state, decision_profile, confidence
            gc.collect()

        gate_times = self._measure_gate()
        memory = self._measure_memory(snapshot)
        metrics = {
            "cold_load_ms": summarize_samples(cold_load),
            "warm_load_ms": summarize_samples(warm_load),
            "cold_plan_ms": summarize_samples(cold_plan),
            "warm_plan_ms": summarize_samples(warm_plan),
            "cold_load_plan_ms": summarize_samples(cold_total),
            "warm_load_plan_ms": summarize_samples(warm_total),
            "planner_decision_ms": summarize_samples(planner_decision),
            "gate_decision_ms": summarize_samples(gate_times),
        }
        failures = self._check_thresholds(metrics, memory)
        environment = {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "termux": is_termux(),
            "network": False,
        }
        thresholds = self.budget.to_dict()
        return GraphBenchmarkReport(
            nodes=self.node_count,
            edges=self.edge_count,
            samples=self.samples,
            warmups=self.warmups,
            seed=self.seed,
            environment=environment,
            thresholds=thresholds,
            metrics=metrics,
            memory=memory,
            failures=failures,
        )

    def _measure_gate(self) -> List[float]:
        timings: List[float] = []
        with tempfile.TemporaryDirectory(prefix="pentx-graph-bench-") as tempdir:
            gate = RiskGate(
                manager=RiskManager(),
                gate_absent=True,
                audit=GateAudit(Path(tempdir) / "gate-audit.jsonl"),
            )
            gate.evaluate("PASSIVE", "RECON", target="bench-warmup.example")
            for index in range(max(self.samples, 5)):
                target = f"bench-{index}.example"
                started = self.clock()
                decision = gate.evaluate("PASSIVE", "RECON", target=target)
                elapsed = (self.clock() - started) * 1000.0
                if not decision.allowed:
                    raise RuntimeError(
                        "benchmark gate denied a safe passive action: "
                        + "; ".join(decision.reasons)
                    )
                timings.append(elapsed)
        return timings

    def _measure_memory(self, snapshot: Dict[str, Any]) -> Dict[str, Any]:
        tracemalloc.start()
        try:
            graph = AssetGraph.from_snapshot(snapshot)
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return {
            "peak_mb": round(float(peak) / (1024.0 * 1024.0), 3),
            "current_mb": round(float(current) / (1024.0 * 1024.0), 3),
            "rss_peak_kb": int(rss),
            "nodes": len(graph.nodes()),
            "edges": len(graph.edges()),
        }

    def _check_thresholds(
        self,
        metrics: Dict[str, Dict[str, Any]],
        memory: Dict[str, Any],
    ) -> List[str]:
        failures: List[str] = []
        checks = (
            (
                "cold_load_plan_ms",
                "graph load+plan p95",
                metrics["cold_load_plan_ms"]["p95_ms"],
                self.budget.graph_load_plan_ms,
            ),
            (
                "planner_decision_ms",
                "planner decision p95",
                metrics["planner_decision_ms"]["p95_ms"],
                self.budget.planner_decision_ms,
            ),
            (
                "gate_decision_ms",
                "gate decision p95",
                metrics["gate_decision_ms"]["p95_ms"],
                self.budget.gate_decision_ms,
            ),
            (
                "memory_peak_mb",
                "graph memory peak",
                memory.get("peak_mb", 0.0),
                self.budget.max_memory_mb,
            ),
        )
        for name, label, value, limit in checks:
            if float(value) > float(limit):
                failures.append(
                    f"{label} {float(value):.3f} exceeds threshold {float(limit):.3f}"
                )
        return failures


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the synthetic asset-graph performance benchmark"
    )
    parser.add_argument(
        "--nodes", type=int, default=DEFAULT_NODES, help="synthetic node count"
    )
    parser.add_argument(
        "--edges", type=int, default=DEFAULT_EDGES, help="synthetic edge count"
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=DEFAULT_SAMPLES,
        help="measured iterations per operation",
    )
    parser.add_argument(
        "--warmups",
        type=int,
        default=DEFAULT_WARMUPS,
        help="unmeasured warm-up iterations",
    )
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_SEED, help="fixture seed"
    )
    parser.add_argument(
        "--budget-ms",
        type=float,
        default=None,
        help="override graph load+plan p95 budget in milliseconds",
    )
    parser.add_argument(
        "--planner-budget-ms",
        type=float,
        default=None,
        help="override planner decision p95 budget in milliseconds",
    )
    parser.add_argument(
        "--gate-budget-ms",
        type=float,
        default=None,
        help="override gate decision p95 budget in milliseconds",
    )
    parser.add_argument(
        "--max-memory-mb",
        type=float,
        default=None,
        help="override graph memory peak budget in MiB",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of Markdown",
    )
    parser.add_argument(
        "--output",
        help="write the report to this path instead of stdout",
    )
    parser.add_argument(
        "--json-output",
        help="also write the machine-readable JSON report to this path",
    )
    parser.add_argument(
        "--no-enforce",
        action="store_true",
        help="emit the report and exit 0 even when a threshold is exceeded",
    )
    args = parser.parse_args(argv)
    try:
        budget = PerformanceBudget.from_environment(
            graph_load_plan_ms=args.budget_ms,
            planner_decision_ms=args.planner_budget_ms,
            gate_decision_ms=args.gate_budget_ms,
            max_memory_mb=args.max_memory_mb,
        )
        runner = GraphBenchmarkRunner(
            node_count=args.nodes,
            edge_count=args.edges,
            samples=args.samples,
            warmups=args.warmups,
            seed=args.seed,
            budget=budget,
        )
        report = runner.run()
    except (ValueError, RuntimeError) as exc:
        print(f"graph benchmark failed: {exc}", file=sys.stderr)
        return 2
    text = (
        json.dumps(report.to_dict(), indent=2, sort_keys=True)
        if args.json
        else report.markdown()
    )
    if args.output:
        try:
            path = Path(args.output)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text.rstrip() + "\n")
        except OSError as exc:
            print(f"graph benchmark output failed: {exc}", file=sys.stderr)
            return 2
    else:
        print(text)
    if args.json_output:
        try:
            json_path = Path(args.json_output)
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(
                json.dumps(report.to_dict(), indent=2, sort_keys=True).rstrip()
                + "\n"
            )
        except OSError as exc:
            print(
                f"graph benchmark JSON output failed: {exc}", file=sys.stderr
            )
            return 2
    if report.failures and not args.no_enforce:
        print(
            "graph benchmark threshold failure:\n- "
            + "\n- ".join(report.failures),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
