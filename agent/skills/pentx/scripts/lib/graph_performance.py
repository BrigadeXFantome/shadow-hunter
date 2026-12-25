#!/usr/bin/env python3
"""Performance budgets for graph loading, planning, and gate decisions."""

from __future__ import annotations

import math
import os
from pathlib import Path
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple


CI_GRAPH_LOAD_PLAN_BUDGET_MS = 750.0
TERMUX_GRAPH_LOAD_PLAN_BUDGET_MS = 1000.0
PLANNER_DECISION_BUDGET_MS = 100.0
GATE_DECISION_BUDGET_MS = 20.0
DEFAULT_MAX_MEMORY_MB = 512.0


def _env_number(
    environ: Mapping[str, str],
    name: str,
    default: float,
    *,
    minimum: float = 0.001,
) -> float:
    raw = environ.get(name, "").strip()
    if not raw:
        return float(default)
    try:
        value = float(raw)
    except ValueError:
        return float(default)
    if not math.isfinite(value) or value < minimum:
        return float(default)
    return value


def is_termux(environ: Optional[Mapping[str, str]] = None) -> bool:
    if environ is None or environ is os.environ:
        active: Mapping[str, str] = os.environ
        auto = True
    else:
        active = environ
        auto = False
    prefix = str(active.get("PREFIX", "") or "")
    if (
        active.get("TERMUX_VERSION")
        or "com.termux" in prefix
        or "/data/data/com.termux/" in prefix
    ):
        return True
    if not auto:
        return False
    try:
        return Path("/data/data/com.termux/files/usr").exists()
    except OSError:
        return False


def default_graph_load_plan_budget_ms(
    environ: Optional[Mapping[str, str]] = None,
) -> float:
    return (
        TERMUX_GRAPH_LOAD_PLAN_BUDGET_MS
        if is_termux(environ)
        else CI_GRAPH_LOAD_PLAN_BUDGET_MS
    )


@dataclass(frozen=True)
class PerformanceBudget:
    graph_load_plan_ms: float
    planner_decision_ms: float = PLANNER_DECISION_BUDGET_MS
    gate_decision_ms: float = GATE_DECISION_BUDGET_MS
    max_memory_mb: float = DEFAULT_MAX_MEMORY_MB
    enforce_degraded: bool = True

    def __post_init__(self) -> None:
        for name in (
            "graph_load_plan_ms",
            "planner_decision_ms",
            "gate_decision_ms",
            "max_memory_mb",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(float(value))
                or float(value) <= 0.0
            ):
                raise ValueError(f"{name} must be a positive number")

    @classmethod
    def from_environment(
        cls,
        environ: Optional[Mapping[str, str]] = None,
        *,
        graph_load_plan_ms: Optional[float] = None,
        planner_decision_ms: Optional[float] = None,
        gate_decision_ms: Optional[float] = None,
        max_memory_mb: Optional[float] = None,
    ) -> "PerformanceBudget":
        active = os.environ if environ is None else environ
        return cls(
            graph_load_plan_ms=float(
                graph_load_plan_ms
                if graph_load_plan_ms is not None
                else _env_number(
                    active,
                    "PENTX_GRAPH_LOAD_PLAN_BUDGET_MS",
                    default_graph_load_plan_budget_ms(active),
                )
            ),
            planner_decision_ms=float(
                planner_decision_ms
                if planner_decision_ms is not None
                else _env_number(
                    active,
                    "PENTX_PLANNER_DECISION_BUDGET_MS",
                    PLANNER_DECISION_BUDGET_MS,
                )
            ),
            gate_decision_ms=float(
                gate_decision_ms
                if gate_decision_ms is not None
                else _env_number(
                    active,
                    "PENTX_GATE_DECISION_BUDGET_MS",
                    GATE_DECISION_BUDGET_MS,
                )
            ),
            max_memory_mb=float(
                max_memory_mb
                if max_memory_mb is not None
                else _env_number(
                    active,
                    "PENTX_GRAPH_MAX_MEMORY_MB",
                    DEFAULT_MAX_MEMORY_MB,
                )
            ),
        )

    def graph_exceeded(
        self, load_ms: float, plan_ms: float = 0.0
    ) -> Tuple[bool, str]:
        load_value = max(0.0, float(load_ms))
        plan_value = max(0.0, float(plan_ms))
        total = load_value + plan_value
        if total <= self.graph_load_plan_ms:
            return False, ""
        return (
            True,
            "graph load+plan "
            f"{total:.1f} ms exceeds budget {self.graph_load_plan_ms:.1f} ms",
        )

    def planner_exceeded(self, plan_ms: float) -> Tuple[bool, str]:
        value = max(0.0, float(plan_ms))
        if value <= self.planner_decision_ms:
            return False, ""
        return (
            True,
            f"planner decision {value:.1f} ms exceeds budget "
            f"{self.planner_decision_ms:.1f} ms",
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "graph_load_plan_ms": float(self.graph_load_plan_ms),
            "planner_decision_ms": float(self.planner_decision_ms),
            "gate_decision_ms": float(self.gate_decision_ms),
            "max_memory_mb": float(self.max_memory_mb),
            "enforce_degraded": bool(self.enforce_degraded),
        }
