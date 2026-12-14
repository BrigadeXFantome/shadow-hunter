#!/usr/bin/env python3
"""Replay recorded mission decisions through the current planner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from action_registry import ActionRegistry
from coverage_matrix import CoverageMatrix
from mission_trace import TraceData, load_trace
from planner import Planner
from skill_pack import SkillPackRegistry
from target_profile import TargetProfile


TRACE_VARIANTS = ("coverage", "linear")


def normalize_variants(variants: Any) -> List[str]:
    if variants is None:
        return ["coverage"]
    if isinstance(variants, str):
        raw_items = variants.split(",")
    else:
        raw_items = list(variants)
    selected: List[str] = []
    for item in raw_items:
        name = str(item).strip().lower()
        if not name:
            continue
        if name not in TRACE_VARIANTS:
            raise ValueError(
                f"unknown trace variant: {name} "
                f"(expected one of: {', '.join(TRACE_VARIANTS)})"
            )
        if name not in selected:
            selected.append(name)
    if not selected:
        raise ValueError("at least one trace variant is required")
    return selected


@dataclass
class TraceReplayStep:
    iteration: int
    recorded_action: str
    planned_action: str
    match: bool
    coverage_percent: float = 0.0
    terminal: bool = False
    result_status: str = ""
    result_reason: str = ""
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "iteration": int(self.iteration),
            "recorded_action": self.recorded_action,
            "planned_action": self.planned_action,
            "match": bool(self.match),
            "coverage_percent": round(float(self.coverage_percent), 2),
            "terminal": bool(self.terminal),
            "result_status": self.result_status,
            "result_reason": self.result_reason,
            "error": self.error,
        }


@dataclass
class TraceReplayReport:
    trace: str
    header: Dict[str, Any]
    variant: str = "coverage"
    steps: List[TraceReplayStep] = field(default_factory=list)

    def summary(self) -> Dict[str, Any]:
        decisions = len(self.steps)
        matches = sum(1 for step in self.steps if step.match)
        errors = [
            {"iteration": step.iteration, "error": step.error}
            for step in self.steps
            if step.error
        ]
        coverage = self.steps[-1].coverage_percent if self.steps else 0.0
        return {
            "trace": self.trace,
            "variant": self.variant,
            "target": str(self.header.get("target", "")),
            "goal": str(self.header.get("goal", "")),
            "skill_packs": [
                str(item) for item in (self.header.get("skill_packs", []) or [])
            ],
            "decisions": decisions,
            "matches": matches,
            "mismatches": decisions - matches,
            "match_rate": round(matches * 100.0 / decisions, 2) if decisions else 0.0,
            "coverage_percent": round(float(coverage), 2),
            "terminal": any(step.terminal for step in self.steps),
            "errors": errors,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace": self.trace,
            "header": dict(self.header),
            "summary": self.summary(),
            "steps": [step.to_dict() for step in self.steps],
        }

    def markdown(self) -> str:
        summary = self.summary()
        lines = [
            "# Trace Replay Benchmark",
            "",
            f"- **Trace:** `{self.trace}`",
            f"- **Target:** `{summary['target']}`",
            f"- **Goal:** `{summary['goal']}`",
            f"- **Skill packs:** {', '.join(summary['skill_packs']) or '(none)'}",
            f"- **Variant:** `{self.variant}`",
            "",
            "| Iteration | Recorded | Replayed | Match | Coverage | Result |",
            "|---|---|---|---|---|---|",
        ]
        for step in self.steps:
            recorded = f"`{step.recorded_action}`" if step.recorded_action else "(none)"
            planned = f"`{step.planned_action}`" if step.planned_action else "(none)"
            result = step.error or step.result_status or "-"
            lines.append(
                f"| {step.iteration} | {recorded} | {planned} | "
                f"{'yes' if step.match else 'no'} | "
                f"{step.coverage_percent:.0f}% | {result} |"
            )
        lines.extend(
            [
                "",
                "## Summary",
                "",
                "| Decisions | Matches | Mismatches | Match rate | Coverage | Terminal |",
                "|---|---|---|---|---|---|",
                f"| {summary['decisions']} | {summary['matches']} | "
                f"{summary['mismatches']} | {summary['match_rate']:.0f}% | "
                f"{summary['coverage_percent']:.0f}% | "
                f"{'yes' if summary['terminal'] else 'no'} |",
                "",
                f"Trace replay matched **{summary['matches']}/{summary['decisions']}** "
                "recorded decision(s).",
                "",
            ]
        )
        if summary["errors"]:
            lines.append("## Replay Errors")
            lines.append("")
            for item in summary["errors"]:
                lines.append(f"- iteration {item['iteration']}: {item['error']}")
            lines.append("")
        return "\n".join(lines)


@dataclass
class TraceVariantReport:
    trace: str
    header: Dict[str, Any]
    variants: List[str] = field(default_factory=list)
    reports: Dict[str, TraceReplayReport] = field(default_factory=dict)

    def _iterations(self) -> List[int]:
        iterations = set()
        for name in self.variants:
            report = self.reports.get(name)
            if report is not None:
                iterations.update(step.iteration for step in report.steps)
        return sorted(iterations)

    def _step(
        self, variant: str, iteration: int
    ) -> Optional[TraceReplayStep]:
        report = self.reports.get(variant)
        if report is None:
            return None
        for step in report.steps:
            if step.iteration == iteration:
                return step
        return None

    def summary(self) -> Dict[str, Any]:
        first = self.reports.get(self.variants[0]) if self.variants else None
        header = first.header if first is not None else self.header
        return {
            "trace": self.trace,
            "target": str(header.get("target", "")),
            "goal": str(header.get("goal", "")),
            "skill_packs": [
                str(item) for item in (header.get("skill_packs", []) or [])
            ],
            "variants": [
                self.reports[name].summary()
                for name in self.variants
                if name in self.reports
            ],
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace": self.trace,
            "header": dict(self.header),
            "summary": self.summary(),
            "variants": [
                self.reports[name].to_dict()
                for name in self.variants
                if name in self.reports
            ],
        }

    def markdown(self) -> str:
        summary = self.summary()
        lines = [
            "# Trace Variant Benchmark",
            "",
            f"- **Trace:** `{self.trace}`",
            f"- **Target:** `{summary['target']}`",
            f"- **Goal:** `{summary['goal']}`",
            f"- **Skill packs:** {', '.join(summary['skill_packs']) or '(none)'}",
            f"- **Variants:** {', '.join(self.variants)}",
            "",
        ]
        header_cells = ["Iteration", "Recorded"] + [
            f"`{name}`" for name in self.variants
        ]
        lines.append("| " + " | ".join(header_cells) + " |")
        lines.append("|" + "---|" * len(header_cells))
        for iteration in self._iterations():
            recorded = ""
            for name in self.variants:
                step = self._step(name, iteration)
                if step is not None and step.recorded_action:
                    recorded = step.recorded_action
                    break
            cells = [
                str(iteration),
                f"`{recorded}`" if recorded else "(none)",
            ]
            for name in self.variants:
                step = self._step(name, iteration)
                if step is None:
                    cells.append("-")
                    continue
                planned = (
                    f"`{step.planned_action}`"
                    if step.planned_action
                    else "(none)"
                )
                outcome = "match" if step.match else "mismatch"
                if step.error:
                    outcome = f"{outcome}; error"
                cells.append(f"{planned} ({outcome})")
            lines.append("| " + " | ".join(cells) + " |")
        lines.extend(
            [
                "",
                "## Summary",
                "",
                "| Variant | Decisions | Matches | Mismatches | Match rate | Coverage | Terminal |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for row in summary["variants"]:
            lines.append(
                f"| `{row['variant']}` | {row['decisions']} | {row['matches']} | "
                f"{row['mismatches']} | {row['match_rate']:.0f}% | "
                f"{row['coverage_percent']:.0f}% | "
                f"{'yes' if row['terminal'] else 'no'} |"
            )
        lines.extend(
            [
                "",
                "## Action Sequences",
                "",
                "| Variant | Actions |",
                "|---|---|",
            ]
        )
        for name in self.variants:
            report = self.reports[name]
            sequence = " -> ".join(
                f"`{step.planned_action or '(none)'}`" for step in report.steps
            ) or "(none)"
            lines.append(f"| `{name}` | {sequence} |")
        errors_by_variant = [
            (row["variant"], row["errors"])
            for row in summary["variants"]
            if row["errors"]
        ]
        if errors_by_variant:
            lines.extend(["", "## Replay Errors", ""])
            for name, errors in errors_by_variant:
                lines.append(f"### `{name}`")
                lines.append("")
                for item in errors:
                    lines.append(
                        f"- iteration {item['iteration']}: {item['error']}"
                    )
                lines.append("")
        return "\n".join(lines)


@dataclass
class _ReplayState:
    completed_actions: List[str] = field(default_factory=list)
    safe_mode: bool = False
    no_exploit: bool = False
    human_authorization: Optional[Dict[str, Any]] = None
    human_authorizations: List[Dict[str, Any]] = field(default_factory=list)


class TraceBenchmarkRunner:
    def __init__(self) -> None:
        self._registries: Dict[tuple, tuple] = {}

    def _planner(self, header: Dict[str, Any]):
        packs = tuple(
            str(item) for item in (header.get("skill_packs", []) or []) if str(item)
        )
        key = packs or ("core",)
        cached = self._registries.get(key)
        if cached is not None:
            return cached
        base = ActionRegistry()
        pack_registry = SkillPackRegistry(base)
        resolved = pack_registry.resolve(list(key))
        registry = ActionRegistry(base.all() + pack_registry.actions_for(resolved))
        cards = pack_registry.cards_for(resolved)
        planner = Planner(registry, cards=cards)
        self._registries[key] = (planner, registry)
        return planner, registry

    def replay(
        self, path: Any, variant: str = "coverage"
    ) -> TraceReplayReport:
        selected = normalize_variants(variant)
        if len(selected) != 1:
            raise ValueError(
                "replay() accepts exactly one variant; "
                "use replay_variants() to compare variants"
            )
        name = selected[0]
        return self.replay_variants(path, [name]).reports[name]

    def replay_variants(
        self, path: Any, variants: Any = None
    ) -> TraceVariantReport:
        selected = normalize_variants(variants)
        data = load_trace(path)
        planner, registry = self._planner(data.header)
        reports: Dict[str, TraceReplayReport] = {}
        for variant in selected:
            steps = [
                self._replay_decision(
                    planner,
                    registry,
                    data,
                    decision,
                    index,
                    variant,
                )
                for index, decision in enumerate(data.decisions, start=1)
            ]
            reports[variant] = TraceReplayReport(
                trace=str(data.path),
                header=dict(data.header),
                variant=variant,
                steps=steps,
            )
        return TraceVariantReport(
            trace=str(data.path),
            header=dict(data.header),
            variants=list(selected),
            reports=reports,
        )

    def _replay_decision(
        self,
        planner: Planner,
        registry: ActionRegistry,
        data: TraceData,
        decision: Dict[str, Any],
        fallback_iteration: int,
        variant: str = "coverage",
    ) -> TraceReplayStep:
        try:
            iteration = int(decision.get("iteration", fallback_iteration) or fallback_iteration)
        except (TypeError, ValueError):
            iteration = fallback_iteration
        action = decision.get("action") or {}
        recorded = str(
            decision.get("action_id")
            or (action.get("action_id") if isinstance(action, dict) else "")
            or ""
        )
        raw_state = decision.get("state") or {}
        state = _ReplayState(
            completed_actions=[
                str(item) for item in (raw_state.get("completed_actions", []) or [])
            ],
            safe_mode=bool(raw_state.get("safe_mode", False)),
            no_exploit=bool(raw_state.get("no_exploit", False)),
            human_authorization=raw_state.get("human_authorization"),
            human_authorizations=list(raw_state.get("human_authorizations", []) or []),
        )
        findings = [
            item for item in (decision.get("findings", []) or []) if isinstance(item, dict)
        ]
        profile_raw = decision.get("profile") or {}
        coverage_raw = decision.get("coverage") or {}
        profile = (
            TargetProfile.from_dict(profile_raw)
            if isinstance(profile_raw, dict) and profile_raw
            else None
        )
        coverage = (
            CoverageMatrix.from_dict(coverage_raw)
            if isinstance(coverage_raw, dict) and coverage_raw
            else None
        )
        error = ""
        planned_action = ""
        try:
            if variant == "linear":
                planned = planner.next_action(state, findings)
            else:
                planned = planner.next_action(state, findings, profile, coverage)
            planned_action = str(getattr(planned, "action_id", "") or "")
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        if not recorded:
            error = error or "decision has no recorded action"
        elif registry.get(recorded) is None:
            error = error or f"recorded action not in replay registry: {recorded}"
        result = data.results.get(iteration) or {}
        result_payload = result.get("result") or {}
        if not isinstance(result_payload, dict):
            result_payload = {}
        result_coverage_raw = result.get("coverage") or {}
        result_coverage = (
            CoverageMatrix.from_dict(result_coverage_raw)
            if isinstance(result_coverage_raw, dict) and result_coverage_raw
            else None
        )
        coverage_percent = (
            result_coverage.percent()
            if result_coverage is not None
            else (coverage.percent() if coverage is not None else 0.0)
        )
        return TraceReplayStep(
            iteration=iteration,
            recorded_action=recorded,
            planned_action=planned_action,
            match=bool(recorded) and planned_action == recorded and not error,
            coverage_percent=coverage_percent,
            terminal=bool(
                registry.get(recorded) is not None
                and registry.get(recorded).terminal
            ),
            result_status=str(result_payload.get("status", "") or ""),
            result_reason=str(
                result_payload.get("reason")
                or result_payload.get("error")
                or ""
            ),
            error=error,
        )
