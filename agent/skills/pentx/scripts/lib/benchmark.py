#!/usr/bin/env python3
"""Deterministic planner benchmark without network or external tools."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from action_registry import ActionRegistry
from coverage_matrix import CoverageMatrix, CoverageStatus
from planner import Planner
from target_profile import TargetProfile
from technique_card import TechniqueCard, catalog_for_registry


class _BenchmarkState:
    def __init__(self):
        self.completed_actions: List[str] = []
        self.action_history: List[Dict[str, Any]] = []

    def mark_completed(self, action_id: str) -> None:
        if action_id not in self.completed_actions:
            self.completed_actions.append(action_id)


def _confirmed_finding(host: str = "example.com") -> Dict[str, Any]:
    return {
        "key": f"{host}:443:sqli:SQLi",
        "host": host,
        "port": 443,
        "category": "sqli",
        "name": "SQLi",
        "severity": "Critical",
        "status": "Confirmed",
        "capability": "sqli",
        "evidence": {},
        "cvss": 9.8,
    }


@dataclass(frozen=True)
class BenchmarkScenario:
    name: str
    description: str = ""
    target: str = "https://example.com"
    findings: Tuple[Dict[str, Any], ...] = ()
    covered_actions: Tuple[str, ...] = ()
    discover_finding: bool = True
    max_steps: int = 8


@dataclass
class BenchmarkRun:
    scenario: str
    mode: str
    steps: List[str] = field(default_factory=list)
    terminal: bool = False
    coverage_percent: float = 0.0
    redundant_covered: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario": self.scenario,
            "mode": self.mode,
            "steps": list(self.steps),
            "terminal": bool(self.terminal),
            "coverage_percent": round(float(self.coverage_percent), 2),
            "redundant_covered": int(self.redundant_covered),
        }


@dataclass
class BenchmarkReport:
    scenarios: List[str]
    runs: List[BenchmarkRun]

    def summary(self) -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        for mode in ("linear", "coverage"):
            rows = [run for run in self.runs if run.mode == mode]
            summary[mode] = {
                "runs": len(rows),
                "actions": sum(len(run.steps) for run in rows),
                "redundant_covered": sum(run.redundant_covered for run in rows),
                "terminal": sum(1 for run in rows if run.terminal),
                "avg_coverage_percent": round(
                    sum(run.coverage_percent for run in rows) / len(rows), 2
                )
                if rows
                else 0.0,
            }
        summary["saved_actions"] = (
            summary["linear"]["actions"] - summary["coverage"]["actions"]
        )
        return summary

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenarios": list(self.scenarios),
            "runs": [run.to_dict() for run in self.runs],
            "summary": self.summary(),
        }

    def markdown(self) -> str:
        lines = [
            "# Planner Benchmark",
            "",
            "Deterministic comparison of registry order versus coverage-aware routing.",
            "",
            "| Scenario | Mode | Actions | Redundant covered | Terminal | Coverage |",
            "|---|---|---|---|---|---|",
        ]
        for run in self.runs:
            actions = " -> ".join(run.steps) or "(none)"
            lines.append(
                f"| `{run.scenario}` | `{run.mode}` | {actions} | "
                f"{run.redundant_covered} | "
                f"{'yes' if run.terminal else 'no'} | "
                f"{run.coverage_percent:.0f}% |"
            )
        summary = self.summary()
        lines.extend(
            [
                "",
                "## Summary",
                "",
                "| Mode | Runs | Actions | Redundant covered | Terminal | Avg coverage |",
                "|---|---|---|---|---|---|",
            ]
        )
        for mode in ("linear", "coverage"):
            row = summary[mode]
            lines.append(
                f"| `{mode}` | {row['runs']} | {row['actions']} | "
                f"{row['redundant_covered']} | {row['terminal']} | "
                f"{row['avg_coverage_percent']:.0f}% |"
            )
        lines.append(
            f"\nCoverage-aware routing saved **{summary['saved_actions']}** action(s) "
            "across the benchmark scenarios."
        )
        lines.append("")
        return "\n".join(lines)


def default_scenarios() -> List[BenchmarkScenario]:
    return [
        BenchmarkScenario(
            name="fresh-web",
            description="Fresh web mission without confirmed findings",
            discover_finding=False,
        ),
        BenchmarkScenario(
            name="resume-covered",
            description="Resume with recon and scanning already covered",
            covered_actions=("recon.surface", "scan.discovery"),
        ),
        BenchmarkScenario(
            name="confirmed-sqli",
            description="Confirmed SQL injection unlocks exploitation validation",
            findings=(_confirmed_finding(),),
        ),
    ]


class BenchmarkRunner:
    def __init__(
        self,
        registry: Optional[ActionRegistry] = None,
        cards: Optional[Iterable[TechniqueCard]] = None,
    ):
        self.registry = registry or ActionRegistry()
        self.cards = tuple(
            cards if cards is not None else catalog_for_registry(self.registry)
        )

    def _profile(self, scenario: BenchmarkScenario) -> TargetProfile:
        return TargetProfile.infer(
            scenario.target,
            list(scenario.findings),
        )

    def _coverage(
        self,
        scenario: BenchmarkScenario,
        profile: TargetProfile,
    ) -> CoverageMatrix:
        coverage = CoverageMatrix.from_cards(self.cards, profile)
        for action_id in scenario.covered_actions:
            coverage.mark_action(
                action_id,
                CoverageStatus.COVERED,
                reason="benchmark fixture",
            )
        return coverage

    def run(self, scenario: BenchmarkScenario, mode: str) -> BenchmarkRun:
        if mode not in ("linear", "coverage"):
            raise ValueError("mode must be linear or coverage")
        profile = self._profile(scenario)
        coverage = self._coverage(scenario, profile)
        planner = Planner(self.registry, cards=self.cards)
        state = _BenchmarkState()
        findings = [dict(item) for item in scenario.findings]
        steps: List[str] = []
        redundant = 0
        terminal = False
        for _ in range(max(1, int(scenario.max_steps))):
            if mode == "linear":
                action = planner.next_action(state, findings)
            else:
                action = planner.next_action(
                    state,
                    findings,
                    profile,
                    coverage,
                )
            if action is None:
                break
            if action.action_id in scenario.covered_actions:
                redundant += 1
            steps.append(action.action_id)
            state.mark_completed(action.action_id)
            coverage.mark_action(
                action.action_id,
                CoverageStatus.COVERED,
                reason=f"{mode} benchmark",
            )
            if action.terminal:
                terminal = True
                break
            if (
                action.action_id == "vuln.assess"
                and scenario.discover_finding
                and not any(
                    item.get("status") == "Confirmed" for item in findings
                )
            ):
                findings.append(_confirmed_finding())
        return BenchmarkRun(
            scenario=scenario.name,
            mode=mode,
            steps=steps,
            terminal=terminal,
            coverage_percent=coverage.percent(),
            redundant_covered=redundant,
        )

    def compare(
        self,
        scenarios: Optional[Iterable[BenchmarkScenario]] = None,
    ) -> BenchmarkReport:
        selected = list(scenarios if scenarios is not None else default_scenarios())
        runs: List[BenchmarkRun] = []
        for scenario in selected:
            for mode in ("linear", "coverage"):
                runs.append(self.run(scenario, mode))
        return BenchmarkReport(
            scenarios=[scenario.name for scenario in selected],
            runs=runs,
        )
