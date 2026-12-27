#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

LEGACY_WRAPPERS = (
    "lib/phase_recon.py",
    "lib/phase_scan.py",
    "lib/phase_vuln.py",
    "lib/phase_exploit.py",
    "lib/owscan_wrapper.py",
    "lib/tool_manager.py",
)
PENTX_COMMON = "lib/pentx_common.py"
WRAPPER_AGGREGATE_FLOOR = 70
WRAPPER_MODULE_FLOOR = 60
PENTX_COMMON_FLOOR = 75


class CoverageReportError(ValueError):
    pass


@dataclass(frozen=True)
class ModuleCoverage:
    module: str
    covered: int
    statements: int

    @property
    def percent(self) -> float:
        if self.statements <= 0:
            raise CoverageReportError(f"module {self.module} has no statements")
        return self.covered / self.statements * 100.0

    def meets(self, floor: int) -> bool:
        if self.statements <= 0:
            return False
        return self.covered * 100 >= floor * self.statements

    @classmethod
    def from_entry(cls, module: str, entry: Any) -> "ModuleCoverage":
        if not isinstance(entry, dict):
            raise CoverageReportError(f"invalid coverage entry for {module}")
        summary = entry.get("summary")
        if not isinstance(summary, dict):
            raise CoverageReportError(f"missing summary for {module}")
        covered = summary.get("covered_lines")
        statements = summary.get("num_statements")
        if (
            not isinstance(covered, int)
            or isinstance(covered, bool)
            or not isinstance(statements, int)
            or isinstance(statements, bool)
        ):
            raise CoverageReportError(f"invalid coverage counts for {module}")
        if covered < 0 or statements <= 0 or covered > statements:
            raise CoverageReportError(f"out-of-range coverage counts for {module}")
        return cls(module=module, covered=covered, statements=statements)


@dataclass(frozen=True)
class CoverageEvaluation:
    wrappers: tuple[ModuleCoverage, ...]
    common: ModuleCoverage

    @property
    def aggregate(self) -> ModuleCoverage:
        return ModuleCoverage(
            module="six legacy wrappers aggregate",
            covered=sum(item.covered for item in self.wrappers),
            statements=sum(item.statements for item in self.wrappers),
        )

    def failures(self) -> list[str]:
        failures = []
        for item in self.wrappers:
            if not item.meets(WRAPPER_MODULE_FLOOR):
                failures.append(
                    f"{item.module}: {item.percent:.1f}% < "
                    f"{WRAPPER_MODULE_FLOOR}% per-module floor"
                )
        aggregate = self.aggregate
        if not aggregate.meets(WRAPPER_AGGREGATE_FLOOR):
            failures.append(
                f"six legacy wrappers aggregate: {aggregate.percent:.1f}% < "
                f"{WRAPPER_AGGREGATE_FLOOR}% aggregate floor"
            )
        if not self.common.meets(PENTX_COMMON_FLOOR):
            failures.append(
                f"{self.common.module}: {self.common.percent:.1f}% < "
                f"{PENTX_COMMON_FLOOR}% separate floor"
            )
        return failures

    @property
    def ok(self) -> bool:
        return not self.failures()

    def markdown_report(self) -> str:
        lines = [
            "# D3c legacy coverage report",
            "",
            "| Scope | Covered | Statements | Coverage | Floor | Status |",
            "|---|---:|---:|---:|---:|---|",
        ]
        for item in self.wrappers:
            lines.append(self._row(f"`{item.module}`", item, WRAPPER_MODULE_FLOOR))
        lines.append(
            self._row("Six legacy wrappers aggregate", self.aggregate, WRAPPER_AGGREGATE_FLOOR)
        )
        lines.append(
            self._row(
                f"`{self.common.module}` (separate report)",
                self.common,
                PENTX_COMMON_FLOOR,
            )
        )
        failures = self.failures()
        lines.append("")
        if failures:
            lines.append("Result: **FAIL**")
            lines.extend(f"- {failure}" for failure in failures)
        else:
            lines.append("Result: **PASS**")
        return "\n".join(lines)

    @staticmethod
    def _row(label: str, item: ModuleCoverage, floor: int) -> str:
        status = "PASS" if item.meets(floor) else "FAIL"
        return (
            f"| {label} | {item.covered} | {item.statements} | "
            f"{item.percent:.1f}% | >= {floor}% | {status} |"
        )


def _normalize_path(value: str) -> str:
    return value.replace("\\", "/")


def _entry_for(files: dict[str, Any], module: str) -> Any:
    if module in files:
        return files[module]
    matches = [
        value for path, value in files.items() if path.endswith("/" + module)
    ]
    if not matches:
        raise CoverageReportError(f"missing module in coverage report: {module}")
    if len(matches) > 1:
        raise CoverageReportError(f"ambiguous coverage entries for {module}")
    return matches[0]


def evaluate_report(payload: Any) -> CoverageEvaluation:
    if not isinstance(payload, dict):
        raise CoverageReportError("coverage report must be a JSON object")
    raw_files = payload.get("files")
    if not isinstance(raw_files, dict):
        raise CoverageReportError("coverage report is missing files")
    files = {
        _normalize_path(str(path)): value for path, value in raw_files.items()
    }
    wrappers = tuple(
        ModuleCoverage.from_entry(module, _entry_for(files, module))
        for module in LEGACY_WRAPPERS
    )
    common = ModuleCoverage.from_entry(PENTX_COMMON, _entry_for(files, PENTX_COMMON))
    return CoverageEvaluation(wrappers=wrappers, common=common)


def load_report(path: Path) -> CoverageEvaluation:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CoverageReportError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CoverageReportError(f"invalid JSON in {path}: {exc}") from exc
    return evaluate_report(payload)


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate D3c legacy wrapper coverage floors."
    )
    parser.add_argument("report", type=Path, help="Coverage JSON report path.")
    parser.add_argument(
        "--markdown",
        type=Path,
        help="Write the Markdown coverage report to this path.",
    )
    args = parser.parse_args(argv)
    try:
        evaluation = load_report(args.report)
    except CoverageReportError as exc:
        print(f"D3c coverage report error: {exc}", file=sys.stderr)
        return 2
    report = evaluation.markdown_report()
    print(report)
    if args.markdown is not None:
        try:
            args.markdown.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"D3c coverage report write error: {exc}", file=sys.stderr)
            return 2
    failures = evaluation.failures()
    if failures:
        print("D3c coverage floors failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
