#!/usr/bin/env python3
"""Run the deterministic planner benchmark and print JSON or Markdown."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from benchmark import BenchmarkRunner, default_scenarios


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare phase-order and coverage-aware planners offline"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON instead of Markdown",
    )
    parser.add_argument(
        "--output",
        help="Write the report to this path instead of stdout",
    )
    args = parser.parse_args()
    report = BenchmarkRunner().compare(default_scenarios())
    text = (
        json.dumps(report.to_dict(), indent=2, sort_keys=True)
        if args.json
        else report.markdown()
    )
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.rstrip() + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
