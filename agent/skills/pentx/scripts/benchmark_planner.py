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
from trace_benchmark import (
    TRACE_VARIANTS,
    TraceBenchmarkRunner,
    normalize_pack_profiles,
    normalize_variants,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare planners or replay a recorded mission trace offline"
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
    parser.add_argument(
        "--trace",
        help="Replay a mission trace.jsonl file or session directory",
    )
    parser.add_argument(
        "--variants",
        help=(
            "Comma-separated planner variants to compare on a recorded trace: "
            f"{','.join(TRACE_VARIANTS)} (default: coverage)"
        ),
    )
    parser.add_argument(
        "--packs",
        help=(
            "Compare skill-pack profiles on a recorded trace: comma-separated "
            "recorded, all, pack names or + combinations "
            "(e.g. recorded,core,web,core+web)"
        ),
    )
    args = parser.parse_args()
    if args.variants and not args.trace:
        print("--variants requires --trace", file=sys.stderr)
        return 2
    if args.packs and not args.trace:
        print("--packs requires --trace", file=sys.stderr)
        return 2
    if args.trace:
        try:
            variants = normalize_variants(args.variants or ["coverage"])
            profiles = normalize_pack_profiles(args.packs)
            runner = TraceBenchmarkRunner()
            if len(variants) == 1 and len(profiles) == 1:
                report = runner.replay(
                    args.trace,
                    variant=variants[0],
                    packs=args.packs,
                )
            else:
                report = runner.replay_variants(
                    args.trace,
                    variants,
                    packs=args.packs,
                )
        except (OSError, ValueError) as exc:
            print(f"trace replay failed: {exc}", file=sys.stderr)
            return 2
    else:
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
