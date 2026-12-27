#!/usr/bin/env python3
"""Operator CLI for storage retention status, graph compaction, and prune."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import autonomy_mode
import pentx_common
from graph_events import GraphError
from storage_retention import (
    OpsLogError,
    RetentionAuditError,
    StorageRetentionConfig,
    StorageRetentionConfigError,
    format_storage_retention_status,
    resolve_storage_retention_config,
)


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))


def _add_common_options(command: argparse.ArgumentParser) -> None:
    command.add_argument("--config", default=None, metavar="PATH")
    command.add_argument("--ops-log-segment-bytes", default=None)
    command.add_argument("--ops-log-keep-archives", default=None)
    command.add_argument("--graph-compact-threshold-bytes", default=None)
    command.add_argument("--json", action="store_true")


def build_storage_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pentx storage",
        description="Inspect retention configuration and run audited storage maintenance",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    status = commands.add_parser(
        "status", help="show effective retention configuration (read-only)"
    )
    _add_common_options(status)

    compact = commands.add_parser(
        "compact", help="explicitly compact the active graph event tail"
    )
    _add_common_options(compact)
    compact.add_argument("--mission-dir", required=True)
    compact.add_argument("--confirm", action="store_true")
    compact.add_argument("--actor", default="operator")

    prune = commands.add_parser(
        "prune", help="explicitly prune verified orphan evidence and expired proposals"
    )
    _add_common_options(prune)
    prune.add_argument("--mission-dir", required=True)
    prune.add_argument("--confirm", action="store_true")
    prune.add_argument("--include-referenced", action="store_true")
    prune.add_argument("--actor", default="operator")
    return parser


def _config(args: argparse.Namespace) -> StorageRetentionConfig:
    overrides: Dict[str, Any] = {}
    for field_name in (
        "ops_log_segment_bytes",
        "ops_log_keep_archives",
        "graph_compact_threshold_bytes",
    ):
        value = getattr(args, field_name, None)
        if value is not None:
            overrides[field_name] = value
    return resolve_storage_retention_config(
        overrides,
        config_path=getattr(args, "config", None),
    )


def _mission_context(raw_mission_dir: Any) -> tuple[Path, Path, str]:
    mission_dir = autonomy_mode.resolve_mission_dir(raw_mission_dir)
    state: Dict[str, Any] = {}
    state_path = mission_dir / "state.json"
    if state_path.exists():
        try:
            parsed = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                state = parsed
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("mission state is unreadable or invalid") from exc
    mission_id = str(state.get("mission_id", "") or "").strip()
    out_dir_value = state.get("out_dir")
    if isinstance(out_dir_value, str) and out_dir_value.strip():
        out_dir = Path(out_dir_value)
    elif mission_dir.name == "mission":
        out_dir = mission_dir.parent
    else:
        out_dir = mission_dir
    return mission_dir, out_dir, mission_id


def _run_compact(args: argparse.Namespace, config: StorageRetentionConfig) -> int:
    if not args.confirm:
        raise ValueError("explicit --confirm is required")
    mission_dir, _out_dir, mission_id = _mission_context(args.mission_dir)
    if not mission_dir.is_dir():
        raise ValueError("mission directory does not exist")
    if not mission_id:
        raise ValueError("mission state is missing mission_id")
    from graph_events import GRAPH_EVENTS_FILENAME
    from graph_loader import DEFAULT_SNAPSHOT_FILENAME, GraphLoader

    graph_dir = mission_dir / "graph"
    loader = GraphLoader(
        graph_dir / GRAPH_EVENTS_FILENAME,
        graph_dir / DEFAULT_SNAPSHOT_FILENAME,
        mission_id=mission_id,
        actor=args.actor or "operator",
        retention_config=config,
        retention_path=mission_dir / "retention.jsonl",
    )
    result = loader.compact(force=True, reason="explicit")
    if args.json:
        _print_json(result)
    else:
        compacted = "yes" if result.get("compacted") else "no"
        print(
            f"Graph compaction: compacted={compacted} "
            f"reason={result.get('reason', '')}"
        )
        if result.get("archive"):
            print(f"Archive: {result['archive']}")
        print(f"Retention audit: {mission_dir / 'retention.jsonl'}")
    return 0


def _run_prune(args: argparse.Namespace, config: StorageRetentionConfig) -> int:
    _ = config
    if not args.confirm:
        raise ValueError("explicit --confirm is required")
    mission_dir, out_dir, _mission_id = _mission_context(args.mission_dir)
    if not out_dir.is_dir():
        raise ValueError("workspace output directory does not exist")
    result = pentx_common.prune_evidence(
        out_dir,
        mission_dir=mission_dir,
        confirm=True,
        include_referenced=bool(args.include_referenced),
        actor=args.actor or "operator",
    )
    if args.json:
        _print_json(result)
    else:
        summary = result.get("summary", {})
        print(
            "Evidence inventory: "
            f"artifacts={summary.get('artifacts', 0)} "
            f"referenced={summary.get('referenced', 0)} "
            f"orphans={summary.get('orphans', 0)}"
        )
        removed = result.get("removed", [])
        print(f"Removed artifacts: {len(removed)}")
        for row in removed:
            print(f"  {row.get('artifact', '')} ({row.get('sha256', '')})")
        skipped = result.get("skipped_referenced", [])
        if skipped:
            print(f"Skipped referenced artifacts: {len(skipped)}")
        downgraded = result.get("downgraded", [])
        if downgraded:
            print(f"Downgraded findings: {len(downgraded)}")
        proposals = result.get("removed_proposals", [])
        if proposals:
            print(f"Removed expired proposals: {len(proposals)}")
        operation = result.get("operation", {})
        if operation.get("audit_intent_seq") is not None:
            print(
                "Retention audit: "
                f"intent_seq={operation.get('audit_intent_seq')} "
                f"result_seq={operation.get('audit_result_seq')}"
            )
    return 0


def run_storage_cli(argv: Optional[List[str]] = None) -> int:
    args = build_storage_parser().parse_args(argv)
    try:
        config = _config(args)
        if args.command == "status":
            if args.json:
                _print_json(config.to_dict())
            else:
                print(format_storage_retention_status(config))
            return 0
        if args.command == "compact":
            return _run_compact(args, config)
        if args.command == "prune":
            return _run_prune(args, config)
        raise ValueError("unknown storage command")
    except (
        StorageRetentionConfigError,
        RetentionAuditError,
        OpsLogError,
        GraphError,
        autonomy_mode.ModeError,
        pentx_common.EvidencePruneError,
        ValueError,
        OSError,
        TypeError,
    ) as exc:
        print(f"pentx storage: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def main(argv: Optional[List[str]] = None) -> int:
    return run_storage_cli(argv)


if __name__ == "__main__":
    raise SystemExit(run_storage_cli())
