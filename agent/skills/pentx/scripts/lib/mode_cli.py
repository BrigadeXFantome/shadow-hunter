#!/usr/bin/env python3
"""Operator CLI for autonomy mode proposals and durable notifications."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import autonomy_mode
import notifications


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))


def _controller(args: argparse.Namespace) -> autonomy_mode.ModeController:
    return autonomy_mode.ModeController(
        args.mission_dir,
        mandate_path=getattr(args, "mandate", None),
        mandate_key_path=getattr(args, "mandate_key", None),
        ttl_seconds=getattr(args, "ttl", autonomy_mode.DEFAULT_PROPOSAL_TTL_SECONDS),
    )


def build_mode_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pentx mode",
        description="Prepare, analyze and commit hash-confirmed autonomy mode switches",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("prepare", "create an immutable proposal for an operator mode switch"),
        ("analyze", "re-evaluate a proposal without mutating mission state"),
        ("commit", "commit a proposal after exact hash confirmation"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--mission-dir", required=True)
        command.add_argument("--json", action="store_true")
        command.add_argument("--mandate", default=None)
        command.add_argument("--mandate-key", default=None)
        command.add_argument(
            "--actor",
            default="operator",
            help="operator identity (agent-originated switches are rejected)",
        )
        if name == "prepare":
            command.add_argument("--mode", required=True)
            command.add_argument("--reason", default="")
            command.add_argument("--role", default="operator")
            command.add_argument(
                "--ttl",
                type=float,
                default=autonomy_mode.DEFAULT_PROPOSAL_TTL_SECONDS,
            )
        elif name == "analyze":
            command.add_argument("proposal_hash")
        else:
            command.add_argument("proposal_hash")
            command.add_argument("--confirm", required=True)
            command.add_argument("--reason", default="")
    return parser


def run_mode_cli(argv: Optional[List[str]] = None) -> int:
    args = build_mode_parser().parse_args(argv)
    try:
        controller = _controller(args)
        if args.command == "prepare":
            autonomy_mode.assert_operator_actor(args.role, role="role")
            result = controller.prepare(
                args.mode,
                actor=args.actor,
                reason=args.reason,
                ttl_seconds=args.ttl,
            )
            if args.json:
                _print_json(result)
            else:
                print(
                    f"Mode proposal prepared: {result['proposal_hash']} "
                    f"({result['from_mode']} -> {result['mode']})"
                )
                if result.get("warning"):
                    print(f"warning: {result['warning']}")
                print(f"Analyze: {result['analyze_command']}")
                print(f"Commit:  {result['commit_command']}")
            return 0
        if args.command == "analyze":
            result = controller.analyze(args.proposal_hash)
            if args.json:
                _print_json(result)
            else:
                print(
                    f"Proposal {result['proposal_hash']}: {result['status']} "
                    f"({result['from_mode']} -> {result['requested_mode']}, "
                    f"current={result['current_mode']})"
                )
                for warning in result.get("warnings", []):
                    print(f"warning: {warning}")
                for reason in result.get("reasons", []):
                    print(f"reason: {reason}")
            return 0 if result.get("valid") else 1
        result = controller.commit(
            args.proposal_hash,
            confirm=args.confirm,
            actor=args.actor,
            reason=args.reason,
        )
        if args.json:
            _print_json(result)
        else:
            print(
                f"Mode committed: {result['from_mode']} -> {result['to_mode']} "
                f"(sequence={result['sequence']}, hash={result['event_hash']})"
            )
        return 0
    except (
        autonomy_mode.ModeError,
        OSError,
        ValueError,
        TypeError,
    ) as exc:
        print(f"pentx mode: {exc}", file=sys.stderr)
        return 1


def build_notifications_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pentx notifications",
        description="Inspect and acknowledge durable mission notifications",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="list durable notifications")
    listing.add_argument("--mission-dir", required=True)
    listing.add_argument("--unacked", action="store_true")
    listing.add_argument("--json", action="store_true")
    single = commands.add_parser("ack", help="acknowledge notification IDs")
    single.add_argument("notification_ids", nargs="+")
    single.add_argument("--mission-dir", required=True)
    single.add_argument("--actor", default="operator")
    single.add_argument("--json", action="store_true")
    all_command = commands.add_parser(
        "ack-all", help="acknowledge every notification"
    )
    all_command.add_argument("--mission-dir", required=True)
    all_command.add_argument("--actor", default="operator")
    all_command.add_argument("--json", action="store_true")
    return parser


def _notification_store(
    mission_dir: Any, mission_id: str = ""
) -> notifications.NotificationStore:
    return notifications.NotificationStore.for_mission_dir(
        mission_dir,
        mission_id=mission_id,
    )


def run_notifications_cli(argv: Optional[List[str]] = None) -> int:
    args = build_notifications_parser().parse_args(argv)
    try:
        mission_dir = autonomy_mode.resolve_mission_dir(args.mission_dir)
        mission_id = ""
        state_path = mission_dir / "state.json"
        if state_path.exists():
            try:
                raw_state = json.loads(state_path.read_text(encoding="utf-8"))
                if isinstance(raw_state, dict):
                    mission_id = str(raw_state.get("mission_id", "") or "")
            except Exception:
                mission_id = ""
        store = _notification_store(mission_dir, mission_id=mission_id)
        if args.command == "list":
            events, errors = notifications.inspect_notifications_readonly(
                store.path,
                mission_id=mission_id,
                ack_path=store.ack_path,
            )
            if errors:
                raise notifications.NotificationIntegrityError("; ".join(errors))
            if args.unacked:
                events = [event for event in events if not event.get("acked")]
            if args.json:
                _print_json(
                    {
                        "mission_id": mission_id,
                        "count": len(events),
                        "unacked": sum(
                            1 for event in events if not event.get("acked")
                        ),
                        "events": events,
                        "read_only": True,
                    }
                )
            else:
                if not events:
                    print("No notifications.")
                for event in events:
                    print(
                        f"[{event.get('severity')}] {event.get('event_type')} "
                        f"{event.get('notification_id')}: {event.get('message')} "
                        f"(acked={'yes' if event.get('acked') else 'no'})"
                    )
            return 0
        autonomy_mode.assert_operator_actor(args.actor)
        if args.command == "ack":
            result = store.ack(args.notification_ids, actor=args.actor)
        else:
            result = store.ack_all(actor=args.actor)
        if args.json:
            _print_json(result)
        else:
            print(f"Acknowledged {result['count']} notification(s).")
        return 0
    except (
        notifications.NotificationError,
        autonomy_mode.ModeError,
        OSError,
        ValueError,
        TypeError,
    ) as exc:
        print(f"pentx notifications: {exc}", file=sys.stderr)
        return 1
