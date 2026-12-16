#!/usr/bin/env python3
"""Operator CLI for the pentx loopback approval journal."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from approval_client import ApprovalApiClient, ApprovalApiError


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _print_approval(approval: Dict[str, Any]) -> None:
    fields = (
        ("approval_id", approval.get("approval_id", "")),
        ("status", approval.get("status", "")),
        ("kind", approval.get("kind", "")),
        ("action", approval.get("action", "")),
        ("target", approval.get("target", "")),
        ("goal", approval.get("goal", "")),
        ("tier", approval.get("tier", "")),
        ("composite", approval.get("composite", "")),
        ("reason", approval.get("reason", "")),
        ("impact_class", (approval.get("metadata") or {}).get("impact_class", "")),
        ("mode", (approval.get("metadata") or {}).get("mode", "")),
        ("notice", (approval.get("metadata") or {}).get("operator_notice", "")),
        ("mission_id", approval.get("mission_id", "")),
        ("mandate_id", approval.get("mandate_id", "")),
        ("requested_by", approval.get("requested_by", "")),
        (
            "issued_at",
            approval.get("issued_at", approval.get("requested_at", "")),
        ),
        ("expires_at", approval.get("expires_at", "")),
        ("revoked_at", approval.get("revoked_at", "")),
        (
            "use_limit",
            approval.get("use_limit", approval.get("max_uses", 0)),
        ),
        (
            "used_count",
            approval.get("used_count", approval.get("use_count", 0)),
        ),
    )
    width = max(len(name) for name, _ in fields)
    for name, value in fields:
        print(f"{name:>{width}}: {value}")


def _print_list(rows: List[Dict[str, Any]]) -> None:
    if not rows:
        print("No approvals.")
        return
    print(
        f"{'APPROVAL_ID':<34} {'STATUS':<10} {'KIND':<7} {'ACTION':<18} "
        f"{'MISSION':<14} TARGET"
    )
    for row in rows:
        print(
            f"{str(row.get('approval_id', '')):<34} "
            f"{str(row.get('status', '')):<10} "
            f"{str(row.get('kind', '')):<7} "
            f"{str(row.get('action', '')):<18} "
            f"{str(row.get('mission_id', '')):<14} "
            f"{row.get('target', '')}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="List and decide pentx mission approvals over the loopback API"
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8765",
        help="approval API base URL (default: http://127.0.0.1:8765)",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    parser.add_argument("--operator", default="api-operator", help="operator name for decisions")
    parser.add_argument(
        "--token-file",
        default=None,
        help="approval token path (default: ~/.pentx/token)",
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON")
    commands = parser.add_subparsers(dest="command", required=True)

    list_cmd = commands.add_parser("list", help="list approvals")
    list_cmd.add_argument("--status", choices=["pending", "approved", "denied", "expired", "revoked", "consumed"])
    list_cmd.add_argument("--mission-id")
    list_cmd.add_argument("--kind", choices=["plan", "action"])

    get_cmd = commands.add_parser("get", help="show one approval")
    get_cmd.add_argument("approval_id")

    confirm_cmd = commands.add_parser(
        "confirm",
        help="show the pending action and confirm it before approval",
    )
    confirm_cmd.add_argument("approval_id")
    confirm_cmd.add_argument("--reason", default="", help="operator reason")
    confirm_cmd.add_argument(
        "--yes",
        action="store_true",
        help="skip the interactive confirmation prompt",
    )

    for name, help_text in (
        ("approve", "approve a pending request"),
        ("deny", "deny a pending request"),
        ("revoke", "revoke an active request"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("approval_id")
        command.add_argument("--reason", default="", help="operator reason")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        client = ApprovalApiClient(
            args.url,
            timeout=args.timeout,
            token_path=args.token_file,
        )
        if args.command == "list":
            rows = client.list(
                status=args.status,
                mission_id=args.mission_id,
                kind=args.kind,
            )
            if args.json:
                _print_json({"approvals": rows, "count": len(rows)})
            else:
                _print_list(rows)
            return 0
        if args.command == "get":
            approval = client.get(args.approval_id)
            _print_json(approval) if args.json else _print_approval(approval)
            return 0
        if args.command == "confirm":
            pending = client.get(args.approval_id)
            _print_approval(pending)
            if not args.yes:
                try:
                    answer = input(
                        "Confirmer cette action sur la cible ? [y/N] "
                    ).strip().lower()
                except (EOFError, KeyboardInterrupt):
                    answer = ""
                if answer not in ("y", "yes", "o", "oui"):
                    print("confirmation declined", file=sys.stderr)
                    return 1
            approval = client.approve(
                args.approval_id, reason=args.reason, operator=args.operator
            )
        elif args.command == "approve":
            approval = client.approve(
                args.approval_id, reason=args.reason, operator=args.operator
            )
        elif args.command == "deny":
            approval = client.deny(
                args.approval_id, reason=args.reason, operator=args.operator
            )
        else:
            approval = client.revoke(
                args.approval_id, reason=args.reason, operator=args.operator
            )
        if args.json:
            _print_json(approval)
        else:
            print(f"{args.command}: {approval.get('status', '')}")
            _print_approval(approval)
        return 0
    except (ApprovalApiError, ValueError, OSError) as exc:
        print(f"approval-cli: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
