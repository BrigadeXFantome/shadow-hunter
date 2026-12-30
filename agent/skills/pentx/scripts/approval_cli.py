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


def _print_proposals(rows: List[Dict[str, Any]]) -> None:
    if not rows:
        print("No scope proposals.")
        return
    print(
        f"{'PROPOSAL_ID':<34} {'STATUS':<10} {'BASIS':<17} "
        f"{'REQUIRES':<9} TARGET"
    )
    for row in rows:
        targets = row.get("targets") or []
        target = ",".join(str(item.get("value", "")) for item in targets)
        print(
            f"{str(row.get('proposal_id', '')):<34} "
            f"{str(row.get('status', '')):<10} "
            f"{str(row.get('scope_basis', '')):<17} "
            f"{str(bool(row.get('requires_approval'))):<9} "
            f"{target}"
        )


def _print_proposal(proposal: Dict[str, Any]) -> None:
    fields = (
        ("proposal_id", proposal.get("proposal_id", "")),
        ("status", proposal.get("status", "")),
        ("scope_basis", proposal.get("scope_basis", "")),
        ("requires_approval", proposal.get("requires_approval", "")),
        ("auto_eligible", proposal.get("auto_eligible", "")),
        ("proposal_hash", proposal.get("proposal_hash", "")),
        ("requested_version_hash", proposal.get("requested_version_hash", "")),
        ("base_version", proposal.get("base_version", "")),
        ("justification", proposal.get("justification", "")),
        ("activated_version", proposal.get("activated_version", "")),
        ("expires_at", proposal.get("expires_at", "")),
    )
    width = max(len(name) for name, _ in fields)
    for name, value in fields:
        print(f"{name:>{width}}: {value}")


def _comma_values(value: Optional[str]) -> Optional[List[str]]:
    if value is None:
        return None
    rows = [item.strip() for item in str(value).split(",") if item.strip()]
    return rows or None


def _evidence_values(values: Optional[List[str]]) -> Optional[List[Any]]:
    if not values:
        return None
    rows: List[Any] = []
    for raw in values:
        text = str(raw).strip()
        if text.startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                rows.append(text)
            else:
                if isinstance(parsed, list):
                    rows.extend(parsed)
                else:
                    rows.append(parsed)
        else:
            rows.append(text)
    return rows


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
    list_cmd.add_argument("--kind", choices=["plan", "action", "scope"])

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

    scope_propose = commands.add_parser(
        "scope-propose",
        help="propose an explicit, evidenced scope extension",
    )
    scope_propose.add_argument("target", nargs="+", help="canonical target(s)")
    scope_propose.add_argument("--justification", default="", help="why the target is needed")
    scope_propose.add_argument(
        "--evidence",
        action="append",
        default=None,
        help="evidence JSON object, artifact path, or sha256 digest; repeatable",
    )
    scope_propose.add_argument("--ports", default=None, help="comma-separated ports")
    scope_propose.add_argument("--protocols", default=None, help="comma-separated protocols")
    scope_propose.add_argument("--actor", default=None, help="requesting actor")
    scope_propose.add_argument("--mission-id", default=None)
    scope_propose.add_argument("--branch-id", default=None)
    scope_propose.add_argument("--request-id", default=None)
    scope_propose.add_argument("--mode", default="active", choices=["active", "passive"])
    scope_propose.add_argument("--expires-at", default=None)
    scope_propose.add_argument("--goal", default=None)
    scope_propose.add_argument(
        "--auto-include",
        action="store_true",
        help="allow automatic inclusion only if the policy and signed mandate permit it",
    )

    scope_list = commands.add_parser("scope-list", help="list scope proposals")
    scope_list.add_argument(
        "--status",
        choices=["pending", "approved", "rejected", "withdrawn", "expired"],
    )

    scope_get = commands.add_parser("scope-get", help="show a scope proposal")
    scope_get.add_argument("proposal_id")

    commands.add_parser("scope", help="show the active scope version")

    commands.add_parser("scope-versions", help="list scope versions")

    scope_version = commands.add_parser("scope-version", help="show one scope version")
    scope_version.add_argument("version")

    scope_rollback = commands.add_parser("scope-rollback", help="rollback to a prior scope version")
    scope_rollback.add_argument("version")
    scope_rollback.add_argument("--reason", default="", help="operator reason")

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
        if args.command == "scope-propose":
            ports = _comma_values(args.ports)
            if ports is not None:
                try:
                    ports = [int(port) for port in ports]
                except ValueError as exc:
                    raise ValueError("ports must be comma-separated integers") from exc
            proposal_payload = client.propose_scope(
                targets=args.target,
                justification=args.justification,
                evidence=_evidence_values(args.evidence),
                actor=args.actor,
                mission_id=args.mission_id,
                branch_id=args.branch_id,
                request_id=args.request_id,
                ports=ports,
                protocols=_comma_values(args.protocols),
                mode=args.mode,
                auto_include=args.auto_include,
                expires_at=args.expires_at,
                goal=args.goal,
            )
            if args.json:
                _print_json(proposal_payload)
            else:
                proposal = proposal_payload.get("proposal", {})
                _print_proposal(proposal if isinstance(proposal, dict) else {})
                approval_id = proposal_payload.get("approval_id", "")
                if approval_id:
                    print(f"approval_id: {approval_id}")
            return 0
        if args.command == "scope-list":
            rows = client.list_scope_proposals(status=args.status)
            if args.json:
                _print_json({"proposals": rows, "count": len(rows)})
            else:
                _print_proposals(rows)
            return 0
        if args.command == "scope-get":
            proposal = client.get_scope_proposal(args.proposal_id)
            if args.json:
                _print_json(proposal)
            else:
                _print_proposal(proposal)
            return 0
        if args.command == "scope":
            payload = client.scope()
            if args.json:
                _print_json(payload)
            else:
                print(f"active_version: {payload.get('version', '')}")
                print(f"content_hash: {payload.get('content_hash', '')}")
            return 0
        if args.command == "scope-versions":
            rows = client.list_scope_versions()
            if args.json:
                _print_json({"versions": rows, "count": len(rows)})
            else:
                for row in rows:
                    print(
                        f"{row.get('version', '')}\t{row.get('content_hash', '')}\t"
                        f"{row.get('source', '')}\t{row.get('created_at', '')}"
                    )
            return 0
        if args.command == "scope-version":
            version = client.get_scope_version(args.version)
            if args.json:
                _print_json(version)
            else:
                print(f"version: {version.get('version', '')}")
                print(f"content_hash: {version.get('content_hash', '')}")
                print(f"source: {version.get('source', '')}")
            return 0
        if args.command == "scope-rollback":
            rolled = client.rollback_scope(
                args.version,
                reason=args.reason,
                operator=args.operator,
            )
            if args.json:
                _print_json(rolled)
            else:
                print(
                    f"scope-rollback: active version {rolled.get('version', '')} "
                    f"({rolled.get('source', '')})"
                )
            return 0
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
