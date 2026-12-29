#!/usr/bin/env python3
"""Operator CLI for the closed command runtime and durable branch leases."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from autonomy_mode import resolve_mission_dir
from command_pilot import build_pilot_bindings, build_pilot_command_service
from command_service import (
    CommandRegistry,
    CommandResult,
    CommandService,
    CommandServiceError,
    inspect_command_runtime_readonly,
)
from graph_events import ensure_no_secrets
from mission import MissionController, MissionState
from runtime_contracts import (
    ActorRef,
    BranchLease,
    ExecutionContext,
    RuntimeContractError,
)


class CommandCliError(CommandServiceError):
    code = "command_cli_error"


@dataclass(frozen=True)
class _PersistedMission:
    mission_dir: Path
    out_dir: Path
    state: MissionState
    branch_id: str


@dataclass(frozen=True)
class _MissionHandle:
    mission_dir: Path
    state_path: Path
    mission_id: str
    branch_id: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _print_json(payload: Any) -> None:
    print(
        json.dumps(
            payload,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
    )


def _safe_message(exc: BaseException) -> str:
    text = " ".join(str(exc).split())
    if not text:
        return "request failed"
    try:
        ensure_no_secrets({"message": text})
    except Exception:
        return "redacted"
    return text[:300]


def _load_mission(
    path: Any,
    *,
    mission_id: str = "",
    branch_id: str = "",
    require_layout: bool = False,
) -> _PersistedMission:
    try:
        mission_dir = resolve_mission_dir(path)
    except (OSError, TypeError, ValueError) as exc:
        raise CommandCliError(
            "mission directory is invalid", code="mission_state_unavailable"
        ) from exc
    if require_layout and mission_dir.name != "mission":
        raise CommandCliError(
            "mission directory must be named 'mission'",
            code="mission_layout_invalid",
        )
    state_path = mission_dir / "state.json"
    if not state_path.is_file():
        raise CommandCliError(
            "mission state not found", code="mission_state_unavailable"
        )
    try:
        state = MissionState.load(state_path)
    except Exception as exc:
        raise CommandCliError(
            "mission state is unreadable", code="mission_state_unavailable"
        ) from exc
    persisted_id = str(state.mission_id or "")
    if not persisted_id:
        raise CommandCliError(
            "mission state has no mission_id", code="mission_state_unavailable"
        )
    if mission_id and mission_id != persisted_id:
        raise CommandCliError(
            "mission_id does not match mission state", code="mission_mismatch"
        )
    persisted_branch = str(state.branch_id or "main").strip() or "main"
    if branch_id and branch_id != persisted_branch:
        raise CommandCliError(
            "branch_id does not match mission state", code="branch_mismatch"
        )
    return _PersistedMission(
        mission_dir=mission_dir,
        out_dir=mission_dir.parent,
        state=state,
        branch_id=persisted_branch,
    )


def _handle(mission: _PersistedMission, branch_id: str = "") -> _MissionHandle:
    return _MissionHandle(
        mission_dir=mission.mission_dir,
        state_path=mission.mission_dir / "state.json",
        mission_id=mission.state.mission_id,
        branch_id=branch_id or mission.branch_id,
    )


def _operator(actor_id: str) -> ActorRef:
    try:
        return ActorRef(str(actor_id), "operator")
    except RuntimeContractError as exc:
        raise CommandCliError("actor_id is invalid", code="actor_invalid") from exc


def _service(handle: _MissionHandle, mission_id: str) -> CommandService:
    return build_pilot_command_service(
        handle,
        mission_id=mission_id,
        clock=_utc_now,
    )


def _controller(
    mission: _PersistedMission,
    *,
    branch_id: str,
    mandate: Optional[str],
    mandate_key: Optional[str],
    gate_policy: Optional[str],
) -> MissionController:
    from risk_engine import RiskManager
    from risk_gate import GateAudit, OperatorGrant, RiskGate, load_gate_policy

    state = mission.state
    policy = load_gate_policy(gate_policy) if gate_policy else None
    gate = RiskGate(
        manager=RiskManager(),
        gate_policy=policy,
        operator_grant=OperatorGrant(),
        audit=GateAudit(mission.out_dir / "gate-audit.jsonl"),
        approval_ledger_path=str(mission.mission_dir / "approvals.jsonl"),
        branch_id=branch_id,
        clock=_utc_now,
        mandate_path=mandate,
        mandate_key_path=mandate_key,
        mission_id=state.mission_id,
        mandate_id=state.mandate_id,
    )
    return MissionController(
        state.target,
        out_dir=mission.out_dir,
        goal=state.goal,
        gate=gate,
        fresh=False,
        resume=True,
        max_iterations=state.max_iterations,
        stop_after_no_new=state.stop_after_no_new,
        budget_seconds=state.budget_seconds,
        safe_mode=state.safe_mode,
        no_exploit=state.no_exploit,
        engagement_mode=state.engagement_mode,
        interactive=False,
        skill_packs=list(state.skill_packs) if state.skill_packs else None,
    )


class _LazyMissionController:
    def __init__(
        self,
        mission: _PersistedMission,
        *,
        branch_id: str,
        mandate: Optional[str],
        mandate_key: Optional[str],
        gate_policy: Optional[str],
    ):
        self._mission = mission
        self._branch_id = branch_id
        self._mandate = mandate
        self._mandate_key = mandate_key
        self._gate_policy = gate_policy
        self._controller: Optional[MissionController] = None
        self.mission_dir = mission.mission_dir
        self.state_path = mission.mission_dir / "state.json"
        self.branch_id = branch_id

    def resume_branch(self, *, operator_id: str, reason: str) -> MissionState:
        controller = self._controller
        if controller is None:
            controller = _controller(
                self._mission,
                branch_id=self._branch_id,
                mandate=self._mandate,
                mandate_key=self._mandate_key,
                gate_policy=self._gate_policy,
            )
            self._controller = controller
        return controller.resume_branch(operator_id=operator_id, reason=reason)


def _lease_view(lease: BranchLease) -> Dict[str, Any]:
    return {
        "lease_id": lease.lease_id,
        "mission_id": lease.mission_id,
        "branch_id": lease.branch_id,
        "actor_id": lease.holder.actor_id,
        "actor_kind": lease.holder.kind,
        "epoch": lease.epoch,
        "fencing": lease.fencing_token,
        "acquired_at": lease.acquired_at,
        "expires_at": lease.expires_at,
        "released_at": lease.released_at or None,
    }


def _lease_from_row(row: Mapping[str, Any]) -> BranchLease:
    try:
        holder = ActorRef(str(row["actor_id"]), str(row["actor_kind"]))
        return BranchLease(
            lease_id=str(row["lease_id"]),
            mission_id=str(row["mission_id"]),
            branch_id=str(row["branch_id"]),
            holder=holder,
            epoch=int(row["epoch"]),
            acquired_at=str(row["acquired_at"]),
            expires_at=str(row["expires_at"]),
            released_at=str(row.get("released_at") or ""),
        )
    except (KeyError, TypeError, ValueError, RuntimeContractError) as exc:
        raise CommandCliError(
            "durable lease record is invalid", code="lease_integrity_error"
        ) from exc


def _command_rows(
    bindings: Any,
    registry: CommandRegistry,
) -> List[Dict[str, Any]]:
    owners = {
        descriptor.command: descriptor.module_id
        for descriptor in bindings.descriptors()
    }
    rows: List[Dict[str, Any]] = []
    for spec in registry.specs():
        rows.append(
            {
                "name": spec.name,
                "module_id": owners.get(spec.name, ""),
                "allowed_actor_kinds": list(spec.allowed_actor_kinds),
                "requires_lease": spec.requires_lease,
                "fields": [
                    {
                        "name": field.name,
                        "required": field.required,
                        "allow_empty": field.allow_empty,
                        "max_length": field.max_length,
                    }
                    for field in spec.fields
                ],
            }
        )
    return rows


def _list_commands(args: argparse.Namespace) -> int:
    mission = _load_mission(args.mission_dir)
    handle = _handle(mission)
    bindings = build_pilot_bindings(handle)
    registry = bindings.command_registry()
    rows = _command_rows(bindings, registry)
    if args.json:
        _print_json(
            {
                "mission_id": mission.state.mission_id,
                "branch_id": mission.branch_id,
                "commands": rows,
            }
        )
        return 0
    if not rows:
        print("No commands registered.")
        return 0
    print("Available commands:")
    for row in rows:
        fields = ",".join(field["name"] for field in row["fields"]) or "-"
        actors = ",".join(row["allowed_actor_kinds"])
        lease = "required" if row["requires_lease"] else "optional"
        print(
            f"  {row['name']} [{row['module_id']}] actors={actors} "
            f"lease={lease} fields={fields}"
        )
    return 0


def _list_leases(args: argparse.Namespace) -> int:
    mission = _load_mission(
        args.mission_dir,
        mission_id=args.mission_id or "",
        branch_id=args.branch_id or "",
    )
    projection = inspect_command_runtime_readonly(
        mission.mission_dir,
        mission_id=mission.state.mission_id,
        now=_utc_now(),
    )
    if projection["errors"]:
        first = projection["errors"][0]
        raise CommandCliError(
            f"{first.get('section', 'runtime')} projection integrity error",
            code="command_integrity_error",
        )
    leases = projection["leases"]
    branches = list(leases.get("branches", []))
    if args.branch_id:
        branches = [
            row for row in branches if row.get("branch_id") == args.branch_id
        ]
    active = [
        row for row in branches if row.get("branch_id") in {
            item.get("branch_id") for item in leases.get("active", [])
        }
    ]
    if args.json:
        _print_json(
            {
                "mission_id": mission.state.mission_id,
                "branch_id": args.branch_id or "",
                "status": leases.get("status"),
                "active": active,
                "branches": branches,
            }
        )
        return 0
    if not branches:
        print("No leases.")
        return 0
    print(f"Leases for mission {mission.state.mission_id}:")
    for row in branches:
        print(
            f"  branch={row.get('branch_id')} lease={row.get('lease_id')} "
            f"epoch={row.get('epoch')} actor={row.get('actor_kind')}:"
            f"{row.get('actor_id')} state={row.get('state')} "
            f"expires={row.get('expires_at')}"
        )
    return 0


def _acquire_lease(args: argparse.Namespace) -> int:
    mission = _load_mission(
        args.mission_dir,
        mission_id=args.mission_id,
        branch_id=args.branch_id,
    )
    actor = _operator(args.actor_id)
    handle = _handle(mission)
    service = _service(handle, mission.state.mission_id)
    lease = service.acquire_lease(
        args.branch_id,
        actor,
        ttl_seconds=args.ttl_seconds,
    )
    view = _lease_view(lease)
    if args.json:
        _print_json({"mission_id": mission.state.mission_id, "lease": view})
        return 0
    print(
        f"Lease acquired: {lease.lease_id} (branch={lease.branch_id}, "
        f"epoch={lease.epoch}, actor={lease.holder.kind}:{lease.holder.actor_id}, "
        f"expires={lease.expires_at})"
    )
    return 0


def _release_lease(args: argparse.Namespace) -> int:
    mission = _load_mission(
        args.mission_dir,
        mission_id=args.mission_id,
        branch_id=args.branch_id,
    )
    actor = _operator(args.actor_id)
    projection = inspect_command_runtime_readonly(
        mission.mission_dir,
        mission_id=mission.state.mission_id,
        now=_utc_now(),
    )
    if projection["errors"]:
        first = projection["errors"][0]
        raise CommandCliError(
            f"{first.get('section', 'runtime')} projection integrity error",
            code="command_integrity_error",
        )
    matches = [
        row
        for row in projection["leases"].get("branches", [])
        if row.get("branch_id") == args.branch_id
        and row.get("lease_id") == args.lease_id
        and (args.epoch is None or row.get("epoch") == args.epoch)
    ]
    if not matches:
        raise CommandCliError("lease not found", code="lease_not_found")
    lease = _lease_from_row(matches[-1])
    handle = _handle(mission)
    service = _service(handle, mission.state.mission_id)
    released = service.release_lease(lease, actor)
    view = _lease_view(released)
    if args.json:
        _print_json(
            {
                "mission_id": mission.state.mission_id,
                "released": True,
                "lease": view,
            }
        )
        return 0
    print(
        f"Lease released: {released.lease_id} (branch={released.branch_id}, "
        f"epoch={released.epoch}, actor={released.holder.kind}:"
        f"{released.holder.actor_id}, released_at={released.released_at})"
    )
    return 0


def _execute_with_lease(
    service: CommandService,
    command: str,
    payload: Mapping[str, Any],
    context: ExecutionContext,
    actor: ActorRef,
    *,
    ttl_seconds: int,
) -> CommandResult:
    lease = service.acquire_lease(
        context.branch_id,
        actor,
        ttl_seconds=ttl_seconds,
    )
    try:
        result = service.execute(command, payload, context, lease=lease)
    except BaseException:
        try:
            service.release_lease(lease, actor)
        except Exception:
            pass
        raise
    service.release_lease(lease, actor)
    return result


def _run_resume(args: argparse.Namespace) -> int:
    mission = _load_mission(
        args.mission_dir,
        mission_id=args.mission_id,
        branch_id=args.branch_id,
        require_layout=True,
    )
    actor = _operator(args.actor_id)
    controller = _LazyMissionController(
        mission,
        branch_id=args.branch_id,
        mandate=args.mandate,
        mandate_key=args.mandate_key,
        gate_policy=args.gate_policy,
    )
    service = build_pilot_command_service(
        controller,
        mission_id=mission.state.mission_id,
        clock=_utc_now,
    )
    context = ExecutionContext(
        request_id=args.request_id,
        mission_id=mission.state.mission_id,
        branch_id=args.branch_id,
        actor=actor,
        session_ref=mission.state.session_id,
        mandate_id=mission.state.mandate_id,
    )
    result = _execute_with_lease(
        service,
        "branch.resume",
        {"reason": args.reason},
        context,
        actor,
        ttl_seconds=args.ttl_seconds,
    )
    if args.json:
        _print_json(result.to_dict())
        return 0
    outcome = result.result if isinstance(result.result, Mapping) else {}
    print(
        f"Command branch.resume succeeded "
        f"(request={result.request_id}, replayed="
        f"{'yes' if result.replayed else 'no'})"
    )
    print(
        f"  mission={outcome.get('mission_id', '')} "
        f"branch={outcome.get('branch_id', '')} status={outcome.get('status', '')} "
        f"branch_state={outcome.get('branch_state', '')} "
        f"circuit_state={outcome.get('circuit_state', '')} "
        f"reason_code={outcome.get('reason_code', '')}"
    )
    return 0


def _add_identity_args(
    parser: argparse.ArgumentParser,
    *,
    request_id: bool = False,
) -> None:
    parser.add_argument("--mission-dir", required=True)
    parser.add_argument("--mission-id", required=True)
    parser.add_argument("--branch-id", required=True)
    parser.add_argument("--actor-id", required=True)
    if request_id:
        parser.add_argument("--request-id", required=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pentx command",
        description="Inspect and execute closed pilot commands with durable branch leases",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    listing = commands.add_parser("list", help="list the closed command registry")
    listing.add_argument("--mission-dir", required=True)
    listing.add_argument("--json", action="store_true")

    leases = commands.add_parser("leases", help="list durable branch leases")
    leases.add_argument("--mission-dir", required=True)
    leases.add_argument("--mission-id", default=None)
    leases.add_argument("--branch-id", default=None)
    leases.add_argument("--json", action="store_true")

    lease = commands.add_parser("lease", help="acquire or release a branch lease")
    lease_actions = lease.add_subparsers(dest="lease_action", required=True)
    acquire = lease_actions.add_parser("acquire", help="acquire a branch lease")
    _add_identity_args(acquire)
    acquire.add_argument(
        "--ttl-seconds",
        "--lease-ttl",
        dest="ttl_seconds",
        type=int,
        default=300,
    )
    acquire.add_argument("--json", action="store_true")
    release = lease_actions.add_parser("release", help="release a branch lease")
    _add_identity_args(release)
    release.add_argument("--lease-id", required=True)
    release.add_argument("--epoch", type=int, default=None)
    release.add_argument("--json", action="store_true")

    run = commands.add_parser("run", help="execute a registered pilot command")
    run_commands = run.add_subparsers(dest="run_command", required=True)
    resume = run_commands.add_parser(
        "branch.resume", help="resume a suspended branch through the risk gate"
    )
    _add_identity_args(resume, request_id=True)
    resume.add_argument("--reason", required=True)
    resume.add_argument("--mandate", default=None)
    resume.add_argument("--mandate-key", default=None)
    resume.add_argument("--gate-policy", default=None)
    resume.add_argument(
        "--ttl-seconds",
        "--lease-ttl",
        dest="ttl_seconds",
        type=int,
        default=300,
    )
    resume.add_argument("--json", action="store_true")
    return parser


def run_command_cli(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "list":
            return _list_commands(args)
        if args.command == "leases":
            return _list_leases(args)
        if args.command == "lease":
            if args.lease_action == "acquire":
                return _acquire_lease(args)
            return _release_lease(args)
        return _run_resume(args)
    except CommandServiceError as exc:
        print(
            f"pentx command: {exc.code}: {_safe_message(exc)}",
            file=sys.stderr,
        )
        return 1
    except RuntimeContractError as exc:
        print(
            f"pentx command: invalid_contract: {_safe_message(exc)}",
            file=sys.stderr,
        )
        return 1
    except OSError:
        print("pentx command: storage_error: operation failed", file=sys.stderr)
        return 1
    except (ValueError, TypeError) as exc:
        print(
            f"pentx command: invalid_input: {_safe_message(exc)}",
            file=sys.stderr,
        )
        return 1
    except Exception:
        print("pentx command: internal_error: command failed", file=sys.stderr)
        return 1


def main(argv: Optional[List[str]] = None) -> int:
    return run_command_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
