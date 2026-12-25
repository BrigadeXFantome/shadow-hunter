#!/usr/bin/env python3
"""Pilot command integration for the existing MissionController mutation path."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from command_service import (
    CommandField,
    CommandRegistry,
    CommandService,
    CommandServiceError,
    CommandSpec,
)
from mission import MissionState
from module_registry import load_module_registry
from runtime_contracts import ExecutionContext


RESUME_BRANCH_COMMAND = "branch.resume"


class CommandBindingError(CommandServiceError):
    """Raised when a pilot command does not match the bound mission/controller."""

    code = "command_binding_invalid"


def _load_persisted_state(controller: Any) -> MissionState:
    state_path = getattr(controller, "state_path", None)
    if state_path is None:
        raise CommandBindingError(
            "mission state path is unavailable", code="mission_state_unavailable"
        )
    try:
        return MissionState.load(state_path)
    except Exception as exc:
        raise CommandBindingError(
            "mission state is missing or invalid", code="mission_state_unavailable"
        ) from exc


def resume_branch_spec(controller: Any) -> CommandSpec:
    """Build the closed pilot command spec bound to a mission controller."""

    controller_branch = str(getattr(controller, "branch_id", "") or "main")

    def handler(
        context: ExecutionContext,
        payload: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        if context.branch_id != controller_branch:
            raise CommandBindingError(
                "command branch does not match the controller branch",
                code="branch_mismatch",
            )
        current = _load_persisted_state(controller)
        if str(current.mission_id) != context.mission_id:
            raise CommandBindingError(
                "command mission does not match persisted mission state",
                code="mission_mismatch",
            )
        resumed = controller.resume_branch(
            operator_id=context.actor.actor_id,
            reason=payload["reason"],
        )
        if str(resumed.mission_id) != context.mission_id:
            raise CommandBindingError(
                "resumed mission does not match command context",
                code="mission_mismatch",
            )
        breaker = dict(resumed.circuit_breaker or {})
        return {
            "mission_id": str(resumed.mission_id),
            "branch_id": str(resumed.branch_id),
            "status": str(resumed.status),
            "branch_state": str(resumed.branch_state),
            "circuit_state": str(breaker.get("state", "")),
            "reason_code": str(breaker.get("reason_code", "")),
        }

    return CommandSpec(
        name=RESUME_BRANCH_COMMAND,
        handler=handler,
        fields=(CommandField("reason", required=True, max_length=256),),
        allowed_actor_kinds=("operator",),
        requires_lease=True,
    )


def build_pilot_registry(controller: Any) -> CommandRegistry:
    return CommandRegistry((resume_branch_spec(controller),))


def build_pilot_command_service(
    controller: Any,
    *,
    mission_id: str,
    clock: Optional[Callable[[], Any]] = None,
    default_lease_ttl_seconds: int = 300,
) -> CommandService:
    """Create a CommandService for the pilot resume_branch mutation."""

    persisted = _load_persisted_state(controller)
    if str(persisted.mission_id) != mission_id:
        raise CommandBindingError(
            "mission_id does not match persisted mission state",
            code="mission_mismatch",
        )
    mission_dir = getattr(controller, "mission_dir", None)
    if mission_dir is None:
        raise CommandBindingError(
            "mission directory is unavailable", code="mission_state_unavailable"
        )
    registry = build_pilot_registry(controller)
    load_module_registry().validate_command_registry(registry)
    return CommandService(
        mission_dir,
        mission_id=mission_id,
        registry=registry,
        clock=clock,
        default_lease_ttl_seconds=default_lease_ttl_seconds,
    )


__all__ = [
    "CommandBindingError",
    "RESUME_BRANCH_COMMAND",
    "build_pilot_command_service",
    "build_pilot_registry",
    "resume_branch_spec",
]
