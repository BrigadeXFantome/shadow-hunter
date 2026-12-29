#!/usr/bin/env python3
"""Verified, idempotent compensation plans and execution flow for pentx."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import queue
import re
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from action_journal import (
    COMPENSATED,
    COMPENSATION_FAILED,
    SIMULATED,
    sanitize_target,
)
from circuit_breaker import SuspensionReason
from compensation_runner import (
    EXECUTION_MODE_IN_PROCESS,
    EXECUTION_MODE_SUBPROCESS,
    CompensationFailed as CompensationRunnerError,
    CompensationRunner,
    CompensationRunnerCancelled,
    CompensationRunnerProtocolError,
    CompensationRunnerTimeout,
    CompensationRunnerUnavailable,
    build_compensation_runner,
)

SCHEMA_VERSION = 1
MAX_TIMEOUT_SECONDS = 3600.0
ENGAGEMENT_MODES = ("client", "internal", "adhoc", "lab", "ctf")
COMPENSATION_EXCEPTION_ENGAGEMENT_MODES = frozenset({"lab", "ctf"})
NOT_RESTORABLE = "Not-Restorable"
NON_RESTORABLE_STRATEGIES = frozenset({"none", "unavailable", "non_restorable"})
_MISSING = object()

_ACTION_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_COMPENSATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_STRATEGY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class CompensationError(Exception):
    """Base error for compensation validation, runtime and policy failures."""

    error_code = "compensation_error"

    def __init__(self, message: str = "", *, reason_code: Optional[str] = None):
        super().__init__(str(message))
        self.reason_code = str(reason_code or self.error_code)


class CompensationPlanError(CompensationError, ValueError):
    """Base error for invalid or missing compensation plans."""

    error_code = "compensation_invalid"


class CompensationPlanRequired(CompensationPlanError):
    """Raised when a Tier 2/3 action has no compensation plan."""

    error_code = "compensation_plan_required"


class CompensationPlanInvalid(CompensationPlanError):
    """Raised when a compensation plan violates the contract."""

    error_code = "compensation_invalid"


class CompensationUnavailable(CompensationPlanError):
    """Raised when a plan promises compensation the policy cannot provide."""

    error_code = "compensation_unavailable"


class CompensationTimeoutError(CompensationError):
    """Raised when a bounded compensation step exceeds its timeout."""

    error_code = "compensation_timeout"

    def __init__(self, message: str = ""):
        super().__init__(message, reason_code="timeout")


class CompensationVerificationError(CompensationError):
    """Raised when post-compensation verification fails."""

    error_code = "compensation_verification_failed"


class CompensationExecutionError(CompensationError):
    """Raised when an adapter or compensation step fails."""

    error_code = "compensation_failed"


class CompensationBranchBlocked(CompensationError):
    """Raised when the branch is blocked after a compensation failure."""

    error_code = "compensation_failed"


class CompensationRuntimeError(CompensationError):
    """Carries the terminal failure result when pre-execution setup fails."""

    error_code = "compensation_failed"

    def __init__(self, result: "CompensationResult"):
        self.result = result
        super().__init__(
            result.reason or "compensation failed",
            reason_code=result.reason_code or "compensation_failed",
        )


CompensationAborted = CompensationRuntimeError


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clean_text(
    value: Any,
    name: str,
    *,
    allow_empty: bool = False,
    max_length: int = 512,
) -> str:
    if not isinstance(value, str):
        raise CompensationPlanInvalid(f"{name} must be a string")
    text = value.strip()
    if not text and not allow_empty:
        raise CompensationPlanInvalid(f"{name} must be non-empty")
    if len(text) > max_length:
        raise CompensationPlanInvalid(
            f"{name} must be at most {max_length} characters"
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise CompensationPlanInvalid(f"{name} must not contain control characters")
    return text


@dataclass(frozen=True)
class CompensationPlan:
    compensation_id: str
    action_id: str
    strategy: str
    snapshot_ref: str
    restore_ref: str
    verify_ref: str
    timeout_seconds: float
    expected_state_hash: str
    possible: bool
    notes: str = ""

    def __post_init__(self) -> None:
        compensation_id = _clean_text(
            self.compensation_id, "compensation_id", max_length=128
        )
        if not _COMPENSATION_ID_RE.match(compensation_id):
            raise CompensationPlanInvalid(
                "compensation_id must be a safe identifier"
            )
        action_id = _clean_text(self.action_id, "action_id", max_length=64)
        if not _ACTION_ID_RE.match(action_id):
            raise CompensationPlanInvalid(
                "action_id must be a canonical uppercase action identifier"
            )
        strategy = _clean_text(self.strategy, "strategy", max_length=64).lower()
        if not _STRATEGY_RE.match(strategy):
            raise CompensationPlanInvalid("strategy must be a safe strategy name")
        if type(self.possible) is not bool:
            raise CompensationPlanInvalid("possible must be a boolean")
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ):
            raise CompensationPlanInvalid("timeout_seconds must be a number")
        timeout = float(self.timeout_seconds)
        if not math.isfinite(timeout) or timeout <= 0.0:
            raise CompensationPlanInvalid(
                "timeout_seconds must be a positive finite number"
            )
        if timeout > MAX_TIMEOUT_SECONDS:
            raise CompensationPlanInvalid(
                f"timeout_seconds must be <= {MAX_TIMEOUT_SECONDS:g}"
            )
        snapshot_ref = _clean_text(
            self.snapshot_ref, "snapshot_ref", allow_empty=True
        )
        restore_ref = _clean_text(
            self.restore_ref, "restore_ref", allow_empty=True
        )
        verify_ref = _clean_text(self.verify_ref, "verify_ref", allow_empty=True)
        expected_hash = _clean_text(
            self.expected_state_hash,
            "expected_state_hash",
            allow_empty=True,
            max_length=128,
        )
        notes = _clean_text(
            self.notes, "notes", allow_empty=True, max_length=1024
        )
        if self.possible:
            if strategy in NON_RESTORABLE_STRATEGIES:
                raise CompensationPlanInvalid(
                    "possible compensation requires a restorable strategy"
                )
            if not snapshot_ref or not restore_ref or not verify_ref:
                raise CompensationPlanInvalid(
                    "possible compensation requires snapshot, restore and verify refs"
                )
            if not expected_hash:
                raise CompensationPlanInvalid(
                    "possible compensation requires expected_state_hash"
                )
        else:
            if strategy not in NON_RESTORABLE_STRATEGIES:
                raise CompensationPlanInvalid(
                    "non-restorable compensation must use a non-restorable strategy"
                )
            if snapshot_ref or restore_ref or verify_ref or expected_hash:
                raise CompensationPlanInvalid(
                    "non-restorable compensation cannot carry restore promises"
                )
        object.__setattr__(self, "compensation_id", compensation_id)
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "strategy", strategy)
        object.__setattr__(self, "timeout_seconds", timeout)
        object.__setattr__(self, "snapshot_ref", snapshot_ref)
        object.__setattr__(self, "restore_ref", restore_ref)
        object.__setattr__(self, "verify_ref", verify_ref)
        object.__setattr__(self, "expected_state_hash", expected_hash)
        object.__setattr__(self, "notes", notes)

    @property
    def plan_hash(self) -> str:
        body = json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return "sha256:" + hashlib.sha256(body).hexdigest()

    @property
    def is_restorable(self) -> bool:
        return bool(self.possible)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "compensation_id": self.compensation_id,
            "action_id": self.action_id,
            "strategy": self.strategy,
            "snapshot_ref": self.snapshot_ref,
            "restore_ref": self.restore_ref,
            "verify_ref": self.verify_ref,
            "timeout_seconds": float(self.timeout_seconds),
            "expected_state_hash": self.expected_state_hash,
            "possible": bool(self.possible),
            "notes": self.notes,
        }

    @classmethod
    def from_mapping(cls, raw: Any) -> "CompensationPlan":
        if isinstance(raw, CompensationPlan):
            return raw
        if not isinstance(raw, Mapping):
            raise CompensationPlanInvalid("compensation plan must be an object")
        required = {
            "compensation_id",
            "action_id",
            "strategy",
            "snapshot_ref",
            "restore_ref",
            "verify_ref",
            "timeout_seconds",
            "expected_state_hash",
            "possible",
        }
        allowed = required | {"notes"}
        keys = set(raw)
        missing = required - keys
        if missing:
            raise CompensationPlanInvalid(
                f"compensation plan is missing fields: {sorted(missing)}"
            )
        unknown = keys - allowed
        if unknown:
            raise CompensationPlanInvalid(
                f"compensation plan has unknown fields: {sorted(unknown)}"
            )
        return cls(
            compensation_id=raw["compensation_id"],
            action_id=raw["action_id"],
            strategy=raw["strategy"],
            snapshot_ref=raw["snapshot_ref"],
            restore_ref=raw["restore_ref"],
            verify_ref=raw["verify_ref"],
            timeout_seconds=raw["timeout_seconds"],
            expected_state_hash=raw["expected_state_hash"],
            possible=raw["possible"],
            notes=raw.get("notes", ""),
        )

    from_dict = from_mapping


def normalize_engagement_mode(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise CompensationPlanInvalid(
            "engagement_mode must be a string",
            reason_code="engagement_mode_invalid",
        )
    normalized = value.strip().lower()
    if not normalized:
        return None
    if normalized not in ENGAGEMENT_MODES:
        raise CompensationPlanInvalid(
            "engagement_mode must be one of: " + ", ".join(ENGAGEMENT_MODES),
            reason_code="engagement_mode_invalid",
        )
    return normalized


def compensation_exception_allowed(engagement_mode: Any) -> bool:
    mode = normalize_engagement_mode(engagement_mode)
    return mode in COMPENSATION_EXCEPTION_ENGAGEMENT_MODES


def coerce_compensation_plan(value: Any) -> CompensationPlan:
    if isinstance(value, CompensationPlan):
        return value
    if isinstance(value, Mapping):
        return CompensationPlan.from_mapping(value)
    if value is None:
        raise CompensationPlanRequired("a compensation plan is required")
    raise CompensationPlanInvalid("compensation plan must be an object")


def _validate_profile(profile: Any, action_id: Optional[str] = None) -> Any:
    required_fields = (
        "action_id",
        "authorization_tier",
        "compensation_required",
        "compensation_available",
    )
    missing = [name for name in required_fields if not hasattr(profile, name)]
    if missing:
        raise CompensationPlanInvalid(
            f"destruction profile is missing fields: {', '.join(missing)}"
        )
    profile_action = getattr(profile, "action_id")
    if not isinstance(profile_action, str) or not profile_action.strip():
        raise CompensationPlanInvalid("destruction profile has an invalid action_id")
    profile_action = profile_action.strip().upper()
    if action_id is not None:
        expected = str(action_id).strip().upper()
        if profile_action != expected:
            raise CompensationPlanInvalid(
                f"destruction profile action_id {profile_action!r} does not "
                f"match {expected!r}"
            )
    tier = getattr(profile, "authorization_tier")
    if type(tier) is not int or tier < 0 or tier > 3:
        raise CompensationPlanInvalid(
            "destruction profile authorization_tier must be an integer in 0..3"
        )
    compensation_required = getattr(profile, "compensation_required")
    compensation_available = getattr(profile, "compensation_available")
    if type(compensation_required) is not bool or type(compensation_available) is not bool:
        raise CompensationPlanInvalid(
            "destruction profile compensation flags must be booleans"
        )
    if tier >= 2 and not compensation_required:
        raise CompensationPlanInvalid(
            "Tier 2/3 destruction profiles require compensation_required"
        )
    if tier < 2 and compensation_required:
        raise CompensationPlanInvalid(
            "compensation_required is only valid for Tier 2/3 profiles"
        )
    if tier == 2 and not compensation_available:
        raise CompensationPlanInvalid(
            "Tier 2 destruction profiles require compensation_available"
        )
    if tier < 2 and compensation_available:
        raise CompensationPlanInvalid(
            "compensation_available is only valid for Tier 2/3 profiles"
        )
    return profile


def _profile_for(
    action_id: Optional[str],
    profile: Any,
    policy: Any,
) -> Any:
    if profile is not None:
        return _validate_profile(profile, action_id)
    if policy is None or not action_id:
        return None
    try:
        from destruction_policy import profile_for_action

        resolved = profile_for_action(action_id, policy=policy)
    except Exception as exc:
        raise CompensationPlanInvalid(
            f"cannot resolve destruction profile for {action_id}: {exc}"
        ) from exc
    return _validate_profile(resolved, action_id)


def validate_compensation_plan(
    plan: Any,
    *,
    action_id: Optional[str] = None,
    profile: Any = None,
    policy: Any = None,
) -> CompensationPlan:
    if plan is None:
        raise CompensationPlanRequired("a compensation plan is required")
    resolved = coerce_compensation_plan(plan)
    if action_id is not None:
        expected_action = str(action_id).strip().upper()
        if resolved.action_id != expected_action:
            raise CompensationPlanInvalid(
                f"compensation plan action_id {resolved.action_id!r} does not "
                f"match {expected_action!r}"
            )
    resolved_profile = _profile_for(action_id, profile, policy)
    if resolved_profile is not None:
        required = bool(resolved_profile.compensation_required)
        available = bool(resolved_profile.compensation_available)
        tier = int(resolved_profile.authorization_tier)
        if resolved.possible and not available:
            raise CompensationUnavailable(
                "compensation plan cannot promise restoration when the policy "
                "marks compensation unavailable"
            )
        if not resolved.possible:
            if not required:
                raise CompensationPlanInvalid(
                    "a non-restorable plan is only valid for an action that "
                    "requires compensation"
                )
            if tier == 2:
                raise CompensationPlanInvalid(
                    "Tier 2 actions require a restorable compensation plan"
                )
    return resolved


def require_compensation_plan(
    plan: Any,
    *,
    action_id: Optional[str] = None,
    profile: Any = None,
    policy: Any = None,
    engagement_mode: Any = None,
) -> Optional[CompensationPlan]:
    resolved_profile = _profile_for(action_id, profile, policy)
    mode = normalize_engagement_mode(engagement_mode)
    required = False
    if resolved_profile is not None:
        required = bool(getattr(resolved_profile, "compensation_required"))
    if plan is None:
        if required and mode not in COMPENSATION_EXCEPTION_ENGAGEMENT_MODES:
            label = str(action_id or "action").strip().upper() or "action"
            raise CompensationPlanRequired(
                f"action {label} requires a compensation plan"
            )
        return None
    return validate_compensation_plan(
        plan,
        action_id=action_id,
        profile=resolved_profile,
    )


def effective_authorization_tier(profile: Any, plan: Optional[CompensationPlan]) -> int:
    base = 0
    if profile is not None:
        validated = _validate_profile(profile)
        base = int(validated.authorization_tier)
    resolved_plan = coerce_compensation_plan(plan) if plan is not None else None
    if resolved_plan is not None and not resolved_plan.possible:
        return max(base, 3)
    return base


@dataclass(frozen=True)
class SnapshotState:
    snapshot_ref: str
    state_hash: str


@dataclass(frozen=True)
class VerificationOutcome:
    verified: bool
    state_hash: str = ""
    reason_code: str = ""
    reason: str = ""


class CompensationAdapter:
    """Interface implemented by no-op and test-only compensation adapters."""

    def capture(self, plan: CompensationPlan, target: str) -> Any:
        raise NotImplementedError

    def restore(self, plan: CompensationPlan, snapshot: Any, target: str) -> Any:
        raise NotImplementedError

    def verify(
        self,
        plan: CompensationPlan,
        target: str,
        expected_state_hash: str,
    ) -> Any:
        raise NotImplementedError


class NoOpCompensationAdapter(CompensationAdapter):
    """Side-effect-free adapter used for simulations and contract tests."""

    def capture(self, plan: CompensationPlan, target: str) -> Dict[str, Any]:
        return {
            "snapshot_ref": plan.snapshot_ref,
            "state_hash": plan.expected_state_hash,
        }

    def restore(
        self,
        plan: CompensationPlan,
        snapshot: Any,
        target: str,
    ) -> Dict[str, Any]:
        return {"restored": True, "restore_ref": plan.restore_ref}

    def verify(
        self,
        plan: CompensationPlan,
        target: str,
        expected_state_hash: str,
    ) -> Dict[str, Any]:
        return {"verified": True, "state_hash": expected_state_hash}


@dataclass(frozen=True)
class CompensationResult:
    status: str
    compensation_id: str
    action_id: str
    target: str
    possible: bool
    compensated: bool = False
    verified: bool = False
    simulation: bool = False
    idempotent: bool = False
    branch_blocked: bool = False
    branch_suspended: bool = False
    notified: bool = False
    notification: Optional[Dict[str, Any]] = None
    notification_error: str = ""
    journal_event_id: str = ""
    journal_before_event_id: str = ""
    journal_error: bool = False
    reason_code: str = ""
    reason: str = ""
    plan_hash: str = ""
    occurred_at: str = ""
    execution_mode: str = ""
    explicit_opt_in: bool = False
    fallback_used: bool = False

    @property
    def failed(self) -> bool:
        return self.status == COMPENSATION_FAILED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "compensation_id": self.compensation_id,
            "action_id": self.action_id,
            "target": self.target,
            "possible": bool(self.possible),
            "compensated": bool(self.compensated),
            "verified": bool(self.verified),
            "simulation": bool(self.simulation),
            "idempotent": bool(self.idempotent),
            "branch_blocked": bool(self.branch_blocked),
            "branch_suspended": bool(self.branch_suspended),
            "notified": bool(self.notified),
            "notification": (
                dict(self.notification) if self.notification is not None else None
            ),
            "notification_error": self.notification_error,
            "journal_event_id": self.journal_event_id,
            "journal_before_event_id": self.journal_before_event_id,
            "journal_error": bool(self.journal_error),
            "reason_code": self.reason_code,
            "reason": self.reason,
            "plan_hash": self.plan_hash,
            "occurred_at": self.occurred_at,
            "execution_mode": self.execution_mode,
            "explicit_opt_in": bool(self.explicit_opt_in),
            "fallback_used": bool(self.fallback_used),
        }


@dataclass(frozen=True)
class CompensationSession:
    plan: CompensationPlan
    action_id: str
    target: str
    simulation: bool = False
    tier: int = 0
    snapshot: Optional[SnapshotState] = None
    journal_before_event_id: str = ""


@dataclass(frozen=True)
class CompensatedExecution:
    action_result: Any
    compensation: CompensationResult
    action_error: str = ""

    @property
    def ok(self) -> bool:
        return (
            not self.action_error
            and self.compensation.status
            in (COMPENSATED, SIMULATED, NOT_RESTORABLE)
        )

    def to_dict(self) -> Dict[str, Any]:
        action_payload = None
        if self.action_result is not None:
            to_dict = getattr(self.action_result, "to_dict", None)
            action_payload = to_dict() if callable(to_dict) else self.action_result
        return {
            "ok": bool(self.ok),
            "action_result": action_payload,
            "compensation": self.compensation.to_dict(),
            "action_error": self.action_error,
        }


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def _has_control_characters(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _capture_state(value: Any, plan: CompensationPlan) -> SnapshotState:
    if isinstance(value, SnapshotState):
        ref_value: Any = value.snapshot_ref
        hash_value: Any = value.state_hash
    elif isinstance(value, Mapping) or hasattr(value, "snapshot_ref"):
        ref_value = _field(value, "snapshot_ref", _MISSING)
        hash_value = _field(value, "state_hash", _MISSING)
    else:
        raise CompensationExecutionError(
            "snapshot capture returned an invalid result",
            reason_code="snapshot_invalid",
        )
    if ref_value is _MISSING or hash_value is _MISSING:
        raise CompensationExecutionError(
            "snapshot capture must return snapshot_ref and state_hash",
            reason_code="snapshot_invalid",
        )
    if not isinstance(ref_value, str) or not isinstance(hash_value, str):
        raise CompensationExecutionError(
            "snapshot capture values must be strings",
            reason_code="snapshot_invalid",
        )
    ref = ref_value.strip()
    observed_hash = hash_value.strip()
    if not ref or len(ref) > 512 or _has_control_characters(ref):
        raise CompensationExecutionError(
            "snapshot capture returned an invalid snapshot_ref",
            reason_code="snapshot_invalid",
        )
    if not observed_hash or len(observed_hash) > 512:
        raise CompensationVerificationError(
            "snapshot capture returned no state hash",
            reason_code="snapshot_hash_missing",
        )
    if _has_control_characters(observed_hash):
        raise CompensationExecutionError(
            "snapshot capture returned an invalid state hash",
            reason_code="snapshot_invalid",
        )
    if not hmac.compare_digest(observed_hash, plan.expected_state_hash):
        raise CompensationVerificationError(
            "captured state hash does not match expected_state_hash",
            reason_code="snapshot_mismatch",
        )
    return SnapshotState(ref, observed_hash)


def _parse_restore(
    value: Any, plan: CompensationPlan
) -> Tuple[bool, str]:
    if isinstance(value, bool):
        return value, ""
    if not (isinstance(value, Mapping) or hasattr(value, "restored")):
        raise CompensationExecutionError(
            "restore adapter returned an invalid result",
            reason_code="restore_result_invalid",
        )
    restored = _field(value, "restored", _MISSING)
    if type(restored) is not bool:
        raise CompensationExecutionError(
            "restore adapter must return a boolean restored flag",
            reason_code="restore_result_invalid",
        )
    ref_value = _field(value, "restore_ref", "")
    if ref_value is None:
        ref_value = ""
    if not isinstance(ref_value, str):
        raise CompensationExecutionError(
            "restore adapter returned a non-string restore_ref",
            reason_code="restore_result_invalid",
        )
    ref = ref_value.strip()
    if len(ref) > 512 or _has_control_characters(ref):
        raise CompensationExecutionError(
            "restore adapter returned an invalid restore_ref",
            reason_code="restore_result_invalid",
        )
    if restored:
        if not ref:
            raise CompensationExecutionError(
                "restore adapter returned no restore_ref",
                reason_code="restore_ref_missing",
            )
        if ref != plan.restore_ref:
            raise CompensationExecutionError(
                "restore adapter restore_ref does not match the plan",
                reason_code="restore_ref_mismatch",
            )
    return restored, ref


def _parse_verification(value: Any, expected_hash: str) -> VerificationOutcome:
    if isinstance(value, bool):
        if not value:
            return VerificationOutcome(False, "", "verification_failed", "not verified")
        return VerificationOutcome(
            False,
            "",
            "verification_invalid",
            "adapter returned a boolean without a verified state hash",
        )
    if isinstance(value, str):
        observed = value.strip()
        if not observed:
            return VerificationOutcome(
                False, "", "verification_invalid", "verified state hash is empty"
            )
        if hmac.compare_digest(observed, expected_hash):
            return VerificationOutcome(True, observed)
        return VerificationOutcome(
            False,
            observed,
            "verification_hash_mismatch",
            "verified state hash does not match expected_state_hash",
        )
    if value is None or not (
        isinstance(value, Mapping) or hasattr(value, "verified")
    ):
        return VerificationOutcome(
            False, "", "verification_invalid", "adapter returned no verdict"
        )
    verified = _field(value, "verified", _MISSING)
    if type(verified) is not bool:
        return VerificationOutcome(
            False,
            "",
            "verification_invalid",
            "adapter returned a non-boolean verified flag",
        )
    observed_value = _field(value, "state_hash", _MISSING)
    if observed_value is _MISSING:
        observed_value = _field(value, "hash", _MISSING)
    if not isinstance(observed_value, str):
        return VerificationOutcome(
            False,
            "",
            "verification_invalid",
            "adapter returned no verified state hash",
        )
    observed = observed_value.strip()
    if not observed or len(observed) > 512 or _has_control_characters(observed):
        return VerificationOutcome(
            False,
            observed,
            "verification_invalid",
            "adapter returned an invalid state hash",
        )
    if not verified:
        return VerificationOutcome(
            False, observed, "verification_failed", "adapter reported not verified"
        )
    if not hmac.compare_digest(observed, expected_hash):
        return VerificationOutcome(
            False,
            observed,
            "verification_hash_mismatch",
            "verified state hash does not match expected_state_hash",
        )
    return VerificationOutcome(True, observed)


def _call_with_timeout(
    func: Callable[[], Any],
    *,
    deadline: float,
    monotonic: Callable[[], float],
    label: str,
    timeout_seconds: float,
) -> Any:
    remaining = deadline - float(monotonic())
    if remaining <= 0.0:
        raise CompensationTimeoutError(
            f"{label} timed out after {timeout_seconds:g}s"
        )
    results: "queue.Queue[Tuple[bool, Any]]" = queue.Queue(maxsize=1)

    def runner() -> None:
        try:
            results.put((True, func()))
        except Exception as exc:
            results.put((False, exc))

    worker = threading.Thread(
        target=runner,
        name=f"pentx-compensation-{label}",
        daemon=True,
    )
    worker.start()
    try:
        ok, value = results.get(timeout=remaining)
    except queue.Empty as exc:
        raise CompensationTimeoutError(
            f"{label} timed out after {timeout_seconds:g}s"
        ) from exc
    if float(monotonic()) > deadline:
        raise CompensationTimeoutError(
            f"{label} timed out after {timeout_seconds:g}s"
        )
    if not ok:
        if isinstance(value, CompensationError):
            raise value
        raise CompensationExecutionError(
            f"{label} failed: {type(value).__name__}: {value}",
            reason_code="adapter_error",
        )
    return value


def _failure_code(exc: BaseException, default: str = "compensation_failed") -> str:
    if isinstance(exc, CompensationTimeoutError):
        return "timeout"
    if isinstance(exc, CompensationVerificationError):
        return str(exc.reason_code or "verification_failed")
    if isinstance(exc, CompensationExecutionError):
        return str(exc.reason_code or "adapter_error")
    return default


_TRACE_FIELDS = ("execution_mode", "explicit_opt_in", "fallback_used")


class _OperationFailed(Exception):
    def __init__(self, error: CompensationError, trace: Mapping[str, Any]):
        super().__init__(str(error))
        self.error = error
        self.trace = dict(trace)


def _trace_values(
    *,
    execution_mode: Any = "",
    explicit_opt_in: Any = False,
    fallback_used: Any = False,
) -> Dict[str, Any]:
    return {
        "execution_mode": str(execution_mode or ""),
        "explicit_opt_in": bool(explicit_opt_in),
        "fallback_used": bool(fallback_used),
    }


def _trace_from_mapping(
    source: Any,
    fallback: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    base = fallback if isinstance(fallback, Mapping) else {}
    data = source if isinstance(source, Mapping) else {}
    return _trace_values(
        execution_mode=data.get(
            "execution_mode", base.get("execution_mode", "")
        ),
        explicit_opt_in=data.get(
            "explicit_opt_in", base.get("explicit_opt_in", False)
        ),
        fallback_used=data.get(
            "fallback_used", base.get("fallback_used", False)
        ),
    )


def _audit_mapping(owner: Any) -> Dict[str, Any]:
    audit_fn = getattr(owner, "audit_record", None)
    if not callable(audit_fn):
        return {}
    try:
        audit = audit_fn()
    except Exception:
        return {}
    return dict(audit) if isinstance(audit, Mapping) else {}


def _operation_result_trace(
    result: Any,
    fallback: Mapping[str, Any],
) -> Dict[str, Any]:
    source = _audit_mapping(result)
    for name in _TRACE_FIELDS:
        if name in source:
            continue
        try:
            source[name] = getattr(result, name)
        except Exception:
            continue
    return _trace_from_mapping(source, fallback)


def _operation_error_trace(
    exc: BaseException,
    fallback: Mapping[str, Any],
) -> Dict[str, Any]:
    return _trace_from_mapping(_audit_mapping(exc), fallback)


def _map_runner_failure(
    exc: BaseException,
    operation: str,
    timeout_seconds: float,
) -> CompensationError:
    if isinstance(exc, CompensationRunnerTimeout):
        message = str(exc) or f"{operation} timed out after {timeout_seconds:g}s"
        return CompensationTimeoutError(message)
    if isinstance(exc, CompensationRunnerCancelled):
        return CompensationExecutionError(
            str(exc) or "compensation operation was cancelled",
            reason_code=exc.reason_code or "cancelled",
        )
    if isinstance(exc, CompensationRunnerUnavailable):
        return CompensationExecutionError(
            str(exc) or "compensation runner is unavailable",
            reason_code=exc.reason_code or "runner_unavailable",
        )
    if isinstance(exc, CompensationRunnerProtocolError):
        return CompensationExecutionError(
            str(exc) or "compensation runner protocol error",
            reason_code=exc.reason_code or "protocol_error",
        )
    if isinstance(exc, CompensationRunnerError):
        return CompensationExecutionError(
            str(exc) or "compensation runner failed",
            reason_code=exc.reason_code or "runner_error",
        )
    return CompensationExecutionError(
        "compensation runner protocol error",
        reason_code="protocol_error",
    )


class CompensationController:
    """Runs snapshot/restore/verify with timeout, idempotence and fail-closed state."""

    def __init__(
        self,
        adapter: Optional[Any] = None,
        *,
        runner: Optional[Any] = None,
        adapter_name: Optional[str] = None,
        adapter_allowlist: Optional[Mapping[str, str]] = None,
        adapter_import_paths: Sequence[Any] = (),
        runner_mode: str = EXECUTION_MODE_SUBPROCESS,
        allow_in_process: bool = False,
        journal: Any = None,
        circuit_breaker: Any = None,
        notifier: Any = None,
        monotonic: Optional[Callable[[], float]] = None,
        max_timeout_seconds: float = MAX_TIMEOUT_SECONDS,
    ):
        if isinstance(adapter, str):
            if adapter_name is not None:
                raise CompensationPlanInvalid(
                    "adapter and adapter_name cannot be combined"
                )
            adapter_name = adapter
            adapter = None
        if adapter_name is not None and (
            not isinstance(adapter_name, str) or not adapter_name.strip()
        ):
            raise CompensationPlanInvalid("adapter_name must be a non-empty string")
        if adapter is not None and runner is not None:
            raise CompensationPlanInvalid(
                "adapter and runner are mutually exclusive"
            )
        if isinstance(max_timeout_seconds, bool) or not isinstance(
            max_timeout_seconds, (int, float)
        ):
            raise CompensationPlanInvalid("max_timeout_seconds must be a number")
        limit = float(max_timeout_seconds)
        if not math.isfinite(limit) or limit <= 0.0:
            raise CompensationPlanInvalid(
                "max_timeout_seconds must be a positive finite number"
            )
        self._custom_runner = runner is not None
        if runner is None:
            try:
                runner = build_compensation_runner(
                    mode=runner_mode,
                    allow_in_process=allow_in_process,
                    adapter_allowlist=adapter_allowlist,
                    default_adapter=None,
                    adapter_import_paths=adapter_import_paths,
                )
            except CompensationRunnerError as exc:
                raise CompensationError(
                    f"invalid compensation runner configuration: {exc}",
                    reason_code=exc.reason_code or "invalid_config",
                ) from None
        self.runner = runner
        self.adapter = adapter
        self.adapter_name = adapter_name
        self._runner_default_allowed = bool(
            self._custom_runner and adapter is None and adapter_name is None
        )
        self.journal = journal
        self.circuit_breaker = circuit_breaker
        self.notifier = notifier
        self._monotonic = monotonic or time.monotonic
        self.max_timeout_seconds = limit
        self.notifications: List[Dict[str, Any]] = []
        self._lock = threading.RLock()
        self._outcomes: Dict[str, CompensationResult] = {}
        self._in_progress: Set[str] = set()
        self._compensating: Set[str] = set()
        self._blocked_reason = ""

    @property
    def blocked_reason(self) -> str:
        return self._blocked_reason

    def set_adapter(self, adapter: Optional[Any]) -> None:
        if isinstance(adapter, str):
            if not adapter.strip():
                raise CompensationPlanInvalid(
                    "adapter_name must be a non-empty string"
                )
            self.adapter = None
            self.adapter_name = adapter
        else:
            self.adapter = adapter
            self.adapter_name = None
        self._runner_default_allowed = False

    def set_journal(self, journal: Any) -> None:
        self.journal = journal

    def set_circuit_breaker(self, circuit_breaker: Any) -> None:
        self.circuit_breaker = circuit_breaker

    def set_notifier(self, notifier: Any) -> None:
        self.notifier = notifier

    def _breaker_status(self) -> Dict[str, Any]:
        breaker = self.circuit_breaker
        if breaker is None:
            return {}
        try:
            status_fn = getattr(breaker, "status", None)
            if callable(status_fn):
                raw = status_fn()
                return dict(raw) if isinstance(raw, Mapping) else {}
            state = getattr(breaker, "state", "")
            state = getattr(state, "value", state)
            return {
                "state": str(state),
                "reason_code": str(getattr(breaker, "reason_code", "") or ""),
            }
        except Exception:
            return {"state": "integrity_error"}

    def _timeout_for(self, plan: CompensationPlan) -> float:
        return min(float(plan.timeout_seconds), self.max_timeout_seconds)

    def _runner_execution_mode(self) -> str:
        mode = getattr(self.runner, "execution_mode", EXECUTION_MODE_SUBPROCESS)
        return str(mode or EXECUTION_MODE_SUBPROCESS)

    def _configured_trace(self) -> Dict[str, Any]:
        mode = self._runner_execution_mode()
        return _trace_values(
            execution_mode=mode,
            explicit_opt_in=mode == EXECUTION_MODE_IN_PROCESS,
            fallback_used=False,
        )

    @staticmethod
    def _explicit_adapter_trace() -> Dict[str, Any]:
        return _trace_values(
            execution_mode=EXECUTION_MODE_IN_PROCESS,
            explicit_opt_in=True,
            fallback_used=False,
        )

    def _perform_operation(
        self,
        operation: str,
        plan: CompensationPlan,
        target: str,
        *,
        use_noop: bool,
        deadline: float,
        timeout_seconds: float,
        snapshot: Any = None,
        expected_state_hash: str = "",
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[Any, Dict[str, Any]]:
        adapter = None if use_noop else self.adapter
        if adapter is not None:
            trace = self._explicit_adapter_trace()
            if cancel_event is not None and cancel_event.is_set():
                raise _OperationFailed(
                    CompensationExecutionError(
                        "compensation operation was cancelled",
                        reason_code="cancelled",
                    ),
                    trace,
                )
            method = getattr(adapter, operation, None)
            if not callable(method):
                raise _OperationFailed(
                    CompensationExecutionError(
                        f"compensation adapter is missing {operation}",
                        reason_code="adapter_missing",
                    ),
                    trace,
                )
            if operation == "capture":
                call = lambda: method(plan, target)
            elif operation == "restore":
                call = lambda: method(plan, snapshot, target)
            else:
                call = lambda: method(plan, target, expected_state_hash)
            try:
                payload = _call_with_timeout(
                    call,
                    deadline=deadline,
                    monotonic=self._monotonic,
                    label=operation,
                    timeout_seconds=timeout_seconds,
                )
            except CompensationError as exc:
                raise _OperationFailed(exc, trace) from exc
            except Exception as exc:
                raise _OperationFailed(
                    CompensationExecutionError(
                        f"{operation} failed: {type(exc).__name__}: {exc}",
                        reason_code="adapter_error",
                    ),
                    trace,
                ) from exc
            if cancel_event is not None and cancel_event.is_set():
                raise _OperationFailed(
                    CompensationExecutionError(
                        "compensation operation was cancelled",
                        reason_code="cancelled",
                    ),
                    trace,
                )
            return payload, trace

        fallback_trace = self._configured_trace()
        if cancel_event is not None and cancel_event.is_set():
            raise _OperationFailed(
                CompensationExecutionError(
                    "compensation operation was cancelled",
                    reason_code="cancelled",
                ),
                fallback_trace,
            )
        runner = self.runner
        if runner is None:
            raise _OperationFailed(
                CompensationExecutionError(
                    "compensation runner is unavailable",
                    reason_code="runner_unavailable",
                ),
                fallback_trace,
            )
        adapter_arg: Optional[str]
        if use_noop:
            adapter_arg = "noop"
        elif self.adapter_name is not None:
            adapter_arg = self.adapter_name
        elif self._runner_default_allowed:
            adapter_arg = None
        else:
            raise _OperationFailed(
                CompensationExecutionError(
                    "compensation adapter with capture/restore/verify is required",
                    reason_code="adapter_missing",
                ),
                fallback_trace,
            )
        remaining = float(deadline) - float(self._monotonic())
        if remaining <= 0.0:
            raise _OperationFailed(
                CompensationTimeoutError(
                    f"{operation} timed out after {timeout_seconds:g}s"
                ),
                fallback_trace,
            )
        runner_timeout = min(remaining, MAX_TIMEOUT_SECONDS)
        try:
            if operation == "capture":
                result = runner.capture(
                    plan,
                    target,
                    adapter=adapter_arg,
                    timeout_seconds=runner_timeout,
                    cancel_event=cancel_event,
                )
            elif operation == "restore":
                result = runner.restore(
                    plan,
                    snapshot,
                    target,
                    adapter=adapter_arg,
                    timeout_seconds=runner_timeout,
                    cancel_event=cancel_event,
                )
            else:
                result = runner.verify(
                    plan,
                    target,
                    expected_state_hash,
                    adapter=adapter_arg,
                    timeout_seconds=runner_timeout,
                    cancel_event=cancel_event,
                )
        except CompensationRunnerError as exc:
            trace = _operation_error_trace(exc, fallback_trace)
            error = _map_runner_failure(exc, operation, timeout_seconds)
            raise _OperationFailed(error, trace) from exc
        except Exception as exc:
            raise _OperationFailed(
                CompensationExecutionError(
                    "compensation runner protocol error",
                    reason_code="protocol_error",
                ),
                fallback_trace,
            ) from exc
        trace = _operation_result_trace(result, fallback_trace)
        payload = getattr(result, "payload", _MISSING)
        if payload is _MISSING or getattr(result, "operation", operation) != operation:
            raise _OperationFailed(
                CompensationExecutionError(
                    "compensation runner returned an invalid result",
                    reason_code="protocol_error",
                ),
                trace,
            )
        if cancel_event is not None and cancel_event.is_set():
            raise _OperationFailed(
                CompensationExecutionError(
                    "compensation operation was cancelled",
                    reason_code="cancelled",
                ),
                trace,
            )
        return payload, trace

    def _journal_event(
        self,
        session: CompensationSession,
        *,
        phase: str,
        status: str,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[str, Optional[str]]:
        if self.journal is None:
            return "", None
        details: Dict[str, Any] = {
            "strategy": session.plan.strategy,
            "possible": bool(session.plan.possible),
            "simulation": bool(session.simulation),
        }
        if extra:
            details.update(dict(extra))
        try:
            event = self.journal.record_compensation(
                compensation_id=session.plan.compensation_id,
                action_id=session.action_id,
                phase=phase,
                target=session.target,
                status=status,
                tier=str(session.tier or "N/A"),
                decision="compensate",
                compensation_plan_hash=session.plan.plan_hash,
                simulation=session.simulation,
                details=details,
            )
            event_id = (
                str(event.get("event_id", ""))
                if isinstance(event, Mapping)
                else ""
            )
            return event_id, None
        except Exception as exc:
            return "", f"{type(exc).__name__}: {exc}"

    def _deliver_notification(
        self, payload: Dict[str, Any]
    ) -> Tuple[bool, Optional[str]]:
        self.notifications.append(dict(payload))
        notifier = self.notifier
        if notifier is None:
            return True, None
        target: Optional[Callable[..., Any]] = None
        if callable(notifier):
            target = notifier
        else:
            for name in ("notify", "record", "append"):
                candidate = getattr(notifier, name, None)
                if callable(candidate):
                    target = candidate
                    break
        if target is None:
            return False, "notifier has no callable notify method"
        try:
            target(dict(payload))
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"
        return True, None

    def _suspend_branch(
        self,
        session: CompensationSession,
        reason: str,
    ) -> bool:
        breaker = self.circuit_breaker
        if breaker is None:
            return False
        try:
            status = breaker.suspend(
                reason_code=SuspensionReason.COMPENSATION_FAILED.value,
                reason=(
                    f"Compensation-Failed for {session.action_id}: {reason}; "
                    "operator decision and fresh gate evaluation required"
                ),
                action=session.action_id,
                scope=(
                    f"branch:{getattr(breaker, 'branch_id', 'main')} "
                    f"target:{session.target}"
                ),
            )
        except Exception:
            status = self._breaker_status()
        if not isinstance(status, Mapping):
            status = self._breaker_status()
        return str(status.get("state", "")) in ("suspended", "stopped")

    def _store_outcome(self, result: CompensationResult) -> None:
        with self._lock:
            self._outcomes[result.compensation_id] = result
            self._in_progress.discard(result.compensation_id)

    @staticmethod
    def _session_target(target: Any) -> str:
        if target is None:
            raise CompensationPlanInvalid("target must be non-empty")
        text = sanitize_target(str(target))
        if (
            not text
            or len(text) > 2048
            or _has_control_characters(text)
        ):
            raise CompensationPlanInvalid("target is empty or invalid")
        return text

    @staticmethod
    def _ensure_cached_compatible(
        cached: CompensationResult,
        *,
        plan: CompensationPlan,
        target: str,
        action_id: str,
    ) -> None:
        if (
            cached.plan_hash != plan.plan_hash
            or cached.target != target
            or cached.action_id != action_id
        ):
            raise CompensationError(
                f"compensation_id {plan.compensation_id!r} was already used "
                "with a different plan, action or target",
                reason_code="compensation_id_conflict",
            )

    @staticmethod
    def _require_adapter(adapter: Any, methods: Tuple[str, ...]) -> None:
        if adapter is None:
            raise CompensationExecutionError(
                "compensation adapter with capture/restore/verify is required",
                reason_code="adapter_missing",
            )
        for method in methods:
            if not callable(getattr(adapter, method, None)):
                raise CompensationExecutionError(
                    f"compensation adapter is missing {method}",
                    reason_code="adapter_missing",
                )

    def _finalize_not_restorable(
        self,
        session: CompensationSession,
        *,
        trace: Optional[Mapping[str, Any]] = None,
    ) -> CompensationResult:
        plan = session.plan
        trace_values = _trace_from_mapping(trace)
        status = SIMULATED if session.simulation else NOT_RESTORABLE
        reason_code = (
            "simulation_noop" if session.simulation else "compensation_not_restorable"
        )
        reason = (
            "simulation completed without compensation"
            if session.simulation
            else "compensation is not restorable; Tier 3 strongest path applies"
        )
        notified = False
        notification: Optional[Dict[str, Any]] = None
        notification_error = ""
        if not session.simulation:
            notification = {
                "type": "compensation_not_restorable",
                "compensation_id": plan.compensation_id,
                "action_id": session.action_id,
                "target": session.target,
                "plan_hash": plan.plan_hash,
                "reason_code": reason_code,
                "reason": reason,
                "message": (
                    f"Not-Restorable compensation for {session.action_id} "
                    f"({plan.compensation_id}): {reason}"
                ),
                "requires_operator_action": False,
                "branch_blocked": False,
                "branch_suspended": False,
                "timestamp": _utc_now(),
            }
            notified, error = self._deliver_notification(notification)
            notification_error = error or ""
        journal_event_id = ""
        journal_error = False
        if session.journal_before_event_id:
            journal_event_id, journal_failure = self._journal_event(
                session,
                phase="after",
                status=status,
                extra={
                    "reason_code": reason_code,
                    "verified": False,
                    "restored": False,
                    "branch_suspended": False,
                    "notified": bool(notified),
                    **trace_values,
                },
            )
            if journal_failure is not None:
                return self._finalize_failure(
                    session,
                    reason_code="journal_after_failed",
                    reason=f"compensation journal after failed: {journal_failure}",
                    journal_after=False,
                    journal_error=True,
                    trace=trace_values,
                )
        result = CompensationResult(
            status=status,
            compensation_id=plan.compensation_id,
            action_id=session.action_id,
            target=session.target,
            possible=False,
            compensated=False,
            verified=False,
            simulation=bool(session.simulation),
            idempotent=False,
            branch_blocked=False,
            branch_suspended=False,
            notified=bool(notified),
            notification=notification,
            notification_error=notification_error,
            journal_event_id=journal_event_id,
            journal_before_event_id=session.journal_before_event_id,
            journal_error=bool(journal_error),
            reason_code=reason_code,
            reason=reason,
            plan_hash=plan.plan_hash,
            occurred_at=_utc_now(),
            **trace_values,
        )
        self._store_outcome(result)
        return result

    def _finalize_failure(
        self,
        session: CompensationSession,
        *,
        reason_code: str,
        reason: str,
        journal_after: bool = True,
        journal_error: bool = False,
        trace: Optional[Mapping[str, Any]] = None,
    ) -> CompensationResult:
        plan = session.plan
        trace_values = _trace_from_mapping(trace)
        branch_blocked = False
        branch_suspended = False
        notified = False
        notification: Optional[Dict[str, Any]] = None
        notification_error: Optional[str] = None
        if not session.simulation:
            branch_blocked = True
            with self._lock:
                self._blocked_reason = reason
            branch_suspended = self._suspend_branch(session, reason)
            notification = {
                "type": "compensation_failed",
                "compensation_id": plan.compensation_id,
                "action_id": session.action_id,
                "target": session.target,
                "plan_hash": plan.plan_hash,
                "reason_code": reason_code,
                "reason": str(reason),
                "message": (
                    f"Compensation-Failed for {session.action_id} "
                    f"({plan.compensation_id}): {reason}"
                ),
                "requires_operator_action": True,
                "branch_blocked": True,
                "branch_suspended": bool(branch_suspended),
                "timestamp": _utc_now(),
            }
            notified, notification_failure = self._deliver_notification(notification)
            notification_error = notification_failure or ""
        journal_event_id = ""
        if journal_after and session.journal_before_event_id:
            journal_event_id, journal_failure = self._journal_event(
                session,
                phase="after",
                status=COMPENSATION_FAILED,
                extra={
                    "reason_code": reason_code,
                    "verified": False,
                    "branch_suspended": bool(branch_suspended),
                    "notified": bool(notified),
                    "notification_error": notification_error,
                    **trace_values,
                },
            )
            if journal_failure is not None:
                journal_error = True
        result = CompensationResult(
            status=COMPENSATION_FAILED,
            compensation_id=plan.compensation_id,
            action_id=session.action_id,
            target=session.target,
            possible=bool(plan.possible),
            compensated=False,
            verified=False,
            simulation=bool(session.simulation),
            idempotent=False,
            branch_blocked=bool(branch_blocked),
            branch_suspended=bool(branch_suspended),
            notified=bool(notified),
            notification=notification,
            notification_error=notification_error or "",
            journal_event_id=journal_event_id,
            journal_before_event_id=session.journal_before_event_id,
            journal_error=bool(journal_error),
            reason_code=reason_code,
            reason=str(reason),
            plan_hash=plan.plan_hash,
            occurred_at=_utc_now(),
            **trace_values,
        )
        self._store_outcome(result)
        return result

    def _finalize_success(
        self,
        session: CompensationSession,
        *,
        restored: bool,
        verified: bool,
        trace: Optional[Mapping[str, Any]] = None,
    ) -> CompensationResult:
        plan = session.plan
        trace_values = _trace_from_mapping(trace)
        status = SIMULATED if session.simulation else COMPENSATED
        reason_code = (
            "simulation_noop" if session.simulation else "compensation_verified"
        )
        reason = (
            "simulation completed with a no-op compensation adapter"
            if session.simulation
            else f"compensation verified with strategy {plan.strategy}"
        )
        journal_event_id = ""
        if session.journal_before_event_id:
            journal_event_id, journal_failure = self._journal_event(
                session,
                phase="after",
                status=status,
                extra={
                    "reason_code": reason_code,
                    "verified": bool(verified),
                    "restored": bool(restored),
                    "branch_suspended": False,
                    "notified": False,
                    **trace_values,
                },
            )
            if journal_failure is not None:
                return self._finalize_failure(
                    session,
                    reason_code="journal_after_failed",
                    reason=f"compensation journal after failed: {journal_failure}",
                    journal_after=False,
                    journal_error=True,
                    trace=trace_values,
                )
        result = CompensationResult(
            status=status,
            compensation_id=plan.compensation_id,
            action_id=session.action_id,
            target=session.target,
            possible=bool(plan.possible),
            compensated=not session.simulation,
            verified=bool(verified),
            simulation=bool(session.simulation),
            idempotent=False,
            branch_blocked=False,
            branch_suspended=False,
            notified=False,
            notification=None,
            journal_event_id=journal_event_id,
            journal_before_event_id=session.journal_before_event_id,
            journal_error=False,
            reason_code=reason_code,
            reason=reason,
            plan_hash=plan.plan_hash,
            occurred_at=_utc_now(),
            **trace_values,
        )
        self._store_outcome(result)
        return result

    def begin(
        self,
        plan: Any,
        *,
        target: Any,
        action_id: Optional[str] = None,
        expected_action_id: Optional[str] = None,
        profile: Any = None,
        policy: Any = None,
        simulation: bool = False,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationSession:
        if type(simulation) is not bool:
            raise CompensationPlanInvalid("simulation must be a boolean")
        lookup_action = expected_action_id or action_id
        resolved_profile = _profile_for(lookup_action, profile, policy)
        resolved = require_compensation_plan(
            plan,
            action_id=lookup_action,
            profile=resolved_profile,
        )
        if resolved is None:
            raise CompensationPlanRequired("a compensation plan is required")
        target_text = self._session_target(target)
        session_action_id = str(action_id or resolved.action_id).strip()
        if not session_action_id:
            raise CompensationPlanInvalid("action_id must be non-empty")
        comp_id = resolved.compensation_id
        session = CompensationSession(
            plan=resolved,
            action_id=session_action_id,
            target=target_text,
            simulation=simulation,
            tier=effective_authorization_tier(resolved_profile, resolved),
        )
        breaker_state = self._breaker_status()
        state_name = str(
            getattr(breaker_state.get("state"), "value", breaker_state.get("state"))
            or ""
        )
        if state_name in ("suspended", "stopped"):
            raise CompensationBranchBlocked(
                f"branch is {state_name}; destructive execution is blocked",
                reason_code="compensation_failed",
            )
        if state_name == "integrity_error":
            raise CompensationError(
                "circuit breaker integrity error blocks compensation",
                reason_code="integrity_error",
            )
        with self._lock:
            cached = self._outcomes.get(comp_id)
            if cached is not None:
                self._ensure_cached_compatible(
                    cached,
                    plan=resolved,
                    target=target_text,
                    action_id=session_action_id,
                )
                raise CompensationRuntimeError(replace(cached, idempotent=True))
            if comp_id in self._in_progress:
                raise CompensationError(
                    f"compensation already in progress: {comp_id}",
                    reason_code="compensation_in_progress",
                )
            if self._blocked_reason:
                raise CompensationBranchBlocked(
                    f"branch blocked after compensation failure: "
                    f"{self._blocked_reason}",
                    reason_code="compensation_failed",
                )
            self._in_progress.add(comp_id)
        try:
            if not resolved.possible:
                before_id, journal_failure = self._journal_event(
                    session,
                    phase="before",
                    status="pending",
                    extra={"event": "compensation_started"},
                )
                if journal_failure is not None:
                    result = self._finalize_failure(
                        session,
                        reason_code="journal_before_failed",
                        reason=f"compensation journal before failed: {journal_failure}",
                        journal_after=False,
                        journal_error=True,
                        trace=self._configured_trace(),
                    )
                    raise CompensationRuntimeError(result)
                return replace(session, journal_before_event_id=before_id)
            adapter: Any = None
            if not session.simulation:
                adapter = self.adapter
                if adapter is not None:
                    try:
                        self._require_adapter(
                            adapter, ("capture", "restore", "verify")
                        )
                    except CompensationExecutionError as exc:
                        result = self._finalize_failure(
                            session,
                            reason_code=exc.reason_code or "adapter_missing",
                            reason=str(exc),
                            journal_after=False,
                            trace=self._configured_trace(),
                        )
                        raise CompensationRuntimeError(result) from exc
                elif (
                    self.adapter_name is None
                    and not self._runner_default_allowed
                ):
                    missing_adapter = CompensationExecutionError(
                        "compensation adapter with capture/restore/verify is required",
                        reason_code="adapter_missing",
                    )
                    result = self._finalize_failure(
                        session,
                        reason_code="adapter_missing",
                        reason=str(missing_adapter),
                        journal_after=False,
                        trace=self._configured_trace(),
                    )
                    raise CompensationRuntimeError(result) from missing_adapter
            before_id, journal_failure = self._journal_event(
                session,
                phase="before",
                status="pending",
                extra={"event": "compensation_started"},
            )
            if journal_failure is not None:
                result = self._finalize_failure(
                    session,
                    reason_code="journal_before_failed",
                    reason=f"compensation journal before failed: {journal_failure}",
                    journal_after=False,
                    journal_error=True,
                    trace=self._configured_trace(),
                )
                raise CompensationRuntimeError(result)
            session = replace(session, journal_before_event_id=before_id)
            timeout = self._timeout_for(resolved)
            deadline = float(self._monotonic()) + timeout
            trace = self._configured_trace()
            try:
                raw_snapshot, trace = self._perform_operation(
                    "capture",
                    resolved,
                    session.target,
                    use_noop=session.simulation,
                    deadline=deadline,
                    timeout_seconds=timeout,
                    cancel_event=cancel_event,
                )
                snapshot = _capture_state(raw_snapshot, resolved)
            except _OperationFailed as exc:
                code = _failure_code(exc.error, "capture_failed")
                result = self._finalize_failure(
                    session,
                    reason_code=code,
                    reason=f"snapshot capture failed: {exc.error}",
                    journal_after=True,
                    trace=exc.trace,
                )
                raise CompensationRuntimeError(result) from exc
            except Exception as exc:
                code = _failure_code(exc, "capture_failed")
                result = self._finalize_failure(
                    session,
                    reason_code=code,
                    reason=f"snapshot capture failed: {exc}",
                    journal_after=True,
                    trace=trace,
                )
                raise CompensationRuntimeError(result) from exc
            return replace(session, snapshot=snapshot)
        except BaseException:
            with self._lock:
                if comp_id not in self._outcomes:
                    self._in_progress.discard(comp_id)
            raise

    def compensate(
        self,
        session: CompensationSession,
        *,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationResult:
        plan = session.plan
        target_text = self._session_target(session.target)
        if target_text != session.target:
            session = replace(session, target=target_text)
        with self._lock:
            cached = self._outcomes.get(plan.compensation_id)
            if cached is not None:
                self._ensure_cached_compatible(
                    cached,
                    plan=plan,
                    target=target_text,
                    action_id=session.action_id,
                )
                return replace(cached, idempotent=True)
            if plan.compensation_id in self._compensating:
                raise CompensationError(
                    f"compensation already in progress: {plan.compensation_id}",
                    reason_code="compensation_in_progress",
                )
            self._compensating.add(plan.compensation_id)
        try:
            if not plan.possible:
                return self._finalize_not_restorable(
                    session, trace=self._configured_trace()
                )
            if not session.simulation and session.snapshot is None:
                return self._finalize_failure(
                    session,
                    reason_code="snapshot_missing",
                    reason="compensation session has no captured snapshot",
                    journal_after=True,
                    trace=self._configured_trace(),
                )
            adapter: Any = None
            if not session.simulation:
                adapter = self.adapter
                if adapter is not None:
                    try:
                        self._require_adapter(adapter, ("restore", "verify"))
                    except CompensationExecutionError as exc:
                        return self._finalize_failure(
                            session,
                            reason_code=exc.reason_code or "adapter_missing",
                            reason=str(exc),
                            journal_after=True,
                            trace=self._configured_trace(),
                        )
                elif (
                    self.adapter_name is None
                    and not self._runner_default_allowed
                ):
                    return self._finalize_failure(
                        session,
                        reason_code="adapter_missing",
                        reason=(
                            "compensation adapter with capture/restore/verify "
                            "is required"
                        ),
                        journal_after=True,
                        trace=self._configured_trace(),
                    )
            timeout = self._timeout_for(plan)
            deadline = float(self._monotonic()) + timeout
            trace = self._configured_trace()
            try:
                raw_restore, trace = self._perform_operation(
                    "restore",
                    plan,
                    session.target,
                    use_noop=session.simulation,
                    deadline=deadline,
                    timeout_seconds=timeout,
                    snapshot=session.snapshot,
                    cancel_event=cancel_event,
                )
                restored, _ = _parse_restore(raw_restore, plan)
                if not restored:
                    return self._finalize_failure(
                        session,
                        reason_code="restore_failed",
                        reason="compensation adapter reported restoration failure",
                        journal_after=True,
                        trace=trace,
                    )
                raw_verify, trace = self._perform_operation(
                    "verify",
                    plan,
                    session.target,
                    use_noop=session.simulation,
                    deadline=deadline,
                    timeout_seconds=timeout,
                    expected_state_hash=plan.expected_state_hash,
                    cancel_event=cancel_event,
                )
                verification = _parse_verification(
                    raw_verify, plan.expected_state_hash
                )
            except _OperationFailed as exc:
                code = _failure_code(exc.error, "compensation_failed")
                return self._finalize_failure(
                    session,
                    reason_code=code,
                    reason=f"compensation failed: {exc.error}",
                    journal_after=True,
                    trace=exc.trace,
                )
            except Exception as exc:
                code = _failure_code(exc, "compensation_failed")
                return self._finalize_failure(
                    session,
                    reason_code=code,
                    reason=f"compensation failed: {type(exc).__name__}: {exc}",
                    journal_after=True,
                    trace=trace,
                )
            if not verification.verified:
                return self._finalize_failure(
                    session,
                    reason_code=verification.reason_code or "verification_failed",
                    reason=(
                        f"compensation verification failed: "
                        f"{verification.reason or verification.reason_code}"
                    ),
                    journal_after=True,
                    trace=trace,
                )
            return self._finalize_success(
                session,
                restored=restored,
                verified=True,
                trace=trace,
            )
        finally:
            with self._lock:
                self._compensating.discard(plan.compensation_id)

    complete = compensate

    def execute(
        self,
        plan: Any,
        target: Any,
        action_fn: Callable[[], Any],
        *,
        action_id: Optional[str] = None,
        expected_action_id: Optional[str] = None,
        profile: Any = None,
        policy: Any = None,
        simulation: bool = False,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensatedExecution:
        if type(simulation) is not bool:
            raise CompensationPlanInvalid("simulation must be a boolean")
        if not callable(action_fn):
            raise TypeError("action_fn must be callable")
        lookup_action = expected_action_id or action_id
        resolved_profile = _profile_for(lookup_action, profile, policy)
        resolved = require_compensation_plan(
            plan,
            action_id=lookup_action,
            profile=resolved_profile,
        )
        if resolved is None:
            raise CompensationPlanRequired("a compensation plan is required")
        target_text = self._session_target(target)
        session_action_id = str(action_id or resolved.action_id).strip()
        if not session_action_id:
            raise CompensationPlanInvalid("action_id must be non-empty")
        with self._lock:
            cached = self._outcomes.get(resolved.compensation_id)
        if cached is not None:
            self._ensure_cached_compatible(
                cached,
                plan=resolved,
                target=target_text,
                action_id=session_action_id,
            )
            return CompensatedExecution(
                action_result=None,
                compensation=replace(cached, idempotent=True),
            )
        try:
            session = self.begin(
                resolved,
                target=target,
                action_id=action_id,
                expected_action_id=expected_action_id,
                profile=profile,
                policy=policy,
                simulation=simulation,
                cancel_event=cancel_event,
            )
        except CompensationRuntimeError as exc:
            return CompensatedExecution(
                action_result=None,
                compensation=exc.result,
                action_error=exc.result.reason,
            )
        if simulation:
            return CompensatedExecution(
                action_result=None,
                compensation=self.compensate(
                    session, cancel_event=cancel_event
                ),
            )
        action_result: Any = None
        action_error = ""
        try:
            action_result = action_fn()
        except Exception as exc:
            action_error = f"{type(exc).__name__}: {exc}"
        compensation = self.compensate(session, cancel_event=cancel_event)
        return CompensatedExecution(
            action_result=action_result,
            compensation=compensation,
            action_error=action_error,
        )
