#!/usr/bin/env python3
"""Branch-scoped circuit breaker, cooldown, and budget suspension state."""

from __future__ import annotations

import json
import math
import os
import string
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

CIRCUIT_SCHEMA_VERSION = 1
CIRCUIT_POLICY_VERSION = "1.0"
DEFAULT_COOLDOWN_SECONDS = 60.0
DEFAULT_SUSTAINED_STATUS_CODES: Tuple[int, ...] = (429, 503)
DEFAULT_SUSTAINED_THRESHOLD = 2
DEFAULT_SUSPENSION_RATIO = 0.8
DEFAULT_STOP_RATIO = 1.0

_POLICY_KEYS = frozenset(
    {
        "version",
        "cooldown_seconds",
        "sustained_status_codes",
        "sustained_threshold",
        "suspension_ratio",
        "stop_ratio",
    }
)


class CircuitBreakerError(ValueError):
    """Base error for circuit-breaker policy, state, or input validation."""


class CircuitBreakerConfigError(CircuitBreakerError):
    pass


class CircuitBreakerStateError(CircuitBreakerError):
    pass


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"
    SUSPENDED = "suspended"
    STOPPED = "stopped"


class SuspensionReason(str, Enum):
    """Typed operator-visible reasons a branch can be suspended."""

    OPERATOR_SUSPENDED = "operator_suspended"
    SCOPE_EXTENSION = "scope_extension"
    SCOPE_EXPANSION = "scope_extension"
    SCOPE_CHANGED = "scope_changed"
    TIER_ESCALATION = "tier_escalation"
    TIER_INCREASE = "tier_escalation"
    BUDGET_THRESHOLD = "budget_suspended_80"
    BUDGET_80 = "budget_suspended_80"
    BUDGET_SUSPENDED = "budget_suspended_80"
    BUDGET_SUSPENDED_80 = "budget_suspended_80"
    DESTRUCTIVE_BATCH = "destructive_batch"
    MANDATE_CHANGED = "mandate_changed"
    POLICY_CHANGED = "policy_changed"
    COMPENSATION_FAILED = "compensation_failed"
    COMPENSATION_FAILURE = "compensation_failed"
    SIGNED_WINDOW_MISSING = "signed_window_missing"
    SIGNED_WINDOW_ABSENT = "signed_window_missing"
    WINDOW_MISSING = "signed_window_missing"
    SIGNED_WINDOW_INVALID = "signed_window_invalid"
    WINDOW_INVALID = "signed_window_invalid"

    def __str__(self) -> str:
        return self.value


SUSPENSION_REASON_ALIASES = {
    "scope_expansion": SuspensionReason.SCOPE_EXTENSION.value,
    "budget_suspended": SuspensionReason.BUDGET_THRESHOLD.value,
    "budget_80": SuspensionReason.BUDGET_THRESHOLD.value,
    "tier_increase": SuspensionReason.TIER_ESCALATION.value,
    "window_missing": SuspensionReason.SIGNED_WINDOW_MISSING.value,
    "window_not_found": SuspensionReason.SIGNED_WINDOW_MISSING.value,
    "window_absent": SuspensionReason.SIGNED_WINDOW_MISSING.value,
    "signed_window_absent": SuspensionReason.SIGNED_WINDOW_MISSING.value,
    "window_invalid": SuspensionReason.SIGNED_WINDOW_INVALID.value,
    "mandate_change": SuspensionReason.MANDATE_CHANGED.value,
    "policy_change": SuspensionReason.POLICY_CHANGED.value,
    "compensation_failure": SuspensionReason.COMPENSATION_FAILED.value,
}

SUSPENSION_ACTION_REQUIRED = {
    SuspensionReason.OPERATOR_SUSPENDED.value: (
        "Operator review and explicit branch resume after a fresh gate "
        "evaluation are required."
    ),
    SuspensionReason.SCOPE_EXTENSION.value: (
        "Review the scope extension; explicitly resume the branch after a "
        "fresh gate evaluation and any required mandate update."
    ),
    SuspensionReason.SCOPE_CHANGED.value: (
        "Review the changed scope; explicitly resume the branch after a fresh "
        "gate evaluation."
    ),
    SuspensionReason.TIER_ESCALATION.value: (
        "Review the tier escalation; update the signed mandate if authorized, "
        "then explicitly resume after a fresh gate evaluation."
    ),
    SuspensionReason.BUDGET_THRESHOLD.value: (
        "Review budget consumption and remaining work; explicitly resume the "
        "branch or stop the mission safely."
    ),
    SuspensionReason.DESTRUCTIVE_BATCH.value: (
        "Review the destructive batch blast radius and compensation plan; "
        "decide the batch and perform a fresh gate evaluation before resume."
    ),
    SuspensionReason.MANDATE_CHANGED.value: (
        "Re-verify the signed mandate; explicitly resume the branch after a "
        "fresh gate evaluation."
    ),
    SuspensionReason.POLICY_CHANGED.value: (
        "Re-verify the active policy and mandate binding; explicitly resume "
        "the branch after a fresh gate evaluation."
    ),
    SuspensionReason.COMPENSATION_FAILED.value: (
        "Inspect and recover the failed compensation; resume explicitly only "
        "after state recovery and a fresh gate evaluation."
    ),
    SuspensionReason.SIGNED_WINDOW_MISSING.value: (
        "Obtain a valid signed window for the Tier 3 action, then explicitly "
        "resume after a fresh gate evaluation."
    ),
    SuspensionReason.SIGNED_WINDOW_INVALID.value: (
        "Repair or replace the invalid signed window for the Tier 3 action, "
        "then explicitly resume after a fresh gate evaluation."
    ),
}


def suspension_reason_value(reason_code: Any) -> str:
    """Normalize a typed or legacy suspension reason into its string code."""

    if isinstance(reason_code, SuspensionReason):
        return reason_code.value
    if isinstance(reason_code, Enum):
        raw = str(reason_code.value)
    else:
        raw = str(reason_code or "")
    code = raw.strip()
    return SUSPENSION_REASON_ALIASES.get(code, code)


def suspension_action_required(reason_code: Any) -> str:
    code = suspension_reason_value(reason_code)
    return SUSPENSION_ACTION_REQUIRED.get(
        code,
        "Operator review and explicit branch resume after a fresh gate "
        "evaluation are required.",
    )


@dataclass(frozen=True)
class CircuitBreakerPolicy:
    version: str = CIRCUIT_POLICY_VERSION
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS
    sustained_status_codes: Tuple[int, ...] = DEFAULT_SUSTAINED_STATUS_CODES
    sustained_threshold: int = DEFAULT_SUSTAINED_THRESHOLD
    suspension_ratio: float = DEFAULT_SUSPENSION_RATIO
    stop_ratio: float = DEFAULT_STOP_RATIO

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise CircuitBreakerConfigError(
                "circuit breaker policy version must be non-empty"
            )
        if len(self.version.strip()) > 64:
            raise CircuitBreakerConfigError(
                "circuit breaker policy version must be at most 64 characters"
            )
        cooldown = _config_number(
            self.cooldown_seconds, "cooldown_seconds", minimum=0.0
        )
        codes = self.sustained_status_codes
        if isinstance(codes, (str, bytes)) or not isinstance(codes, (list, tuple)):
            raise CircuitBreakerConfigError(
                "sustained_status_codes must be a list of HTTP status codes"
            )
        normalized_codes = []
        for value in codes:
            if isinstance(value, bool) or not isinstance(value, int):
                raise CircuitBreakerConfigError(
                    "sustained_status_codes must contain integers"
                )
            if value < 400 or value > 599:
                raise CircuitBreakerConfigError(
                    "sustained_status_codes must contain error status codes "
                    "between 400 and 599"
                )
            if value not in normalized_codes:
                normalized_codes.append(value)
        if not normalized_codes:
            raise CircuitBreakerConfigError(
                "sustained_status_codes must not be empty"
            )
        threshold = self.sustained_threshold
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise CircuitBreakerConfigError(
                "sustained_threshold must be a positive integer"
            )
        suspension = _config_number(
            self.suspension_ratio,
            "suspension_ratio",
            minimum=0.0,
            maximum=1.0,
        )
        stop = _config_number(
            self.stop_ratio, "stop_ratio", minimum=0.0, maximum=1.0
        )
        if suspension <= 0.0 or suspension >= 1.0:
            raise CircuitBreakerConfigError(
                "suspension_ratio must be greater than 0 and less than 1"
            )
        if stop <= suspension or stop > 1.0:
            raise CircuitBreakerConfigError(
                "stop_ratio must be greater than suspension_ratio and <= 1"
            )
        object.__setattr__(self, "version", self.version.strip())
        object.__setattr__(self, "cooldown_seconds", cooldown)
        object.__setattr__(
            self, "sustained_status_codes", tuple(normalized_codes)
        )
        object.__setattr__(self, "suspension_ratio", suspension)
        object.__setattr__(self, "stop_ratio", stop)

    @classmethod
    def from_mapping(cls, value: Any) -> "CircuitBreakerPolicy":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise CircuitBreakerConfigError(
                "circuit_breaker policy must be an object"
            )
        unknown = sorted(str(key) for key in set(value) - _POLICY_KEYS)
        if unknown:
            raise CircuitBreakerConfigError(
                f"circuit_breaker policy has unknown keys: {unknown}"
            )
        build: Dict[str, Any] = {}
        if "version" in value:
            build["version"] = value["version"]
        if "cooldown_seconds" in value:
            build["cooldown_seconds"] = value["cooldown_seconds"]
        if "sustained_status_codes" in value:
            build["sustained_status_codes"] = value["sustained_status_codes"]
        if "sustained_threshold" in value:
            build["sustained_threshold"] = value["sustained_threshold"]
        if "suspension_ratio" in value:
            build["suspension_ratio"] = value["suspension_ratio"]
        if "stop_ratio" in value:
            build["stop_ratio"] = value["stop_ratio"]
        return cls(**build)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "cooldown_seconds": float(self.cooldown_seconds),
            "sustained_status_codes": list(self.sustained_status_codes),
            "sustained_threshold": int(self.sustained_threshold),
            "suspension_ratio": float(self.suspension_ratio),
            "stop_ratio": float(self.stop_ratio),
        }


def _config_number(
    value: Any,
    name: str,
    *,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CircuitBreakerConfigError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise CircuitBreakerConfigError(f"{name} must be finite")
    if minimum is not None and number < minimum:
        raise CircuitBreakerConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise CircuitBreakerConfigError(f"{name} must be <= {maximum}")
    return number


def _as_number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


def _parse_time(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class CircuitGuardResult:
    allowed: bool
    status: str = "allow"
    reason_code: str = ""
    reason: str = ""
    state: str = CircuitState.CLOSED.value
    probe: bool = False
    notice: str = ""
    cooldown_remaining_seconds: float = 0.0
    replan_required: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": bool(self.allowed),
            "status": self.status,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "state": self.state,
            "probe": bool(self.probe),
            "notice": self.notice,
            "cooldown_remaining_seconds": round(
                float(self.cooldown_remaining_seconds), 3
            ),
            "replan_required": bool(self.replan_required),
        }


class BranchCircuitBreaker:
    """Durable per-branch breaker with cooldown and operator suspension."""

    def __init__(
        self,
        policy: Any = None,
        *,
        branch_id: str = "main",
        clock: Optional[Callable[[], Any]] = None,
        audit: Optional[Any] = None,
        state_path: Optional[Any] = None,
        policy_version: str = "",
        mission_id: str = "",
        epoch: int = 0,
    ) -> None:
        self.policy = CircuitBreakerPolicy.from_mapping(policy)
        self.branch_id = str(branch_id or "main").strip() or "main"
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.audit = audit
        self.state_path: Optional[Path] = (
            Path(state_path) if state_path is not None else None
        )
        self.policy_version = str(policy_version or "")
        self.mission_id = str(mission_id or "")
        self.epoch = int(epoch or 0)
        self.state = CircuitState.CLOSED
        self.reason_code = "ready"
        self.reason = ""
        self.trip_reason_code = ""
        self.opened_at: Optional[str] = None
        self.cooldown_until: Optional[str] = None
        self.tripped_at: Optional[str] = None
        self.trip_count = 0
        self.sustained_count = 0
        self.probe_in_flight = False
        self.suspension_acknowledged = False
        self.auto_pilot_continuing = False
        self.detection_score = 0.0
        self.detection_ceiling = 1.0
        self.budget_ratio = 0.0
        self.budget_remaining = 0
        self.budget_committed = 0
        self.budget_limit = 0
        self.last_event = "initialized"
        self.last_notice = ""
        self.transition_seq = 0
        self.scope = ""
        self.suspended_at: Optional[str] = None
        self.action_required = ""
        self._restore()

    def _now(self, now: Any = None) -> datetime:
        value = now if now is not None else self.clock()
        parsed = _parse_time(value)
        if parsed is None:
            raise CircuitBreakerStateError("clock must return a valid datetime")
        return parsed

    def _cooldown_deadline(self) -> Optional[datetime]:
        return _parse_time(self.cooldown_until)

    def _remaining_cooldown(self, now: datetime) -> float:
        deadline = self._cooldown_deadline()
        if deadline is None:
            return 0.0
        return max(0.0, (deadline - now).total_seconds())

    def _key_path(self) -> str:
        safe = "".join(
            character if character in string.ascii_letters + string.digits + "._-"
            else "_"
            for character in self.branch_id
        ).strip("._")
        return safe or "branch"

    def _emit(
        self,
        event: str,
        now: datetime,
        *,
        notice: str = "",
        extra: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.last_event = str(event)
        self.last_notice = str(notice or "")
        self.transition_seq += 1
        payload: Dict[str, Any] = {
            "type": "circuit_breaker",
            "event": str(event),
            "branch_id": self.branch_id,
            "mission_id": self.mission_id,
            "timestamp": _format_time(now),
            "state": self.state.value,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "trip_reason_code": self.trip_reason_code,
            "trip_count": int(self.trip_count),
            "sustained_count": int(self.sustained_count),
            "opened_at": self.opened_at,
            "cooldown_until": self.cooldown_until,
            "probe_in_flight": bool(self.probe_in_flight),
            "budget_ratio": round(float(self.budget_ratio), 6),
            "budget_remaining": int(self.budget_remaining),
            "budget_committed": int(self.budget_committed),
            "budget_limit": int(self.budget_limit),
            "detection_score": round(float(self.detection_score), 6),
            "detection_ceiling": round(float(self.detection_ceiling), 6),
            "scope": self.scope,
            "suspended_at": self.suspended_at,
            "action_required": self.action_required,
            "policy_version": self.policy_version,
            "circuit_policy_version": self.policy.version,
            "epoch": int(self.epoch),
        }
        if extra:
            for key, value in extra.items():
                payload[str(key)] = value
        if self.audit is not None:
            append = getattr(self.audit, "append", None)
            if callable(append):
                append(payload)
            elif callable(self.audit):
                self.audit(payload)

    def _persist(self) -> None:
        if self.state_path is None:
            return
        payload = {
            "schema_version": CIRCUIT_SCHEMA_VERSION,
            "branch_id": self.branch_id,
            "mission_id": self.mission_id,
            "policy_version": self.policy_version,
            "circuit_policy_version": self.policy.version,
            "epoch": int(self.epoch),
            "state": self.state.value,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "trip_reason_code": self.trip_reason_code,
            "scope": self.scope,
            "suspended_at": self.suspended_at,
            "action_required": self.action_required,
            "opened_at": self.opened_at,
            "cooldown_until": self.cooldown_until,
            "tripped_at": self.tripped_at,
            "trip_count": int(self.trip_count),
            "sustained_count": int(self.sustained_count),
            "probe_in_flight": bool(self.probe_in_flight),
            "suspension_acknowledged": bool(self.suspension_acknowledged),
            "auto_pilot_continuing": bool(self.auto_pilot_continuing),
            "detection_score": float(self.detection_score),
            "detection_ceiling": float(self.detection_ceiling),
            "budget_ratio": float(self.budget_ratio),
            "budget_remaining": int(self.budget_remaining),
            "budget_committed": int(self.budget_committed),
            "budget_limit": int(self.budget_limit),
        }
        path = self.state_path
        assert path is not None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_name(path.name + ".tmp")
            temporary.write_text(
                json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8"
            )
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            os.chmod(path, 0o600)
        except OSError as exc:
            raise CircuitBreakerStateError(
                f"cannot persist circuit breaker state: {exc}"
            ) from exc

    def _restore(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CircuitBreakerStateError(
                f"cannot read circuit breaker state: {exc}"
            ) from exc
        if not isinstance(raw, Mapping):
            raise CircuitBreakerStateError(
                "circuit breaker state must be a JSON object"
            )
        schema = raw.get("schema_version")
        if isinstance(schema, bool) or schema != CIRCUIT_SCHEMA_VERSION:
            raise CircuitBreakerStateError(
                "unsupported circuit breaker state schema"
            )
        raw_branch = raw.get("branch_id")
        if not isinstance(raw_branch, str) or raw_branch != self.branch_id:
            raise CircuitBreakerStateError(
                "circuit breaker state belongs to another branch"
            )
        if str(raw.get("circuit_policy_version", "")) != self.policy.version:
            return
        raw_state = raw.get("state")
        if not isinstance(raw_state, str):
            raise CircuitBreakerStateError(
                "circuit breaker state contains invalid fields"
            )
        try:
            state = CircuitState(raw_state)
        except ValueError as exc:
            raise CircuitBreakerStateError(
                "circuit breaker state contains invalid fields"
            ) from exc
        counters: Dict[str, int] = {}
        for key in ("trip_count", "sustained_count", "epoch"):
            value = raw.get(key, 0)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise CircuitBreakerStateError(
                    "circuit breaker state contains invalid counters"
                )
            counters[key] = value
        booleans: Dict[str, bool] = {}
        for key in (
            "probe_in_flight",
            "suspension_acknowledged",
            "auto_pilot_continuing",
        ):
            value = raw.get(key, False)
            if not isinstance(value, bool):
                raise CircuitBreakerStateError(
                    "circuit breaker state contains invalid flags"
                )
            booleans[key] = value
        if booleans["probe_in_flight"] and state != CircuitState.HALF_OPEN:
            raise CircuitBreakerStateError(
                "circuit breaker state has a probe outside half-open"
            )
        strings: Dict[str, str] = {}
        for key, default in (
            ("reason_code", "ready"),
            ("reason", ""),
            ("trip_reason_code", ""),
            ("scope", ""),
            ("action_required", ""),
            ("policy_version", self.policy_version),
            ("mission_id", self.mission_id),
        ):
            value = raw.get(key, default)
            if not isinstance(value, str):
                raise CircuitBreakerStateError(
                    "circuit breaker state contains invalid text fields"
                )
            strings[key] = value
        timestamps: Dict[str, Optional[str]] = {}
        for key in ("opened_at", "cooldown_until", "tripped_at", "suspended_at"):
            value = raw.get(key)
            if value is not None:
                if not isinstance(value, str) or _parse_time(value) is None:
                    raise CircuitBreakerStateError(
                        "circuit breaker state contains invalid timestamps"
                    )
            timestamps[key] = value
        if state == CircuitState.OPEN and timestamps["cooldown_until"] is None:
            raise CircuitBreakerStateError(
                "open circuit breaker state is missing its cooldown deadline"
            )
        units: Dict[str, float] = {}
        for key in ("detection_score", "detection_ceiling", "budget_ratio"):
            value = raw.get(key, 0.0)
            number = _as_number(value)
            if number is None or number < 0.0 or number > 1.0:
                raise CircuitBreakerStateError(
                    "circuit breaker state contains invalid ratios"
                )
            units[key] = number
        budgets: Dict[str, int] = {}
        for key in ("budget_remaining", "budget_committed", "budget_limit"):
            value = raw.get(key, 0)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise CircuitBreakerStateError(
                    "circuit breaker state contains invalid budget fields"
                )
            budgets[key] = value
        self.state = state
        self.reason_code = suspension_reason_value(strings["reason_code"]) or "ready"
        self.reason = strings["reason"]
        self.trip_reason_code = strings["trip_reason_code"]
        self.opened_at = timestamps["opened_at"]
        self.cooldown_until = timestamps["cooldown_until"]
        self.tripped_at = timestamps["tripped_at"]
        self.trip_count = counters["trip_count"]
        self.sustained_count = counters["sustained_count"]
        self.probe_in_flight = booleans["probe_in_flight"]
        self.suspension_acknowledged = booleans["suspension_acknowledged"]
        self.auto_pilot_continuing = booleans["auto_pilot_continuing"]
        self.detection_score = units["detection_score"]
        self.detection_ceiling = units["detection_ceiling"]
        self.budget_ratio = units["budget_ratio"]
        self.budget_remaining = budgets["budget_remaining"]
        self.budget_committed = budgets["budget_committed"]
        self.budget_limit = budgets["budget_limit"]
        self.policy_version = strings["policy_version"] or self.policy_version
        self.mission_id = strings["mission_id"] or self.mission_id
        self.scope = strings["scope"]
        if self.state in (
            CircuitState.SUSPENDED,
            CircuitState.STOPPED,
        ) and not self.scope:
            self.scope = f"branch:{self.branch_id}"
        self.action_required = strings["action_required"]
        self.suspended_at = timestamps["suspended_at"]
        if self.state == CircuitState.SUSPENDED and self.suspended_at is None:
            self.suspended_at = self.opened_at
        if self.state == CircuitState.SUSPENDED and not self.action_required:
            self.action_required = suspension_action_required(self.reason_code)
        if self.state == CircuitState.STOPPED and not self.action_required:
            self.action_required = (
                "Budget exhausted: a new mandate or explicit budget reset is "
                "required."
            )
        self.epoch = max(self.epoch, counters["epoch"])

    def status(self) -> Dict[str, Any]:
        try:
            now = self._now()
        except CircuitBreakerError:
            now = datetime.now(timezone.utc)
        remaining = self._remaining_cooldown(now) if self.state == CircuitState.OPEN else 0.0
        return {
            "schema_version": CIRCUIT_SCHEMA_VERSION,
            "branch_id": self.branch_id,
            "mission_id": self.mission_id,
            "state": self.state.value,
            "closed": self.state == CircuitState.CLOSED,
            "open": self.state == CircuitState.OPEN,
            "circuit_broken": self.state == CircuitState.OPEN,
            "half_open": self.state == CircuitState.HALF_OPEN,
            "suspended": self.state == CircuitState.SUSPENDED,
            "stopped": self.state == CircuitState.STOPPED,
            "cooling_down": self.state == CircuitState.OPEN and remaining > 0.0,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "trip_reason_code": self.trip_reason_code,
            "scope": self.scope,
            "suspended_at": self.suspended_at,
            "action_required": self.action_required,
            "opened_at": self.opened_at,
            "cooldown_until": self.cooldown_until,
            "cooldown_remaining_seconds": round(remaining, 3),
            "tripped_at": self.tripped_at,
            "trip_count": int(self.trip_count),
            "sustained_count": int(self.sustained_count),
            "probe_in_flight": bool(self.probe_in_flight),
            "suspension_acknowledged": bool(self.suspension_acknowledged),
            "auto_pilot_continuing": bool(self.auto_pilot_continuing),
            "detection_score": round(float(self.detection_score), 6),
            "detection_ceiling": round(float(self.detection_ceiling), 6),
            "budget_ratio": round(float(self.budget_ratio), 6),
            "budget_remaining": int(self.budget_remaining),
            "budget_committed": int(self.budget_committed),
            "budget_limit": int(self.budget_limit),
            "policy_version": self.policy_version,
            "circuit_policy_version": self.policy.version,
            "epoch": int(self.epoch),
            "last_event": self.last_event,
            "last_notice": self.last_notice,
            "transition_seq": int(self.transition_seq),
        }

    def snapshot(self) -> Dict[str, Any]:
        return self.status()

    def _normalize_mode(self, autonomy_mode: Any) -> str:
        value = str(autonomy_mode or "co_pilot").strip().lower()
        if value in ("auto_pilot", "autopilot", "full", "full_auto"):
            return "auto_pilot"
        return "co_pilot"

    def _over_ceiling(self, score: float, ceiling: float) -> bool:
        return float(score) > float(ceiling) + 1e-9

    def _budget_values(
        self, budget_status: Mapping[str, Any]
    ) -> Tuple[int, int, int, float]:
        limit_raw = budget_status.get("requests_limit", budget_status.get("limits"))
        limit = 0
        if not isinstance(limit_raw, bool):
            try:
                if isinstance(limit_raw, Mapping):
                    limit = int(limit_raw.get("requests", 0) or 0)
                else:
                    limit = int(limit_raw or 0)
            except (TypeError, ValueError):
                limit = 0
        committed = 0
        for key in ("requests_committed",):
            if key in budget_status:
                try:
                    committed = int(budget_status.get(key, 0) or 0)
                except (TypeError, ValueError):
                    committed = 0
                break
        else:
            settled = 0
            reserved = 0
            try:
                settled = int(
                    budget_status.get(
                        "requests_settled",
                        budget_status.get("requests_used", 0),
                    )
                    or 0
                )
                reserved = int(budget_status.get("requests_reserved", 0) or 0)
            except (TypeError, ValueError):
                settled = 0
                reserved = 0
            committed = settled + reserved
        remaining = 0
        if "requests_remaining" in budget_status:
            try:
                remaining = max(0, int(budget_status.get("requests_remaining") or 0))
            except (TypeError, ValueError):
                remaining = max(0, limit - committed)
        else:
            remaining = max(0, limit - committed)
        ratio = 0.0
        if limit > 0:
            ratio = max(0.0, min(1.0, float(committed) / float(limit)))
        elif committed > 0:
            ratio = 1.0
        return limit, committed, remaining, ratio

    def _sync_budget_internal(
        self,
        budget_status: Optional[Mapping[str, Any]],
        *,
        autonomy_mode: Any,
        detection_score: Any,
        detection_ceiling: Any,
        now: datetime,
        epoch: Optional[int],
        action: str = "",
    ) -> Dict[str, Any]:
        if epoch is not None:
            self.epoch = int(epoch)
        score = _as_number(detection_score)
        if score is not None:
            self.detection_score = max(0.0, min(1.0, score))
        ceiling = _as_number(detection_ceiling)
        if ceiling is not None:
            self.detection_ceiling = max(0.0, min(1.0, ceiling))
        if isinstance(budget_status, Mapping):
            state = str(budget_status.get("state", "ok") or "ok")
            if state != "integrity_error":
                limit, committed, remaining, ratio = self._budget_values(
                    budget_status
                )
                self.budget_limit = limit
                self.budget_committed = committed
                self.budget_remaining = remaining
                self.budget_ratio = ratio
                raw_ceiling = _as_number(budget_status.get("detection_score_max"))
                if raw_ceiling is not None:
                    self.detection_ceiling = max(0.0, min(1.0, raw_ceiling))
                raw_score = _as_number(budget_status.get("detection_score"))
                if raw_score is not None:
                    self.detection_score = max(0.0, min(1.0, raw_score))
                mode = self._normalize_mode(autonomy_mode)
                if ratio >= float(self.policy.stop_ratio) - 1e-9:
                    if self.state != CircuitState.STOPPED:
                        self._stop(now, action=action)
                    return self.status()
                if (
                    mode == "co_pilot"
                    and ratio >= float(self.policy.suspension_ratio) - 1e-9
                    and not self.suspension_acknowledged
                    and self.state in (
                        CircuitState.CLOSED,
                        CircuitState.HALF_OPEN,
                    )
                ):
                    self._suspend(now, action=action)
                    return self.status()
                if (
                    mode == "auto_pilot"
                    and ratio >= float(self.policy.suspension_ratio) - 1e-9
                    and self.state == CircuitState.CLOSED
                    and not self.auto_pilot_continuing
                ):
                    self.auto_pilot_continuing = True
                    notice = (
                        f"Auto-Pilot continuing within mandate at "
                        f"{ratio * 100:.0f}% budget consumption "
                        f"({remaining} remaining); hard stop at 100%"
                    )
                    self._emit(
                        "auto_pilot_continuing",
                        now,
                        notice=notice,
                        extra={
                            "autonomy_mode": "auto_pilot",
                            "action": str(action or ""),
                        },
                    )
                    self._persist()
        return self.status()

    def sync_budget(
        self,
        budget_status: Optional[Mapping[str, Any]],
        *,
        autonomy_mode: Any = "co_pilot",
        detection_score: Any = None,
        detection_ceiling: Any = None,
        now: Any = None,
        epoch: Optional[int] = None,
        action: str = "",
    ) -> Dict[str, Any]:
        observed = self._now(now)
        if detection_score is None:
            detection_score = self.detection_score
        if detection_ceiling is None:
            detection_ceiling = self.detection_ceiling
        return self._sync_budget_internal(
            budget_status,
            autonomy_mode=autonomy_mode,
            detection_score=detection_score,
            detection_ceiling=detection_ceiling,
            now=observed,
            epoch=epoch,
            action=action,
        )

    def _suspend(self, now: datetime, *, action: str = "") -> None:
        percent = self.policy.suspension_ratio * 100.0
        self.state = CircuitState.SUSPENDED
        self.reason_code = SuspensionReason.BUDGET_THRESHOLD.value
        self.reason = (
            f"branch suspended: {percent:.0f}% budget consumed "
            f"({self.budget_committed}/{self.budget_limit} requests, "
            f"{self.budget_remaining} remaining); Co-Pilot requires operator input"
        )
        self.trip_reason_code = "budget_suspended"
        self.opened_at = _format_time(now)
        self.suspended_at = self.opened_at
        self.cooldown_until = None
        self.probe_in_flight = False
        self.scope = f"branch:{self.branch_id}"
        self.action_required = suspension_action_required(
            SuspensionReason.BUDGET_THRESHOLD
        )
        self._emit(
            "branch_suspended",
            now,
            notice=self.reason,
            extra={
                "autonomy_mode": "co_pilot",
                "action": str(action or ""),
                "remaining_budget": int(self.budget_remaining),
            },
        )
        self._persist()

    def _stop(self, now: datetime, *, action: str = "") -> None:
        self.state = CircuitState.STOPPED
        self.reason_code = "budget_exhausted_100"
        self.reason = (
            "request budget exceeded: budget exhausted at 100% "
            f"({self.budget_committed}/{self.budget_limit} requests, "
            f"{self.budget_remaining} remaining); branch stopped"
        )
        self.trip_reason_code = "budget_exhausted"
        self.opened_at = self.opened_at or _format_time(now)
        self.suspended_at = None
        self.cooldown_until = None
        self.probe_in_flight = False
        self.scope = f"branch:{self.branch_id}"
        self.action_required = (
            "Budget exhausted: a new mandate or explicit budget reset is required."
        )
        self._emit(
            "branch_stopped",
            now,
            notice=self.reason,
            extra={
                "action": str(action or ""),
                "remaining_budget": int(self.budget_remaining),
            },
        )
        self._persist()

    def _trip(
        self,
        reason_code: str,
        reason: str,
        now: datetime,
        *,
        triggers: Optional[Tuple[str, ...]] = None,
        action: str = "",
    ) -> None:
        self.state = CircuitState.OPEN
        self.reason_code = reason_code
        self.reason = reason
        self.trip_reason_code = reason_code
        self.opened_at = _format_time(now)
        self.tripped_at = self.opened_at
        self.suspended_at = None
        self.scope = ""
        self.action_required = ""
        deadline = now + timedelta(seconds=float(self.policy.cooldown_seconds))
        self.cooldown_until = _format_time(deadline)
        self.trip_count += 1
        self.probe_in_flight = False
        notice = (
            f"circuit breaker open: {reason}; cooldown "
            f"{self.policy.cooldown_seconds:.0f}s; re-plan required, no blind retry"
        )
        self._emit(
            "circuit_opened",
            now,
            notice=notice,
            extra={
                "triggers": list(triggers or ()),
                "action": str(action or ""),
                "cooldown_seconds": float(self.policy.cooldown_seconds),
            },
        )
        self._persist()

    def _half_open(self, now: datetime) -> None:
        self.state = CircuitState.HALF_OPEN
        self.reason_code = "cooldown_elapsed"
        self.reason = (
            "cooldown elapsed; single re-planned recovery probe required "
            "(no blind retry)"
        )
        self.probe_in_flight = False
        self.sustained_count = 0
        self.suspended_at = None
        self.scope = ""
        self.action_required = ""
        self._emit(
            "circuit_half_open",
            now,
            notice=self.reason,
            extra={"replan_required": True},
        )
        self._persist()

    def _close(self, now: datetime, *, action: str = "") -> None:
        self.state = CircuitState.CLOSED
        self.reason_code = "recovered"
        self.reason = "recovery probe succeeded; branch circuit closed"
        self.trip_reason_code = ""
        self.opened_at = None
        self.cooldown_until = None
        self.tripped_at = None
        self.sustained_count = 0
        self.probe_in_flight = False
        self.scope = ""
        self.suspended_at = None
        self.action_required = ""
        self._emit(
            "circuit_closed",
            now,
            notice=self.reason,
            extra={"action": str(action or "")},
        )
        self._persist()

    def observe_feedback(
        self,
        *,
        success: bool,
        status_code: Optional[int] = None,
        resistance: bool = False,
        detection_score: Any = 0.0,
        detection_ceiling: Any = 1.0,
        budget_status: Optional[Mapping[str, Any]] = None,
        autonomy_mode: Any = "co_pilot",
        now: Any = None,
        epoch: Optional[int] = None,
        action: str = "",
    ) -> Dict[str, Any]:
        if not isinstance(success, bool):
            raise CircuitBreakerStateError("success must be a boolean")
        if status_code is not None and (
            isinstance(status_code, bool)
            or not isinstance(status_code, int)
            or status_code < 0
            or status_code > 599
        ):
            raise CircuitBreakerStateError(
                "status_code must be an integer between 0 and 599 or None"
            )
        observed = self._now(now)
        score = _as_number(detection_score)
        if score is not None:
            self.detection_score = max(0.0, min(1.0, score))
        ceiling = _as_number(detection_ceiling)
        if ceiling is not None:
            self.detection_ceiling = max(0.0, min(1.0, ceiling))
        if epoch is not None:
            self.epoch = int(epoch)
        if budget_status is not None:
            self._sync_budget_internal(
                budget_status,
                autonomy_mode=autonomy_mode,
                detection_score=self.detection_score,
                detection_ceiling=self.detection_ceiling,
                now=observed,
                epoch=epoch,
                action=action,
            )
        sustained_code = status_code in self.policy.sustained_status_codes
        resisted = bool(resistance) or sustained_code or completion_failed(success)
        over_ceiling = self._over_ceiling(self.detection_score, self.detection_ceiling)
        if self.state == CircuitState.STOPPED or self.state == CircuitState.SUSPENDED:
            return self.status()
        if self.state == CircuitState.OPEN:
            return self.status()
        if self.state == CircuitState.HALF_OPEN:
            self.probe_in_flight = False
            if resisted:
                if over_ceiling:
                    reason_code = "detection_ceiling"
                    reason = (
                        "detection score budget exceeded: "
                        f"{self.detection_score:.3f} > {self.detection_ceiling:.3f} "
                        "during half-open recovery probe"
                    )
                elif sustained_code:
                    reason_code = "sustained_429_503"
                    reason = (
                        f"sustained {status_code} resistance during half-open "
                        "recovery probe"
                    )
                else:
                    reason_code = "probe_failed"
                    reason = "half-open recovery probe failed"
                self._trip(
                    reason_code,
                    reason,
                    observed,
                    triggers=(reason_code,),
                    action=action,
                )
                return self.status()
            if (
                self.trip_reason_code == "detection_ceiling"
                and over_ceiling
            ):
                self.reason_code = "waiting_recovery"
                self.reason = (
                    "recovery probe succeeded but detection score "
                    f"{self.detection_score:.3f} is still above ceiling "
                    f"{self.detection_ceiling:.3f}; controlled probes remain required"
                )
                self._emit(
                    "probe_succeeded",
                    observed,
                    notice=self.reason,
                    extra={"action": str(action or "")},
                )
                self._persist()
                return self.status()
            self._close(observed, action=action)
            self._sync_budget_internal(
                budget_status,
                autonomy_mode=autonomy_mode,
                detection_score=self.detection_score,
                detection_ceiling=self.detection_ceiling,
                now=observed,
                epoch=epoch,
                action=action,
            )
            return self.status()
        if sustained_code:
            self.sustained_count += 1
        else:
            self.sustained_count = 0
        sustained_trip = self.sustained_count >= int(self.policy.sustained_threshold)
        if over_ceiling or sustained_trip:
            triggers = []
            if over_ceiling:
                triggers.append("detection_ceiling")
            if sustained_trip:
                triggers.append("sustained_429_503")
            if over_ceiling:
                reason_code = "detection_ceiling"
                reason = (
                    "detection score budget exceeded: "
                    f"{self.detection_score:.3f} > {self.detection_ceiling:.3f}"
                )
            else:
                reason_code = "sustained_429_503"
                reason = (
                    f"sustained {'/'.join(str(code) for code in self.policy.sustained_status_codes)} "
                    f"responses reached threshold {self.policy.sustained_threshold}"
                )
            self._trip(
                reason_code,
                reason,
                observed,
                triggers=tuple(triggers),
                action=action,
            )
        else:
            self._persist()
        return self.status()

    def guard(
        self,
        *,
        autonomy_mode: Any = "co_pilot",
        budget_status: Optional[Mapping[str, Any]] = None,
        detection_score: Any = None,
        detection_ceiling: Any = None,
        now: Any = None,
        epoch: Optional[int] = None,
        action: str = "",
    ) -> CircuitGuardResult:
        observed = self._now(now)
        if detection_score is None:
            detection_score = self.detection_score
        explicit_score = _as_number(detection_score)
        if explicit_score is not None and not math.isfinite(explicit_score):
            explicit_score = None
        ceiling = _as_number(detection_ceiling)
        if ceiling is not None:
            self.detection_ceiling = max(0.0, min(1.0, ceiling))
        self._sync_budget_internal(
            budget_status,
            autonomy_mode=autonomy_mode,
            detection_score=self.detection_score,
            detection_ceiling=detection_ceiling,
            now=observed,
            epoch=epoch,
            action=action,
        )
        if explicit_score is not None and explicit_score > self.detection_score:
            self.detection_score = max(0.0, min(1.0, explicit_score))
        if self.state == CircuitState.STOPPED:
            return CircuitGuardResult(
                allowed=False,
                status="deny",
                reason_code="budget_exceeded",
                reason=self.reason,
                state=self.state.value,
                notice=self.reason,
                replan_required=True,
            )
        if self.state == CircuitState.SUSPENDED:
            notice = (
                f"{self.reason}; resume after operator acknowledgement"
            )
            return CircuitGuardResult(
                allowed=False,
                status="approval_required",
                reason_code="branch_suspended",
                reason=self.reason,
                state=self.state.value,
                notice=notice,
                replan_required=True,
            )
        if self.state == CircuitState.OPEN:
            remaining = self._remaining_cooldown(observed)
            deadline = self._cooldown_deadline()
            if deadline is not None and observed >= deadline:
                self._half_open(observed)
            else:
                reason_code = (
                    "budget_exceeded"
                    if self.trip_reason_code == "detection_ceiling"
                    else "circuit_open"
                )
                reason = (
                    f"{self.reason}; cooldown {remaining:.3f}s remaining; "
                    "re-plan required, no blind retry"
                )
                return CircuitGuardResult(
                    allowed=False,
                    status="deny",
                    reason_code=reason_code,
                    reason=reason,
                    state=self.state.value,
                    notice=f"circuit breaker open: {reason}",
                    cooldown_remaining_seconds=remaining,
                    replan_required=True,
                )
        if self.state == CircuitState.HALF_OPEN:
            if self.probe_in_flight:
                reason = (
                    "circuit breaker half-open probe already in flight; "
                    "no blind retry"
                )
                return CircuitGuardResult(
                    allowed=False,
                    status="deny",
                    reason_code="circuit_probe_in_flight",
                    reason=reason,
                    state=self.state.value,
                    notice=reason,
                    replan_required=True,
                )
            self.probe_in_flight = True
            notice = (
                "circuit breaker half-open: cooldown elapsed; single "
                "re-planned recovery probe allowed (no blind retry)"
            )
            self._emit(
                "probe_started",
                observed,
                notice=notice,
                extra={"action": str(action or ""), "replan_required": True},
            )
            self._persist()
            return CircuitGuardResult(
                allowed=True,
                status="allow",
                reason_code="circuit_half_open_probe",
                reason=notice,
                state=self.state.value,
                probe=True,
                notice=notice,
                replan_required=True,
            )
        if self._over_ceiling(
            float(self.detection_score), float(self.detection_ceiling)
        ):
            reason = (
                "detection score budget exceeded: "
                f"{self.detection_score:.3f} > {self.detection_ceiling:.3f}"
            )
            self._trip(
                "detection_ceiling",
                reason,
                observed,
                triggers=("detection_ceiling",),
                action=action,
            )
            remaining = self._remaining_cooldown(observed)
            full_reason = (
                f"{reason}; cooldown {remaining:.3f}s remaining; "
                "re-plan required, no blind retry"
            )
            return CircuitGuardResult(
                allowed=False,
                status="deny",
                reason_code="budget_exceeded",
                reason=full_reason,
                state=self.state.value,
                notice=f"circuit breaker open: {full_reason}",
                cooldown_remaining_seconds=remaining,
                replan_required=True,
            )
        return CircuitGuardResult(
            allowed=True,
            status="allow",
            reason_code="ready",
            state=self.state.value,
        )

    def release_probe(self, reason: str = "decision_denied") -> None:
        if self.state == CircuitState.HALF_OPEN and self.probe_in_flight:
            self.probe_in_flight = False
            self.last_notice = str(reason or "decision_denied")
            self._persist()

    def suspend(
        self,
        reason_code: Any = SuspensionReason.OPERATOR_SUSPENDED,
        reason: str = "",
        *,
        action: str = "",
        scope: str = "",
        action_required: str = "",
        now: Any = None,
        epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Suspend only this branch until an operator decision and re-check."""

        observed = self._now(now)
        if epoch is not None:
            self.epoch = int(epoch)
        if not isinstance(reason_code, (str, SuspensionReason)):
            raise CircuitBreakerStateError(
                "suspension reason_code must be a string or SuspensionReason"
            )
        code = suspension_reason_value(reason_code)
        if not code:
            raise CircuitBreakerStateError("suspension reason_code must be non-empty")
        if len(code) > 128:
            raise CircuitBreakerStateError(
                "suspension reason_code must be at most 128 characters"
            )
        if self.state == CircuitState.STOPPED:
            raise CircuitBreakerStateError(
                "branch is stopped; a new mandate or budget reset is required"
            )
        previous_state = self.state
        message = str(reason or "").strip() or (
            f"branch suspended: {code}; operator decision and a fresh gate "
            "evaluation are required"
        )
        suspended_scope = str(scope or "").strip() or f"branch:{self.branch_id}"
        action_text = str(action or "").strip()
        if action_text:
            suspended_scope = f"{suspended_scope} action:{action_text}"
        required = str(action_required or "").strip() or suspension_action_required(
            code
        )
        self.state = CircuitState.SUSPENDED
        self.reason_code = code
        self.reason = message
        self.trip_reason_code = code
        self.opened_at = _format_time(observed)
        self.suspended_at = self.opened_at
        self.cooldown_until = None
        self.probe_in_flight = False
        self.suspension_acknowledged = False
        self.scope = suspended_scope
        self.action_required = required
        self._emit(
            "branch_suspended",
            observed,
            notice=message,
            extra={
                "action": action_text,
                "previous_state": previous_state.value,
                "suspension_reason": code,
                "scope": suspended_scope,
                "suspended_at": self.suspended_at,
                "action_required": required,
            },
        )
        self._persist()
        return self.status()

    def resume(
        self,
        operator_id: str = "operator",
        reason: str = "operator_resume",
        *,
        now: Any = None,
        epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        operator = str(operator_id or "").strip()
        if not operator:
            raise CircuitBreakerStateError("operator_id must be non-empty")
        observed = self._now(now)
        if epoch is not None:
            self.epoch = int(epoch)
        if self.state == CircuitState.STOPPED:
            raise CircuitBreakerStateError(
                "budget is exhausted; a new mandate or budget reset is required"
            )
        if self.state == CircuitState.OPEN:
            remaining = self._remaining_cooldown(observed)
            raise CircuitBreakerStateError(
                "circuit breaker is cooling down; "
                f"{remaining:.3f}s remaining before re-planning"
            )
        if self.state == CircuitState.CLOSED:
            return self.status()
        if self.state == CircuitState.HALF_OPEN and not self.reason_code == "waiting_recovery":
            self.probe_in_flight = False
        self.state = CircuitState.CLOSED
        self.reason_code = "operator_resumed"
        self.reason = (
            f"branch resumed by operator {operator}: {str(reason or '').strip()}"
        )
        self.trip_reason_code = ""
        self.opened_at = None
        self.cooldown_until = None
        self.tripped_at = None
        self.sustained_count = 0
        self.probe_in_flight = False
        self.suspension_acknowledged = True
        self.scope = ""
        self.suspended_at = None
        self.action_required = ""
        self._emit(
            "branch_resumed",
            observed,
            notice=self.reason,
            extra={
                "operator_id": operator,
                "resume_reason": str(reason or ""),
                "remaining_budget": int(self.budget_remaining),
            },
        )
        self._persist()
        return self.status()

    def reset(
        self,
        *,
        reason: str = "budget_reset",
        operator_id: str = "system",
        now: Any = None,
        epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        observed = self._now(now)
        if epoch is not None:
            self.epoch = int(epoch)
        self.state = CircuitState.CLOSED
        self.reason_code = "reset"
        self.reason = f"circuit breaker reset: {str(reason or 'budget_reset')}"
        self.trip_reason_code = ""
        self.opened_at = None
        self.cooldown_until = None
        self.tripped_at = None
        self.trip_count = 0
        self.sustained_count = 0
        self.probe_in_flight = False
        self.suspension_acknowledged = False
        self.auto_pilot_continuing = False
        self.scope = ""
        self.suspended_at = None
        self.action_required = ""
        self.detection_score = 0.0
        self.budget_ratio = 0.0
        self.budget_remaining = 0
        self.budget_committed = 0
        self._emit(
            "circuit_reset",
            observed,
            notice=self.reason,
            extra={"operator_id": str(operator_id or "system")},
        )
        self._persist()
        return self.status()


def completion_failed(success: bool) -> bool:
    return success is False
