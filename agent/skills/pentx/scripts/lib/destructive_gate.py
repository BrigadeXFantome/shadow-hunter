#!/usr/bin/env python3
"""Destructive batch gate with signed-window and ephemeral authorization.

A batch groups actions by theme and canonical targets, exposes its blast
radius, requests one operator approval bound to a canonical request hash and
audit id, and suspends only the affected branch.  Every action is verified
individually against the same signed window or ephemeral attestation evidence.
A missing signal falls back to simulation or suspension, never execution.
Resuming the branch requires the recorded approval and a fresh gate evaluation.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import math
import re
import secrets
import threading
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from approvals import (
    ApprovalChannel,
    ApprovalError,
    ApprovalLedger,
    ApprovalRequest,
    ApprovalStatus,
    LocalApprovalChannel,
)
from circuit_breaker import (
    BranchCircuitBreaker,
    CircuitBreakerError,
    CircuitState,
    SuspensionReason,
)
from destruction_policy import (
    DestructionPolicy,
    DestructionPolicyError,
    coerce_destruction_policy,
)
from destructive_window import (
    SIGNED_WINDOW_LABEL,
    DestructiveWindowError,
    WindowStore,
    WindowVerification,
    verify_destructive_window,
)
from ephemeral_attestation import (
    AUTO_APPROVED_LABEL,
    AttestationResult,
    EphemeralAttestationVerifier,
)
from mandate import DEFAULT_CLOCK_SKEW_SECONDS, canonical_json
from scope_resolver import ScopeResolver, canonical_host


SCHEMA_VERSION = 1
BATCH_VERSION = "1"
DOMAIN = "pentx.destructive-batch.v1"
REQUEST_HASH_PREFIX = "sha256:"
BATCH_LABEL = "Destructive-Batch"
DEFAULT_MAX_ACTIONS = 8
DEFAULT_MAX_TARGETS = 16
DEFAULT_BATCH_TTL_SECONDS = 300.0

_ACTION_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_THEME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_UNSET = object()


class BatchStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    DENIED = "denied"
    REVOKED = "revoked"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    AUTHORIZED = "authorized"
    SIMULATED = "simulated"
    SUSPENDED = "suspended"


class DecisionStatus(str, Enum):
    AUTHORIZED = "authorized"
    SIMULATED = "simulated"
    SUSPENDED = "suspended"
    DENIED = "denied"


BATCH_STATUSES = frozenset(status.value for status in BatchStatus)


class DestructiveBatchError(ValueError):
    """Base class for fail-closed destructive batch errors."""

    code = "batch_invalid"

    def __init__(self, message: str = "", *, code: Optional[str] = None) -> None:
        if code:
            self.code = str(code)
        super().__init__(message)

    @property
    def error_code(self) -> str:
        return self.code

    def __str__(self) -> str:
        return f"{self.code}: {super().__str__()}"


class BatchMalformed(DestructiveBatchError):
    code = "batch_malformed"


class BatchInvalid(DestructiveBatchError):
    code = "batch_invalid"


class BatchHashMismatch(BatchInvalid):
    code = "batch_request_hash_mismatch"


class BatchBindingMismatch(BatchInvalid):
    code = "batch_binding_mismatch"


class BatchPolicyMismatch(BatchBindingMismatch):
    code = "batch_policy_mismatch"


class BatchMandateMismatch(BatchBindingMismatch):
    code = "batch_mandate_mismatch"


class BatchLimitExceeded(BatchInvalid):
    code = "batch_limit_exceeded"


class BatchThemeMixed(BatchInvalid):
    code = "batch_theme_mixed"


class BatchThemeDenied(BatchInvalid):
    code = "batch_theme_denied"


class BatchTargetInvalid(BatchInvalid):
    code = "batch_target_invalid"


class BatchTargetOutOfScope(BatchInvalid):
    code = "batch_target_out_of_scope"

    def __init__(self, message: str = "", *, scope_reason_code: str = "") -> None:
        super().__init__(message)
        self.scope_reason_code = scope_reason_code or "scope_denied"


class BatchActionInvalid(BatchInvalid):
    code = "batch_action_invalid"


class BatchTierDenied(BatchInvalid):
    code = "batch_tier_denied"


class BatchIntegrityError(DestructiveBatchError):
    code = "batch_integrity_error"


class BatchApprovalError(DestructiveBatchError):
    code = "batch_approval_error"


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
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
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _field(source: Any, key: str, default: Any = None) -> Any:
    if isinstance(source, Mapping):
        return source.get(key, default)
    return getattr(source, key, default)


def _mandate_nonce(mandate: Any) -> str:
    raw = _field(mandate, "nonce", "")
    return raw.strip() if isinstance(raw, str) else ""


def _mandate_max_tier(mandate: Any) -> int:
    limits = _field(mandate, "tier_limits", {})
    if not isinstance(limits, Mapping):
        return 0
    raw = limits.get("max_tier", 0)
    if isinstance(raw, bool) or not isinstance(raw, int):
        return 0
    return max(0, min(3, raw))


def _safe_text(value: Any, name: str, *, maximum: int = 256) -> str:
    if not isinstance(value, str):
        raise BatchInvalid(f"{name} must be a string")
    text = value.strip()
    if not text:
        raise BatchInvalid(f"{name} must not be empty")
    if len(text) > maximum or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise BatchInvalid(f"{name} is malformed or too long")
    return text


def _optional_text(value: Any, name: str, *, maximum: int = 256) -> str:
    if value is None or value == "":
        return ""
    return _safe_text(value, name, maximum=maximum)


def _identifier(value: Any, name: str) -> str:
    text = _safe_text(value, name, maximum=96)
    if not _ID_RE.match(text):
        raise BatchInvalid(f"{name} must be a safe identifier")
    return text


def _validate_theme(value: Any) -> str:
    if not isinstance(value, str):
        raise BatchThemeDenied("theme must be a string")
    text = value.strip()
    if not _THEME_RE.match(text):
        raise BatchThemeDenied("theme is not a valid explicit theme")
    return text


def _canonical_target(value: Any, field_name: str = "target") -> str:
    if not isinstance(value, str):
        raise BatchTargetInvalid(f"{field_name} entries must be strings")
    text = value.strip()
    if not text or any(marker in text for marker in ("*", "?", "://", "/")):
        raise BatchTargetInvalid(f"{field_name} entries must be explicit hosts")
    canonical = canonical_host(text)
    if not canonical or "*" in canonical:
        raise BatchTargetInvalid(f"{field_name} contains an invalid host")
    return canonical


def _validate_params_hash(value: Any) -> str:
    if not isinstance(value, str):
        raise BatchActionInvalid("params_hash must be a string")
    text = value.strip()
    if not text or len(text) > 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise BatchActionInvalid("params_hash must be a non-empty safe string")
    return text


def _profile_for(policy: DestructionPolicy, action_id: str) -> Any:
    try:
        return policy.profile_for(action_id)
    except DestructionPolicyError as exc:
        raise BatchActionInvalid(f"unknown action profile: {action_id}") from exc


@dataclass(frozen=True)
class BatchLimits:
    """Maximum number of actions and distinct targets in one batch."""

    max_actions: int = DEFAULT_MAX_ACTIONS
    max_targets: int = DEFAULT_MAX_TARGETS

    def __post_init__(self) -> None:
        for name in ("max_actions", "max_targets"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1024:
                raise BatchInvalid(f"{name} must be an integer between 1 and 1024")

    @classmethod
    def from_policy(cls, policy: Any) -> "BatchLimits":
        active = coerce_destruction_policy(policy)
        return cls(
            max_actions=active.window_limits.max_actions,
            max_targets=active.window_limits.max_targets,
        )

    def to_dict(self) -> Dict[str, int]:
        return {
            "max_actions": int(self.max_actions),
            "max_targets": int(self.max_targets),
        }


def _coerce_limits(value: Any) -> BatchLimits:
    if isinstance(value, BatchLimits):
        return value
    if isinstance(value, Mapping):
        unknown = set(value) - {"max_actions", "max_targets"}
        if unknown:
            raise BatchInvalid(f"batch limits contain unknown keys: {sorted(unknown)}")
        return BatchLimits(
            max_actions=value.get("max_actions", DEFAULT_MAX_ACTIONS),
            max_targets=value.get("max_targets", DEFAULT_MAX_TARGETS),
        )
    raise BatchInvalid("batch limits must be a BatchLimits or object")


@dataclass(frozen=True)
class BatchAction:
    action_id: str
    target: str
    tier: int
    params_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.action_id, str):
            raise BatchActionInvalid("action_id must be a canonical uppercase identifier")
        action_id = self.action_id.strip().upper()
        if not _ACTION_ID_RE.match(action_id):
            raise BatchActionInvalid("action_id must be a canonical uppercase identifier")
        target = _canonical_target(self.target)
        if isinstance(self.tier, bool) or not isinstance(self.tier, int) or not 0 <= self.tier <= 3:
            raise BatchActionInvalid("tier must be an integer between 0 and 3")
        params_hash = _validate_params_hash(self.params_hash)
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "target", target)
        object.__setattr__(self, "params_hash", params_hash)

    @classmethod
    def from_mapping(cls, raw: Any, *, require_tier: bool = True) -> "BatchAction":
        if not isinstance(raw, Mapping):
            raise BatchActionInvalid("batch action must be an object")
        required = {"action_id", "target", "params_hash"}
        allowed = required | {"tier"}
        if require_tier:
            required = required | {"tier"}
        unknown = set(raw) - allowed
        if unknown:
            raise BatchActionInvalid(f"batch action has unknown keys: {sorted(unknown)}")
        missing = required - set(raw)
        if missing:
            raise BatchActionInvalid(f"batch action is missing keys: {sorted(missing)}")
        return cls(
            action_id=raw["action_id"],
            target=raw["target"],
            tier=raw.get("tier", 0),
            params_hash=raw["params_hash"],
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "target": self.target,
            "tier": int(self.tier),
            "params_hash": self.params_hash,
        }


def _action_sort_key(action: BatchAction) -> Tuple[str, str, str, int]:
    return (action.target, action.action_id, action.params_hash, action.tier)


def _blast_radius(actions: Sequence[BatchAction]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for action in actions:
        key = str(action.tier)
        counts[key] = counts.get(key, 0) + 1
    return {
        "targets": len({action.target for action in actions}),
        "actions": len(actions),
        "max_tier": max((action.tier for action in actions), default=0),
        "tier_counts": {key: counts[key] for key in sorted(counts)},
    }


def batch_approval_action(batch_id: Any) -> str:
    return f"DESTRUCTIVE_BATCH_{_identifier(batch_id, 'batch_id').upper()}"


def batch_approval_id(batch_id: Any) -> str:
    return f"bth_{_identifier(batch_id, 'batch_id')}"


def _hash_core(request: "DestructiveBatchRequest") -> Dict[str, Any]:
    return {
        "schema_version": int(request.schema_version),
        "batch_id": request.batch_id,
        "mandate_id": request.mandate_id,
        "mandate_nonce": request.mandate_nonce,
        "mission_id": request.mission_id,
        "branch_id": request.branch_id,
        "theme": request.theme,
        "targets": list(request.targets),
        "actions": [action.to_dict() for action in request.actions],
        "blast_radius": copy.deepcopy(dict(request.blast_radius)),
        "compensation_plan_ref": request.compensation_plan_ref,
        "requested_window_id": request.requested_window_id,
        "attestation_ref": request.attestation_ref,
        "policy_version": request.policy_version,
        "audit_id": request.audit_id,
    }


def compute_batch_request_hash(request: "DestructiveBatchRequest") -> str:
    """Return the canonical domain-separated hash of a batch request."""

    if not isinstance(request, DestructiveBatchRequest):
        raise BatchMalformed("request_hash requires a DestructiveBatchRequest")
    try:
        encoded = canonical_json(_hash_core(request))
    except Exception as exc:
        raise BatchMalformed(f"batch request cannot be canonicalized: {exc}") from exc
    material = DOMAIN.encode("utf-8") + b"\n" + encoded
    return REQUEST_HASH_PREFIX + hashlib.sha256(material).hexdigest()


@dataclass
class DestructiveBatchRequest:
    batch_id: str
    mandate_id: str
    mandate_nonce: str
    mission_id: str
    branch_id: str
    theme: str
    targets: Tuple[str, ...]
    actions: Tuple[BatchAction, ...]
    blast_radius: Dict[str, Any]
    compensation_plan_ref: str
    policy_version: str
    request_hash: str
    audit_id: str
    requested_window_id: str = ""
    attestation_ref: str = ""
    schema_version: int = SCHEMA_VERSION
    status: str = BatchStatus.PENDING_APPROVAL.value
    operator_decision_ref: str = ""
    created_at: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.targets, list):
            self.targets = tuple(self.targets)
        if isinstance(self.actions, list):
            self.actions = tuple(self.actions)
        if isinstance(self.blast_radius, Mapping):
            self.blast_radius = copy.deepcopy(dict(self.blast_radius))

    @property
    def approval_id(self) -> str:
        return batch_approval_id(self.batch_id)

    @property
    def approval_action(self) -> str:
        return batch_approval_action(self.batch_id)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": int(self.schema_version),
            "batch_id": self.batch_id,
            "mandate_id": self.mandate_id,
            "mandate_nonce": self.mandate_nonce,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "theme": self.theme,
            "targets": list(self.targets),
            "actions": [action.to_dict() for action in self.actions],
            "blast_radius": copy.deepcopy(dict(self.blast_radius)),
            "compensation_plan_ref": self.compensation_plan_ref,
            "requested_window_id": self.requested_window_id,
            "attestation_ref": self.attestation_ref,
            "policy_version": self.policy_version,
            "request_hash": self.request_hash,
            "audit_id": self.audit_id,
            "status": self.status,
            "operator_decision_ref": self.operator_decision_ref,
            "created_at": self.created_at,
            "approval_id": self.approval_id,
        }

    @classmethod
    def from_mapping(cls, raw: Any) -> "DestructiveBatchRequest":
        if not isinstance(raw, Mapping):
            raise BatchMalformed("destructive batch request must be an object")
        required = {
            "schema_version",
            "batch_id",
            "mandate_id",
            "mandate_nonce",
            "mission_id",
            "branch_id",
            "theme",
            "targets",
            "actions",
            "blast_radius",
            "compensation_plan_ref",
            "requested_window_id",
            "attestation_ref",
            "policy_version",
            "request_hash",
            "audit_id",
        }
        optional = {"status", "operator_decision_ref", "created_at", "approval_id"}
        missing = required - set(raw)
        unknown = set(raw) - required - optional
        if missing:
            raise BatchMalformed(f"batch request is missing fields: {sorted(missing)}")
        if unknown:
            raise BatchMalformed(f"batch request has unknown fields: {sorted(unknown)}")
        raw_targets = raw["targets"]
        raw_actions = raw["actions"]
        if not isinstance(raw_targets, (list, tuple)):
            raise BatchMalformed("batch targets must be a list")
        if not isinstance(raw_actions, (list, tuple)):
            raise BatchMalformed("batch actions must be a list")
        if not isinstance(raw["blast_radius"], Mapping):
            raise BatchMalformed("batch blast_radius must be an object")
        request = cls(
            schema_version=raw["schema_version"],
            batch_id=raw["batch_id"],
            mandate_id=raw["mandate_id"],
            mandate_nonce=raw["mandate_nonce"],
            mission_id=raw["mission_id"],
            branch_id=raw["branch_id"],
            theme=raw["theme"],
            targets=tuple(raw_targets),
            actions=tuple(BatchAction.from_mapping(item) for item in raw_actions),
            blast_radius=copy.deepcopy(dict(raw["blast_radius"])),
            compensation_plan_ref=raw["compensation_plan_ref"],
            requested_window_id=raw["requested_window_id"],
            attestation_ref=raw["attestation_ref"],
            policy_version=raw["policy_version"],
            request_hash=raw["request_hash"],
            audit_id=raw["audit_id"],
            status=raw.get("status", BatchStatus.PENDING_APPROVAL.value),
            operator_decision_ref=raw.get("operator_decision_ref", ""),
            created_at=raw.get("created_at", ""),
        )
        validate_batch_request(request)
        if "approval_id" in raw and str(raw["approval_id"]) != request.approval_id:
            raise BatchMalformed("batch approval_id does not match batch_id")
        return request


def validate_batch_request(
    request: Any,
    *,
    policy: Any = None,
    limits: Any = None,
    verify_hash: bool = True,
) -> DestructiveBatchRequest:
    """Validate shape, limits, canonical targets/actions, policy, and hash."""

    if not isinstance(request, DestructiveBatchRequest):
        raise BatchMalformed("request must be a DestructiveBatchRequest")
    if isinstance(request.schema_version, bool) or request.schema_version != SCHEMA_VERSION:
        raise BatchMalformed("unsupported batch schema_version")
    request.batch_id = _identifier(request.batch_id, "batch_id")
    request.mandate_id = _safe_text(request.mandate_id, "mandate_id")
    request.mandate_nonce = _safe_text(request.mandate_nonce, "mandate_nonce")
    request.mission_id = _optional_text(request.mission_id, "mission_id")
    request.branch_id = _identifier(request.branch_id, "branch_id")
    request.theme = _validate_theme(request.theme)
    request.compensation_plan_ref = _optional_text(
        request.compensation_plan_ref, "compensation_plan_ref"
    )
    request.policy_version = _safe_text(request.policy_version, "policy_version")
    request.audit_id = _identifier(request.audit_id, "audit_id")
    request.requested_window_id = _optional_text(
        request.requested_window_id, "requested_window_id"
    )
    request.attestation_ref = _optional_text(request.attestation_ref, "attestation_ref")
    if request.requested_window_id and request.attestation_ref:
        raise BatchInvalid("batch must request either a window or an attestation, not both")
    request.status = _safe_text(request.status, "status", maximum=64)
    if request.status not in BATCH_STATUSES:
        raise BatchInvalid(f"unsupported batch status: {request.status}")
    request.operator_decision_ref = _optional_text(
        request.operator_decision_ref, "operator_decision_ref"
    )
    if request.created_at:
        parsed = _parse_utc(request.created_at)
        if parsed is None:
            raise BatchInvalid("created_at must be a UTC timestamp")
        request.created_at = _format_utc(parsed)
    if not isinstance(request.targets, (list, tuple)) or not request.targets:
        raise BatchInvalid("batch targets must be a non-empty list")
    canonical_targets = tuple(
        _canonical_target(item, "targets") for item in request.targets
    )
    if len(set(canonical_targets)) != len(canonical_targets):
        raise BatchTargetInvalid("batch targets must not contain duplicates")
    if list(canonical_targets) != sorted(canonical_targets):
        raise BatchTargetInvalid("batch targets must be canonical and sorted")
    request.targets = canonical_targets
    if not isinstance(request.actions, (list, tuple)) or not request.actions:
        raise BatchActionInvalid("batch actions must be a non-empty list")
    actions: List[BatchAction] = []
    for action in request.actions:
        if not isinstance(action, BatchAction):
            raise BatchActionInvalid("batch actions must be BatchAction entries")
        actions.append(action)
    seen: set = set()
    for action in actions:
        key = (action.action_id, action.target, action.params_hash)
        if key in seen:
            raise BatchActionInvalid("batch actions must not contain duplicates")
        seen.add(key)
    request.actions = tuple(sorted(actions, key=_action_sort_key))
    action_targets = tuple(sorted({action.target for action in request.actions}))
    if action_targets != canonical_targets:
        raise BatchTargetInvalid("batch targets must exactly match action targets")
    if not isinstance(request.blast_radius, Mapping):
        raise BatchInvalid("batch blast_radius must be an object")
    if dict(request.blast_radius) != _blast_radius(request.actions):
        raise BatchInvalid("batch blast_radius does not match its actions")
    if any(action.tier >= 2 for action in request.actions) and not request.compensation_plan_ref:
        raise BatchInvalid("Tier 2/3 batches require a compensation_plan_ref")

    active_policy: Optional[DestructionPolicy] = None
    active_limits: Optional[BatchLimits] = None
    if limits is not None:
        active_limits = _coerce_limits(limits)
    if policy is not None:
        active_policy = coerce_destruction_policy(policy)
        if active_limits is None:
            active_limits = BatchLimits.from_policy(active_policy)
    if active_limits is not None:
        if len(request.actions) > active_limits.max_actions:
            raise BatchLimitExceeded(
                f"batch has {len(request.actions)} actions; "
                f"maximum is {active_limits.max_actions}"
            )
        if len(request.targets) > active_limits.max_targets:
            raise BatchLimitExceeded(
                f"batch has {len(request.targets)} targets; "
                f"maximum is {active_limits.max_targets}"
            )
    if active_policy is not None:
        if request.policy_version != active_policy.version:
            raise BatchPolicyMismatch(
                "batch policy_version does not match the active destruction policy"
            )
        if request.theme not in active_policy.window_limits.allowed_themes:
            raise BatchThemeDenied("batch theme is not allowed by the policy limits")
        for action in request.actions:
            profile = _profile_for(active_policy, action.action_id)
            if action.tier != profile.authorization_tier:
                raise BatchActionInvalid(
                    f"action {action.action_id} tier {action.tier} does not match "
                    f"authoritative tier {profile.authorization_tier}"
                )
            if not profile.allows_theme(request.theme):
                raise BatchThemeDenied(
                    f"action {action.action_id} is not allowed for theme {request.theme}"
                )
            if profile.compensation_required and not request.compensation_plan_ref:
                raise BatchInvalid(f"action {action.action_id} requires a compensation plan")
    if not isinstance(request.request_hash, str) or not _HASH_RE.match(request.request_hash):
        raise BatchInvalid("batch request_hash must match sha256:<64 hex>")
    if verify_hash:
        expected = compute_batch_request_hash(request)
        if not hmac.compare_digest(request.request_hash, expected):
            raise BatchHashMismatch("batch request_hash does not match canonical content")
    return request


def create_batch_request(
    *,
    mandate: Any,
    branch_id: Any,
    theme: Any,
    actions: Iterable[Any],
    targets: Optional[Iterable[Any]] = None,
    compensation_plan_ref: Any = "",
    requested_window_id: Any = "",
    attestation_ref: Any = "",
    policy: Any = None,
    limits: Any = None,
    batch_id: Optional[str] = None,
    audit_id: Optional[str] = None,
    mission_id: Optional[str] = None,
    now: Any = None,
) -> DestructiveBatchRequest:
    """Create and validate a canonical destructive batch request."""

    active_policy = coerce_destruction_policy(policy)
    active_limits = (
        _coerce_limits(limits)
        if limits is not None
        else BatchLimits.from_policy(active_policy)
    )
    mandate_id = _safe_text(_field(mandate, "mandate_id", ""), "mandate_id")
    mandate_nonce = _safe_text(_mandate_nonce(mandate), "mandate_nonce")
    mission_value = _optional_text(
        mission_id if mission_id is not None else _field(mandate, "mission_id", ""),
        "mission_id",
    )
    branch = _identifier(branch_id, "branch_id")
    selected_theme = _validate_theme(theme)
    if selected_theme not in active_policy.window_limits.allowed_themes:
        raise BatchThemeDenied("batch theme is not allowed by the policy limits")
    comp_ref = _optional_text(compensation_plan_ref, "compensation_plan_ref")
    window_ref = _optional_text(requested_window_id, "requested_window_id")
    attest_ref = _optional_text(attestation_ref, "attestation_ref")
    if window_ref and attest_ref:
        raise BatchInvalid("batch must request either a window or an attestation, not both")
    resolved_batch_id = (
        _identifier(batch_id, "batch_id")
        if batch_id is not None
        else "bat_" + secrets.token_hex(8)
    )
    resolved_audit_id = (
        _identifier(audit_id, "audit_id")
        if audit_id is not None
        else "aud_" + secrets.token_hex(8)
    )
    if actions is None or isinstance(actions, (str, bytes, Mapping)):
        raise BatchActionInvalid("actions must be a sequence of action entries")
    raw_actions = list(actions)
    if not raw_actions:
        raise BatchActionInvalid("batch actions must not be empty")
    if len(raw_actions) > active_limits.max_actions:
        raise BatchLimitExceeded(
            f"batch has {len(raw_actions)} actions; maximum is {active_limits.max_actions}"
        )
    max_tier = _mandate_max_tier(mandate)
    parsed: List[BatchAction] = []
    for raw in raw_actions:
        if isinstance(raw, BatchAction):
            candidate = raw
        elif isinstance(raw, Mapping):
            data = dict(raw)
            if "theme" in data:
                entry_theme = _validate_theme(data.pop("theme"))
                if entry_theme != selected_theme:
                    raise BatchThemeMixed("batch actions must share a single theme")
            allowed = {"action_id", "target", "tier", "params_hash"}
            unknown = set(data) - allowed
            if unknown:
                raise BatchActionInvalid(f"batch action has unknown keys: {sorted(unknown)}")
            missing = {"action_id", "target", "params_hash"} - set(data)
            if missing:
                raise BatchActionInvalid(f"batch action is missing keys: {sorted(missing)}")
            action_name = data.get("action_id")
            if not isinstance(action_name, str):
                raise BatchActionInvalid("action_id must be a canonical uppercase identifier")
            action_name = action_name.strip().upper()
            profile = _profile_for(active_policy, action_name)
            data["action_id"] = action_name
            data.setdefault("tier", profile.authorization_tier)
            candidate = BatchAction.from_mapping(data)
        else:
            raise BatchActionInvalid("batch actions must be objects or BatchAction")
        profile = _profile_for(active_policy, candidate.action_id)
        if candidate.tier != profile.authorization_tier:
            raise BatchActionInvalid(
                f"action {candidate.action_id} tier {candidate.tier} does not match "
                f"authoritative tier {profile.authorization_tier}"
            )
        if candidate.tier > max_tier:
            raise BatchTierDenied(
                f"action {candidate.action_id} tier {candidate.tier} exceeds mandate max_tier"
            )
        if not profile.allows_theme(selected_theme):
            raise BatchThemeDenied(
                f"action {candidate.action_id} is not allowed for theme {selected_theme}"
            )
        if profile.compensation_required and not comp_ref:
            raise BatchInvalid(f"action {candidate.action_id} requires a compensation plan")
        parsed.append(candidate)
    parsed.sort(key=_action_sort_key)
    used_targets = tuple(sorted({action.target for action in parsed}))
    if targets is None:
        canonical_targets = used_targets
    else:
        if isinstance(targets, (str, bytes)):
            raise BatchTargetInvalid("targets must be a sequence of hosts")
        raw_targets = [_canonical_target(item, "targets") for item in targets]
        if len(set(raw_targets)) != len(raw_targets):
            raise BatchTargetInvalid("batch targets must not contain duplicates")
        canonical_targets = tuple(sorted(raw_targets))
        if canonical_targets != used_targets:
            raise BatchTargetInvalid("batch targets must exactly match action targets")
    if len(canonical_targets) > active_limits.max_targets:
        raise BatchLimitExceeded(
            f"batch has {len(canonical_targets)} targets; maximum is {active_limits.max_targets}"
        )
    now_dt = _parse_utc(now) if now is not None else _utc_now()
    if now_dt is None:
        raise BatchInvalid("now must be a valid UTC timestamp")
    request = DestructiveBatchRequest(
        batch_id=resolved_batch_id,
        mandate_id=mandate_id,
        mandate_nonce=mandate_nonce,
        mission_id=mission_value,
        branch_id=branch,
        theme=selected_theme,
        targets=canonical_targets,
        actions=tuple(parsed),
        blast_radius=_blast_radius(parsed),
        compensation_plan_ref=comp_ref,
        policy_version=str(active_policy.version),
        request_hash="",
        audit_id=resolved_audit_id,
        requested_window_id=window_ref,
        attestation_ref=attest_ref,
        status=BatchStatus.PENDING_APPROVAL.value,
        created_at=_format_utc(now_dt),
    )
    request.request_hash = compute_batch_request_hash(request)
    validate_batch_request(request, policy=active_policy, limits=active_limits)
    return request


@dataclass(frozen=True)
class BatchActionDecision:
    action_id: str
    target: str
    tier: int
    params_hash: str
    compensation_plan_ref: str
    allowed: bool
    status: str
    reason_code: str
    reason: str
    label: str = ""
    window_verified: bool = False
    window: Optional[Dict[str, Any]] = None
    attestation: Optional[Dict[str, Any]] = None
    compensation_plan_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "target": self.target,
            "tier": int(self.tier),
            "params_hash": self.params_hash,
            "compensation_plan_ref": self.compensation_plan_ref,
            "allowed": bool(self.allowed),
            "status": self.status,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "label": self.label,
            "window_verified": bool(self.window_verified),
            "window": copy.deepcopy(self.window) if self.window is not None else None,
            "attestation": (
                copy.deepcopy(self.attestation) if self.attestation is not None else None
            ),
            "compensation_plan_hash": self.compensation_plan_hash,
        }


@dataclass(frozen=True)
class DestructiveBatchDecision:
    batch_id: str
    audit_id: str
    request_hash: str
    approval_id: str
    operator_decision_ref: str
    branch_id: str
    mission_id: str
    theme: str
    compensation_plan_ref: str
    status: str
    mode: str
    allowed: bool
    reason_code: str
    reason: str
    label: str = ""
    authorization_path: str = ""
    actions: Tuple[BatchActionDecision, ...] = ()
    window: Optional[Dict[str, Any]] = None
    attestation: Optional[Dict[str, Any]] = None
    branch_status: Optional[Dict[str, Any]] = None
    branch_suspended: bool = False
    branch_resumed: bool = False
    blast_radius: Dict[str, Any] = field(default_factory=dict)
    evaluated_at: str = ""
    compensation_plan_hashes: Dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return bool(self.allowed)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "audit_id": self.audit_id,
            "request_hash": self.request_hash,
            "approval_id": self.approval_id,
            "operator_decision_ref": self.operator_decision_ref,
            "branch_id": self.branch_id,
            "mission_id": self.mission_id,
            "theme": self.theme,
            "compensation_plan_ref": self.compensation_plan_ref,
            "status": self.status,
            "mode": self.mode,
            "allowed": bool(self.allowed),
            "reason_code": self.reason_code,
            "reason": self.reason,
            "label": self.label,
            "authorization_path": self.authorization_path,
            "actions": [action.to_dict() for action in self.actions],
            "window": copy.deepcopy(self.window) if self.window is not None else None,
            "attestation": (
                copy.deepcopy(self.attestation) if self.attestation is not None else None
            ),
            "branch_status": (
                copy.deepcopy(self.branch_status)
                if self.branch_status is not None
                else None
            ),
            "branch_suspended": bool(self.branch_suspended),
            "branch_resumed": bool(self.branch_resumed),
            "blast_radius": copy.deepcopy(dict(self.blast_radius)),
            "evaluated_at": self.evaluated_at,
            "compensation_plan_hashes": dict(self.compensation_plan_hashes),
        }


class DestructiveBatchGate:
    """Fail-closed coordinator for destructive batches and ephemeral attestation."""

    def __init__(
        self,
        *,
        mandate: Any,
        policy: Any = None,
        key: Any = None,
        key_path: Optional[Any] = None,
        window_store: Optional[Any] = None,
        window_store_path: Optional[Any] = None,
        window_dir: Optional[Any] = None,
        approval_ledger: Optional[Any] = None,
        approval_channel: Optional[ApprovalChannel] = None,
        audit: Optional[Any] = None,
        circuit_breakers: Optional[Mapping[str, Any]] = None,
        breaker_state_dir: Optional[Any] = None,
        scope_resolver: Optional[Any] = None,
        dns_resolver: Optional[Callable[[str], Any]] = None,
        attestation_verifier: Optional[Any] = None,
        machine_reader: Optional[Callable[[str], Any]] = None,
        dns_txt_reader: Optional[Callable[[str], Any]] = None,
        http_header_reader: Optional[Callable[[str], Any]] = None,
        limits: Optional[Any] = None,
        ttl_seconds: float = DEFAULT_BATCH_TTL_SECONDS,
        clock: Optional[Callable[[], Any]] = None,
        policy_hash: Optional[str] = None,
        compensation_plans: Optional[Any] = None,
    ) -> None:
        if mandate is None:
            raise ValueError("a verified mandate is required")
        self.mandate = mandate
        self.policy: DestructionPolicy = coerce_destruction_policy(policy)
        self.limits = (
            _coerce_limits(limits)
            if limits is not None
            else BatchLimits.from_policy(self.policy)
        )
        self.key = key
        self.key_path = key_path
        self._window_store_arg = (
            window_store if window_store is not None else window_store_path
        )
        self.window_dir = Path(window_dir) if window_dir is not None else None
        self._window_store: Optional[Any] = None
        self.circuit_breakers: Dict[str, Any] = dict(circuit_breakers or {})
        self.breaker_state_dir = (
            Path(breaker_state_dir) if breaker_state_dir is not None else None
        )
        self.scope_resolver = scope_resolver
        self.dns_resolver = dns_resolver
        self._lazy_scope_resolver: Optional[Any] = None
        self.clock = clock or _utc_now
        if approval_channel is not None:
            self.approval_channel = approval_channel
        elif approval_ledger is not None:
            ledger = (
                ApprovalLedger(approval_ledger, clock=self.clock)
                if isinstance(approval_ledger, (str, Path))
                else approval_ledger
            )
            self.approval_channel = LocalApprovalChannel(ledger)
        else:
            raise ValueError("approval_ledger or approval_channel is required")
        if attestation_verifier is not None:
            self.attestation_verifier = attestation_verifier
        else:
            self.attestation_verifier = EphemeralAttestationVerifier(
                machine_reader=machine_reader,
                dns_txt_reader=dns_txt_reader,
                http_header_reader=http_header_reader,
                clock=self.clock,
            )
        if isinstance(ttl_seconds, bool):
            raise ValueError("ttl_seconds must be a positive finite number")
        try:
            ttl = float(ttl_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("ttl_seconds must be a positive finite number") from exc
        if not math.isfinite(ttl) or ttl <= 0.0:
            raise ValueError("ttl_seconds must be a positive finite number")
        self.ttl_seconds = ttl
        selected_hash = (
            policy_hash
            if policy_hash is not None
            else _field(mandate, "policy_hash", "")
        )
        self.policy_hash = str(selected_hash or "")
        self.compensation_plans = compensation_plans
        self.audit = audit if audit is not None else []
        self._batches: Dict[str, DestructiveBatchRequest] = {}
        self._lock = threading.RLock()

    def _now(self, value: Any = None) -> datetime:
        parsed = _parse_utc(value if value is not None else self.clock())
        if parsed is None:
            raise BatchInvalid("clock returned an invalid UTC timestamp")
        return parsed

    def _record(self, event: str, payload: Mapping[str, Any], now: datetime) -> None:
        record = {
            "schema_version": SCHEMA_VERSION,
            "type": "destructive_batch",
            "event": event,
            "at": _format_utc(now),
        }
        record.update(copy.deepcopy(dict(payload)))
        if callable(self.audit):
            self.audit(record)
        else:
            self.audit.append(record)

    def _get_window_store(self) -> Any:
        if self._window_store is not None:
            return self._window_store
        selected = self._window_store_arg
        mandate_id = str(_field(self.mandate, "mandate_id", "") or "")
        try:
            if selected is not None:
                if isinstance(selected, (str, Path)):
                    path = Path(selected).expanduser()
                    if path.exists() and path.is_dir():
                        store = WindowStore(path, mandate_id=mandate_id)
                    else:
                        store = WindowStore(path)
                elif all(
                    hasattr(selected, name)
                    for name in ("get", "consume", "ensure_issued")
                ):
                    store = selected
                else:
                    raise BatchInvalid("window_store must be a store or filesystem path")
            elif self.window_dir is not None:
                store = WindowStore(mandate_id=mandate_id, base_dir=self.window_dir)
            else:
                store = WindowStore(mandate_id=mandate_id)
        except DestructiveWindowError as exc:
            raise BatchInvalid(f"window store is invalid: {exc}") from exc
        self._window_store = store
        return store

    def _breaker_for(self, branch_id: str) -> Any:
        key = str(branch_id)
        with self._lock:
            existing = self.circuit_breakers.get(key)
            if existing is not None:
                return existing
            state_path = None
            if self.breaker_state_dir is not None:
                safe = "".join(
                    ch if ch.isalnum() or ch in "._-" else "_" for ch in key
                ).strip("._") or "branch"
                state_path = self.breaker_state_dir / f"{safe}.json"
            breaker = BranchCircuitBreaker(
                branch_id=key,
                clock=self.clock,
                audit=self.audit,
                state_path=state_path,
            )
            self.circuit_breakers[key] = breaker
            return breaker

    def _breaker_status(self, branch_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            breaker = self.circuit_breakers.get(str(branch_id))
        if breaker is None:
            return None
        try:
            return dict(breaker.status())
        except Exception:
            return {"state": "invalid", "suspended": True}

    def _ensure_branch_suspended(
        self, request: DestructiveBatchRequest, *, now: datetime
    ) -> None:
        try:
            breaker = self._breaker_for(request.branch_id)
            current = breaker.status()
            state = current.get("state")
            if state in (CircuitState.SUSPENDED.value, CircuitState.STOPPED.value):
                return
            breaker.suspend(
                SuspensionReason.DESTRUCTIVE_BATCH,
                f"destructive batch {request.batch_id} remains suspended",
                action=request.approval_action,
                scope=f"branch:{request.branch_id} batch:{request.batch_id}",
                now=now,
            )
        except (CircuitBreakerError, AttributeError):
            return

    def _scope_for_action(
        self,
        request: DestructiveBatchRequest,
        action: BatchAction,
        now: datetime,
    ) -> Tuple[bool, str, str]:
        try:
            if self.scope_resolver is not None:
                resolver = self.scope_resolver
            else:
                if self._lazy_scope_resolver is None:
                    self._lazy_scope_resolver = ScopeResolver.from_mandate(
                        self.mandate, policy=self.policy, resolver=self.dns_resolver
                    )
                resolver = self._lazy_scope_resolver
            decision = resolver.resolve(
                action.target,
                self.mandate,
                self.policy,
                now=now,
                action=action.action_id,
                tier=None,
                active=True,
                authorized=False,
                authorization_id=request.audit_id,
            )
        except Exception as exc:
            return False, "scope_unresolved", f"scope resolution failed: {type(exc).__name__}"
        allowed = bool(getattr(decision, "allowed", False))
        code = str(
            getattr(decision, "reason_code", "")
            or ("scope_allowed" if allowed else "scope_denied")
        )
        reason = str(getattr(decision, "reason", "") or "")
        return allowed, code, reason

    def _validate_scope(self, request: DestructiveBatchRequest, now: datetime) -> None:
        for action in request.actions:
            allowed, code, reason = self._scope_for_action(request, action, now)
            if not allowed:
                detail = f"target {action.target} is outside the active scope"
                if reason:
                    detail = f"{detail}: {reason}"
                raise BatchTargetOutOfScope(detail, scope_reason_code=code)

    def _validate_runtime_binding(
        self, request: DestructiveBatchRequest, now: datetime
    ) -> None:
        mandate_id = str(_field(self.mandate, "mandate_id", "") or "")
        if (
            request.mandate_id != mandate_id
            or request.mandate_nonce != _mandate_nonce(self.mandate)
        ):
            raise BatchMandateMismatch("batch is bound to another mandate or nonce")
        if request.policy_version != self.policy.version:
            raise BatchPolicyMismatch("batch is bound to another destruction policy")
        validate_batch_request(
            request, policy=self.policy, limits=self.limits, verify_hash=True
        )
        max_tier = _mandate_max_tier(self.mandate)
        for action in request.actions:
            if action.tier > max_tier:
                raise BatchTierDenied(
                    f"action {action.action_id} exceeds the mandate max_tier"
                )
        del now

    def _build_approval_request(
        self, request: DestructiveBatchRequest, now: datetime
    ) -> ApprovalRequest:
        approval = ApprovalRequest.create(
            action=request.approval_action,
            target=request.targets[0],
            mission_id=request.mission_id,
            goal="RECON",
            kind="destructive_batch",
            authorization_scope="batch",
            targets=list(request.targets),
            actions=sorted({action.action_id for action in request.actions}),
            tier=str(request.blast_radius.get("max_tier", 0)),
            composite=float(request.blast_radius.get("max_tier", 0)),
            findings_hash=request.request_hash,
            mandate_id=request.mandate_id,
            requested_by="pentx",
            ttl_seconds=self.ttl_seconds,
            reason=f"destructive batch {request.batch_id}",
            metadata={
                "batch_id": request.batch_id,
                "request_hash": request.request_hash,
                "audit_id": request.audit_id,
                "theme": request.theme,
                "branch_id": request.branch_id,
                "blast_radius": copy.deepcopy(dict(request.blast_radius)),
                "compensation_plan_ref": request.compensation_plan_ref,
                "requested_window_id": request.requested_window_id,
                "attestation_ref": request.attestation_ref,
                "batch": request.to_dict(),
            },
            now=now,
        )
        approval.approval_id = request.approval_id
        return approval

    @staticmethod
    def _verify_approval_metadata(
        approval: ApprovalRequest, request: DestructiveBatchRequest
    ) -> None:
        metadata = approval.metadata if isinstance(approval.metadata, Mapping) else {}
        checks = (
            (approval.approval_id, request.approval_id, "approval id"),
            (approval.action, request.approval_action, "approval action"),
            (approval.findings_hash, request.request_hash, "findings hash"),
            (approval.mandate_id, request.mandate_id, "mandate id"),
            (approval.mission_id, request.mission_id, "mission id"),
            (approval.kind, "destructive_batch", "kind"),
            (approval.goal, "RECON", "goal"),
            (approval.authorization_scope, "batch", "authorization scope"),
            (metadata.get("batch_id", ""), request.batch_id, "batch id"),
            (metadata.get("request_hash", ""), request.request_hash, "request hash"),
            (metadata.get("audit_id", ""), request.audit_id, "audit id"),
            (metadata.get("theme", ""), request.theme, "theme"),
            (metadata.get("branch_id", ""), request.branch_id, "branch id"),
        )
        for actual, expected, label in checks:
            if not hmac.compare_digest(str(actual), str(expected)):
                raise BatchIntegrityError(f"approval {label} does not match batch")
        if list(approval.targets) != list(request.targets):
            raise BatchIntegrityError("approval targets do not match batch")
        expected_actions = sorted({action.action_id for action in request.actions})
        if list(approval.actions) != expected_actions:
            raise BatchIntegrityError("approval actions do not match batch")

    def _submit_approval(
        self, request: DestructiveBatchRequest, now: datetime
    ) -> ApprovalRequest:
        try:
            checker = getattr(self.approval_channel, "assert_integrity", None)
            if callable(checker):
                checker()
            existing = self.approval_channel.get(request.approval_id)
            if existing is not None:
                self._verify_approval_metadata(existing, request)
                return existing
            stored = self.approval_channel.request(
                self._build_approval_request(request, now)
            )
        except ApprovalError as exc:
            raise BatchApprovalError(f"approval ledger rejected batch: {exc}") from exc
        self._verify_approval_metadata(stored, request)
        return stored

    def _load_from_ledger(
        self, batch_id: str
    ) -> Optional[DestructiveBatchRequest]:
        try:
            approval = self.approval_channel.get(batch_approval_id(batch_id))
        except ApprovalError as exc:
            raise BatchIntegrityError(f"cannot read batch approval: {exc}") from exc
        if approval is None:
            return None
        metadata = approval.metadata if isinstance(approval.metadata, Mapping) else {}
        raw_batch = metadata.get("batch")
        if not isinstance(raw_batch, Mapping):
            raise BatchIntegrityError("approval metadata is missing the batch request")
        try:
            request = DestructiveBatchRequest.from_mapping(raw_batch)
        except DestructiveBatchError as exc:
            raise BatchIntegrityError(f"stored batch request is invalid: {exc}") from exc
        self._verify_approval_metadata(approval, request)
        return request

    def load_batch(self, batch_id: Any) -> DestructiveBatchRequest:
        identifier = _identifier(batch_id, "batch_id")
        with self._lock:
            cached = self._batches.get(identifier)
        if cached is not None:
            return cached
        request = self._load_from_ledger(identifier)
        if request is None:
            raise BatchInvalid(f"destructive batch not found: {identifier}")
        with self._lock:
            self._batches[identifier] = request
        return request

    def _coerce_request(self, batch: Any) -> DestructiveBatchRequest:
        if isinstance(batch, DestructiveBatchRequest):
            return batch
        if isinstance(batch, Mapping):
            return DestructiveBatchRequest.from_mapping(batch)
        if isinstance(batch, str):
            return self.load_batch(batch)
        raise BatchMalformed("batch must be a request, object, or batch id")

    def _compensation_plan_map(
        self, request: DestructiveBatchRequest
    ) -> Dict[str, Any]:
        configured = self.compensation_plans
        if configured is None:
            return {}
        from compensation import CompensationPlanInvalid, require_compensation_plan

        if not callable(configured) and not isinstance(configured, Mapping):
            raise CompensationPlanInvalid(
                "compensation_plans must be a mapping or resolver"
            )
        resolved: Dict[str, Any] = {}
        for action in request.actions:
            if callable(configured):
                try:
                    raw = configured(action.action_id)
                except KeyError:
                    raw = None
            else:
                raw = configured.get(action.action_id)
            plan = require_compensation_plan(
                raw,
                action_id=action.action_id,
                policy=self.policy,
            )
            if plan is not None:
                resolved[action.action_id] = plan
        return resolved

    def _validate_compensation_plans(
        self, request: DestructiveBatchRequest
    ) -> Dict[str, Any]:
        return self._compensation_plan_map(request)

    @staticmethod
    def _status_from_approval(approval: ApprovalRequest, now: datetime) -> str:
        effective = approval.effective_status(now)
        mapping = {
            ApprovalStatus.PENDING.value: BatchStatus.PENDING_APPROVAL.value,
            ApprovalStatus.APPROVED.value: BatchStatus.APPROVED.value,
            ApprovalStatus.DENIED.value: BatchStatus.DENIED.value,
            ApprovalStatus.REVOKED.value: BatchStatus.REVOKED.value,
            ApprovalStatus.EXPIRED.value: BatchStatus.EXPIRED.value,
            ApprovalStatus.CONSUMED.value: BatchStatus.CONSUMED.value,
        }
        return mapping.get(effective, BatchStatus.DENIED.value)

    def _sync_request_from_approval(
        self, request: DestructiveBatchRequest, approval: ApprovalRequest, now: datetime
    ) -> None:
        request.status = self._status_from_approval(approval, now)
        if approval.decision_id:
            request.operator_decision_ref = str(approval.decision_id)

    def create_request(
        self, *, now: Any = None, **kwargs: Any
    ) -> DestructiveBatchRequest:
        now_dt = self._now(now)
        if kwargs.get("mandate") is None:
            kwargs["mandate"] = self.mandate
        request = create_batch_request(
            policy=self.policy, limits=self.limits, now=now_dt, **kwargs
        )
        self._validate_runtime_binding(request, now_dt)
        self._validate_scope(request, now_dt)
        self._validate_compensation_plans(request)
        return request

    def request_batch(
        self, request: Any = None, *, now: Any = None, **kwargs: Any
    ) -> DestructiveBatchRequest:
        """Validate, register one approval request, and suspend only the branch."""

        now_dt = self._now(now)
        if request is None:
            resolved = self.create_request(now=now_dt, **kwargs)
        elif isinstance(request, DestructiveBatchRequest):
            resolved = request
            validate_batch_request(resolved, policy=self.policy, limits=self.limits)
            self._validate_runtime_binding(resolved, now_dt)
            self._validate_scope(resolved, now_dt)
        elif isinstance(request, Mapping):
            resolved = DestructiveBatchRequest.from_mapping(request)
            self._validate_runtime_binding(resolved, now_dt)
            self._validate_scope(resolved, now_dt)
        else:
            raise BatchMalformed("request must be a DestructiveBatchRequest or object")
        self._validate_compensation_plans(resolved)
        approval = self._submit_approval(resolved, now_dt)
        self._sync_request_from_approval(resolved, approval, now_dt)
        try:
            breaker = self._breaker_for(resolved.branch_id)
            branch = breaker.suspend(
                SuspensionReason.DESTRUCTIVE_BATCH,
                f"destructive batch {resolved.batch_id} requires operator decision "
                "and a fresh gate evaluation",
                action=resolved.approval_action,
                scope=f"branch:{resolved.branch_id} batch:{resolved.batch_id}",
                now=now_dt,
            )
        except CircuitBreakerError as exc:
            raise BatchInvalid(
                f"affected branch cannot be suspended: {exc}",
                code="batch_branch_unavailable",
            ) from exc
        with self._lock:
            self._batches[resolved.batch_id] = resolved
        self._record(
            "requested",
            {
                "batch": resolved.to_dict(),
                "branch_state": branch.get("state", ""),
                "branch_suspended": bool(branch.get("suspended")),
            },
            now_dt,
        )
        return resolved

    def decide_batch(
        self,
        batch: Any,
        decision: str,
        *,
        actor: str,
        reason: str = "",
        source: str = "operator",
        now: Any = None,
    ) -> DestructiveBatchRequest:
        """Record an operator decision; the branch remains suspended until gate."""

        now_dt = self._now(now)
        request = self._coerce_request(batch)
        validate_batch_request(request, policy=self.policy, limits=self.limits)
        operator = str(actor or "").strip()
        if not operator:
            raise BatchApprovalError("operator actor is required")
        choice = str(decision or "").strip().lower()
        if choice not in ("approve", "deny", "revoke"):
            raise BatchApprovalError("decision must be approve, deny or revoke")
        try:
            approval = self.approval_channel.get(request.approval_id)
        except ApprovalError as exc:
            raise BatchApprovalError(f"cannot read batch approval: {exc}") from exc
        if approval is None:
            raise BatchApprovalError("batch approval request does not exist")
        self._verify_approval_metadata(approval, request)
        try:
            decided = self.approval_channel.decide(
                request.approval_id,
                choice,
                actor=operator,
                source=source,
                reason=reason,
                metadata={
                    "batch_id": request.batch_id,
                    "request_hash": request.request_hash,
                    "audit_id": request.audit_id,
                },
            )
        except ApprovalError as exc:
            raise BatchApprovalError(f"batch approval decision rejected: {exc}") from exc
        self._verify_approval_metadata(decided, request)
        self._sync_request_from_approval(request, decided, now_dt)
        with self._lock:
            self._batches[request.batch_id] = request
        self._record(
            "operator_decision",
            {
                "batch_id": request.batch_id,
                "request_hash": request.request_hash,
                "audit_id": request.audit_id,
                "approval_id": request.approval_id,
                "decision": choice,
                "actor": operator,
                "operator_decision_ref": request.operator_decision_ref,
                "status": request.status,
                "reason": str(reason or ""),
            },
            now_dt,
        )
        return request

    def approve_batch(
        self, batch: Any, *, actor: str, reason: str = "", now: Any = None
    ) -> DestructiveBatchRequest:
        return self.decide_batch(batch, "approve", actor=actor, reason=reason, now=now)

    def deny_batch(
        self, batch: Any, *, actor: str, reason: str = "", now: Any = None
    ) -> DestructiveBatchRequest:
        return self.decide_batch(batch, "deny", actor=actor, reason=reason, now=now)

    def revoke_batch(
        self, batch: Any, *, actor: str, reason: str = "", now: Any = None
    ) -> DestructiveBatchRequest:
        return self.decide_batch(batch, "revoke", actor=actor, reason=reason, now=now)

    def _failure_actions(
        self,
        request: DestructiveBatchRequest,
        status: str,
        reason_code: str,
        reason: str,
        *,
        labels: Optional[Sequence[str]] = None,
        windows: Optional[Sequence[Optional[Dict[str, Any]]]] = None,
        attestations: Optional[Sequence[Optional[Dict[str, Any]]]] = None,
    ) -> Tuple[BatchActionDecision, ...]:
        decisions: List[BatchActionDecision] = []
        for index, action in enumerate(request.actions):
            window = windows[index] if windows is not None and index < len(windows) else None
            decisions.append(
                BatchActionDecision(
                    action_id=action.action_id,
                    target=action.target,
                    tier=action.tier,
                    params_hash=action.params_hash,
                    compensation_plan_ref=request.compensation_plan_ref,
                    allowed=False,
                    status=status,
                    reason_code=reason_code,
                    reason=reason,
                    label=(
                        labels[index]
                        if labels is not None and index < len(labels)
                        else ""
                    ),
                    window_verified=bool(window and window.get("verified")),
                    window=copy.deepcopy(window) if window is not None else None,
                    attestation=(
                        copy.deepcopy(attestations[index])
                        if attestations is not None and index < len(attestations)
                        else None
                    ),
                )
            )
        return tuple(decisions)

    def _complete(
        self,
        request: DestructiveBatchRequest,
        *,
        status: DecisionStatus,
        reason_code: str,
        reason: str,
        now: datetime,
        actions: Sequence[BatchActionDecision],
        label: str = "",
        authorization_path: str = "",
        window: Optional[Dict[str, Any]] = None,
        attestation: Optional[Dict[str, Any]] = None,
        branch_resumed: bool = False,
        update_request: bool = True,
    ) -> DestructiveBatchDecision:
        modes = {
            DecisionStatus.AUTHORIZED: "execute",
            DecisionStatus.SIMULATED: "simulate",
            DecisionStatus.SUSPENDED: "suspend",
            DecisionStatus.DENIED: "deny",
        }
        if update_request:
            request.status = status.value
        branch_snapshot = self._breaker_status(request.branch_id)
        branch_suspended = bool(
            branch_snapshot
            and branch_snapshot.get("state") == CircuitState.SUSPENDED.value
        )
        plan_map = self._compensation_plan_map(request)
        plan_hashes = {
            action_id: plan.plan_hash for action_id, plan in plan_map.items()
        }
        if plan_hashes:
            actions = tuple(
                replace(
                    action,
                    compensation_plan_hash=plan_hashes.get(
                        action.action_id, action.compensation_plan_hash
                    ),
                )
                for action in actions
            )
        decision = DestructiveBatchDecision(
            batch_id=request.batch_id,
            audit_id=request.audit_id,
            request_hash=request.request_hash,
            approval_id=request.approval_id,
            operator_decision_ref=request.operator_decision_ref,
            branch_id=request.branch_id,
            mission_id=request.mission_id,
            theme=request.theme,
            compensation_plan_ref=request.compensation_plan_ref,
            status=status.value,
            mode=modes[status],
            allowed=status == DecisionStatus.AUTHORIZED,
            reason_code=reason_code,
            reason=reason,
            label=label,
            authorization_path=authorization_path,
            actions=tuple(actions),
            window=copy.deepcopy(window) if window is not None else None,
            attestation=copy.deepcopy(attestation) if attestation is not None else None,
            branch_status=branch_snapshot,
            branch_suspended=branch_suspended,
            branch_resumed=branch_resumed,
            blast_radius=copy.deepcopy(dict(request.blast_radius)),
            evaluated_at=_format_utc(now),
            compensation_plan_hashes=plan_hashes,
        )
        self._record(
            "decision", {"batch_id": request.batch_id, "decision": decision.to_dict()}, now
        )
        return decision

    def _denied(
        self,
        request: DestructiveBatchRequest,
        now: datetime,
        reason_code: str,
        reason: str,
        *,
        authorization_path: str = "",
        window: Optional[Dict[str, Any]] = None,
        attestation: Optional[Dict[str, Any]] = None,
    ) -> DestructiveBatchDecision:
        return self._complete(
            request,
            status=DecisionStatus.DENIED,
            reason_code=reason_code,
            reason=reason,
            now=now,
            actions=self._failure_actions(
                request, DecisionStatus.DENIED.value, reason_code, reason
            ),
            authorization_path=authorization_path,
            window=window,
            attestation=attestation,
        )

    def _fallback(
        self,
        request: DestructiveBatchRequest,
        *,
        now: datetime,
        simulate: bool,
        reason_code: str,
        reason: str,
        authorization_path: str = "",
    ) -> DestructiveBatchDecision:
        status = DecisionStatus.SIMULATED if simulate else DecisionStatus.SUSPENDED
        if status == DecisionStatus.SUSPENDED:
            self._ensure_branch_suspended(request, now=now)
        return self._complete(
            request,
            status=status,
            reason_code=reason_code,
            reason=reason,
            now=now,
            actions=self._failure_actions(request, status.value, reason_code, reason),
            authorization_path=authorization_path,
        )

    def _attestation_summary(
        self, results: Sequence[AttestationResult]
    ) -> Dict[str, Any]:
        required = [result for result in results if result.required]
        return {
            "verified": bool(results) and all(result.verified for result in results),
            "label": (
                AUTO_APPROVED_LABEL
                if any(result.label == AUTO_APPROVED_LABEL for result in results)
                else ""
            ),
            "signal_count": min((len(result.signals) for result in required), default=0),
            "results": [result.to_dict() for result in results],
        }

    def _evidence_for_action(
        self,
        target: str,
        machine: Any,
        dns_txt: Any,
        http_header: Any,
        attestation_evidence: Any,
    ) -> Tuple[Any, Any, Any]:
        values = [machine, dns_txt, http_header]
        if attestation_evidence is None:
            return values[0], values[1], values[2]
        scoped = attestation_evidence.get(target)
        source = scoped if isinstance(scoped, Mapping) else attestation_evidence
        for index, key in enumerate(("machine", "dns_txt", "http_header")):
            if values[index] is _UNSET and key in source:
                values[index] = source[key]
        return values[0], values[1], values[2]

    def _evaluate_ephemeral(
        self,
        request: DestructiveBatchRequest,
        *,
        now: datetime,
        simulate: bool,
        machine: Any,
        dns_txt: Any,
        http_header: Any,
        attestation_evidence: Any,
        ttl_seconds: Any,
    ) -> Tuple[Optional[DestructiveBatchDecision], Optional[Dict[str, Any]]]:
        if attestation_evidence is not None and not isinstance(attestation_evidence, Mapping):
            return (
                self._denied(
                    request,
                    now,
                    "batch_attestation_evidence_invalid",
                    "attestation_evidence must be an object",
                    authorization_path="ephemeral",
                ),
                None,
            )
        results: List[AttestationResult] = []
        for action in request.actions:
            if action.tier < 3:
                results.append(
                    AttestationResult(
                        verified=True,
                        reason_code="attestation_not_required",
                        reason="ephemeral attestation is only required for Tier 3",
                        required=False,
                        target=action.target,
                        tier=action.tier,
                    )
                )
                continue
            evidence = self._evidence_for_action(
                action.target, machine, dns_txt, http_header, attestation_evidence
            )
            kwargs: Dict[str, Any] = {}
            for key, value in zip(("machine", "dns_txt", "http_header"), evidence):
                if value is not _UNSET:
                    kwargs[key] = value
            if ttl_seconds is not None:
                kwargs["ttl_seconds"] = ttl_seconds
            try:
                result = self.attestation_verifier.verify(
                    action.target,
                    self.mandate,
                    tier=action.tier,
                    now=now,
                    **kwargs,
                )
            except Exception as exc:
                result = AttestationResult(
                    verified=False,
                    reason_code="attestation_invalid",
                    reason=f"attestation verifier failed: {type(exc).__name__}",
                    target=action.target,
                    tier=action.tier,
                )
            results.append(result)
        summary = self._attestation_summary(results)
        attestations = [result.to_dict() for result in results]
        invalid = [
            result
            for result in results
            if not result.verified and result.reason_code != "attestation_missing"
        ]
        if invalid:
            first = invalid[0]
            code = first.reason_code or "attestation_invalid"
            reason = first.reason or "ephemeral attestation denied"
            return (
                self._complete(
                    request,
                    status=DecisionStatus.DENIED,
                    reason_code=code,
                    reason=reason,
                    now=now,
                    actions=self._failure_actions(
                        request,
                        DecisionStatus.DENIED.value,
                        code,
                        reason,
                        attestations=attestations,
                    ),
                    authorization_path="ephemeral",
                    attestation=summary,
                ),
                None,
            )
        missing = [result for result in results if not result.verified]
        if missing:
            first = missing[0]
            code = first.reason_code or "attestation_missing"
            reason = first.reason or "ephemeral attestation signal is missing"
            fallback = (
                DecisionStatus.SIMULATED if simulate else DecisionStatus.SUSPENDED
            )
            if fallback == DecisionStatus.SUSPENDED:
                self._ensure_branch_suspended(request, now=now)
            return (
                self._complete(
                    request,
                    status=fallback,
                    reason_code=code,
                    reason=reason,
                    now=now,
                    actions=self._failure_actions(
                        request,
                        fallback.value,
                        code,
                        reason,
                        attestations=attestations,
                    ),
                    authorization_path="ephemeral",
                    attestation=summary,
                ),
                None,
            )
        label = (
            AUTO_APPROVED_LABEL
            if any(result.label for result in results)
            else BATCH_LABEL
        )
        decisions = tuple(
            BatchActionDecision(
                action_id=action.action_id,
                target=action.target,
                tier=action.tier,
                params_hash=action.params_hash,
                compensation_plan_ref=request.compensation_plan_ref,
                allowed=True,
                status=DecisionStatus.AUTHORIZED.value,
                reason_code=result.reason_code,
                reason=result.reason,
                label=result.label,
                attestation=result.to_dict(),
            )
            for action, result in zip(request.actions, results)
        )
        return None, {"actions": decisions, "summary": summary, "label": label}

    def _evaluate_signed_window(
        self,
        request: DestructiveBatchRequest,
        *,
        signed_window: Any,
        window_id: Any,
        now: datetime,
        actor: str,
    ) -> Tuple[Optional[DestructiveBatchDecision], Optional[Dict[str, Any]]]:
        try:
            store = self._get_window_store()
        except Exception as exc:
            return (
                self._denied(
                    request,
                    now,
                    "batch_window_store_error",
                    f"cannot open window store: {exc}",
                    authorization_path="signed_window",
                ),
                None,
            )
        if window_id not in (None, "") and str(window_id) != request.requested_window_id:
            return (
                self._denied(
                    request,
                    now,
                    "batch_window_binding_mismatch",
                    "evaluation window_id does not match the batch request",
                    authorization_path="signed_window",
                ),
                None,
            )
        if any(action.tier != 3 for action in request.actions):
            return (
                self._denied(
                    request,
                    now,
                    "batch_window_tier_denied",
                    "signed windows authorize Tier 3 batch actions only",
                    authorization_path="signed_window",
                ),
                None,
            )
        payload = signed_window
        if payload is None:
            try:
                payload = store.get(request.requested_window_id)
            except Exception as exc:
                return (
                    self._denied(
                        request,
                        now,
                        "batch_window_store_error",
                        f"cannot read window store: {type(exc).__name__}",
                        authorization_path="signed_window",
                    ),
                    None,
                )
        if payload is None:
            return (
                self._denied(
                    request,
                    now,
                    "window_not_found",
                    f"signed window not found: {request.requested_window_id}",
                    authorization_path="signed_window",
                ),
                None,
            )
        verifications: List[WindowVerification] = []
        for action in request.actions:
            verification = verify_destructive_window(
                payload,
                self.key,
                now,
                self.mandate,
                key_path=self.key_path,
                policy=self.policy,
                policy_hash=self.policy_hash or None,
                target=action.target,
                theme=request.theme,
                action=action.action_id,
                tier=action.tier,
                store=store,
                consume=False,
                actor=actor,
                mission_id=request.mission_id,
                expected_mandate_id=str(_field(self.mandate, "mandate_id", "") or ""),
                expected_nonce=_mandate_nonce(self.mandate),
                expected_window_id=request.requested_window_id,
                clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS,
            )
            verifications.append(verification)
            if not verification.verified:
                windows = [item.to_dict() for item in verifications]
                code = verification.reason_code or "window_invalid"
                reason = verification.reason or "signed window denied"
                return (
                    self._complete(
                        request,
                        status=DecisionStatus.DENIED,
                        reason_code=code,
                        reason=reason,
                        now=now,
                        actions=self._failure_actions(
                            request,
                            DecisionStatus.DENIED.value,
                            code,
                            reason,
                            windows=windows,
                        ),
                        authorization_path="signed_window",
                        window=verification.to_dict(),
                    ),
                    None,
                )
        windows = [item.to_dict() for item in verifications]
        actions = tuple(
            BatchActionDecision(
                action_id=action.action_id,
                target=action.target,
                tier=action.tier,
                params_hash=action.params_hash,
                compensation_plan_ref=request.compensation_plan_ref,
                allowed=True,
                status=DecisionStatus.AUTHORIZED.value,
                reason_code=verification.reason_code,
                reason=verification.reason,
                label=SIGNED_WINDOW_LABEL,
                window_verified=True,
                window=verification.to_dict(),
            )
            for action, verification in zip(request.actions, verifications)
        )
        return None, {
            "payload": payload,
            "store": store,
            "window": windows[0],
            "verifications": verifications,
            "actions": actions,
        }

    def evaluate_batch(
        self,
        batch: Any,
        *,
        signed_window: Any = None,
        window_id: Any = None,
        simulate: bool = False,
        actor: str = "operator",
        now: Any = None,
        machine: Any = _UNSET,
        dns_txt: Any = _UNSET,
        http_header: Any = _UNSET,
        attestation_evidence: Any = None,
        ttl_seconds: Any = None,
    ) -> DestructiveBatchDecision:
        """Run a fresh per-action gate evaluation after operator approval."""

        now_dt = self._now(now)
        request = self._coerce_request(batch)
        try:
            self._validate_runtime_binding(request, now_dt)
        except (BatchMalformed, BatchHashMismatch, BatchIntegrityError):
            raise
        except DestructiveBatchError as exc:
            return self._denied(request, now_dt, exc.error_code, str(exc))
        from compensation import CompensationError

        try:
            self._validate_compensation_plans(request)
        except CompensationError as exc:
            return self._denied(request, now_dt, exc.reason_code, str(exc))
        try:
            approval = self.approval_channel.get(request.approval_id)
        except ApprovalError as exc:
            return self._denied(
                request,
                now_dt,
                "batch_approval_integrity_error",
                f"cannot read batch approval: {exc}",
            )
        if approval is None:
            return self._denied(
                request, now_dt, "batch_approval_missing", "batch approval request does not exist"
            )
        self._verify_approval_metadata(approval, request)
        self._sync_request_from_approval(request, approval, now_dt)
        approval_status = approval.effective_status(now_dt)
        if approval_status != ApprovalStatus.APPROVED.value:
            if approval_status == ApprovalStatus.PENDING.value:
                self._ensure_branch_suspended(request, now=now_dt)
                reason = "operator approval decision is pending"
                return self._complete(
                    request,
                    status=DecisionStatus.SUSPENDED,
                    reason_code="batch_approval_pending",
                    reason=reason,
                    now=now_dt,
                    actions=self._failure_actions(
                        request, DecisionStatus.SUSPENDED.value, "batch_approval_pending", reason
                    ),
                    update_request=False,
                )
            return self._denied(
                request,
                now_dt,
                f"batch_approval_{approval_status}",
                f"operator approval is {approval_status}",
            )
        try:
            self._validate_scope(request, now_dt)
        except BatchTargetOutOfScope as exc:
            code = exc.scope_reason_code or "batch_target_out_of_scope"
            return self._denied(request, now_dt, code, str(exc))
        except DestructiveBatchError as exc:
            return self._denied(request, now_dt, exc.error_code, str(exc))
        has_tier3 = any(action.tier >= 3 for action in request.actions)
        evidence_provided = any(
            item is not _UNSET for item in (machine, dns_txt, http_header)
        ) or bool(attestation_evidence)
        wants_window = (
            signed_window is not None
            or window_id not in (None, "")
            or bool(request.requested_window_id)
        )
        wants_attestation = bool(request.attestation_ref) or evidence_provided
        if wants_window and wants_attestation:
            return self._denied(
                request,
                now_dt,
                "batch_authorization_conflict",
                "batch cannot mix a signed window with attestation authorization",
            )
        if wants_window:
            if not request.requested_window_id:
                return self._fallback(
                    request,
                    now=now_dt,
                    simulate=simulate,
                    reason_code="batch_window_reference_missing",
                    reason="batch request does not bind a requested_window_id",
                    authorization_path="signed_window",
                )
            denied, bundle = self._evaluate_signed_window(
                request,
                signed_window=signed_window,
                window_id=window_id,
                now=now_dt,
                actor=actor,
            )
            if denied is not None:
                return denied
            assert bundle is not None
            if simulate:
                simulated = tuple(
                    BatchActionDecision(
                        action_id=action.action_id,
                        target=action.target,
                        tier=action.tier,
                        params_hash=action.params_hash,
                        compensation_plan_ref=request.compensation_plan_ref,
                        allowed=False,
                        status=DecisionStatus.SIMULATED.value,
                        reason_code=verification.reason_code,
                        reason="signed window validated in simulation; no execution or resume",
                        label=SIGNED_WINDOW_LABEL,
                        window_verified=True,
                        window=verification.to_dict(),
                    )
                    for action, verification in zip(
                        request.actions, bundle["verifications"]
                    )
                )
                return self._complete(
                    request,
                    status=DecisionStatus.SIMULATED,
                    reason_code="batch_simulated",
                    reason="destructive batch validated in simulation; no execution or branch resume",
                    now=now_dt,
                    actions=simulated,
                    label=SIGNED_WINDOW_LABEL,
                    authorization_path="signed_window",
                    window=bundle["window"],
                )
            return self._authorize(
                request,
                approval=approval,
                path_label=SIGNED_WINDOW_LABEL,
                authorization_path="signed_window",
                actions=bundle["actions"],
                window=bundle["window"],
                window_bundle=bundle,
                attestation=None,
                actor=actor,
                now=now_dt,
            )
        if wants_attestation:
            if not request.attestation_ref:
                return self._fallback(
                    request,
                    now=now_dt,
                    simulate=simulate,
                    reason_code="batch_attestation_ref_missing",
                    reason="batch request does not bind an attestation_ref",
                    authorization_path="ephemeral",
                )
            denied, bundle = self._evaluate_ephemeral(
                request,
                now=now_dt,
                simulate=simulate,
                machine=machine,
                dns_txt=dns_txt,
                http_header=http_header,
                attestation_evidence=attestation_evidence,
                ttl_seconds=ttl_seconds,
            )
            if denied is not None:
                return denied
            assert bundle is not None
            if simulate:
                simulated = tuple(
                    BatchActionDecision(
                        action_id=decision.action_id,
                        target=decision.target,
                        tier=decision.tier,
                        params_hash=decision.params_hash,
                        compensation_plan_ref=decision.compensation_plan_ref,
                        allowed=False,
                        status=DecisionStatus.SIMULATED.value,
                        reason_code=decision.reason_code,
                        reason="ephemeral attestation validated in simulation; no execution or resume",
                        label=decision.label,
                        attestation=decision.attestation,
                    )
                    for decision in bundle["actions"]
                )
                return self._complete(
                    request,
                    status=DecisionStatus.SIMULATED,
                    reason_code="batch_simulated",
                    reason="destructive batch validated in simulation; no execution or branch resume",
                    now=now_dt,
                    actions=simulated,
                    label=bundle["label"],
                    authorization_path="ephemeral",
                    attestation=bundle["summary"],
                )
            return self._authorize(
                request,
                approval=approval,
                path_label=bundle["label"],
                authorization_path="ephemeral",
                actions=bundle["actions"],
                window=None,
                window_bundle=None,
                attestation=bundle["summary"],
                actor=actor,
                now=now_dt,
            )
        if has_tier3:
            return self._fallback(
                request,
                now=now_dt,
                simulate=simulate,
                reason_code="batch_authorization_signals_missing",
                reason="Tier 3 batch requires a signed window or ephemeral attestation",
            )
        actions = tuple(
            BatchActionDecision(
                action_id=action.action_id,
                target=action.target,
                tier=action.tier,
                params_hash=action.params_hash,
                compensation_plan_ref=request.compensation_plan_ref,
                allowed=not simulate,
                status=(
                    DecisionStatus.SIMULATED.value
                    if simulate
                    else DecisionStatus.AUTHORIZED.value
                ),
                reason_code="batch_operator_approved",
                reason="operator approval and compensation plan verified",
                label=BATCH_LABEL,
            )
            for action in request.actions
        )
        if simulate:
            return self._complete(
                request,
                status=DecisionStatus.SIMULATED,
                reason_code="batch_simulated",
                reason="destructive batch validated in simulation; no execution or branch resume",
                now=now_dt,
                actions=actions,
                label=BATCH_LABEL,
                authorization_path="operator_approval",
            )
        return self._authorize(
            request,
            approval=approval,
            path_label=BATCH_LABEL,
            authorization_path="operator_approval",
            actions=actions,
            window=None,
            window_bundle=None,
            attestation=None,
            actor=actor,
            now=now_dt,
        )

    def _authorize(
        self,
        request: DestructiveBatchRequest,
        *,
        approval: ApprovalRequest,
        path_label: str,
        authorization_path: str,
        actions: Sequence[BatchActionDecision],
        window: Optional[Dict[str, Any]],
        window_bundle: Optional[Mapping[str, Any]],
        attestation: Optional[Dict[str, Any]],
        actor: str,
        now: datetime,
    ) -> DestructiveBatchDecision:
        operator = str(actor or "operator").strip() or "operator"
        try:
            consumed = self.approval_channel.consume(
                request.approval_id,
                action=request.approval_action,
                target=request.targets[0],
                mission_id=request.mission_id,
                goal="RECON",
                mandate_id=request.mandate_id,
                action_fingerprint=approval.action_fingerprint,
                actor=operator,
            )
            self._verify_approval_metadata(consumed, request)
        except (ApprovalError, DestructiveBatchError) as exc:
            return self._complete(
                request,
                status=DecisionStatus.DENIED,
                reason_code="batch_approval_consume_failed",
                reason=f"operator approval cannot be consumed: {exc}",
                now=now,
                actions=self._failure_actions(
                    request,
                    DecisionStatus.DENIED.value,
                    "batch_approval_consume_failed",
                    "operator approval cannot be consumed",
                ),
                authorization_path=authorization_path,
                window=window,
                attestation=attestation,
            )
        final_actions = list(actions)
        if window_bundle is not None:
            first_action = request.actions[0]
            consumed_window = verify_destructive_window(
                window_bundle["payload"],
                self.key,
                now,
                self.mandate,
                key_path=self.key_path,
                policy=self.policy,
                policy_hash=self.policy_hash or None,
                target=first_action.target,
                theme=request.theme,
                action=first_action.action_id,
                tier=first_action.tier,
                store=window_bundle["store"],
                consume=True,
                actor=operator,
                mission_id=request.mission_id,
                expected_mandate_id=str(_field(self.mandate, "mandate_id", "") or ""),
                expected_nonce=_mandate_nonce(self.mandate),
                expected_window_id=request.requested_window_id,
                clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS,
            )
            if not consumed_window.verified:
                code = consumed_window.reason_code or "window_invalid"
                reason = consumed_window.reason or "signed window consumption denied"
                return self._complete(
                    request,
                    status=DecisionStatus.DENIED,
                    reason_code=code,
                    reason=reason,
                    now=now,
                    actions=self._failure_actions(
                        request,
                        DecisionStatus.DENIED.value,
                        code,
                        reason,
                        windows=[consumed_window.to_dict()],
                    ),
                    authorization_path=authorization_path,
                    window=consumed_window.to_dict(),
                    attestation=attestation,
                )
            window = consumed_window.to_dict()
            final_actions[0] = BatchActionDecision(
                action_id=first_action.action_id,
                target=first_action.target,
                tier=first_action.tier,
                params_hash=first_action.params_hash,
                compensation_plan_ref=request.compensation_plan_ref,
                allowed=True,
                status=DecisionStatus.AUTHORIZED.value,
                reason_code=consumed_window.reason_code,
                reason=consumed_window.reason,
                label=path_label,
                window_verified=True,
                window=window,
            )
            for index in range(1, len(final_actions)):
                prior = final_actions[index]
                final_actions[index] = BatchActionDecision(
                    action_id=prior.action_id,
                    target=prior.target,
                    tier=prior.tier,
                    params_hash=prior.params_hash,
                    compensation_plan_ref=prior.compensation_plan_ref,
                    allowed=True,
                    status=DecisionStatus.AUTHORIZED.value,
                    reason_code=prior.reason_code,
                    reason=prior.reason,
                    label=path_label,
                    window_verified=True,
                    window=prior.window,
                )
        try:
            breaker = self._breaker_for(request.branch_id)
            breaker.resume(
                operator_id=operator,
                reason=f"destructive batch {request.batch_id} fresh gate evaluation",
                now=now,
            )
        except (CircuitBreakerError, AttributeError) as exc:
            return self._complete(
                request,
                status=DecisionStatus.SUSPENDED,
                reason_code="batch_branch_resume_failed",
                reason=f"branch could not be resumed: {exc}",
                now=now,
                actions=self._failure_actions(
                    request,
                    DecisionStatus.SUSPENDED.value,
                    "batch_branch_resume_failed",
                    f"branch could not be resumed: {exc}",
                ),
                authorization_path=authorization_path,
                window=window,
                attestation=attestation,
            )
        return self._complete(
            request,
            status=DecisionStatus.AUTHORIZED,
            reason_code="batch_authorized",
            reason="operator decision and fresh per-action gate evaluation passed",
            now=now,
            actions=final_actions,
            label=path_label,
            authorization_path=authorization_path,
            window=window,
            attestation=attestation,
            branch_resumed=True,
        )


__all__ = [
    "AUTO_APPROVED_LABEL",
    "BATCH_LABEL",
    "BATCH_STATUSES",
    "BATCH_VERSION",
    "BatchAction",
    "BatchActionDecision",
    "BatchActionInvalid",
    "BatchApprovalError",
    "BatchBindingMismatch",
    "BatchHashMismatch",
    "BatchIntegrityError",
    "BatchInvalid",
    "BatchLimitExceeded",
    "BatchLimits",
    "BatchMalformed",
    "BatchMandateMismatch",
    "BatchPolicyMismatch",
    "BatchStatus",
    "BatchTargetInvalid",
    "BatchTargetOutOfScope",
    "BatchThemeDenied",
    "BatchThemeMixed",
    "BatchTierDenied",
    "DEFAULT_BATCH_TTL_SECONDS",
    "DEFAULT_MAX_ACTIONS",
    "DEFAULT_MAX_TARGETS",
    "DOMAIN",
    "DecisionStatus",
    "DestructiveBatchDecision",
    "DestructiveBatchError",
    "DestructiveBatchGate",
    "DestructiveBatchRequest",
    "REQUEST_HASH_PREFIX",
    "SCHEMA_VERSION",
    "SIGNED_WINDOW_LABEL",
    "batch_approval_action",
    "batch_approval_id",
    "compute_batch_request_hash",
    "create_batch_request",
    "validate_batch_request",
]
