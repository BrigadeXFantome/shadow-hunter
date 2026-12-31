#!/usr/bin/env python3
"""Execution gate with fail-closed scope and doctrine precedence.

Scope is evaluated first and cannot be overridden by a human authorization,
manual override, or expired grant.  Approval ledger integrity is checked next
so tampering stops execution.  Hard-deny actions are then refused without
consulting human approvals or overrides: only the signed-window or ephemeral
attestation path defined by ADR-0004 may authorize them.  Human authorization
is considered only for non-hard-deny actions.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import sys
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from baseline_calibration import (
    CalibrationPolicy,
    FALLBACK_CONCURRENCY,
    FALLBACK_RATE_LIMIT,
    calibration_result_from_value,
)
from circuit_breaker import (
    BranchCircuitBreaker,
    CircuitBreakerError,
    CircuitBreakerPolicy,
    CircuitBreakerStateError,
    CircuitGuardResult,
    CircuitState,
    SuspensionReason,
)
from detection_score import (
    DetectionPolicy,
    DetectionScore,
    DetectionSignal,
)
from approvals import (
    ApprovalBindingError,
    ApprovalChannel,
    ApprovalConflict,
    ApprovalExpired,
    ApprovalIntegrityError,
    ApprovalLedger,
    ApprovalNotFound,
    ApprovalRequest,
    ApprovalStatus,
    LocalApprovalChannel,
)
import autonomy_mode
from storage_retention import (
    StorageRetentionConfig,
    append_ops_log_line,
    default_ops_retention_path,
    resolve_storage_retention_config,
)
from destruction_policy import (
    ActionProfile,
    DestructionPolicyError,
    coerce_destruction_policy,
)
from destructive_window import (
    SIGNED_WINDOW_LABEL,
    DestructiveWindowError,
    WindowMalformed,
    WindowMandateDenied,
    WindowNotFound,
    WindowStore,
    WindowVerification,
    verify_destructive_window,
)
from execution_policy import (
    AdaptiveDirective,
    DecisionSource,
    ExecutionBrief,
    ExecutionMode,
    HumanAuthorization,
    ImpactClass,
    authorization_tier_for_action,
    impact_for_action,
)
from risk_engine import RiskManager, RiskVector, RiskVerdict
from risk_budget import (
    BudgetError,
    BudgetEstimate,
    BudgetExceeded,
    BudgetIntegrityError,
    BudgetLimits,
    JOURNAL_FILENAME,
    RiskBudget,
    estimate_action_budget,
)
from ephemeral_attestation import AUTO_APPROVED_LABEL
from mandate import (
    DEFAULT_CLOCK_SKEW_SECONDS,
    MandateError,
    MandateExpired,
    MandateMismatch,
    MandateMissing,
    MandatePolicyMismatch,
    VerifiedMandate,
    load_mandate,
    verify_mandate,
)
from risk_policy import GateMode, Tier
from scope_context import (
    ScopeContext,
    ScopeDecision,
    host as canonical_host,
    host_in_scope,
)
from scope_resolver import canonical_root
from scope_resolver import ScopeResolver
from scope_versions import (
    ScopeIntegrityError,
    ScopeVersionError,
    ScopeVersionStore,
    normalize_policy as normalize_scope_policy,
)


DEFAULT_SCOPE: Tuple[str, ...] = ()


class GateStatus(str, Enum):
    ALLOW = "allow"
    ALLOW_LOG = "allow_log"
    DENY = "deny"
    SAFE_BLOCKED = "safe_blocked"
    SCOPE_BLOCKED = "scope_blocked"  # legacy value, never emitted
    APPROVAL_REQUIRED = "approval_required"


class InvalidOperatorGrant(ValueError):
    pass


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_datetime(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _format_datetime(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_duration(value: str, now: Optional[datetime] = None) -> str:
    """Parse a duration such as 30m/2h/7d into an ISO timestamp."""
    text = str(value or "").strip().lower()
    if not text:
        raise ValueError("duration must not be empty")
    if text.endswith("z") or "t" in text:
        parsed = _as_datetime(text)
        if parsed is None:
            raise ValueError(f"invalid timestamp: {value}")
        return _format_datetime(parsed)
    unit = text[-1]
    raw = text[:-1]
    try:
        amount = float(raw)
    except ValueError as exc:
        raise ValueError(f"invalid duration: {value}") from exc
    multiplier = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(unit)
    if multiplier is None or amount <= 0:
        raise ValueError(f"invalid duration: {value}")
    base = now or utc_now()
    return _format_datetime(base + timedelta(seconds=amount * multiplier))


def _host(value: Any) -> Optional[str]:
    return canonical_host(value) or None


def _host_in_scope(target: Any, scope: Iterable[str]) -> bool:
    return host_in_scope(target, list(scope))


def _number(value: Any, name: str, minimum: float = 0.0, maximum: float = 10.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if number < minimum or number > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return number


def _detection_risk(stealth: float) -> str:
    if stealth >= 7.5:
        return "High"
    if stealth >= 5.0:
        return "Medium"
    return "Low"


def _canonical_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return _format_datetime(value)
    if isinstance(value, Mapping):
        return {
            str(key): _canonical_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (set, frozenset)):
        items = [_canonical_value(item) for item in value]
        return sorted(
            items,
            key=lambda item: json.dumps(item, sort_keys=True, default=str),
        )
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    if is_dataclass(value) and not isinstance(value, type):
        return {
            item.name: _canonical_value(getattr(value, item.name))
            for item in fields(value)
        }
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return _canonical_value(to_dict())
        except Exception:
            pass
    return str(value)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        _canonical_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )


def _digest(value: Any) -> str:
    payload = _canonical_json(value).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


@dataclass
class GatePolicy:
    hard_deny_actions: frozenset
    safe_mode_allowlist: frozenset
    ceilings: Mapping[str, float]
    default_ceiling: float
    tier_levels: Mapping[str, Mapping[str, float]]
    profiles: List[Mapping[str, Any]]
    approval: Mapping[str, Any]
    autonomous: Mapping[str, Any]
    version: str = "0.1.0"
    calibration: CalibrationPolicy = field(default_factory=CalibrationPolicy)
    detection_score: DetectionPolicy = field(default_factory=DetectionPolicy)
    circuit_breaker: CircuitBreakerPolicy = field(
        default_factory=CircuitBreakerPolicy
    )

    def ceiling_for(self, action: str) -> float:
        return float(self.ceilings.get(str(action).upper(), self.default_ceiling))

    def resolve_level(self, value: Any, kind: str) -> float:
        text = str(value or "").strip()
        if not text:
            return 0.0 if kind == "floor" else 10.0
        level = self.tier_levels.get(text) or self.tier_levels.get(text.title())
        if level is not None:
            return float(level[kind])
        return _number(value, kind)

    def profile_for_level(self, level: float) -> Mapping[str, Any]:
        for profile in self.profiles:
            if float(level) <= float(profile.get("max_level", 10.0)):
                return profile
        return self.profiles[-1]

    def quick_approval_max_tier(self) -> str:
        return str(self.approval.get("quick_approval_max_tier", "Critical"))


def _validate_gate_policy(raw: Dict[str, Any]) -> None:
    required = {
        "hard_deny_actions",
        "safe_mode_allowlist",
        "tier_levels",
        "profiles",
    }
    missing = required - set(raw)
    if missing:
        raise ValueError(f"gate policy missing keys: {sorted(missing)}")
    for key in ("hard_deny_actions", "safe_mode_allowlist"):
        if not isinstance(raw[key], list):
            raise ValueError(f"{key} must be a list")
    if not isinstance(raw["profiles"], list) or not raw["profiles"]:
        raise ValueError("profiles must be a non-empty list")
    if "calibration" in raw:
        CalibrationPolicy.from_mapping(raw["calibration"])
    if "detection_score" in raw:
        DetectionPolicy.from_mapping(raw["detection_score"])
    if "circuit_breaker" in raw:
        CircuitBreakerPolicy.from_mapping(raw["circuit_breaker"])


def load_gate_policy(path: Optional[str] = None) -> GatePolicy:
    if path:
        source = Path(path)
    else:
        candidates = [
            Path(__file__).resolve().parents[2] / "config" / "gate_policy.json",
            Path(__file__).resolve().parents[2] / ".." / "config" / "gate_policy.json",
            Path("config") / "gate_policy.json",
        ]
        source = next((item for item in candidates if item.exists()), candidates[0])
    raw = json.loads(source.read_text())
    _validate_gate_policy(raw)
    ceilings = {
        str(key).upper(): float(value)
        for key, value in (raw.get("policy_ceiling", {}).get("per_action", {}) or {}).items()
    }
    default_ceiling = float(raw.get("policy_ceiling", {}).get("default", 10.0))
    detection_raw = raw.get("detection_score")
    if detection_raw is None:
        autonomous = raw.get("autonomous", {}) or {}
        detection_raw = {
            "latency_threshold_ms": autonomous.get(
                "latency_threshold_ms", 5000
            ),
            "stability_successes": autonomous.get("successes_before_up", 5),
        }
    return GatePolicy(
        hard_deny_actions=frozenset(str(item).upper() for item in raw["hard_deny_actions"]),
        safe_mode_allowlist=frozenset(str(item).upper() for item in raw["safe_mode_allowlist"]),
        ceilings=ceilings,
        default_ceiling=default_ceiling,
        tier_levels=dict(raw["tier_levels"]),
        profiles=list(raw["profiles"]),
        approval=dict(raw.get("approval", {})),
        autonomous=dict(raw.get("autonomous", {})),
        version=str(raw.get("version", "0.1.0") or "0.1.0"),
        calibration=CalibrationPolicy.from_mapping(raw.get("calibration")),
        detection_score=DetectionPolicy.from_mapping(detection_raw),
        circuit_breaker=CircuitBreakerPolicy.from_mapping(
            raw.get("circuit_breaker")
        ),
    )


def compute_policy_hash(
    gate_policy: Optional[GatePolicy] = None,
    manager: Optional[RiskManager] = None,
    destruction_policy: Optional[Any] = None,
) -> str:
    """Return the stable policy digest bound into every signed mandate."""

    policy = gate_policy if gate_policy is not None else load_gate_policy()
    risk_manager = manager if manager is not None else RiskManager()
    profiles = coerce_destruction_policy(destruction_policy)
    return _digest(
        {
            "gate_policy": policy,
            "risk_policy": getattr(risk_manager, "policy", None),
            "destruction_policy": profiles,
            "strict_spec": getattr(risk_manager, "strict_spec", None),
            "require_attestation": getattr(
                risk_manager, "require_attestation", None
            ),
        }
    )


active_policy_hash = compute_policy_hash
policy_hash_for = compute_policy_hash


def action_tier_for(action: Any, policy: Any = None) -> int:
    """Map an action to the authoritative destruction tier (0..3).

    ``PLAN`` is a gate workflow pseudo-action and is always evaluated at tier
    0.  Every real action without a valid destruction profile is refused.
    """

    name = str(action or "").strip().upper()
    if name == "PLAN":
        return 0
    return int(authorization_tier_for_action(name, policy=policy))


@dataclass
class ExecutionProfile:
    level: float
    tier: str
    concurrency: int
    rate_limit: float
    timeout: int
    payload_depth: str
    validation_level: str
    reporting_level: str
    dry_run: bool = False
    autonomous_factor: float = 1.0
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": round(float(self.level), 4),
            "tier": self.tier,
            "concurrency": int(self.concurrency),
            "rate_limit": float(self.rate_limit),
            "timeout": int(self.timeout),
            "payload_depth": self.payload_depth,
            "validation_level": self.validation_level,
            "reporting_level": self.reporting_level,
            "dry_run": bool(self.dry_run),
            "autonomous_factor": round(float(self.autonomous_factor), 4),
            "notes": list(self.notes),
        }


@dataclass
class ExecutionFeedback:
    success: bool
    latency_ms: Optional[float] = None
    status_code: Optional[int] = None
    waf_detected: bool = False
    connection_reset: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": bool(self.success),
            "latency_ms": self.latency_ms,
            "status_code": self.status_code,
            "waf_detected": bool(self.waf_detected),
            "connection_reset": bool(self.connection_reset),
            "error": self.error,
        }


@dataclass
class OperatorGrant:
    operator_id: str = "operator"
    cap: Any = "Critical"
    floor: Any = "Medium"
    autonomy: str = "co_pilot"
    scope: List[str] = field(default_factory=list)
    expires_at: Optional[str] = None
    manual_overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    quick_approval: bool = False
    autonomous: bool = False
    autonomy_input: str = ""
    autonomy_legacy: bool = False

    def validate(self, now: Optional[datetime] = None) -> None:
        observed = now or utc_now()
        raw_autonomy = str(self.autonomy or "").strip().lower()
        if not self.autonomy_input:
            self.autonomy_input = raw_autonomy
        normalized = autonomy_mode.normalize_mode(raw_autonomy, allow_legacy=True)
        if normalized is None:
            raise InvalidOperatorGrant(
                "autonomy must be co_pilot or auto_pilot"
            )
        self.autonomy = normalized
        self.autonomy_legacy = autonomy_mode.is_legacy_mode_alias(raw_autonomy)
        if not str(self.operator_id or "").strip():
            raise InvalidOperatorGrant("operator_id must not be empty")
        raw_expiry = self.expires_at
        expiry = _as_datetime(raw_expiry)
        if raw_expiry not in (None, "") and expiry is None:
            raise InvalidOperatorGrant("operator grant expiry is invalid")
        if expiry is not None and expiry <= observed:
            raise InvalidOperatorGrant("operator grant is already expired")

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        expiry = _as_datetime(self.expires_at)
        return bool(expiry is not None and expiry <= (now or utc_now()))

    def scope_allows(self, target: Any) -> bool:
        if not self.scope:
            return False
        return host_in_scope(target, self.scope)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "operator_id": self.operator_id,
            "cap": self.cap,
            "floor": self.floor,
            "autonomy": self.autonomy,
            "scope": list(self.scope),
            "expires_at": self.expires_at,
            "manual_overrides": dict(self.manual_overrides),
            "quick_approval": bool(self.quick_approval),
            "autonomous": bool(self.autonomous),
            "autonomy_input": self.autonomy_input,
            "autonomy_legacy": bool(self.autonomy_legacy),
        }


@dataclass
class GateAudit:
    path: Path
    retention_config: Optional[StorageRetentionConfig] = None
    retention_path: Optional[Path] = None
    mission_id: str = ""

    def __post_init__(self) -> None:
        self.path = Path(self.path)
        if self.retention_config is None:
            self.retention_config = resolve_storage_retention_config()
        if not isinstance(self.retention_config, StorageRetentionConfig):
            raise ValueError("retention_config must be a StorageRetentionConfig")
        if self.retention_path is not None:
            self.retention_path = Path(self.retention_path)
        self.mission_id = str(self.mission_id or "")
        self._mission_id_resolved = False

    def configure_retention(
        self,
        config: StorageRetentionConfig,
        retention_path: Any = None,
        mission_id: Optional[str] = None,
    ) -> None:
        if not isinstance(config, StorageRetentionConfig):
            raise ValueError("retention_config must be a StorageRetentionConfig")
        self.retention_config = config
        if retention_path is not None:
            self.retention_path = Path(retention_path)
            self._mission_id_resolved = False
        if mission_id is not None:
            self.mission_id = str(mission_id or "")
            self._mission_id_resolved = True

    def _effective_mission_id(self) -> str:
        if self.mission_id or self._mission_id_resolved:
            return self.mission_id
        self._mission_id_resolved = True
        ledger_path = (
            self.retention_path
            if self.retention_path is not None
            else default_ops_retention_path(self.path)
        )
        state_path = ledger_path.parent / "state.json"
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return ""
        if not isinstance(state, dict):
            return ""
        self.mission_id = str(state.get("mission_id", "") or "")
        return self.mission_id

    def append(self, payload: Dict[str, Any]) -> None:
        line = json.dumps(payload, sort_keys=True, default=str) + "\n"
        append_ops_log_line(
            self.path,
            line,
            config=self.retention_config or resolve_storage_retention_config(),
            retention_path=self.retention_path,
            mission_id=self._effective_mission_id(),
            log_name="gate-audit",
            actor="ops",
        )


@dataclass
class ApprovalPrompt:
    """Compatibility brief used by interactive callers."""

    action: str
    goal: str
    target: str
    verdict: Any = None
    profile: Any = None
    level: float = 0.0
    goal_fit: float = 0.0
    reasons: List[str] = field(default_factory=list)
    phase: Optional[int] = None
    impact_class: str = ""
    mode: str = ""
    approval_id: str = ""
    request_reason: str = ""
    operator_notice: Optional[str] = None

    def summary(self) -> str:
        verdict = self.verdict
        tier = getattr(getattr(verdict, "applied_tier", None), "value", "")
        composite = float(getattr(verdict, "composite", 0.0) or 0.0)
        profile = getattr(self.profile, "tier", "")
        lines = [
            "[HUMAN_APPROVAL_REQUEST]",
            f"Action: {self.action}",
            f"Goal: {self.goal}",
            f"Target: {self.target}",
        ]
        if tier:
            lines.append(
                f"Risk: {tier} composite={composite:.2f} "
                f"impact={self.impact_class or 'n/a'} profile={profile or 'n/a'}"
            )
        if self.reasons:
            lines.append("Reasons: " + "; ".join(self.reasons[-4:]))
        if self.approval_id:
            lines.append(f"Approval ID: {self.approval_id}")
        lines.append("Approve this action? [y/N]")
        return "\n".join(lines)


@dataclass
class GateDecision:
    status: GateStatus
    verdict: RiskVerdict
    profile: ExecutionProfile
    level: float
    authorization_source: str
    reasons: List[str]
    audit_id: str
    operator_grant: Dict[str, Any]
    override: Optional[Dict[str, Any]] = None
    approval_hint: Optional[str] = None
    approval_id: Optional[str] = None
    approval_status: Optional[str] = None
    mode: Optional[ExecutionMode] = None
    impact_class: Optional[ImpactClass] = None
    directive: Optional[AdaptiveDirective] = None
    operator_notice: Optional[str] = None
    human_authority: bool = False
    authorization: Optional[HumanAuthorization] = None
    execution_brief: Optional[Dict[str, Any]] = None
    policy_version: str = ""
    epoch: int = 0
    scope_version: int = 0
    scope_version_hash: str = ""
    cache_key: str = ""
    cache_hit: bool = False
    mandate_id: str = ""
    mandate_nonce: str = ""
    mandate_status: str = ""
    mandate_expires_at: str = ""
    reason_code: str = ""
    labels: List[str] = field(default_factory=list)
    attestation: Optional[Dict[str, Any]] = None
    ephemeral: bool = False
    window: Optional[Dict[str, Any]] = None
    window_id: str = ""
    window_verified: bool = False
    budget: Dict[str, Any] = field(default_factory=dict)
    budget_remaining: int = 0
    circuit_breaker: Dict[str, Any] = field(default_factory=dict)
    authorization_tier: Optional[int] = None
    destruction_profile: Optional[ActionProfile] = None
    compensation_plan_hash: str = ""
    compensation_possible: Optional[bool] = None
    autonomy_mode: str = "co_pilot"
    autonomy_source: str = "default"
    autonomy_warning: str = ""

    @property
    def allowed(self) -> bool:
        return self.status in (GateStatus.ALLOW, GateStatus.ALLOW_LOG)

    @property
    def canonical_tier(self) -> str:
        return getattr(self.verdict.applied_tier, "value", str(self.verdict.applied_tier))

    @property
    def window_verification(self) -> Optional[Dict[str, Any]]:
        return self.window

    @property
    def signed_window(self) -> Optional[Dict[str, Any]]:
        return self.window

    def validate_compensation(self, plan: Any = None) -> Any:
        from compensation import CompensationPlanInvalid, require_compensation_plan

        if self.destruction_profile is None:
            raise CompensationPlanInvalid(
                "gate decision has no destruction profile"
            )
        resolved = require_compensation_plan(
            plan,
            action_id=self.destruction_profile.action_id,
            profile=self.destruction_profile,
        )
        self.compensation_plan_hash = resolved.plan_hash if resolved else ""
        self.compensation_possible = bool(resolved.possible) if resolved else False
        return resolved

    def to_dict(self) -> Dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "status": self.status.value,
            "allowed": self.allowed,
            "authorization_source": self.authorization_source,
            "human_authority": bool(self.human_authority),
            "approval_id": self.approval_id,
            "approval_status": self.approval_status,
            "approval_hint": self.approval_hint,
            "session_id": self.execution_brief.get("session_id") if self.execution_brief else None,
            "mission_id": self.execution_brief.get("mission_id") if self.execution_brief else None,
            "action": self.verdict.action,
            "goal": self.verdict.goal,
            "tier": self.canonical_tier,
            "composite": round(float(self.verdict.composite), 4),
            "intensity": round(float(self.verdict.intensity), 4),
            "level": round(float(self.level), 4),
            "profile": self.profile.to_dict(),
            "mode": getattr(self.mode, "value", self.mode),
            "impact_class": getattr(self.impact_class, "value", self.impact_class),
            "reasons": list(self.reasons),
            "operator_notice": self.operator_notice,
            "override": self.override,
            "operator_grant": dict(self.operator_grant),
            "execution_brief": dict(self.execution_brief or {}),
            "directive": self.directive.to_dict() if self.directive else None,
            "policy_version": self.policy_version,
            "epoch": int(self.epoch),
            "scope_version": int(self.scope_version),
            "scope_version_hash": self.scope_version_hash,
            "cache_key": self.cache_key,
            "cache_hit": bool(self.cache_hit),
            "reason_code": self.reason_code,
            "mandate_id": self.mandate_id,
            "mandate_nonce": self.mandate_nonce,
            "mandate_status": self.mandate_status,
            "mandate_expires_at": self.mandate_expires_at,
            "labels": list(self.labels),
            "attestation": self.attestation,
            "ephemeral": bool(self.ephemeral),
            "window": dict(self.window) if isinstance(self.window, dict) else None,
            "window_id": self.window_id,
            "window_verified": bool(self.window_verified),
            "budget": dict(self.budget),
            "budget_remaining": int(self.budget_remaining),
            "circuit_breaker": dict(self.circuit_breaker),
            "authorization_tier": self.authorization_tier,
            "destruction_profile": (
                self.destruction_profile.to_dict()
                if self.destruction_profile is not None
                else None
            ),
            "compensation_plan_hash": self.compensation_plan_hash,
            "compensation_possible": self.compensation_possible,
            "autonomy_mode": self.autonomy_mode,
            "autonomy_source": self.autonomy_source,
            "autonomy_warning": self.autonomy_warning,
        }


def validate_compensation_decision(decision: GateDecision, plan: Any = None) -> Any:
    return decision.validate_compensation(plan)


@dataclass
class GateCacheEntry:
    key: str
    decision: GateDecision
    created_at: datetime
    expires_at: datetime
    policy_version: str
    policy_fingerprint: str
    epoch: int
    target: str
    action_fingerprint: str


class GateDecisionCache:
    """Bounded, fail-closed cache for automatically allowed gate decisions."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 5.0,
        max_entries: int = 128,
        clock: Optional[Callable[[], datetime]] = None,
    ):
        self.ttl_seconds = max(0.001, float(ttl_seconds))
        self.max_entries = max(1, int(max_entries))
        self.clock = clock or utc_now
        self._entries: "OrderedDict[str, GateCacheEntry]" = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.expirations = 0
        self.invalidations = 0
        self.corruptions = 0

    @property
    def size(self) -> int:
        try:
            return len(self._entries)
        except Exception:
            return 0

    def __len__(self) -> int:
        return self.size

    def __contains__(self, key: object) -> bool:
        try:
            return key in self._entries
        except Exception:
            return False

    def _drop(self, key: str) -> Optional[GateCacheEntry]:
        try:
            return self._entries.pop(key, None)
        except Exception:
            return None

    def _prune(self, now: datetime) -> None:
        expired = []
        for key, entry in list(self._entries.items()):
            if not isinstance(entry, GateCacheEntry) or not isinstance(
                entry.expires_at, datetime
            ):
                expired.append(key)
                self.corruptions += 1
            elif now >= entry.expires_at:
                expired.append(key)
                self.expirations += 1
        for key in expired:
            self._drop(key)

    def get(
        self,
        key: str,
        *,
        now: Optional[datetime] = None,
        policy_version: Optional[str] = None,
        policy_fingerprint: Optional[str] = None,
        epoch: Optional[int] = None,
        target: Optional[str] = None,
        action_fingerprint: Optional[str] = None,
    ) -> Optional[GateDecision]:
        if not key:
            self.misses += 1
            return None
        try:
            observed = now or self.clock()
            self._prune(observed)
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return None
            if not isinstance(entry, GateCacheEntry):
                self.corruptions += 1
                self._drop(key)
                self.misses += 1
                return None
            if (
                entry.key != key
                or not isinstance(entry.decision, GateDecision)
                or not isinstance(entry.expires_at, datetime)
                or not entry.decision.allowed
                or entry.decision.authorization_source != "auto"
                or entry.decision.override is not None
                or entry.decision.human_authority
            ):
                self.corruptions += 1
                self._drop(key)
                self.misses += 1
                return None
            mismatched = (
                policy_version is not None
                and entry.policy_version != policy_version
            ) or (
                policy_fingerprint is not None
                and entry.policy_fingerprint != policy_fingerprint
            ) or (epoch is not None and entry.epoch != int(epoch)) or (
                target is not None and entry.target != target
            ) or (
                action_fingerprint is not None
                and entry.action_fingerprint != action_fingerprint
            )
            if mismatched or observed >= entry.expires_at:
                if observed >= entry.expires_at:
                    self.expirations += 1
                self._drop(key)
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return copy.deepcopy(entry.decision)
        except Exception:
            self.corruptions += 1
            self.misses += 1
            try:
                self._drop(key)
            except Exception:
                pass
            return None

    def put(
        self,
        key: str,
        decision: GateDecision,
        *,
        now: Optional[datetime] = None,
        ttl_seconds: Optional[float] = None,
        policy_version: str = "",
        policy_fingerprint: str = "",
        epoch: int = 0,
        target: str = "",
        action_fingerprint: str = "",
    ) -> bool:
        try:
            if not key or not isinstance(decision, GateDecision):
                return False
            if (
                not decision.allowed
                or decision.authorization_source != "auto"
                or decision.override is not None
                or decision.human_authority
            ):
                return False
            observed = now or self.clock()
            ttl = self.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
            ttl = min(max(0.001, ttl), self.ttl_seconds)
            self._prune(observed)
            if key not in self._entries and len(self._entries) >= self.max_entries:
                while len(self._entries) >= self.max_entries:
                    self._entries.popitem(last=False)
                    self.evictions += 1
            entry = GateCacheEntry(
                key=key,
                decision=copy.deepcopy(decision),
                created_at=observed,
                expires_at=observed + timedelta(seconds=ttl),
                policy_version=str(policy_version),
                policy_fingerprint=str(policy_fingerprint),
                epoch=int(epoch),
                target=str(target),
                action_fingerprint=str(action_fingerprint),
            )
            self._entries[key] = entry
            self._entries.move_to_end(key)
            return True
        except Exception:
            self.corruptions += 1
            return False

    def invalidate(self, reason: str = "") -> None:
        try:
            self._entries.clear()
        except Exception:
            self._entries = OrderedDict()
        self.invalidations += 1

    def clear(self) -> None:
        self.invalidate("clear")

    def stats(self) -> Dict[str, Any]:
        total = self.hits + self.misses
        return {
            "size": self.size,
            "max_entries": self.max_entries,
            "ttl_seconds": self.ttl_seconds,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": (float(self.hits) / total) if total else 0.0,
            "evictions": self.evictions,
            "expirations": self.expirations,
            "invalidations": self.invalidations,
            "corruptions": self.corruptions,
        }

    def metrics(self) -> Dict[str, Any]:
        return self.stats()

    def snapshot(self) -> Dict[str, Any]:
        return self.stats()


class GateBlocked(PermissionError):
    def __init__(self, decision: GateDecision):
        super().__init__("; ".join(decision.reasons) or decision.status.value)
        self.decision = decision


class RiskGate:
    def __init__(
        self,
        manager: Optional[RiskManager] = None,
        gate_policy: Optional[GatePolicy] = None,
        operator_grant: Optional[OperatorGrant] = None,
        *,
        safe_mode: bool = False,
        destruction_policy: Optional[Any] = None,
        audit: Optional[GateAudit] = None,
        quick_approval_prompt: Optional[Callable[[Any], bool]] = None,
        approval_channel: Optional[ApprovalChannel] = None,
        approval_ledger_path: Optional[str] = None,
        approval_ttl_seconds: float = 900,
        clock: Optional[Callable[[], datetime]] = None,
        human_authorization: Optional[Any] = None,
        scope_context: Optional[Any] = None,
        scope_resolver: Optional[Any] = None,
        scope_version_store: Optional[Any] = None,
        scope_store: Optional[Any] = None,
        scope_policy: Any = None,
        mandate: Optional[Any] = None,
        mandate_path: Optional[Any] = None,
        mandate_key: Optional[Any] = None,
        mandate_key_path: Optional[Any] = None,
        gate_absent: bool = False,
        mandate_clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
        attestation: Optional[Any] = None,
        attestation_verifier: Optional[Any] = None,
        machine_reader: Optional[Callable[[str], Any]] = None,
        dns_txt_reader: Optional[Callable[[str], Any]] = None,
        http_header_reader: Optional[Callable[[str], Any]] = None,
        attestation_ttl_seconds: Optional[float] = None,
        mission_id: str = "",
        mandate_id: str = "",
        session_id: str = "",
        policy_version: str = "",
        epoch: int = 0,
        graph_version: str = "",
        asset_graph_version: str = "",
        cache_ttl_seconds: float = 5.0,
        cache_max_entries: int = 128,
        cache: Optional[GateDecisionCache] = None,
        gate_cache: Optional[GateDecisionCache] = None,
        risk_budget: Optional[Any] = None,
        risk_budget_path: Optional[Any] = None,
        branch_id: str = "",
        circuit_breaker: Optional[Any] = None,
        circuit_breaker_state_path: Optional[Any] = None,
        mode_ledger_path: Optional[Any] = None,
        window_store: Optional[Any] = None,
        destructive_window_store: Optional[Any] = None,
        signed_window_store: Optional[Any] = None,
        window_store_path: Optional[Any] = None,
        destructive_window_path: Optional[Any] = None,
        window_dir: Optional[Any] = None,
        destructive_window_dir: Optional[Any] = None,
        window_key: Optional[Any] = None,
        window_key_path: Optional[Any] = None,
        window_actor: str = "operator",
        **legacy: Any,
    ):
        mandate_bytes = legacy.pop("mandate_bytes", None)
        mandate_file = legacy.pop("mandate_file", None)
        budget_branch_id = legacy.pop("budget_branch_id", None)
        budget_path = legacy.pop("budget_path", None)
        del legacy
        resolved_budget_path = (
            risk_budget_path if risk_budget_path is not None else budget_path
        )
        self.manager = manager or RiskManager()
        self.policy = gate_policy or load_gate_policy()
        self.destruction_policy = coerce_destruction_policy(destruction_policy)
        self.grant = operator_grant or OperatorGrant()
        self.grant.cap = self.policy.resolve_level(self.grant.cap, "cap")
        self.grant.floor = self.policy.resolve_level(self.grant.floor, "floor")
        if float(self.grant.floor) > float(self.grant.cap):
            raise InvalidOperatorGrant("operator grant floor must not exceed cap")
        self.grant.validate(now=(clock or utc_now)())
        self.safe_mode = bool(safe_mode)
        self.clock = clock or utc_now
        self.audit = audit or GateAudit(Path("output") / "gate-audit.jsonl")
        self._mode_ledger_path_override = (
            Path(mode_ledger_path) if mode_ledger_path is not None else None
        )
        self.quick_approval_prompt = quick_approval_prompt or self._default_prompt
        if approval_channel is None:
            path = (
                Path(approval_ledger_path)
                if approval_ledger_path
                else self.audit.path.parent / "approvals.jsonl"
            )
            approval_channel = LocalApprovalChannel(
                ApprovalLedger(path, clock=self.clock)
            )
        self.approval_channel = approval_channel
        self.approval_ttl_seconds = max(1.0, float(approval_ttl_seconds))
        self._adaptive_factors: Dict[str, float] = {}
        self._successes: Dict[str, int] = {}
        self._action_authorizations: Dict[str, HumanAuthorization] = {}
        self.human_authorization = self._coerce_authorization(human_authorization)
        self.scope_context = scope_context
        self.scope_resolver = scope_resolver
        selected_scope_store = (
            scope_version_store if scope_version_store is not None else scope_store
        )
        if isinstance(selected_scope_store, (str, Path)):
            selected_scope_store = ScopeVersionStore(
                selected_scope_store,
                policy=scope_policy,
            )
        self.scope_version_store = selected_scope_store
        self.scope_store = selected_scope_store
        self.scope_policy = (
            copy.deepcopy(scope_policy) if scope_policy is not None else None
        )
        self._scope_contexts: Dict[str, ScopeContext] = {}
        self.mission_id = str(mission_id or "")
        self.mandate_id = str(mandate_id or "")
        self.session_id = str(session_id or "")
        self._policy_version_override = str(policy_version or "")
        self._epoch = int(epoch or 0)
        self.graph_version = str(graph_version or asset_graph_version or "")
        self.asset_graph_version = str(
            asset_graph_version or graph_version or ""
        )
        selected_cache = cache if cache is not None else gate_cache
        if selected_cache is None:
            selected_cache = GateDecisionCache(
                ttl_seconds=cache_ttl_seconds,
                max_entries=cache_max_entries,
                clock=self.clock,
            )
        else:
            try:
                if getattr(selected_cache, "clock", None) is None:
                    selected_cache.clock = self.clock
                cache_ttl_seconds = float(selected_cache.ttl_seconds)
                cache_max_entries = int(selected_cache.max_entries)
            except Exception:
                pass
        self.cache = selected_cache
        self.cache_ttl_seconds = max(0.001, float(cache_ttl_seconds))
        self.cache_max_entries = max(1, int(cache_max_entries))
        self._evaluation_cache_key = ""
        self._evaluation_epoch = self._epoch
        self._evaluation_policy_version = ""
        self._last_policy_fingerprint: Optional[str] = None
        self._last_context_fingerprint: Optional[str] = None
        self._last_scope_decision: Optional[ScopeDecision] = None
        self._last_scope_fingerprints: Dict[str, str] = {}
        self._mandate_key = mandate_key
        self._mandate_key_path = mandate_key_path
        self.window_store = (
            window_store
            if window_store is not None
            else destructive_window_store
            if destructive_window_store is not None
            else signed_window_store
        )
        self.window_store_path = (
            window_store_path
            if window_store_path is not None
            else destructive_window_path
        )
        self.window_dir = (
            window_dir if window_dir is not None else destructive_window_dir
        )
        self.window_key = window_key
        self.window_key_path = window_key_path
        self.window_actor = str(window_actor or "operator")
        self._gate_absent = bool(gate_absent)
        self._mandate_clock_skew_seconds = int(mandate_clock_skew_seconds or 0)
        self._attestation = (
            attestation_verifier if attestation_verifier is not None else attestation
        )
        self._machine_reader = machine_reader
        self._dns_txt_reader = dns_txt_reader
        self._http_header_reader = http_header_reader
        self._attestation_ttl_seconds = attestation_ttl_seconds
        self.mandate: Optional[VerifiedMandate] = None
        self._mandate_input: Any = None
        self._mandate_error: Optional[MandateError] = None
        self._mandate_file_path: Optional[Path] = None
        self.risk_budget = risk_budget
        self._risk_budget_explicit = risk_budget is not None
        self.risk_budget_path: Optional[Path] = (
            Path(resolved_budget_path)
            if resolved_budget_path is not None
            else None
        )
        self._risk_budget_signature: Tuple[Any, ...] = ()
        self.branch_id = str(branch_id or budget_branch_id or "main").strip() or "main"
        self._circuit_breaker = circuit_breaker
        self._circuit_breaker_explicit = circuit_breaker is not None
        self.circuit_breaker_state_path: Optional[Path] = (
            Path(circuit_breaker_state_path)
            if circuit_breaker_state_path is not None
            else None
        )
        self._circuit_breaker_signature: Tuple[Any, ...] = ()
        self._suppress_mandate_change_suspension = False
        self._evaluation_allow_detection_recovery = False
        self._evaluation_circuit_guard: Optional[CircuitGuardResult] = None
        self._evaluation_probe_released = False
        self._evaluation_probe_kept = False
        self._budget_requests_used = 0
        self._detection_score = 0.0
        self._evaluation_budget_cost = 1
        self._evaluation_budget_concurrency = 1
        self._evaluation_budget_destructive = 0.0
        self._evaluation_budget_detection: Optional[float] = None
        self._evaluation_reason_code = ""
        self._evaluation_scope_decision: Optional[ScopeDecision] = None
        self._evaluation_scope_version = 0
        self._evaluation_scope_version_hash = ""
        self._calibration_state = "uncalibrated"
        self._calibration_fallback = False
        self._calibration_reason = ""
        self._calibration_rate_limit: Optional[float] = None
        self._calibration_concurrency: Optional[int] = None
        self._validate_policy_consistency()
        self._init_mandate(
            mandate=mandate,
            mandate_path=mandate_path,
            mandate_bytes=mandate_bytes,
            mandate_file=mandate_file,
            mission_id=mission_id,
            mandate_id=mandate_id,
        )

    @property
    def decision_cache(self) -> GateDecisionCache:
        return self.cache

    @decision_cache.setter
    def decision_cache(self, value: GateDecisionCache) -> None:
        self.cache = value

    @property
    def gate_cache(self) -> GateDecisionCache:
        return self.cache

    @gate_cache.setter
    def gate_cache(self, value: GateDecisionCache) -> None:
        self.cache = value

    @property
    def policy_version(self) -> str:
        if self._policy_version_override:
            return self._policy_version_override
        return str(getattr(self.policy, "version", "") or "unknown")

    @policy_version.setter
    def policy_version(self, value: Any) -> None:
        self._policy_version_override = str(value or "")

    @property
    def epoch(self) -> int:
        return int(self._epoch)

    @epoch.setter
    def epoch(self, value: Any) -> None:
        try:
            epoch = int(value)
        except (TypeError, ValueError):
            raise ValueError("epoch must be an integer")
        if epoch != self._epoch:
            self._epoch = epoch
            self._cache_invalidate("epoch_set")

    def _policy_fingerprint(self) -> str:
        return compute_policy_hash(
            self.policy, self.manager, self.destruction_policy
        )

    @property
    def policy_hash(self) -> str:
        return self._policy_fingerprint()

    @property
    def gate_absent(self) -> bool:
        return bool(getattr(self, "_gate_absent", False))

    @property
    def mandate_error(self) -> Optional[MandateError]:
        return getattr(self, "_mandate_error", None)

    @property
    def mandate_status(self) -> str:
        if self.gate_absent:
            return "absent"
        error = self.mandate_error
        if error is not None:
            if isinstance(error, MandateMissing):
                return "awaiting_mandate"
            return "mandate_invalid"
        if self.mandate is not None:
            return "active"
        return "awaiting_mandate"

    def _init_mandate(
        self,
        *,
        mandate: Any,
        mandate_path: Any,
        mandate_bytes: Any,
        mandate_file: Any,
        mission_id: str,
        mandate_id: str,
    ) -> None:
        self._mandate_source_path: Optional[Path] = None
        self._mandate_input = None
        if self.gate_absent:
            self.mandate = None
            self._mandate_error = None
            return
        raw = mandate
        if raw is None:
            if mandate_bytes is not None:
                raw = mandate_bytes
            elif mandate_file is not None:
                self._mandate_source_path = Path(mandate_file).expanduser()
            elif mandate_path is not None:
                self._mandate_source_path = Path(mandate_path).expanduser()
        if isinstance(raw, Path):
            self._mandate_source_path = raw.expanduser()
            raw = None
        elif isinstance(raw, str) and raw and not raw.lstrip().startswith("{"):
            candidate = Path(raw).expanduser()
            if candidate.exists():
                self._mandate_source_path = candidate
                raw = None
        if self._mandate_source_path is None and raw is None:
            from mandate import default_mandate_path

            self._mandate_source_path = default_mandate_path()
        self._mandate_input = raw
        self.refresh_mandate()

    def _mandate_from_verified(
        self, verified: VerifiedMandate
    ) -> VerifiedMandate:
        try:
            expires = datetime.fromisoformat(
                str(verified.expires_at).replace("Z", "+00:00")
            )
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise MandateMismatch("mandate expires_at is invalid") from exc
        now = self.clock()
        if now >= expires + timedelta(seconds=self._mandate_clock_skew_seconds):
            raise MandateExpired(
                f"mandate expired at {verified.expires_at} "
                f"(clock skew allowance {self._mandate_clock_skew_seconds}s)"
            )
        active_hash = self.policy_hash
        if not hmac.compare_digest(
            str(verified.policy_hash).encode("utf-8"),
            str(active_hash).encode("utf-8"),
        ):
            raise MandatePolicyMismatch(
                "mandate policy_hash does not match the active policy"
            )
        if self.mission_id and self.mission_id != verified.mission_id:
            raise MandateMismatch("mandate mission_id does not match the mission")
        if self.mandate_id and self.mandate_id != verified.mandate_id:
            raise MandateMismatch("mandate mandate_id does not match the mission")
        return verified

    def refresh_mandate(self) -> Optional[VerifiedMandate]:
        """Re-verify the mandate against the current clock, policy, and binding."""

        if self.gate_absent:
            self.mandate = None
            self._mandate_error = None
            return None
        self._mandate_error = None
        try:
            raw = self._mandate_input
            source_path = getattr(self, "_mandate_source_path", None)
            if source_path is not None:
                raw = load_mandate(source_path)
            if isinstance(raw, VerifiedMandate):
                verified = self._mandate_from_verified(raw)
            else:
                if raw is None:
                    raise MandateMissing(
                        "mandate is missing; expected signed canonical JSON "
                        "(run: pentx mandate create --interactive)"
                    )
                verified = verify_mandate(
                    raw,
                    key=self._mandate_key,
                    key_path=self._mandate_key_path,
                    now=self.clock(),
                    policy_hash=self.policy_hash,
                    expected_mission_id=self.mission_id or None,
                    expected_mandate_id=self.mandate_id or None,
                    clock_skew_seconds=self._mandate_clock_skew_seconds,
                )
        except MandateError as exc:
            self.mandate = None
            self._mandate_error = exc
            return None
        previous = self.mandate
        changed = previous is not None and previous != verified
        if changed:
            self._budget_requests_used = 0
            self._detection_score = 0.0
            if not self._risk_budget_explicit:
                self.risk_budget = None
                self._risk_budget_signature = ()
            self._cache_invalidate("mandate_changed")
        self.mandate = verified
        if not self.mission_id:
            self.mission_id = verified.mission_id
        if not self.mandate_id:
            self.mandate_id = verified.mandate_id
        if changed and previous is not None and not self._suppress_mandate_change_suspension:
            self._handle_mandate_change(previous, verified)
        return verified

    def _handle_mandate_change(
        self,
        previous: VerifiedMandate,
        verified: VerifiedMandate,
    ) -> None:
        previous_amendments = list(getattr(previous, "amendments", []) or [])
        current_amendments = list(getattr(verified, "amendments", []) or [])
        known_ids = {
            str(item.get("amendment_id", ""))
            for item in previous_amendments
            if isinstance(item, Mapping)
        }
        new_amendments = [
            item
            for item in current_amendments
            if isinstance(item, Mapping)
            and str(item.get("amendment_id", "")) not in known_ids
        ]
        if not new_amendments and len(current_amendments) > len(previous_amendments):
            new_amendments = [
                item
                for item in current_amendments[len(previous_amendments):]
                if isinstance(item, Mapping)
            ]
        autonomy = getattr(verified, "autonomy", {}) or {}
        mode = str(
            autonomy.get("mode", "co_pilot")
            if isinstance(autonomy, Mapping)
            else "co_pilot"
        )
        types = {str(item.get("type", "")) for item in new_amendments}
        scoped_types = {"scope_extension", "ephemeral_addition", "scope_exclusion"}
        if (
            mode == "auto_pilot"
            and new_amendments
            and types <= scoped_types
            and all(
                str(item.get("decided_by", "")) == "auto"
                for item in new_amendments
            )
        ):
            return
        roots_changed = list(previous.scope_roots) != list(verified.scope_roots)
        exclusions_changed = (
            list(previous.scope_exclusions) != list(verified.scope_exclusions)
        )
        previous_max_tier = int(
            (previous.tier_limits or {}).get("max_tier", 0)
            if isinstance(previous.tier_limits, Mapping)
            else 0
        )
        current_max_tier = int(
            (verified.tier_limits or {}).get("max_tier", 0)
            if isinstance(verified.tier_limits, Mapping)
            else 0
        )
        tier_changed = previous.tier_limits != verified.tier_limits
        if types & {"scope_extension", "ephemeral_addition"} or (
            roots_changed and not types
        ):
            reason = SuspensionReason.SCOPE_EXTENSION
            message = "scope changed by signed mandate amendment"
        elif "scope_exclusion" in types or exclusions_changed:
            reason = SuspensionReason.SCOPE_CHANGED
            message = "scope exclusions changed by signed mandate amendment"
        elif "tier_escalation" in types or current_max_tier > previous_max_tier:
            reason = SuspensionReason.TIER_ESCALATION
            message = "tier escalation applied by signed mandate amendment"
        else:
            reason = SuspensionReason.MANDATE_CHANGED
            message = (
                "signed mandate changed "
                f"({previous.mandate_id} -> {verified.mandate_id}, "
                f"nonce {previous.nonce} -> {verified.nonce}"
                + (", tier limits changed" if tier_changed else "")
                + "); fresh gate evaluation required"
            )
        self._trigger_branch_suspension(
            reason,
            reason=message,
            scope=f"branch:{self.branch_id}",
        )

    def validate_mandate(self) -> Optional[VerifiedMandate]:
        """Refresh the mandate and raise an actionable ValueError on failure."""

        if self.gate_absent:
            return None
        verified = self.refresh_mandate()
        if verified is not None:
            return verified
        error = self.mandate_error
        if error is None:
            raise ValueError(
                "awaiting_mandate: mandate is missing; "
                "run: pentx mandate create --interactive"
            )
        code = getattr(error, "error_code", "mandate_invalid")
        if isinstance(error, MandateMissing):
            raise ValueError(f"awaiting_mandate ({code}): {error}")
        raise ValueError(f"mandate_invalid ({code}): {error}")

    def set_mandate(
        self,
        mandate: Any,
        *,
        path: Optional[Any] = None,
        key_path: Optional[Any] = None,
        reset_budget: bool = True,
    ) -> Optional[VerifiedMandate]:
        self._gate_absent = False
        if path is not None:
            self._mandate_source_path = Path(path).expanduser()
            self._mandate_input = None
        elif isinstance(mandate, Path):
            self._mandate_source_path = mandate.expanduser()
            self._mandate_input = None
        else:
            if isinstance(mandate, str) and mandate and not mandate.lstrip().startswith("{"):
                candidate = Path(mandate).expanduser()
                if candidate.exists():
                    self._mandate_source_path = candidate
                    self._mandate_input = None
                else:
                    self._mandate_source_path = None
                    self._mandate_input = mandate
            else:
                self._mandate_source_path = None
                self._mandate_input = mandate
        if key_path is not None:
            self._mandate_key_path = key_path
        if reset_budget:
            self._budget_requests_used = 0
            self._detection_score = 0.0
        self._cache_invalidate("mandate_changed")
        previous_suppression = self._suppress_mandate_change_suspension
        self._suppress_mandate_change_suspension = True
        try:
            verified = self.refresh_mandate()
        finally:
            self._suppress_mandate_change_suspension = previous_suppression
        if reset_budget and verified is not None:
            self.reset_budget()
        return verified

    def _mandate_fingerprint(self) -> Any:
        if self.gate_absent:
            return {"gate_mode": "absent"}
        mandate = self.mandate
        if mandate is None:
            return None
        return {
            "mandate_id": mandate.mandate_id,
            "mission_id": mandate.mission_id,
            "nonce": mandate.nonce,
            "policy_hash": mandate.policy_hash,
            "policy_version": mandate.policy_version,
            "expires_at": mandate.expires_at,
            "scope_roots": mandate.scope_roots,
            "tier_limits": mandate.tier_limits,
            "budget": mandate.budget,
        }

    def _risk_budget_path(self) -> Path:
        if self.risk_budget_path is not None:
            return self.risk_budget_path
        audit_path = getattr(self.audit, "path", None)
        base = Path(audit_path).parent if audit_path is not None else Path("output")
        return base / JOURNAL_FILENAME

    @staticmethod
    def _circuit_branch_key(branch_id: str) -> str:
        safe = "".join(
            character
            if character.isascii()
            and (character.isalnum() or character in "._-")
            else "_"
            for character in str(branch_id or "main")
        ).strip("._")
        return safe or "branch"

    def _circuit_breaker_path(self) -> Path:
        if self.circuit_breaker_state_path is not None:
            return self.circuit_breaker_state_path
        audit_path = getattr(self.audit, "path", None)
        base = Path(audit_path).parent if audit_path is not None else Path("output")
        return base / f"circuit-breaker-{self._circuit_branch_key(self.branch_id)}.json"

    @property
    def circuit_breaker(self) -> BranchCircuitBreaker:
        return self._get_circuit_breaker()

    def _get_circuit_breaker(self) -> BranchCircuitBreaker:
        if self._circuit_breaker_explicit and self._circuit_breaker is not None:
            return self._circuit_breaker  # type: ignore[return-value]
        path = self._circuit_breaker_path()
        signature = (
            str(path),
            self.policy.circuit_breaker.version,
            self.branch_id,
            self.mission_id,
        )
        existing = self._circuit_breaker
        if existing is not None and self._circuit_breaker_signature == signature:
            return existing  # type: ignore[return-value]
        breaker = BranchCircuitBreaker(
            self.policy.circuit_breaker,
            branch_id=self.branch_id,
            clock=self.clock,
            audit=self.audit,
            state_path=path,
            policy_version=self.policy_version,
            mission_id=self.mission_id,
            epoch=self._epoch,
        )
        self._circuit_breaker = breaker
        self._circuit_breaker_signature = signature
        return breaker

    def _trigger_branch_suspension(
        self,
        reason_code: Any,
        *,
        reason: str = "",
        action: str = "",
        scope: str = "",
        action_required: str = "",
        now: Optional[Any] = None,
    ) -> Dict[str, Any]:
        return self.suspend_branch(
            reason_code,
            reason,
            action=action,
            scope=scope,
            action_required=action_required,
            now=now,
        )

    def suspend_branch(
        self,
        reason_code: Any,
        reason: str = "",
        *,
        action: str = "",
        scope: str = "",
        action_required: str = "",
        now: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Suspend only this gate's branch with an operator-visible reason."""

        breaker = self._get_circuit_breaker()
        status = breaker.suspend(
            reason_code,
            reason,
            action=action,
            scope=scope,
            action_required=action_required,
            now=now if now is not None else self.clock(),
            epoch=self._epoch,
        )
        self._maybe_downgrade_mode(
            reason_code,
            reason or str(status.get("reason", "") or "branch suspended"),
            action=action,
        )
        self._cache_invalidate("branch_suspended")
        return status

    def _trigger_tier3_window_suspension(
        self,
        code: Any,
        *,
        action_name: str,
        target: str,
        detail: str,
    ) -> Dict[str, Any]:
        reason_code = str(code or "").strip()
        missing_codes = {
            "window_not_found",
            "window_missing",
            "window_absent",
            "signed_window_missing",
        }
        reason = (
            SuspensionReason.SIGNED_WINDOW_MISSING
            if reason_code in missing_codes
            else SuspensionReason.SIGNED_WINDOW_INVALID
        )
        scope = f"branch:{self.branch_id}"
        if target:
            scope += f" target:{target}"
        return self._trigger_branch_suspension(
            reason,
            reason=detail,
            action=str(action_name or ""),
            scope=scope,
        )

    def _mode_ledger_path(self) -> Path:
        if self._mode_ledger_path_override is not None:
            return self._mode_ledger_path_override
        audit_path = getattr(self.audit, "path", None)
        base = Path(audit_path).parent if audit_path is not None else Path("output")
        return base / "mission" / autonomy_mode.MODE_LEDGER_FILENAME

    def _autonomy_resolution(self) -> Dict[str, Any]:
        store = autonomy_mode.ModeStore(
            self._mode_ledger_path(),
            mission_id=str(self.mission_id or ""),
            clock=self.clock,
        )
        errors: List[str] = []
        try:
            snapshot = store.snapshot_readonly()
        except Exception as exc:
            errors.append(str(exc))
            snapshot = {
                "value": autonomy_mode.DEFAULT_MODE,
                "label": autonomy_mode.MODE_LABELS[autonomy_mode.DEFAULT_MODE],
                "recorded": False,
                "source": "default",
                "warning": f"mode ledger integrity error: {exc}",
            }
        mandate = self.mandate
        mandate_allowed: Optional[bool]
        if mandate is None:
            mandate_allowed = False
        else:
            mandate_allowed = autonomy_mode.mandate_allows_auto_pilot(mandate)
        state_mandate = str(
            self.mandate_id
            or getattr(mandate, "mandate_id", "")
            or ""
        )
        try:
            breaker_state = self._get_circuit_breaker().state.value
        except Exception:
            breaker_state = "integrity_error"
        security_clear = breaker_state not in {
            "suspended",
            "stopped",
            "integrity_error",
        }
        resolution = autonomy_mode.resolve_effective_mode(
            snapshot,
            mandate_allows_auto=mandate_allowed,
            state_mandate_id=state_mandate,
            security_clear=security_clear,
            security_reason=f"circuit breaker state is {breaker_state}",
        )
        if snapshot.get("source") != "mode-ledger":
            grant_autonomy = str(getattr(self.grant, "autonomy", "") or "")
            grant_legacy = bool(getattr(self.grant, "autonomy_legacy", False))
            if grant_autonomy == "auto_pilot":
                warning = (
                    "legacy autonomy alias cannot activate Auto-Pilot; "
                    "Co-Pilot retained until a confirmed operator switch"
                    if grant_legacy
                    else "Auto-Pilot requires a confirmed operator switch "
                    "(pentx mode prepare/analyze/commit); Co-Pilot retained"
                )
                existing_warning = str(resolution.get("warning", "") or "")
                if existing_warning and existing_warning not in warning:
                    warning = f"{existing_warning}; {warning}"
                resolution["value"] = autonomy_mode.DEFAULT_MODE
                resolution["label"] = autonomy_mode.MODE_LABELS[
                    autonomy_mode.DEFAULT_MODE
                ]
                resolution["downgraded"] = True
                resolution["warning"] = warning
                resolution["note"] = warning
                resolution["source"] = "grant-fallback"
            elif grant_legacy:
                resolution["warning"] = (
                    f"legacy autonomy alias {getattr(self.grant, 'autonomy_input', '')!r} "
                    "normalized to Co-Pilot"
                )
        if errors and not resolution.get("warning"):
            resolution["warning"] = errors[0]
        return resolution

    def _maybe_downgrade_mode(
        self,
        reason_code: Any,
        reason: str = "",
        *,
        action: str = "",
    ) -> Optional[Dict[str, Any]]:
        try:
            store = autonomy_mode.ModeStore(
                self._mode_ledger_path(),
                mission_id=str(self.mission_id or ""),
                clock=self.clock,
            )
            return store.record_safety_downgrade(
                reason_code,
                reason,
                action=action,
                now=self.clock(),
            )
        except Exception:
            return None

    def _autonomy_mode(self) -> str:
        return str(self._autonomy_resolution().get("value", autonomy_mode.DEFAULT_MODE))

    def _circuit_is_closed(self) -> bool:
        try:
            return self._get_circuit_breaker().state == CircuitState.CLOSED
        except Exception:
            return False

    def _circuit_integrity_payload(self, exc: Exception) -> Dict[str, Any]:
        message = str(exc)
        if "Integrity-Error" not in message:
            message = f"Integrity-Error: {message}"
        self._maybe_downgrade_mode("integrity_error", message)
        return {
            "schema_version": 1,
            "branch_id": self.branch_id,
            "state": "integrity_error",
            "closed": False,
            "integrity_error": message,
            "policy_version": self.policy_version,
            "circuit_policy_version": self.policy.circuit_breaker.version,
            "epoch": int(self._epoch),
        }

    def circuit_breaker_status(self) -> Dict[str, Any]:
        try:
            return self._get_circuit_breaker().status()
        except Exception as exc:
            return self._circuit_integrity_payload(exc)

    def circuit_status(self) -> Dict[str, Any]:
        return self.circuit_breaker_status()

    def _sync_circuit_budget(self, *, action: str = "") -> None:
        try:
            breaker = self._get_circuit_breaker()
            breaker.sync_budget(
                self.budget_status(),
                autonomy_mode=self._autonomy_mode(),
                detection_score=float(self._detection_score),
                now=self.clock(),
                epoch=self._epoch,
                action=action,
            )
        except CircuitBreakerError as exc:
            self._maybe_downgrade_mode("integrity_error", str(exc))
            raise BudgetIntegrityError(
                f"circuit breaker budget sync failed: {exc}"
            ) from exc

    def _circuit_guard_result(
        self,
        *,
        action: str = "",
        detection_score: Optional[float] = None,
    ) -> CircuitGuardResult:
        try:
            breaker = self._get_circuit_breaker()
            status = self.budget_status()
        except CircuitBreakerError as exc:
            raise BudgetIntegrityError(
                f"circuit breaker guard failed: {exc}"
            ) from exc
        score = float(self._detection_score)
        if detection_score is not None:
            try:
                requested = float(detection_score)
            except (TypeError, ValueError):
                requested = score
            if math.isfinite(requested):
                score = max(score, requested)
        previous_state = breaker.state.value
        try:
            result = breaker.guard(
                autonomy_mode=self._autonomy_mode(),
                budget_status=status,
                detection_score=score,
                now=self.clock(),
                epoch=self._epoch,
                action=action,
            )
        except CircuitBreakerError as exc:
            self._maybe_downgrade_mode("integrity_error", str(exc))
            raise BudgetIntegrityError(
                f"circuit breaker guard failed: {exc}"
            ) from exc
        if breaker.state.value != previous_state:
            self._cache_invalidate("circuit_changed")
        if result.state in {
            CircuitState.SUSPENDED.value,
            CircuitState.STOPPED.value,
        }:
            self._maybe_downgrade_mode(
                result.reason_code or result.state,
                result.reason or "branch suspended",
                action=action,
            )
        return result

    def _release_evaluation_probe(self, reason: str = "decision_denied") -> None:
        guard = self._evaluation_circuit_guard
        if (
            guard is None
            or not guard.probe
            or self._evaluation_probe_released
            or self._evaluation_probe_kept
        ):
            return
        try:
            self._get_circuit_breaker().release_probe(reason)
        except Exception:
            pass
        self._evaluation_probe_released = True
        self._evaluation_allow_detection_recovery = False

    def _evaluation_circuit_guard_result(
        self,
        action_name: str,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int],
        detection_score: Optional[float] = None,
    ) -> Tuple[Optional[CircuitGuardResult], Optional[GateDecision]]:
        guard = self._evaluation_circuit_guard
        if guard is None:
            try:
                guard = self._circuit_guard_result(
                    action=action_name,
                    detection_score=detection_score,
                )
            except BudgetIntegrityError as exc:
                self._evaluation_reason_code = "integrity_error"
                return None, self._integrity_denied(
                    exc,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    phase=phase,
                )
            self._evaluation_circuit_guard = guard
        if not guard.allowed:
            return guard, self._circuit_guard_decision(
                guard,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
        self._evaluation_allow_detection_recovery = bool(guard.probe)
        return guard, None

    def _circuit_guard_decision(
        self,
        guard: CircuitGuardResult,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int],
    ) -> GateDecision:
        notice = guard.notice or guard.reason
        if guard.state == CircuitState.SUSPENDED.value:
            return self._finalize(
                GateStatus.APPROVAL_REQUIRED,
                verdict,
                profile,
                level,
                "branch_suspended",
                reasons + [guard.reason],
                approval_status="suspended",
                mode=ExecutionMode.OPERATOR_DECISION,
                impact_class=impact,
                operator_notice=notice,
                reason_code=guard.reason_code or "branch_suspended",
            )
        if guard.state == CircuitState.STOPPED.value:
            source = "budget_exceeded"
            reason_code = "budget_exceeded"
        elif guard.reason_code == "budget_exceeded":
            source = "budget_exceeded"
            reason_code = "budget_exceeded"
        else:
            source = guard.reason_code or "circuit_open"
            reason_code = guard.reason_code or "circuit_open"
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            source,
            reasons + [guard.reason],
            mode=ExecutionMode.DENY,
            impact_class=impact,
            operator_notice=notice,
            reason_code=reason_code,
        )

    def resume_branch(
        self,
        operator_id: str = "operator",
        reason: str = "operator_resume",
        *,
        now: Optional[Any] = None,
    ) -> Dict[str, Any]:
        if not self.gate_absent:
            previous_suppression = self._suppress_mandate_change_suspension
            self._suppress_mandate_change_suspension = True
            try:
                verified = self.refresh_mandate()
            finally:
                self._suppress_mandate_change_suspension = previous_suppression
            if verified is None:
                error = self.mandate_error
                raise CircuitBreakerStateError(
                    "branch resume requires a valid signed mandate"
                    + (f": {error}" if error is not None else "")
                )
        try:
            self._assert_approval_integrity()
        except Exception as exc:
            raise CircuitBreakerStateError(
                f"branch resume requires an intact approval ledger: {exc}"
            ) from exc
        try:
            breaker = self._get_circuit_breaker()
            try:
                status = breaker.resume(
                    operator_id=operator_id,
                    reason=reason,
                    now=now if now is not None else self.clock(),
                    epoch=self._epoch,
                )
            except CircuitBreakerStateError:
                raise
            except CircuitBreakerError as exc:
                raise CircuitBreakerStateError(str(exc)) from exc
        except CircuitBreakerError:
            raise
        self._cache_invalidate("branch_resumed")
        return status

    def _get_risk_budget(self) -> Optional[Any]:
        mandate = self.mandate
        if mandate is None:
            return None
        if self._risk_budget_explicit:
            return self.risk_budget
        path = self._risk_budget_path()
        limits = BudgetLimits.from_mandate(mandate)
        mission_id = str(getattr(mandate, "mission_id", "") or self.mission_id or "")
        mandate_id = str(getattr(mandate, "mandate_id", "") or self.mandate_id or "")
        nonce = str(getattr(mandate, "nonce", "") or "")
        policy_version = str(
            getattr(mandate, "policy_version", "") or self.policy_version
        )
        branch_id = str(self.branch_id or "main")
        signature = (
            str(path),
            mission_id,
            branch_id,
            mandate_id,
            nonce,
            tuple(sorted((str(key), value) for key, value in limits.to_dict().items())),
            policy_version,
        )
        if self.risk_budget is not None and self._risk_budget_signature == signature:
            return self.risk_budget
        budget = RiskBudget(
            mission_id=mission_id,
            branch_id=branch_id,
            limits=limits,
            path=path,
            policy_version=policy_version,
            clock=self.clock,
            mandate_id=mandate_id,
            mandate_nonce=nonce,
            actor="risk-gate",
        )
        self.risk_budget = budget
        self._risk_budget_signature = signature
        return budget

    @staticmethod
    def _read_budget_status(budget: Any) -> Dict[str, Any]:
        for name in ("status", "get_status", "budget_status", "snapshot"):
            value = getattr(budget, name, None)
            if callable(value):
                result = value()
                if isinstance(result, Mapping):
                    return dict(result)
                raise BudgetIntegrityError("risk budget status must be an object")
            if isinstance(value, Mapping):
                return dict(value)
        raise BudgetIntegrityError("risk budget does not expose a status method")

    def _default_budget_status(self) -> Dict[str, Any]:
        return {
            "requests_limit": 0,
            "requests_used": int(self._budget_requests_used),
            "requests_remaining": 0,
            "concurrency_limit": 0,
            "detection_score": round(float(self._detection_score), 4),
            "detection_score_max": 0.0,
            "mandate_id": "",
        }

    def _risk_budget_integrity_status(
        self, mandate: Any, exc: Exception
    ) -> Dict[str, Any]:
        try:
            limits = BudgetLimits.from_mandate(mandate).to_dict()
        except Exception:
            limits = {}
        message = str(exc)
        if "Integrity-Error" not in message:
            message = f"Integrity-Error: {message}"
        return {
            "mission_id": str(
                getattr(mandate, "mission_id", "") or self.mission_id or ""
            ),
            "branch_id": self.branch_id,
            "policy_version": str(
                getattr(mandate, "policy_version", "") or self.policy_version
            ),
            "epoch": int(self._epoch),
            "state": "integrity_error",
            "integrity_error": message,
            "limits": limits,
            "requests_limit": 0,
            "requests_reserved": 0,
            "requests_settled": 0,
            "requests_used": 0,
            "requests_committed": 0,
            "requests_remaining": 0,
            "concurrency_limit": 0,
            "concurrency_reserved": 0,
            "concurrency_available": 0,
            "destructive_limit": 0.0,
            "destructive_reserved": 0.0,
            "destructive_settled": 0.0,
            "destructive_remaining": 0.0,
            "detection_score": 1.0,
            "detection_score_max": 0.0,
            "reserved": {
                "requests": 0,
                "concurrency": 0,
                "destructive_potential": 0.0,
            },
            "settled": {"requests": 0, "destructive_potential": 0.0},
            "active_reservations": 0,
            "reservation_count": 0,
            "mandate_id": str(
                getattr(mandate, "mandate_id", "") or self.mandate_id or ""
            ),
        }

    def budget_status(self) -> Dict[str, Any]:
        mandate = self.mandate
        if mandate is None:
            return self._default_budget_status()
        try:
            budget = self._get_risk_budget()
            if budget is None:
                return self._default_budget_status()
            raw = self._read_budget_status(budget)
        except Exception as exc:
            return self._risk_budget_integrity_status(mandate, exc)
        state = str(raw.get("state", "ok") or "ok")
        if state == "integrity_error":
            error = str(raw.get("integrity_error") or "risk budget integrity error")
            return self._risk_budget_integrity_status(
                mandate, BudgetIntegrityError(error)
            )
        raw_limits = raw.get("limits")
        if not isinstance(raw_limits, Mapping):
            try:
                raw_limits = BudgetLimits.from_mandate(mandate).to_dict()
            except Exception:
                raw_limits = {}
        mandate_budget = getattr(mandate, "budget", {})
        budget_data = mandate_budget if isinstance(mandate_budget, Mapping) else {}
        requests_limit = int(
            raw.get("requests_limit", raw_limits.get("requests", 0)) or 0
        )
        requests_settled = int(
            raw.get(
                "requests_settled",
                raw.get("requests_used", 0),
            )
            or 0
        )
        requests_reserved = int(raw.get("requests_reserved", 0) or 0)
        requests_committed = int(
            raw.get("requests_committed", requests_settled + requests_reserved) or 0
        )
        requests_remaining = int(
            raw.get("requests_remaining", max(0, requests_limit - requests_committed))
            or 0
        )
        detection_score_raw = float(
            raw.get("detection_score", self._detection_score) or 0.0
        )
        payload = dict(raw)
        payload.update(
            {
                "mission_id": str(
                    raw.get("mission_id")
                    or getattr(mandate, "mission_id", "")
                    or self.mission_id
                    or ""
                ),
                "branch_id": str(raw.get("branch_id") or self.branch_id),
                "policy_version": str(
                    raw.get("policy_version")
                    or getattr(mandate, "policy_version", "")
                    or self.policy_version
                ),
                "epoch": int(raw.get("epoch", self._epoch) or 0),
                "state": "ok",
                "integrity_error": "",
                "limits": dict(raw_limits),
                "requests_limit": requests_limit,
                "requests_reserved": requests_reserved,
                "requests_settled": requests_settled,
                "requests_used": requests_settled,
                "requests_committed": requests_committed,
                "requests_remaining": max(0, requests_remaining),
                "concurrency_limit": int(
                    raw.get(
                        "concurrency_limit",
                        raw_limits.get("concurrency", 0),
                    )
                    or 0
                ),
                "concurrency_reserved": int(
                    raw.get("concurrency_reserved", 0) or 0
                ),
                "concurrency_available": int(
                    raw.get("concurrency_available", 0) or 0
                ),
                "destructive_limit": float(
                    raw.get(
                        "destructive_limit",
                        raw_limits.get("destructive_potential", 0.0),
                    )
                    or 0.0
                ),
                "destructive_reserved": float(
                    raw.get("destructive_reserved", 0.0) or 0.0
                ),
                "destructive_settled": float(
                    raw.get("destructive_settled", 0.0) or 0.0
                ),
                "destructive_remaining": float(
                    raw.get("destructive_remaining", 0.0) or 0.0
                ),
                "detection_score": round(detection_score_raw, 4),
                "detection_score_max": float(
                    raw.get(
                        "detection_score_max",
                        budget_data.get("detection_score_max", 0.0),
                    )
                    or 0.0
                ),
                "reserved": raw.get(
                    "reserved",
                    {
                        "requests": requests_reserved,
                        "concurrency": int(raw.get("concurrency_reserved", 0) or 0),
                        "destructive_potential": float(
                            raw.get("destructive_reserved", 0.0) or 0.0
                        ),
                    },
                ),
                "settled": raw.get(
                    "settled",
                    {
                        "requests": requests_settled,
                        "destructive_potential": float(
                            raw.get("destructive_settled", 0.0) or 0.0
                        ),
                    },
                ),
                "active_reservations": int(
                    raw.get("active_reservations", 0) or 0
                ),
                "reservation_count": int(raw.get("reservation_count", 0) or 0),
                "mandate_id": str(
                    raw.get("mandate_id")
                    or getattr(mandate, "mandate_id", "")
                    or self.mandate_id
                    or ""
                ),
            }
        )
        self._budget_requests_used = requests_settled
        self._detection_score = detection_score_raw
        return payload

    def _sync_budget_from_durable(self) -> Optional[Dict[str, Any]]:
        if self.mandate is None:
            return None
        try:
            budget = self._get_risk_budget()
            if budget is None:
                return None
            raw = self._read_budget_status(budget)
        except Exception:
            return None
        if str(raw.get("state", "ok") or "ok") == "ok":
            self._budget_requests_used = int(
                raw.get("requests_used", raw.get("requests_settled", 0)) or 0
            )
            self._detection_score = float(
                raw.get("detection_score", self._detection_score) or 0.0
            )
        return raw

    def reset_budget(self) -> None:
        mandate = self.mandate
        if mandate is not None:
            budget = self._get_risk_budget()
            if budget is not None:
                resetter = getattr(budget, "reset", None)
                if not callable(resetter):
                    raise BudgetIntegrityError(
                        "risk budget does not support reset"
                    )
                try:
                    resetter(reason="gate_reset_budget")
                except TypeError:
                    resetter()
            self._sync_budget_from_durable()
        self._budget_requests_used = 0
        self._detection_score = 0.0
        try:
            breaker = self._get_circuit_breaker()
            try:
                breaker.reset(
                    reason="gate_reset_budget",
                    now=self.clock(),
                    epoch=self._epoch,
                )
            except CircuitBreakerError as exc:
                raise BudgetIntegrityError(
                    f"circuit breaker reset failed: {exc}"
                ) from exc
        except CircuitBreakerError as exc:
            raise BudgetIntegrityError(
                f"circuit breaker reset failed: {exc}"
            ) from exc
        self._cache_invalidate("budget_reset")

    @staticmethod
    def _budget_request_cost(
        budget_reservation: Optional[Mapping[str, Any]],
        requests: Any,
        default: int = 1,
    ) -> int:
        value: Any = None
        if isinstance(budget_reservation, Mapping):
            if "requests" in budget_reservation:
                value = budget_reservation.get("requests")
        if requests is not None:
            value = requests
        if value is None:
            return int(default)
        if isinstance(value, bool):
            raise ValueError("requests must be a non-negative integer")
        try:
            number = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("requests must be a non-negative integer") from exc
        if number < 0:
            raise ValueError("requests must be a non-negative integer")
        return number

    @staticmethod
    def _budget_concurrency(
        budget_reservation: Optional[Mapping[str, Any]],
        concurrency: Any,
        default: Optional[int] = None,
    ) -> Optional[int]:
        value = concurrency
        if value is None and isinstance(budget_reservation, Mapping):
            value = budget_reservation.get("concurrency")
        if value is None:
            value = default
        if value is None:
            return None
        if isinstance(value, bool):
            raise ValueError("concurrency must be a positive integer")
        try:
            number = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("concurrency must be a positive integer") from exc
        if number < 1:
            raise ValueError("concurrency must be a positive integer")
        return number

    @staticmethod
    def _budget_destructive(
        budget_reservation: Optional[Mapping[str, Any]],
        destructive_potential: Any,
        default: float = 0.0,
    ) -> float:
        value = destructive_potential
        if value is None and isinstance(budget_reservation, Mapping):
            if "destructive_potential" in budget_reservation:
                value = budget_reservation.get("destructive_potential")
            elif "destructive" in budget_reservation:
                value = budget_reservation.get("destructive")
        if value is None:
            value = default
        if isinstance(value, bool):
            raise ValueError(
                "destructive_potential must be a non-negative number"
            )
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "destructive_potential must be a non-negative number"
            ) from exc
        if not math.isfinite(number) or number < 0.0:
            raise ValueError(
                "destructive_potential must be a non-negative number"
            )
        return number

    @staticmethod
    def _budget_detection(
        budget_reservation: Optional[Mapping[str, Any]],
        detection_score: Any,
        stealth: Any,
    ) -> Optional[float]:
        value = detection_score
        if value is None and isinstance(budget_reservation, Mapping):
            value = budget_reservation.get("detection_score")
        numbers: List[float] = []
        if value is not None:
            if isinstance(value, bool):
                raise ValueError("detection_score must be between 0 and 1")
            try:
                number = float(value)
            except (TypeError, ValueError) as exc:
                raise ValueError("detection_score must be between 0 and 1") from exc
            if not math.isfinite(number) or number < 0.0 or number > 1.0:
                raise ValueError("detection_score must be between 0 and 1")
            numbers.append(number)
        if stealth is not None:
            try:
                number = float(stealth) / 10.0
            except (TypeError, ValueError):
                number = 0.0
            if math.isfinite(number):
                numbers.append(max(0.0, min(1.0, number)))
        return max(numbers) if numbers else None

    @staticmethod
    def _coerce_budget_estimate(value: Any) -> Optional[BudgetEstimate]:
        if isinstance(value, BudgetEstimate):
            return value
        if isinstance(value, Mapping):
            try:
                return BudgetEstimate.from_value(value)
            except Exception:
                return None
        if all(
            hasattr(value, name)
            for name in ("requests", "concurrency", "destructive_potential")
        ):
            try:
                return BudgetEstimate(
                    requests=getattr(value, "requests"),
                    concurrency=getattr(value, "concurrency"),
                    destructive_potential=getattr(
                        value, "destructive_potential"
                    ),
                )
            except Exception:
                return None
        return None

    def _default_budget_estimate(
        self, action_preview: Optional[str], goal_preview: str
    ) -> BudgetEstimate:
        if action_preview is None:
            return BudgetEstimate()
        estimator = getattr(self.manager, "estimate_budget", None)
        if callable(estimator):
            try:
                parsed = self._coerce_budget_estimate(
                    estimator(action_preview, goal_preview)
                )
                if parsed is not None:
                    return parsed
            except Exception:
                pass
        try:
            return estimate_action_budget(action_preview, goal_preview)
        except Exception:
            return BudgetEstimate()

    def _budget_estimate_values(
        self,
        *,
        requests_cost: int,
        concurrency_needed: Optional[int],
        detection_score: Optional[float],
        destructive_potential: float = 0.0,
    ) -> BudgetEstimate:
        return BudgetEstimate(
            requests=int(requests_cost),
            concurrency=1 if concurrency_needed is None else int(concurrency_needed),
            destructive_potential=float(destructive_potential or 0.0),
            detection_score=detection_score,
        )

    def _budget_issue(
        self,
        *,
        requests_cost: int,
        concurrency_needed: Optional[int],
        detection_score: Optional[float],
        destructive_potential: float = 0.0,
        allow_detection_recovery: bool = False,
    ) -> Optional[Tuple[str, str]]:
        mandate = self.mandate
        if mandate is None:
            return None
        try:
            budget = self._get_risk_budget()
            if budget is None:
                return None
            estimate = self._budget_estimate_values(
                requests_cost=requests_cost,
                concurrency_needed=concurrency_needed,
                detection_score=detection_score,
                destructive_potential=destructive_potential,
            )
            checker = getattr(budget, "check", None)
            if callable(checker):
                if allow_detection_recovery:
                    try:
                        checker(
                            estimate,
                            allow_detection_recovery=True,
                        )
                    except TypeError:
                        checker(estimate)
                else:
                    checker(estimate)
            else:
                can_reserve = getattr(budget, "can_reserve", None)
                if callable(can_reserve):
                    if allow_detection_recovery:
                        try:
                            allowed = can_reserve(
                                estimate,
                                allow_detection_recovery=True,
                            )
                        except TypeError:
                            allowed = can_reserve(estimate)
                    else:
                        allowed = can_reserve(estimate)
                    if not allowed:
                        return (
                            "budget_exceeded",
                            "risk budget exceeded",
                        )
                else:
                    return (
                        "integrity_error",
                        "risk budget does not support checks",
                    )
        except BudgetExceeded as exc:
            return ("budget_exceeded", str(exc))
        except BudgetError as exc:
            return ("integrity_error", str(exc))
        except Exception as exc:
            return ("integrity_error", f"risk budget check failed: {exc}")
        self._sync_budget_from_durable()
        return None

    def _consume_budget(
        self,
        *,
        requests_cost: int,
        concurrency_needed: Optional[int],
        detection_score: Optional[float],
        destructive_potential: float = 0.0,
        action: str = "",
        reservation_id: Optional[str] = None,
        allow_detection_recovery: bool = False,
    ) -> Optional[Tuple[str, str]]:
        mandate = self.mandate
        if mandate is None:
            return None
        try:
            budget = self._get_risk_budget()
            if budget is None:
                return None
            estimate = self._budget_estimate_values(
                requests_cost=requests_cost,
                concurrency_needed=concurrency_needed,
                detection_score=detection_score,
                destructive_potential=destructive_potential,
            )
            consumer = getattr(budget, "consume", None)
            if callable(consumer):
                consume_kwargs: Dict[str, Any] = {
                    "reservation_id": reservation_id,
                    "action": action,
                    "metadata": {},
                }
                if allow_detection_recovery:
                    consume_kwargs["allow_detection_recovery"] = True
                try:
                    consumer(estimate, **consume_kwargs)
                except TypeError:
                    consumer(estimate)
            else:
                reserver = getattr(budget, "reserve", None)
                if not callable(reserver):
                    return (
                        "integrity_error",
                        "risk budget does not support reservations",
                    )
                reserve_kwargs: Dict[str, Any] = {
                    "reservation_id": reservation_id,
                    "action": action,
                    "metadata": {},
                }
                if allow_detection_recovery:
                    reserve_kwargs["allow_detection_recovery"] = True
                try:
                    reservation = reserver(estimate, **reserve_kwargs)
                except TypeError:
                    reservation = reserver(estimate)
                rid = reservation
                if not isinstance(rid, str):
                    if isinstance(rid, Mapping):
                        rid = rid.get("reservation_id")
                    else:
                        rid = getattr(rid, "reservation_id", None)
                settler = getattr(budget, "settle", None)
                if not callable(settler) or not rid:
                    return (
                        "integrity_error",
                        "risk budget does not support settlement",
                    )
                settler(str(rid))
        except BudgetExceeded as exc:
            return ("budget_exceeded", str(exc))
        except BudgetError as exc:
            return ("integrity_error", str(exc))
        except Exception as exc:
            return ("integrity_error", f"risk budget consumption failed: {exc}")
        self._sync_budget_from_durable()
        try:
            self._sync_circuit_budget(action=action)
        except CircuitBreakerError as exc:
            return ("integrity_error", str(exc))
        except BudgetIntegrityError as exc:
            return ("integrity_error", str(exc))
        return None

    def _budget_issue_decision(
        self,
        issue: Tuple[str, str],
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int],
    ) -> GateDecision:
        code, message = issue
        if code == "integrity_error":
            self._evaluation_reason_code = "integrity_error"
            return self._integrity_denied(
                BudgetIntegrityError(message),
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            "budget_exceeded",
            reasons + [message],
            mode=ExecutionMode.DENY,
            impact_class=impact,
            operator_notice=message,
            reason_code="budget_exceeded",
        )

    def _consume_for_decision(
        self,
        action_name: str,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int],
    ) -> Optional[GateDecision]:
        if action_name == "PLAN":
            return None
        issue = self._consume_budget(
            requests_cost=int(self._evaluation_budget_cost),
            concurrency_needed=self._evaluation_budget_concurrency,
            detection_score=self._evaluation_budget_detection,
            destructive_potential=self._evaluation_budget_destructive,
            action=action_name,
            allow_detection_recovery=bool(
                self._evaluation_allow_detection_recovery
            ),
        )
        if issue is None:
            return None
        return self._budget_issue_decision(
            issue,
            verdict=verdict,
            profile=profile,
            level=level,
            reasons=reasons,
            impact=impact,
            phase=phase,
        )

    def _scope_resolver_callable(self) -> Optional[Callable[[str], Any]]:
        for candidate in (self.scope_resolver, self.scope_context):
            if isinstance(candidate, ScopeResolver):
                return candidate.resolver
        if callable(self.scope_resolver):
            return self.scope_resolver
        context = self.scope_context
        if isinstance(context, ScopeContext):
            resolver = getattr(context, "_resolver", None)
            if callable(resolver):
                return resolver
            obj = getattr(context, "_resolver_obj", None)
            if isinstance(obj, ScopeResolver):
                return obj.resolver
        return None

    def _mandate_scope_attestation_kwargs(self) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {}
        for candidate in (self.scope_resolver, self.scope_context):
            if isinstance(candidate, ScopeResolver):
                if self._attestation is None and candidate.attestation is not None:
                    kwargs["attestation"] = candidate.attestation
                if self._machine_reader is None and candidate.machine_reader is not None:
                    kwargs["machine_reader"] = candidate.machine_reader
                if self._dns_txt_reader is None and candidate.dns_txt_reader is not None:
                    kwargs["dns_txt_reader"] = candidate.dns_txt_reader
                if (
                    self._http_header_reader is None
                    and candidate.http_header_reader is not None
                ):
                    kwargs["http_header_reader"] = candidate.http_header_reader
                if (
                    self._attestation_ttl_seconds is None
                    and candidate.attestation_ttl_seconds is not None
                ):
                    kwargs["attestation_ttl_seconds"] = candidate.attestation_ttl_seconds
        if "attestation" not in kwargs and self._attestation is not None:
            kwargs["attestation"] = self._attestation
        for key, value in (
            ("machine_reader", self._machine_reader),
            ("dns_txt_reader", self._dns_txt_reader),
            ("http_header_reader", self._http_header_reader),
        ):
            if key not in kwargs and value is not None:
                kwargs[key] = value
        if (
            "attestation_ttl_seconds" not in kwargs
            and self._attestation_ttl_seconds is not None
        ):
            kwargs["attestation_ttl_seconds"] = self._attestation_ttl_seconds
        return kwargs

    def _build_mandate_scope_resolver(self) -> Optional[ScopeResolver]:
        if self.mandate is None:
            return None
        kwargs = self._mandate_scope_attestation_kwargs()
        return ScopeResolver.from_mandate(
            self.mandate,
            resolver=self._scope_resolver_callable(),
            allow_unresolved=True,
            **kwargs,
        )

    def _scope_store_info(self) -> Dict[str, Any]:
        store = getattr(self, "scope_version_store", None)
        if store is None:
            return {"configured": False, "version": 0, "content_hash": "", "error": ""}
        try:
            version = store.current_version()
            return {
                "configured": True,
                "version": int(version.version),
                "content_hash": str(version.content_hash),
                "error": "",
            }
        except Exception as exc:
            message = str(exc) or type(exc).__name__
            if "Integrity-Error" not in message:
                message = f"Integrity-Error: {message}"
            return {
                "configured": True,
                "version": 0,
                "content_hash": "",
                "error": message,
            }

    @staticmethod
    def _scope_exclusion_text(raw: Any) -> str:
        if isinstance(raw, Mapping):
            value = raw.get("value", raw.get("root", raw.get("target", "")))
        else:
            value = raw
        return str(value or "").strip()

    def _effective_store_scope(self) -> Tuple[Any, Dict[str, Any], ScopeResolver]:
        store = self.scope_version_store
        if store is None:
            raise ScopeIntegrityError("scope version store is not configured")
        version = store.current_version()
        if self.mission_id and str(version.mission_id) != str(self.mission_id):
            raise ScopeIntegrityError(
                "active scope version mission_id does not match gate mission"
            )
        if self.branch_id and str(version.branch_id) != str(self.branch_id):
            raise ScopeIntegrityError(
                "active scope version branch_id does not match gate branch"
            )
        baseline = store.initial_mandate
        mandate = self.mandate
        if mandate is not None:
            if baseline is not None and str(baseline.mission_id) != str(mandate.mission_id):
                raise ScopeIntegrityError(
                    "scope history mandate mission does not match active mandate"
                )
            if str(version.mission_id) != str(mandate.mission_id):
                raise ScopeIntegrityError(
                    "active scope version mission does not match active mandate"
                )
        if self.scope_policy is not None:
            supplied_policy = normalize_scope_policy(
                self.scope_policy,
                default_version=str(version.policy_version or ""),
                default_hash=str(version.policy_hash or ""),
            )
            if (
                supplied_policy.get("policy_hash") != version.policy_hash
                or supplied_policy.get("version") != version.policy_version
            ):
                raise ScopeIntegrityError(
                    "active scope version policy does not match configured scope policy"
                )
        exclusions: List[str] = []
        seen = set()

        def add_exclusion(raw: Any) -> None:
            text = self._scope_exclusion_text(raw)
            if not text or text.startswith("special:"):
                return
            try:
                canonical = canonical_root(text)
            except Exception:
                canonical = ""
            if not canonical:
                raise ScopeIntegrityError(
                    f"invalid scope exclusion in active scope state: {text!r}"
                )
            if canonical not in seen:
                seen.add(canonical)
                exclusions.append(canonical)

        for item in getattr(version, "excluded", ()) or ():
            add_exclusion(item)
        if baseline is not None:
            for item in getattr(baseline, "scope_exclusions", ()) or ():
                add_exclusion(item)
        if mandate is not None:
            for item in getattr(mandate, "scope_exclusions", ()) or ():
                add_exclusion(item)
        try:
            store_policy = store.policy
        except Exception as exc:
            raise ScopeIntegrityError(f"cannot read active scope policy: {exc}") from exc
        for item in (store_policy or {}).get("excluded", []) or []:
            if not str(item).startswith("special:"):
                add_exclusion(item)
        if self.scope_policy is not None:
            supplied_policy = normalize_scope_policy(
                self.scope_policy,
                default_version=str(version.policy_version or ""),
                default_hash=str(version.policy_hash or ""),
            )
            for item in supplied_policy.get("excluded", []) or []:
                if not str(item).startswith("special:"):
                    add_exclusion(item)
        context = self.scope_context
        if isinstance(context, ScopeContext):
            for item in context.excluded or []:
                add_exclusion(item)
        elif isinstance(context, Mapping):
            for item in context.get("excluded", []) or []:
                add_exclusion(item)
        elif isinstance(context, ScopeResolver):
            for root in context.excluded_roots:
                add_exclusion(root.value)
        if isinstance(self.scope_resolver, ScopeResolver):
            for root in self.scope_resolver.excluded_roots:
                add_exclusion(root.value)
        roots = [dict(item) for item in version.scope_roots]
        effective_mandate: Dict[str, Any] = {
            "mandate_id": (
                mandate.mandate_id
                if mandate is not None
                else (baseline.mandate_id if baseline is not None else version.mandate_id)
            ),
            "mission_id": str(version.mission_id),
            "nonce": str(getattr(mandate, "nonce", "") or ""),
            "expires_at": str(getattr(mandate, "expires_at", "") or ""),
            "policy_version": str(version.policy_version),
            "policy_hash": str(version.policy_hash),
            "scope_roots": roots,
            "scope_exclusions": sorted(exclusions),
        }
        kwargs = self._mandate_scope_attestation_kwargs()
        resolver = ScopeResolver.from_mandate(
            effective_mandate,
            resolver=self._scope_resolver_callable(),
            allow_unresolved=True,
            **kwargs,
        )
        return version, effective_mandate, resolver

    def _evaluate_store_scope(
        self,
        action: str,
        target_host: str,
        *,
        active: bool,
        tier: Optional[int],
        authorization: bool,
        attestation_evidence: Optional[Mapping[str, Any]],
        machine: Any,
        dns_txt: Any,
        http_header: Any,
        attestation: Any,
    ) -> ScopeDecision:
        self._evaluation_scope_version = 0
        self._evaluation_scope_version_hash = ""
        try:
            version, effective_mandate, resolver = self._effective_store_scope()
            kwargs: Dict[str, Any] = {
                "action": action,
                "active": active,
                "tier": tier,
                "now": self.clock(),
                "authorized": bool(authorization),
            }
            if attestation is not None:
                kwargs["attestation"] = attestation
            if attestation_evidence is not None:
                kwargs["attestation_evidence"] = attestation_evidence
            if machine is not None:
                kwargs["machine"] = machine
            if dns_txt is not None:
                kwargs["dns_txt"] = dns_txt
            if http_header is not None:
                kwargs["http_header"] = http_header
            decision = resolver.resolve(
                target_host,
                mandate=effective_mandate,
                **kwargs,
            )
            explicit_resolver: Optional[ScopeResolver] = None
            explicit_context: Optional[ScopeContext] = None
            if isinstance(self.scope_context, ScopeResolver):
                explicit_resolver = self.scope_context
            elif (
                isinstance(self.scope_context, ScopeContext)
                and self.scope_context.source == "explicit"
            ):
                explicit_context = self.scope_context
            elif isinstance(self.scope_resolver, ScopeResolver):
                explicit_resolver = self.scope_resolver
            if explicit_resolver is not None:
                explicit_kwargs = {
                    key: value
                    for key, value in kwargs.items()
                    if key != "tier"
                }
                explicit_kwargs.pop("now", None)
                explicit_decision = explicit_resolver.resolve(
                    target_host,
                    **explicit_kwargs,
                )
                decision = self._merge_scope_decisions(
                    explicit_decision, decision
                )
            elif explicit_context is not None:
                explicit_kwargs = {
                    key: value
                    for key, value in kwargs.items()
                    if key not in ("tier", "now")
                }
                explicit_decision = explicit_context.evaluate(
                    target_host,
                    **explicit_kwargs,
                )
                decision = self._merge_scope_decisions(
                    explicit_decision, decision
                )
            if decision.allowed and self.grant.scope:
                if not host_in_scope(target_host, self.grant.scope):
                    decision = ScopeDecision(
                        allowed=False,
                        mode=decision.mode,
                        matched_root="",
                        canonical_host=decision.canonical_host,
                        pinned_ips=list(decision.pinned_ips),
                        reason_code="scope_denied",
                        reason="target is outside the operator grant scope",
                        policy_version=decision.policy_version,
                        epoch=decision.epoch,
                        cname_chain=list(decision.cname_chain),
                        resolved=decision.resolved,
                        attestation=decision.attestation,
                        ephemeral=decision.ephemeral,
                        labels=list(decision.labels),
                        authorization_id=decision.authorization_id,
                    )
            self._evaluation_scope_version = int(version.version)
            self._evaluation_scope_version_hash = str(version.content_hash)
            self.audit.append(
                {
                    "type": "scope_decision",
                    "action": action,
                    "target": target_host,
                    "mandate_id": (
                        self.mandate.mandate_id if self.mandate is not None else ""
                    ),
                    "scope_version": int(version.version),
                    "scope_version_hash": str(version.content_hash),
                    "scope": decision.to_dict(),
                }
            )
            return decision
        except Exception as exc:
            message = str(exc) or type(exc).__name__
            if "Integrity-Error" not in message:
                message = f"Integrity-Error: {message}"
            self._maybe_downgrade_mode("integrity_error", message)
            policy_version = str(getattr(self, "policy_version", "") or "unknown")
            decision = ScopeDecision(
                allowed=False,
                mode="active",
                matched_root="",
                canonical_host=canonical_host(target_host),
                reason_code="integrity_error",
                reason=message,
                policy_version=policy_version,
            )
            self.audit.append(
                {
                    "type": "scope_decision",
                    "action": action,
                    "target": target_host,
                    "mandate_id": (
                        self.mandate.mandate_id if self.mandate is not None else ""
                    ),
                    "scope_version": 0,
                    "scope_version_hash": "",
                    "integrity_error": message,
                    "scope": decision.to_dict(),
                }
            )
            return decision

    @staticmethod
    def _merge_scope_decisions(
        explicit: ScopeDecision, mandate: ScopeDecision
    ) -> ScopeDecision:
        if not explicit.allowed:
            return explicit
        if not mandate.allowed:
            return mandate
        labels: List[str] = []
        for label in list(explicit.labels) + list(mandate.labels):
            if label and label not in labels:
                labels.append(label)
        return ScopeDecision(
            allowed=True,
            mode=explicit.mode,
            matched_root=explicit.matched_root or mandate.matched_root,
            canonical_host=explicit.canonical_host or mandate.canonical_host,
            pinned_ips=list(explicit.pinned_ips or mandate.pinned_ips),
            reason_code=explicit.reason_code or mandate.reason_code,
            reason=explicit.reason or mandate.reason,
            excluded_reason=explicit.excluded_reason,
            policy_version=explicit.policy_version or mandate.policy_version,
            epoch=explicit.epoch,
            cname_chain=list(explicit.cname_chain or mandate.cname_chain),
            resolved=bool(explicit.resolved or mandate.resolved),
            attestation=mandate.attestation or explicit.attestation,
            ephemeral=bool(explicit.ephemeral or mandate.ephemeral),
            labels=labels,
            authorization_id=explicit.authorization_id or mandate.authorization_id,
        )

    def detection_status(self) -> Dict[str, Any]:
        policy = self.policy.detection_score
        return {
            "schema_version": 1,
            "score": round(float(self._detection_score), 4),
            "policy_version": policy.version,
            "weights": {
                key: float(value) for key, value in policy.weights.items()
            },
            "latency_threshold_ms": policy.latency_threshold_ms,
            "decay_per_success": policy.decay_per_success,
            "stability_successes": policy.stability_successes,
            "recovery_score_threshold": policy.recovery_score_threshold,
        }

    def _context_fingerprint(self) -> str:
        provided = getattr(self, "scope_context", None)
        to_dict = getattr(provided, "to_dict", None)
        if callable(to_dict):
            try:
                provided = to_dict()
            except Exception:
                provided = str(provided)
        grant_payload = self.grant.to_dict() if hasattr(self.grant, "to_dict") else self.grant
        return _digest(
            {
                "grant": grant_payload,
                "mission_id": getattr(self, "mission_id", ""),
                "mandate_id": getattr(self, "mandate_id", ""),
                "graph_version": getattr(self, "graph_version", ""),
                "asset_graph_version": getattr(
                    self, "asset_graph_version", ""
                ),
                "safe_mode": bool(getattr(self, "safe_mode", False)),
                "scope_context": provided,
                "adaptive_factors": getattr(self, "_adaptive_factors", {}),
                "successes": getattr(self, "_successes", {}),
                "detection_score": round(
                    float(getattr(self, "_detection_score", 0.0)), 4
                ),
                "detection_policy_version": str(
                    getattr(
                        getattr(self, "policy", None),
                        "detection_score",
                        DetectionPolicy(),
                    ).version
                ),
                "mandate": self._mandate_fingerprint(),
                "scope_version": self._scope_store_info(),
                "scope_policy": (
                    copy.deepcopy(getattr(self, "scope_policy", None))
                    if getattr(self, "scope_policy", None) is not None
                    else None
                ),
                "calibration": self.calibration_status(),
            }
        )

    def calibration_status(self) -> Dict[str, Any]:
        return {
            "state": str(getattr(self, "_calibration_state", "uncalibrated")),
            "fallback": bool(getattr(self, "_calibration_fallback", False)),
            "reason": str(getattr(self, "_calibration_reason", "")),
            "rate_limit": getattr(self, "_calibration_rate_limit", None),
            "concurrency": getattr(self, "_calibration_concurrency", None),
            "fallback_rate_limit": FALLBACK_RATE_LIMIT,
            "fallback_concurrency": FALLBACK_CONCURRENCY,
        }

    def apply_calibration(self, result: Any) -> Dict[str, Any]:
        """Apply calibration outcome; missing or failed data forces 1 req/s, concurrency 1."""

        parsed = None
        try:
            parsed = calibration_result_from_value(result)
        except Exception:
            parsed = None
        if parsed is not None and parsed.completed:
            state = "completed"
            fallback = False
            reason = ""
            rate_limit: Optional[float] = None
            concurrency: Optional[int] = None
        else:
            fallback = True
            if parsed is not None:
                state = parsed.state
                reason = parsed.reason or (
                    "cancelled" if parsed.cancelled else "calibration_failed"
                )
            else:
                state = "failed"
                reason = "invalid_calibration_result"
            rate_limit = FALLBACK_RATE_LIMIT
            concurrency = FALLBACK_CONCURRENCY
        self._calibration_state = state
        self._calibration_fallback = fallback
        self._calibration_reason = reason
        self._calibration_rate_limit = rate_limit
        self._calibration_concurrency = concurrency
        self.invalidate_cache("calibration_changed", bump_epoch=True)
        self._last_policy_fingerprint = self._policy_fingerprint()
        self._last_context_fingerprint = self._context_fingerprint()
        self._evaluation_cache_key = ""
        status = self.calibration_status()
        self.audit.append({"type": "calibration", **status})
        return status

    def _sync_cache_epoch(
        self,
        policy_fingerprint: str,
        scope_decision: Optional[ScopeDecision] = None,
        target_host: str = "",
    ) -> Tuple[int, str]:
        context_fingerprint = self._context_fingerprint()
        changed = False
        policy_changed = bool(
            self._last_policy_fingerprint is not None
            and policy_fingerprint != self._last_policy_fingerprint
        )
        if policy_changed:
            changed = True
        if (
            self._last_context_fingerprint is not None
            and context_fingerprint != self._last_context_fingerprint
        ):
            changed = True
        scope_fingerprint = ""
        if scope_decision is not None and target_host:
            scope_fingerprint = _digest(scope_decision.to_dict())
            previous_scope = self._last_scope_fingerprints.get(target_host)
            if (
                previous_scope is not None
                and previous_scope != scope_fingerprint
            ):
                changed = True
        if changed:
            self._epoch += 1
            self._cache_invalidate("state_changed")
        self._last_policy_fingerprint = policy_fingerprint
        self._last_context_fingerprint = context_fingerprint
        if scope_fingerprint and target_host:
            self._last_scope_fingerprints[target_host] = scope_fingerprint
        if policy_changed:
            self._trigger_branch_suspension(
                SuspensionReason.POLICY_CHANGED,
                reason=(
                    "active policy fingerprint changed; branch suspended "
                    "pending re-verification and fresh gate evaluation"
                ),
                scope=f"branch:{self.branch_id}",
                now=self.clock(),
            )
        return self._epoch, policy_fingerprint

    def _cache_invalidate(self, reason: str = "") -> None:
        cache = getattr(self, "cache", None)
        if cache is None:
            return
        try:
            cache.invalidate(reason)
        except Exception:
            try:
                setattr(self, "cache", GateDecisionCache(
                    ttl_seconds=self.cache_ttl_seconds,
                    max_entries=self.cache_max_entries,
                    clock=self.clock,
                ))
            except Exception:
                pass

    def invalidate_cache(
        self, reason: str = "manual", *, bump_epoch: bool = True
    ) -> None:
        if bump_epoch:
            self._epoch += 1
        self._cache_invalidate(reason)
        self._last_scope_decision = None

    def advance_epoch(self) -> int:
        self._epoch += 1
        self._cache_invalidate("epoch_advanced")
        self._last_scope_decision = None
        return self._epoch

    def invalidate_scope(self, reason: str = "scope_changed") -> None:
        self._scope_contexts.clear()
        self._last_scope_fingerprints.clear()
        self.invalidate_cache(reason)

    def invalidate_mandate(self, reason: str = "mandate_changed") -> None:
        self.invalidate_cache(reason)

    def invalidate_graph(self, reason: str = "graph_changed") -> None:
        self.invalidate_cache(reason)

    def invalidate_policy(self, reason: str = "policy_changed") -> None:
        self.invalidate_cache(reason)

    def cache_metrics(self) -> Dict[str, Any]:
        cache = getattr(self, "cache", None)
        if cache is None:
            return {"size": 0, "hits": 0, "misses": 0}
        try:
            return cache.stats()
        except Exception:
            return {"size": 0, "hits": 0, "misses": 0}

    def _current_cache_key(
        self,
        target_host: str,
        action_fingerprint: str,
        policy_version: str,
        epoch: int,
    ) -> str:
        return _digest(
            {
                "target": target_host,
                "action_fingerprint": action_fingerprint,
                "policy_version": policy_version,
                "epoch": int(epoch),
            }
        )

    def _action_fingerprint(
        self,
        *,
        action: str,
        goal: str,
        findings: Any,
        target_host: str,
        cvss: Any,
        stealth: Any,
        identity: Any,
        phase: Optional[int],
        scope_decision: Optional[ScopeDecision],
    ) -> str:
        return _digest(
            {
                "action": action,
                "goal": goal,
                "findings": findings,
                "target": target_host,
                "cvss": cvss,
                "stealth": stealth,
                "identity": identity,
                "phase": phase,
                "scope": (
                    scope_decision.to_dict()
                    if scope_decision is not None
                    else None
                ),
                "scope_version": self._scope_store_info(),
                "grant": (
                    self.grant.to_dict()
                    if hasattr(self.grant, "to_dict")
                    else self.grant
                ),
                "safe_mode": bool(self.safe_mode),
                "mission_id": self.mission_id,
                "mandate_id": self.mandate_id,
                "mandate": self._mandate_fingerprint(),
                "action_tier": self._authorization_tier(action),
                "graph_version": self.graph_version,
                "asset_graph_version": self.asset_graph_version,
                "adaptive_factors": dict(self._adaptive_factors),
                "successes": dict(self._successes),
            }
        )

    def _cache_get(
        self,
        key: str,
        *,
        now: datetime,
        policy_version: str,
        policy_fingerprint: str,
        epoch: int,
        target: str,
        action_fingerprint: str,
    ) -> Optional[GateDecision]:
        cache = getattr(self, "cache", None)
        if cache is None:
            return None
        try:
            decision = cache.get(
                key,
                now=now,
                policy_version=policy_version,
                policy_fingerprint=policy_fingerprint,
                epoch=epoch,
                target=target,
                action_fingerprint=action_fingerprint,
            )
        except Exception:
            self._cache_invalidate("cache_unavailable")
            return None
        if decision is None:
            return None
        if not isinstance(decision, GateDecision):
            self._cache_invalidate("cache_invalid_decision")
            return None
        if (
            not decision.allowed
            or decision.authorization_source != "auto"
            or decision.override is not None
            or decision.human_authority
            or decision.policy_version != policy_version
            or int(decision.epoch) != int(epoch)
            or decision.cache_key != key
        ):
            self._cache_invalidate("cache_invalid_decision")
            return None
        return decision

    def _cache_put(
        self,
        key: str,
        decision: GateDecision,
        *,
        now: datetime,
        policy_version: str,
        policy_fingerprint: str,
        epoch: int,
        target: str,
        action_fingerprint: str,
    ) -> None:
        if not decision.allowed or decision.authorization_source != "auto":
            return
        if decision.override is not None or decision.human_authority:
            return
        ttl = self.cache_ttl_seconds
        expiry = _as_datetime(self.grant.expires_at)
        if expiry is not None:
            remaining = (expiry - now).total_seconds()
            if remaining <= 0:
                return
            ttl = min(ttl, remaining)
        cache = getattr(self, "cache", None)
        if cache is None:
            return
        try:
            cache.put(
                key,
                decision,
                now=now,
                ttl_seconds=ttl,
                policy_version=policy_version,
                policy_fingerprint=policy_fingerprint,
                epoch=epoch,
                target=target,
                action_fingerprint=action_fingerprint,
            )
        except Exception:
            self._cache_invalidate("cache_unavailable")

    def _cache_hit_decision(
        self,
        cached: GateDecision,
        *,
        key: str,
        policy_version: str,
        epoch: int,
    ) -> GateDecision:
        decision = cached
        decision.audit_id = uuid.uuid4().hex
        decision.policy_version = policy_version
        decision.epoch = int(epoch)
        decision.cache_key = key
        decision.cache_hit = True
        if self.mandate is not None:
            decision.mandate_id = self.mandate.mandate_id
            decision.mandate_nonce = self.mandate.nonce
            decision.mandate_status = "active"
            decision.mandate_expires_at = self.mandate.expires_at
        decision.reason_code = decision.reason_code or "allowed"
        decision.budget = self.budget_status()
        decision.budget_remaining = int(decision.budget.get("requests_remaining", 0))
        decision.circuit_breaker = self.circuit_breaker_status()
        autonomy_resolution = self._autonomy_resolution()
        decision.autonomy_mode = str(
            autonomy_resolution.get("value", autonomy_mode.DEFAULT_MODE)
        )
        decision.autonomy_source = str(
            autonomy_resolution.get("source", "default")
        )
        decision.autonomy_warning = str(
            autonomy_resolution.get("warning", "") or ""
        )
        if autonomy_resolution.get("downgraded"):
            if "AutonomyFallback" not in decision.labels:
                decision.labels.append("AutonomyFallback")
            if decision.autonomy_warning and not decision.operator_notice:
                decision.operator_notice = decision.autonomy_warning
        self.audit.append(decision.to_dict())
        return decision

    def _authorization_profile(self, action: Any) -> ActionProfile:
        return self.destruction_policy.profile_for(action)

    def _authorization_tier(self, action: Any) -> int:
        name = str(action or "").strip().upper()
        if name == "PLAN":
            return 0
        return int(self._authorization_profile(name).authorization_tier)

    def _minimum_level_for_authorization_tier(self, tier: int) -> float:
        if int(tier) >= 3:
            tier_name = "High"
        elif int(tier) == 2:
            tier_name = "Medium"
        else:
            return 0.0
        profiles = list(getattr(self.policy, "profiles", []) or [])
        for index, candidate in enumerate(profiles):
            if str(candidate.get("tier", "")) != tier_name:
                continue
            if index == 0:
                return 0.0
            previous = profiles[index - 1]
            try:
                return float(previous.get("max_level", 0.0)) + 0.0001
            except (TypeError, ValueError):
                break
        raw = self.policy.tier_levels.get(tier_name) or {}
        try:
            return float(raw.get("floor", 0.0) or 0.0)
        except (TypeError, ValueError):
            return 0.0

    def _impact_for(self, action: Any) -> ImpactClass:
        try:
            return impact_for_action(action, self.destruction_policy)
        except DestructionPolicyError:
            return impact_for_action(action)

    def _destruction_policy_denied(
        self,
        action: Any,
        goal: Any,
        *,
        reason: str,
        reason_code: str,
        source: str = "destruction_policy_denied",
    ) -> GateDecision:
        try:
            goal_normalizer = getattr(self.manager, "_normalize_goal", None)
            goal_name = (
                goal_normalizer(goal)
                if callable(goal_normalizer)
                else str(goal or "").strip().upper()
            )
        except Exception:
            goal_name = str(goal or "").strip().upper() or "RECON"
        action_name = str(action or "").strip().upper() or "UNKNOWN"
        message = (
            f"destruction policy denied {action_name} ({reason_code}): {reason}"
        )
        verdict = RiskVerdict(
            action=action_name,
            goal=goal_name or "RECON",
            vector=RiskVector(0.0, 10.0, 0.0),
            intensity=10.0,
            composite=10.0,
            computed_tier=Tier.CATASTROPHIC,
            applied_tier=Tier.CATASTROPHIC,
            gate_mode=GateMode.HALT_REVIEW,
            denied=True,
            requires_approval=True,
            reasons=[message],
            policy_version=str(
                getattr(getattr(self.manager, "policy", None), "version", "") or ""
            ),
        )
        level = max(0.0, min(10.0, float(self.grant.cap)))
        profile = self._profile_for(level, action_name)
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            source,
            [message],
            mode=ExecutionMode.DENY,
            impact_class=ImpactClass.CATASTROPHIC,
            operator_notice=message,
            reason_code=reason_code,
        )

    def _validate_policy_consistency(self) -> None:
        gate_deny = set(self.policy.hard_deny_actions)
        risk_deny = set(self.manager.policy.deny_actions)
        if gate_deny != risk_deny:
            raise ValueError(
                "gate hard_deny_actions must match risk policy deny_actions; "
                f"gate={sorted(gate_deny)} risk={sorted(risk_deny)}"
            )

    @staticmethod
    def _coerce_authorization(value: Any) -> Optional[HumanAuthorization]:
        if value is None:
            return None
        if isinstance(value, HumanAuthorization):
            return value
        if isinstance(value, dict):
            try:
                return HumanAuthorization.from_dict(value)
            except Exception:
                return None
        return None

    @staticmethod
    def _is_interactive() -> bool:
        try:
            return bool(sys.stdin.isatty() and sys.stdout.isatty())
        except Exception:
            return False

    def _default_prompt(self, brief: Any) -> bool:
        summary = getattr(brief, "summary", None)
        print(summary() if callable(summary) else brief)
        try:
            answer = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        return answer in ("y", "yes", "o", "oui")

    def _scope_context_for(self, target_host: str) -> ScopeContext:
        provided = self.scope_context
        if isinstance(provided, ScopeContext):
            return provided
        if isinstance(provided, dict):
            return ScopeContext.from_dict(provided)
        if isinstance(provided, ScopeResolver):
            return ScopeContext.build(
                target_host,
                scope=[root.to_dict() for root in provided.roots],
                excluded=[root.value for root in provided.excluded_roots],
                mode=provided.mode,
                policy_version=provided.policy_version,
                epoch=provided.epoch,
                resolver=provided,
            )
        cached = self._scope_contexts.get(target_host)
        if cached is not None:
            return cached
        context = ScopeContext.build(
            target_host,
            scope=self.grant.scope or None,
            resolver=self.scope_resolver,
        )
        self._scope_contexts[target_host] = context
        return context

    def authorize_contextual(
        self,
        target: Any,
        *,
        authorization_id: str = "",
        action: str = "",
        expires_at: Optional[float] = None,
    ) -> str:
        canonical = canonical_host(target)
        if not canonical:
            raise ValueError("target has no valid canonical host")
        if isinstance(self.scope_resolver, ScopeResolver):
            return self.scope_resolver.authorize_contextual(
                canonical,
                authorization_id=authorization_id,
                action=action,
                expires_at=expires_at,
            )
        if isinstance(self.scope_context, ScopeResolver):
            return self.scope_context.authorize_contextual(
                canonical,
                authorization_id=authorization_id,
                action=action,
                expires_at=expires_at,
            )
        context = self._scope_context_for(canonical)
        return context._engine().authorize_contextual(
            canonical,
            authorization_id=authorization_id,
            action=action,
            expires_at=expires_at,
        )

    def _evaluate_scope(
        self,
        action: str,
        target_host: str,
        *,
        active: bool = True,
        tier: Optional[int] = None,
        authorization: bool = False,
        attestation_evidence: Optional[Mapping[str, Any]] = None,
        machine: Any = None,
        dns_txt: Any = None,
        http_header: Any = None,
        attestation: Any = None,
    ) -> ScopeDecision:
        if self.scope_version_store is not None:
            return self._evaluate_store_scope(
                action,
                target_host,
                active=active,
                tier=tier,
                authorization=authorization,
                attestation_evidence=attestation_evidence,
                machine=machine,
                dns_txt=dns_txt,
                http_header=http_header,
                attestation=attestation,
            )
        explicit_present = (
            self.scope_context is not None or self.scope_resolver is not None
        )
        explicit_decision: Optional[ScopeDecision] = None
        if explicit_present or self.mandate is None:
            if isinstance(self.scope_context, ScopeResolver):
                explicit_decision = self.scope_context.resolve(
                    target_host,
                    action=action,
                    active=active,
                    tier=tier if self.mandate is None else None,
                    authorized=bool(authorization),
                )
            elif (
                self.scope_resolver is not None
                and isinstance(self.scope_resolver, ScopeResolver)
            ):
                explicit_decision = self.scope_resolver.resolve(
                    target_host,
                    action=action,
                    active=active,
                    tier=tier if self.mandate is None else None,
                    authorized=bool(authorization),
                )
            elif explicit_present or self.scope_context is not None:
                context = self._scope_context_for(target_host)
                resolver = (
                    None
                    if isinstance(self.scope_resolver, ScopeResolver)
                    else self.scope_resolver
                )
                if resolver is None:
                    resolver = getattr(context, "_resolver", None)
                evidence_kwargs: Dict[str, Any] = {}
                if attestation is not None:
                    evidence_kwargs["attestation"] = attestation
                if attestation_evidence is not None:
                    evidence_kwargs["attestation_evidence"] = attestation_evidence
                if machine is not None:
                    evidence_kwargs["machine"] = machine
                if dns_txt is not None:
                    evidence_kwargs["dns_txt"] = dns_txt
                if http_header is not None:
                    evidence_kwargs["http_header"] = http_header
                explicit_decision = context.evaluate(
                    target_host,
                    action=action,
                    resolver=resolver,
                    active=active,
                    authorized=bool(authorization),
                    tier=tier if self.mandate is None else None,
                    **evidence_kwargs,
                )
            else:
                context = self._scope_context_for(target_host)
                explicit_decision = context.evaluate(
                    target_host,
                    action=action,
                    active=active,
                )

        mandate_decision: Optional[ScopeDecision] = None
        if self.mandate is not None:
            resolver_engine = self._build_mandate_scope_resolver()
            if resolver_engine is not None:
                kwargs: Dict[str, Any] = {
                    "action": action,
                    "active": active,
                    "tier": tier,
                    "now": self.clock(),
                }
                if attestation is not None:
                    kwargs["attestation"] = attestation
                if attestation_evidence is not None:
                    kwargs["attestation_evidence"] = attestation_evidence
                if machine is not None:
                    kwargs["machine"] = machine
                if dns_txt is not None:
                    kwargs["dns_txt"] = dns_txt
                if http_header is not None:
                    kwargs["http_header"] = http_header
                mandate_decision = resolver_engine.resolve(
                    target_host,
                    mandate=self.mandate,
                    **kwargs,
                )

        if explicit_decision is None:
            decision = mandate_decision
        elif mandate_decision is None:
            decision = explicit_decision
        else:
            decision = self._merge_scope_decisions(
                explicit_decision, mandate_decision
            )
        if decision is None:
            decision = ScopeDecision(
                allowed=False,
                mode="active",
                matched_root="",
                canonical_host="",
                reason_code="scope_unresolved",
                reason="no scope decision could be derived",
            )
        if decision.allowed and self.grant.scope:
            if not host_in_scope(target_host, self.grant.scope):
                decision = ScopeDecision(
                    allowed=False,
                    mode=decision.mode,
                    matched_root="",
                    canonical_host=decision.canonical_host,
                    pinned_ips=list(decision.pinned_ips),
                    reason_code="scope_denied",
                    reason="target is outside the operator grant scope",
                    policy_version=decision.policy_version,
                    epoch=decision.epoch,
                    cname_chain=list(decision.cname_chain),
                    resolved=decision.resolved,
                    attestation=decision.attestation,
                    ephemeral=decision.ephemeral,
                    labels=list(decision.labels),
                    authorization_id=decision.authorization_id,
                )
        self.audit.append(
            {
                "type": "scope_decision",
                "action": action,
                "target": target_host,
                "mandate_id": (
                    self.mandate.mandate_id if self.mandate is not None else ""
                ),
                "scope": decision.to_dict(),
            }
        )
        return decision

    def _profile_for(self, level: float, action: str) -> ExecutionProfile:
        raw = self.policy.profile_for_level(level)
        factor = self._adaptive_factors.get(action, 1.0)
        concurrency = max(1, int(round(int(raw["concurrency"]) * factor)))
        if self.mandate is not None:
            concurrency_limit = int(self.mandate.budget.get("concurrency", 0))
            if concurrency_limit > 0:
                concurrency = min(concurrency, concurrency_limit)
        rate_limit = max(0.1, round(float(raw["rate_limit"]) * factor, 2))
        notes: List[str] = []
        if self._calibration_fallback:
            concurrency = min(
                concurrency,
                int(self._calibration_concurrency or FALLBACK_CONCURRENCY),
            )
            rate_limit = min(
                rate_limit,
                float(self._calibration_rate_limit or FALLBACK_RATE_LIMIT),
            )
            notes.append(
                "calibration fallback: 1 request/second, concurrency 1"
            )
        return ExecutionProfile(
            level=level,
            tier=str(raw["tier"]),
            concurrency=concurrency,
            rate_limit=rate_limit,
            timeout=int(raw["timeout"]),
            payload_depth=str(raw["payload_depth"]),
            validation_level=str(raw["validation_level"]),
            reporting_level=str(raw["reporting_level"]),
            dry_run=bool(raw.get("dry_run", False)),
            autonomous_factor=factor,
            notes=notes,
        )

    def _directive_for(
        self,
        *,
        mode: ExecutionMode,
        profile: ExecutionProfile,
        impact: ImpactClass,
        verdict: RiskVerdict,
        reasons: Iterable[str],
        phase: Optional[int] = None,
        resistance: Any = None,
        operator_notice: Optional[str] = None,
    ) -> AdaptiveDirective:
        return AdaptiveDirective(
            mode=mode,
            profile=profile,
            impact_class=impact,
            constraints={
                "phase": phase,
                "apply_profile": mode in (
                    ExecutionMode.EXECUTE_ADAPTIVE,
                    ExecutionMode.EXECUTE_NOTICE,
                ),
                "max_attempts": 2 if mode == ExecutionMode.EXECUTE_ADAPTIVE else 1,
                "dry_run": bool(profile.dry_run),
            },
            retry_budget=1 if mode == ExecutionMode.EXECUTE_ADAPTIVE else 0,
            reasons=list(reasons)[-6:],
            operator_notice=operator_notice,
            resistance=resistance,
        )

    def _brief(
        self,
        action: str,
        target: str,
        goal: str,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        reasons: Iterable[str],
        phase: Optional[int] = None,
        *,
        kind: str = "action",
        approval_id: str = "",
        expires_at: str = "",
    ) -> ExecutionBrief:
        scope: Dict[str, Any] = getattr(self.scope_context, "to_dict", lambda: {})()
        return ExecutionBrief(
            target=target,
            goal=goal,
            action="PLAN" if kind == "plan" else action,
            phase=phase,
            targets=list(scope.get("scope", []) or [target]),
            scope=list(scope.get("scope", []) or []),
            excluded=list(scope.get("excluded", []) or []),
            quarantined=list(scope.get("quarantined", []) or []),
            ports=list(scope.get("ports", []) or []),
            sub_actions=[action] if kind != "plan" else [],
            tier=getattr(verdict.applied_tier, "value", str(verdict.applied_tier)),
            composite=float(getattr(verdict, "composite", 0.0) or 0.0),
            impact=getattr(self._impact_for(action), "value", ""),
            profile=profile.tier,
            reasons=list(reasons)[-6:],
            approval_id=approval_id,
            expires_at=expires_at,
        )

    def _human_from_request(self, request: ApprovalRequest) -> HumanAuthorization:
        return HumanAuthorization(
            approval_id=request.approval_id,
            operator=str(request.metadata.get("operator") or request.requested_by or "operator"),
            targets=list(request.targets) or ([request.target] if request.target else []),
            goal=request.goal,
            scope="mission" if request.kind == "plan" else "action",
            actions=list(request.actions),
            mission_id=request.mission_id,
            brief=str(request.metadata.get("brief", "")),
            source=str(request.metadata.get("source", "api")),
            approved_at=str(request.metadata.get("approved_at", request.requested_at)),
        )

    def _assert_approval_integrity(self) -> None:
        checker = getattr(self.approval_channel, "assert_integrity", None)
        if callable(checker):
            checker()
            return
        ledger = getattr(self.approval_channel, "ledger", None)
        if ledger is not None and hasattr(ledger, "assert_integrity"):
            ledger.assert_integrity()

    def _rejection(
        self,
        source: str,
        reason: str,
        request: Optional[ApprovalRequest] = None,
    ) -> Dict[str, Any]:
        return {
            "source": source,
            "reason": reason,
            "approval_id": request.approval_id if request is not None else None,
            "approval_status": (
                request.effective_status(self.clock()) if request is not None else None
            ),
        }

    def _validate_approval_request(
        self,
        request: Optional[ApprovalRequest],
        *,
        action: Optional[str] = None,
        target: Optional[str] = None,
        goal: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if request is None:
            return self._rejection("approval_invalid", "approval record not found")
        status = request.effective_status(self.clock())
        if status == ApprovalStatus.EXPIRED.value:
            return self._rejection(
                "approval_expired",
                f"approval {request.approval_id} expired",
                request,
            )
        if status == ApprovalStatus.CONSUMED.value:
            return self._rejection(
                "approval_replayed",
                f"approval {request.approval_id} was already consumed",
                request,
            )
        if status == ApprovalStatus.REVOKED.value:
            return self._rejection(
                "approval_revoked",
                f"approval {request.approval_id} was revoked",
                request,
            )
        if status == ApprovalStatus.DENIED.value:
            return self._rejection(
                "approval_denied",
                f"approval {request.approval_id} was denied",
                request,
            )
        if status != ApprovalStatus.APPROVED.value:
            return self._rejection(
                "approval_invalid",
                f"approval {request.approval_id} is {status}",
                request,
            )
        if request.mandate_id and request.mandate_id != str(self.mandate_id or ""):
            return self._rejection(
                "mandate_mismatch",
                "approval mandate_id does not match the decision context",
                request,
            )
        try:
            request.verify_binding(
                action=action,
                target=target,
                mission_id=self.mission_id,
                goal=goal,
                mandate_id=self.mandate_id,
            )
        except ApprovalBindingError as exc:
            message = str(exc)
            source = (
                "mandate_mismatch" if "mandate" in message else "approval_binding_error"
            )
            return self._rejection(source, message, request)
        return None

    def _consume_request(
        self,
        request: ApprovalRequest,
        *,
        action: str,
        target: str,
        goal: str,
    ) -> Optional[Dict[str, Any]]:
        try:
            self.approval_channel.consume(
                request.approval_id,
                action=action,
                target=target,
                mission_id=self.mission_id,
                goal=goal,
                mandate_id=self.mandate_id,
            )
        except ApprovalIntegrityError:
            raise
        except ApprovalExpired as exc:
            return self._rejection("approval_expired", str(exc), request)
        except ApprovalConflict as exc:
            message = str(exc)
            source = (
                "approval_replayed"
                if "consum" in message or "used" in message
                else "approval_conflict"
            )
            return self._rejection(source, message, request)
        except ApprovalBindingError as exc:
            message = str(exc)
            source = (
                "mandate_mismatch" if "mandate" in message else "approval_binding_error"
            )
            return self._rejection(source, message, request)
        except ApprovalNotFound as exc:
            return self._rejection("approval_invalid", str(exc), request)
        return None

    def _drop_authorization(self, approval_id: str) -> None:
        if self.human_authorization and self.human_authorization.approval_id == approval_id:
            self.human_authorization = None
        self._action_authorizations.pop(str(approval_id), None)

    def _store_authorization(self, authorization: HumanAuthorization) -> HumanAuthorization:
        if authorization.scope == "mission":
            self.human_authorization = authorization
        else:
            self._action_authorizations[authorization.approval_id] = authorization
        return authorization

    def _resolve_human_for(
        self,
        action: str,
        target: str,
        goal: str,
        *,
        consume: bool,
    ) -> tuple[Optional[HumanAuthorization], Optional[Dict[str, Any]]]:
        if str(action or "").strip().upper() in self.policy.hard_deny_actions:
            return None, None
        candidates: List[HumanAuthorization] = []
        if self.human_authorization and self.human_authorization.covers(
            action, target, goal
        ):
            candidates.append(self.human_authorization)
        for authorization in list(self._action_authorizations.values()):
            if authorization.covers(action, target, goal):
                candidates.append(authorization)
        seen = set()
        for cached in candidates:
            approval_id = cached.approval_id
            if approval_id in seen:
                continue
            seen.add(approval_id)
            try:
                request = self.approval_channel.get(str(approval_id))
            except ApprovalIntegrityError:
                raise
            except Exception:
                request = None
            rejection = self._validate_approval_request(
                request,
                action=action,
                target=target,
                goal=goal,
            )
            if rejection is not None:
                self._drop_authorization(approval_id)
                return None, rejection
            assert request is not None
            if consume:
                error = self._consume_request(
                    request,
                    action=action,
                    target=target,
                    goal=goal,
                )
                if error is not None:
                    return None, error
            authorization = self._human_from_request(request)
            self._store_authorization(authorization)
            return authorization, None

        try:
            plan = self.approval_channel.find_matching(
                action="PLAN",
                target=target,
                mission_id=self.mission_id,
                goal=goal,
                kind="plan",
                statuses=(ApprovalStatus.APPROVED.value,),
            )
        except ApprovalIntegrityError:
            raise
        except Exception:
            plan = None
        if plan is not None:
            rejection = self._validate_approval_request(
                plan,
                action=action,
                target=target,
                goal=goal,
            )
            if rejection is not None:
                return None, rejection
            if consume:
                error = self._consume_request(
                    plan,
                    action=action,
                    target=target,
                    goal=goal,
                )
                if error is not None:
                    return None, error
            authorization = self._human_from_request(plan)
            self.human_authorization = authorization
            return authorization, None

        try:
            record = self.approval_channel.find_matching(
                action=action,
                target=target,
                mission_id=self.mission_id,
                goal=goal,
                kind="action",
                statuses=(ApprovalStatus.APPROVED.value,),
            )
        except ApprovalIntegrityError:
            raise
        except Exception:
            record = None
        if record is not None:
            rejection = self._validate_approval_request(
                record,
                action=action,
                target=target,
                goal=goal,
            )
            if rejection is not None:
                return None, rejection
            if consume:
                error = self._consume_request(
                    record,
                    action=action,
                    target=target,
                    goal=goal,
                )
                if error is not None:
                    return None, error
            authorization = self._human_from_request(record)
            self._action_authorizations[authorization.approval_id] = authorization
            return authorization, None
        return None, None

    def _find_human_for(
        self,
        action: str,
        target: str,
        goal: str,
    ) -> Optional[HumanAuthorization]:
        authorization, _ = self._resolve_human_for(
            action,
            target,
            goal,
            consume=False,
        )
        return authorization

    def set_human_authorization(self, value: Any) -> None:
        self.human_authorization = self._coerce_authorization(value)

    def refresh_human_authorization(
        self,
        *,
        target: Any = None,
        goal: Optional[str] = None,
    ) -> Optional[HumanAuthorization]:
        try:
            self._assert_approval_integrity()
        except Exception:
            return None
        resolved_target = _host(target) or (str(target or "") if target is not None else None)
        resolved_goal = str(goal).upper() if goal is not None else None
        if self.human_authorization:
            try:
                request = self.approval_channel.get(
                    str(self.human_authorization.approval_id)
                )
            except Exception:
                request = None
            rejection = self._validate_approval_request(
                request,
                target=resolved_target,
                goal=resolved_goal,
            )
            if rejection is None and request is not None:
                authorization = self._human_from_request(request)
                self._store_authorization(authorization)
                return authorization
            self._drop_authorization(
                str(self.human_authorization.approval_id)
                if self.human_authorization is not None
                else ""
            )
        try:
            plan = self.approval_channel.find_matching(
                action="PLAN",
                target=resolved_target,
                mission_id=self.mission_id,
                goal=resolved_goal,
                kind="plan",
                statuses=(ApprovalStatus.APPROVED.value,),
            )
        except Exception:
            return None
        if plan is None:
            return None
        rejection = self._validate_approval_request(
            plan,
            action="PLAN",
            target=resolved_target,
            goal=resolved_goal,
        )
        if rejection is not None:
            return None
        self.human_authorization = self._human_from_request(plan)
        return self.human_authorization

    def human_covers(
        self,
        action: Any,
        target: Any = None,
        goal: Optional[str] = None,
    ) -> bool:
        action_name = str(action or "").strip().upper()
        if action_name in self.policy.hard_deny_actions:
            return False
        resolved_goal = str(goal or "").upper()
        try:
            self._assert_approval_integrity()
            authorization, _ = self._resolve_human_for(
                action_name,
                _host(target) or str(target or ""),
                resolved_goal,
                consume=False,
            )
        except Exception:
            return False
        return authorization is not None

    def register_human_authorization(self, value: Any) -> Optional[HumanAuthorization]:
        authorization = self._coerce_authorization(value)
        if authorization is None:
            return None
        return self._store_authorization(authorization)

    def activate_approval(self, approval_id: str) -> Optional[HumanAuthorization]:
        try:
            self._assert_approval_integrity()
            request = self.approval_channel.get(str(approval_id))
        except Exception:
            return None
        if request is None:
            return None
        rejection = self._validate_approval_request(
            request,
            action=request.action,
            target=request.target,
            goal=request.goal,
        )
        if rejection is not None:
            return None
        return self._store_authorization(self._human_from_request(request))

    def _finalize(
        self,
        status: GateStatus,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        source: str,
        reasons: List[str],
        *,
        override: Optional[Dict[str, Any]] = None,
        approval_hint: Optional[str] = None,
        approval_id: Optional[str] = None,
        approval_status: Optional[str] = None,
        mode: Optional[ExecutionMode] = None,
        impact_class: Optional[ImpactClass] = None,
        directive: Optional[AdaptiveDirective] = None,
        operator_notice: Optional[str] = None,
        human_authority: bool = False,
        authorization: Optional[HumanAuthorization] = None,
        execution_brief: Optional[Dict[str, Any]] = None,
        policy_version: Optional[str] = None,
        epoch: Optional[int] = None,
        cache_key: Optional[str] = None,
        reason_code: Optional[str] = None,
        labels: Optional[Iterable[str]] = None,
        attestation: Optional[Dict[str, Any]] = None,
        ephemeral: Optional[bool] = None,
        window: Optional[Dict[str, Any]] = None,
        window_verified: Optional[bool] = None,
        mandate_status: Optional[str] = None,
    ) -> GateDecision:
        if status in (GateStatus.ALLOW, GateStatus.ALLOW_LOG):
            if (
                self._evaluation_circuit_guard is not None
                and self._evaluation_circuit_guard.probe
            ):
                self._evaluation_probe_kept = True
        else:
            self._release_evaluation_probe("decision_denied")
        resolved_policy_version = (
            str(policy_version)
            if policy_version is not None
            else str(self._evaluation_policy_version or self.policy_version)
        )
        resolved_epoch = (
            int(epoch)
            if epoch is not None
            else (
                int(self._evaluation_epoch)
                if self._evaluation_cache_key
                else int(self._epoch)
            )
        )
        resolved_cache_key = (
            str(cache_key)
            if cache_key is not None
            else str(self._evaluation_cache_key)
        )
        destruction_profile: Optional[ActionProfile] = None
        authorization_tier: Optional[int] = None
        try:
            destruction_profile = self.destruction_policy.profile_for(verdict.action)
            authorization_tier = int(destruction_profile.authorization_tier)
        except DestructionPolicyError:
            destruction_profile = None
        impact = impact_class or self._impact_for(verdict.action)
        if mode is None:
            if status in (GateStatus.DENY, GateStatus.SAFE_BLOCKED, GateStatus.SCOPE_BLOCKED):
                mode = ExecutionMode.DENY
            elif status == GateStatus.APPROVAL_REQUIRED:
                mode = ExecutionMode.OPERATOR_DECISION
            else:
                mode = ExecutionMode.EXECUTE
        if directive is None:
            directive = self._directive_for(
                mode=mode,
                profile=profile,
                impact=impact,
                verdict=verdict,
                reasons=reasons,
            )
        scope_decision = getattr(self, "_evaluation_scope_decision", None)
        resolved_labels: List[str] = []
        raw_labels = (
            list(labels)
            if labels is not None
            else list(getattr(scope_decision, "labels", []) or [])
        )
        for label in raw_labels:
            if label and label not in resolved_labels:
                resolved_labels.append(label)
        autonomy_resolution = self._autonomy_resolution()
        if autonomy_resolution.get("downgraded") and "AutonomyFallback" not in resolved_labels:
            resolved_labels.append("AutonomyFallback")
        if self.gate_absent and "GateAbsent" not in resolved_labels:
            resolved_labels.append("GateAbsent")
        resolved_attestation = (
            attestation
            if attestation is not None
            else getattr(scope_decision, "attestation", None)
        )
        resolved_ephemeral = (
            bool(ephemeral)
            if ephemeral is not None
            else bool(getattr(scope_decision, "ephemeral", False))
        )
        if reason_code is None:
            reason_code = getattr(self, "_evaluation_reason_code", "") or ""
        if not reason_code:
            if status in (GateStatus.ALLOW, GateStatus.ALLOW_LOG):
                reason_code = "allowed" if status == GateStatus.ALLOW else "allowed_with_log"
            else:
                reason_code = str(source or "denied")
        mandate = self.mandate
        resolved_mandate_status = (
            mandate_status
            if mandate_status is not None
            else self.mandate_status
        )
        budget_payload = self.budget_status()
        resolved_window = dict(window) if isinstance(window, Mapping) else None
        resolved_window_id = (
            str(resolved_window.get("window_id", ""))
            if resolved_window is not None
            else ""
        )
        resolved_window_verified = (
            bool(window_verified)
            if window_verified is not None
            else bool(resolved_window.get("verified", False))
            if resolved_window is not None
            else False
        )
        decision = GateDecision(
            status=status,
            verdict=verdict,
            profile=profile,
            level=level,
            authorization_source=source,
            reasons=reasons,
            audit_id=uuid.uuid4().hex,
            operator_grant=self.grant.to_dict(),
            override=override,
            approval_hint=approval_hint,
            approval_id=approval_id,
            approval_status=approval_status,
            mode=mode,
            impact_class=impact,
            directive=directive,
            operator_notice=(
                operator_notice
                or str(autonomy_resolution.get("warning", "") or "")
                or None
            ),
            human_authority=human_authority,
            authorization=authorization,
            execution_brief=dict(execution_brief or {}),
            policy_version=resolved_policy_version,
            epoch=resolved_epoch,
            scope_version=int(getattr(self, "_evaluation_scope_version", 0) or 0),
            scope_version_hash=str(
                getattr(self, "_evaluation_scope_version_hash", "") or ""
            ),
            cache_key=resolved_cache_key,
            cache_hit=False,
            mandate_id=mandate.mandate_id if mandate is not None else self.mandate_id,
            mandate_nonce=mandate.nonce if mandate is not None else "",
            mandate_status=resolved_mandate_status,
            mandate_expires_at=mandate.expires_at if mandate is not None else "",
            reason_code=str(reason_code),
            labels=resolved_labels,
            attestation=resolved_attestation,
            ephemeral=resolved_ephemeral,
            window=resolved_window,
            window_id=resolved_window_id,
            window_verified=resolved_window_verified,
            budget=budget_payload,
            budget_remaining=int(budget_payload.get("requests_remaining", 0)),
            circuit_breaker=self.circuit_breaker_status(),
            authorization_tier=authorization_tier,
            destruction_profile=destruction_profile,
            compensation_possible=(
                bool(destruction_profile.compensation_available)
                if destruction_profile is not None
                else None
            ),
            autonomy_mode=str(
                autonomy_resolution.get("value", autonomy_mode.DEFAULT_MODE)
            ),
            autonomy_source=str(autonomy_resolution.get("source", "default")),
            autonomy_warning=str(autonomy_resolution.get("warning", "") or ""),
        )
        self.audit.append(decision.to_dict())
        return decision

    def _human_allow(
        self,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int],
        authorization: HumanAuthorization,
        notice: Optional[str] = None,
        brief: Optional[ExecutionBrief] = None,
    ) -> GateDecision:
        return self._finalize(
            GateStatus.ALLOW_LOG,
            verdict,
            profile,
            level,
            DecisionSource.HUMAN.value,
            reasons
            + [
                f"human authorization {authorization.approval_id} covers {verdict.action}",
                f"authorization scope={authorization.scope}",
            ],
            approval_id=authorization.approval_id,
            approval_status=ApprovalStatus.APPROVED.value,
            mode=ExecutionMode.EXECUTE_NOTICE,
            impact_class=impact,
            operator_notice=notice,
            human_authority=True,
            authorization=authorization,
            execution_brief=brief.to_dict() if brief else None,
        )

    def _integrity_denied(
        self,
        exc: Exception,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int] = None,
    ) -> GateDecision:
        message = str(exc)
        if "Integrity-Error" not in message:
            message = f"Integrity-Error: {message}"
        self._maybe_downgrade_mode("integrity_error", message)
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            "integrity_error",
            reasons + [message],
            approval_status="integrity_error",
            mode=ExecutionMode.DENY,
            impact_class=impact,
            operator_notice=message,
        )

    def _rejected_human(
        self,
        rejection: Optional[Dict[str, Any]],
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        phase: Optional[int],
    ) -> GateDecision:
        data = rejection or {
            "source": "approval_invalid",
            "reason": "approval unavailable",
            "approval_id": None,
            "approval_status": None,
        }
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            str(data.get("source") or "approval_invalid"),
            reasons + [str(data.get("reason") or "approval unavailable")],
            approval_id=data.get("approval_id"),
            approval_status=data.get("approval_status"),
            mode=ExecutionMode.DENY,
            impact_class=impact,
        )

    def _request_human(
        self,
        *,
        action: str,
        target: str,
        goal: str,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        phase: Optional[int],
        impact: ImpactClass,
        interactive: Optional[bool],
        request_reason: str,
        kind: str = "action",
    ) -> GateDecision:
        now = self.clock()
        expiry = _format_datetime(now + timedelta(seconds=self.approval_ttl_seconds))
        requested = ApprovalRequest.create(
            "PLAN" if kind == "plan" else action,
            target,
            mission_id=self.mission_id,
            goal=goal,
            kind=kind,
            authorization_scope="mission" if kind == "plan" else "action",
            targets=[target] if target else [],
            actions=[] if kind == "plan" else [action],
            tier=getattr(verdict.applied_tier, "value", ""),
            composite=float(getattr(verdict, "composite", 0.0) or 0.0),
            mandate_id=self.mandate_id,
            expires_at=expiry,
            max_uses=0 if kind == "plan" else 1,
            reason=request_reason,
            metadata={
                "phase": phase,
                "impact_class": impact.value,
                "profile": profile.to_dict(),
                "operator_notice": request_reason,
            },
            now=now,
        )
        try:
            request = self.approval_channel.request(requested)
        except ApprovalIntegrityError as exc:
            return self._integrity_denied(
                exc,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
        except Exception:
            request = requested
        brief = self._brief(
            action,
            target,
            goal,
            verdict,
            profile,
            reasons + [request_reason],
            phase,
            kind=kind,
            approval_id=request.approval_id,
            expires_at=request.expires_at,
        )
        use_interactive = (
            self._is_interactive() if interactive is None else bool(interactive)
        )
        approval_id = request.approval_id
        approval_status = request.effective_status(now)
        if use_interactive and approval_status == ApprovalStatus.PENDING.value:
            try:
                approved = bool(self.quick_approval_prompt(brief))
            except Exception as exc:
                approved = False
                reasons.append(f"human approval prompt failed: {exc}")
            if approved:
                try:
                    self.approval_channel.decide(
                        approval_id,
                        "approve",
                        actor=self.grant.operator_id,
                        source="tty",
                        reason=request_reason,
                        metadata={
                            "brief": brief.summary(),
                            "source": "tty",
                            "approved_at": _format_datetime(self.clock()),
                        },
                    )
                except Exception as exc:
                    reasons.append(f"could not journal human approval: {exc}")
                try:
                    authorization, rejection = self._resolve_human_for(
                        action,
                        target,
                        goal,
                        consume=True,
                    )
                except ApprovalIntegrityError as exc:
                    return self._integrity_denied(
                        exc,
                        verdict=verdict,
                        profile=profile,
                        level=level,
                        reasons=reasons,
                        impact=impact,
                        phase=phase,
                    )
                if rejection is not None or authorization is None:
                    return self._rejected_human(
                        rejection,
                        verdict=verdict,
                        profile=profile,
                        level=level,
                        reasons=reasons + [request_reason],
                        impact=impact,
                        phase=phase,
                    )
                budget_denial = self._consume_for_decision(
                    action,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons + [request_reason, "approved interactively"],
                    impact=impact,
                    phase=phase,
                )
                if budget_denial is not None:
                    return budget_denial
                return self._human_allow(
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons + [request_reason, "approved interactively"],
                    impact=impact,
                    phase=phase,
                    authorization=authorization,
                    notice=brief.summary(),
                    brief=brief,
                )
            try:
                self.approval_channel.decide(
                    approval_id,
                    "deny",
                    actor=self.grant.operator_id,
                    source="tty",
                    reason="declined interactively",
                )
            except Exception:
                pass
            return self._finalize(
                GateStatus.DENY,
                verdict,
                profile,
                level,
                "human_denied",
                reasons + ["operator declined the action"],
                approval_id=approval_id,
                approval_status=ApprovalStatus.DENIED.value,
                mode=ExecutionMode.DENY,
                impact_class=impact,
                execution_brief=brief.to_dict(),
            )
        if approval_status == ApprovalStatus.APPROVED.value:
            try:
                authorization, rejection = self._resolve_human_for(
                    action,
                    target,
                    goal,
                    consume=True,
                )
            except ApprovalIntegrityError as exc:
                return self._integrity_denied(
                    exc,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    phase=phase,
                )
            if rejection is not None or authorization is None:
                return self._rejected_human(
                    rejection,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons + [request_reason],
                    impact=impact,
                    phase=phase,
                )
            budget_denial = self._consume_for_decision(
                action,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons + [request_reason, "human approval recorded"],
                impact=impact,
                phase=phase,
            )
            if budget_denial is not None:
                return budget_denial
            return self._human_allow(
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons + [request_reason, "human approval recorded"],
                impact=impact,
                phase=phase,
                authorization=authorization,
                notice=brief.summary(),
                brief=brief,
            )
        return self._finalize(
            GateStatus.APPROVAL_REQUIRED,
            verdict,
            profile,
            level,
            "approval_required",
            reasons + [request_reason, "human approval required"],
            approval_hint="approve plan" if kind == "plan" else f"approve action {action}",
            approval_id=approval_id,
            approval_status=approval_status,
            mode=ExecutionMode.OPERATOR_DECISION,
            impact_class=impact,
            operator_notice=brief.summary(),
            execution_brief=brief.to_dict(),
        )

    def request_plan_approval(
        self,
        target: Any,
        goal: Any = "RECON",
        *,
        interactive: Optional[bool] = None,
    ) -> GateDecision:
        self._evaluation_reason_code = ""
        self._evaluation_scope_decision = None
        self._evaluation_scope_version = 0
        self._evaluation_scope_version_hash = ""
        self.refresh_mandate()
        target_host = _host(target) or str(target or "")
        verdict = self.manager.assess("PASSIVE", goal, target=target)
        level = min(
            float(self.policy.ceiling_for("PASSIVE")),
            float(self.grant.cap),
            max(float(verdict.intensity), float(self.grant.floor)),
        )
        profile = self._profile_for(level, "PASSIVE")
        impact = impact_for_action("PASSIVE")
        mandate_error = self.mandate_error
        if mandate_error is not None:
            return self._mandate_denied(
                mandate_error,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=list(verdict.reasons),
                impact=impact,
            )
        self._assert_approval_integrity()
        scope_decision = self._evaluate_scope("PLAN", target_host, active=False)
        self._evaluation_scope_decision = scope_decision
        if not scope_decision.allowed:
            return self._finalize(
                GateStatus.DENY,
                verdict,
                profile,
                level,
                "scope_denied",
                [
                    "mission plan approval",
                    f"scope denied ({scope_decision.reason_code}): "
                    f"{scope_decision.reason}",
                ],
                mode=ExecutionMode.DENY,
                impact_class=ImpactClass.REVERSIBLE,
                reason_code=scope_decision.reason_code or "scope_denied",
            )
        return self._request_human(
            action="PLAN",
            target=target_host,
            goal=str(goal or "RECON").upper(),
            verdict=verdict,
            profile=profile,
            level=level,
            reasons=["mission plan approval"],
            phase=None,
            impact=ImpactClass.REVERSIBLE,
            interactive=interactive,
            request_reason="human plan approval",
            kind="plan",
        )

    def _prepare_approval(
        self,
        request: ApprovalRequest,
        *,
        action: str,
        target: str,
        mission_id: str,
        goal: str,
        kind: str,
        operator: str,
        source: str,
        reason: str,
    ) -> ApprovalRequest:
        if request.mandate_id and request.mandate_id != str(self.mandate_id or ""):
            raise ValueError("approval mandate_id does not match the decision context")
        try:
            request.verify_binding(
                action=action,
                target=target,
                mission_id=mission_id,
                goal=goal,
                kind=kind,
                mandate_id=self.mandate_id,
            )
        except ApprovalBindingError as exc:
            raise ValueError(str(exc)) from exc
        now = self.clock()
        status = request.effective_status(now)
        if status == ApprovalStatus.APPROVED.value:
            return request
        if status == ApprovalStatus.PENDING.value:
            request = self.approval_channel.decide(
                request.approval_id,
                "approve",
                actor=operator,
                source=source,
                reason=reason,
                metadata={
                    "source": source,
                    "approved_at": _format_datetime(now),
                },
            )
            if request.effective_status(self.clock()) != ApprovalStatus.APPROVED.value:
                raise ApprovalConflict(
                    f"approval {request.approval_id} is "
                    f"{request.effective_status(self.clock())}"
                )
            return request
        if status == ApprovalStatus.EXPIRED.value:
            raise ApprovalExpired(f"approval {request.approval_id} expired")
        raise ApprovalConflict(f"approval {request.approval_id} is {status}")

    def approve_plan(
        self,
        target: Any,
        goal: Any = "RECON",
        *,
        operator: str = "local-operator",
        source: str = "operator",
        reason: str = "",
        mission_id: Optional[str] = None,
        approval_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record a human approval of the whole mission plan."""
        self._assert_approval_integrity()
        host = _host(target) or str(target or "").strip().lower()
        if not host:
            raise ValueError("target must not be empty")
        resolved_goal = str(goal or "RECON").strip().upper()
        resolved_mission = str(mission_id or self.mission_id or "")
        now = self.clock()
        if approval_id:
            request = self.approval_channel.get(str(approval_id))
            if request is None:
                raise ValueError(f"approval not found: {approval_id}")
        else:
            request = ApprovalRequest.create(
                "PLAN",
                host,
                mission_id=resolved_mission,
                goal=resolved_goal,
                kind="plan",
                authorization_scope="mission",
                targets=[host],
                requested_by=operator,
                mandate_id=self.mandate_id,
                expires_at=now + timedelta(seconds=self.approval_ttl_seconds),
                max_uses=0,
                reason=reason,
                now=now,
            )
            request = self.approval_channel.request(request)
        request = self._prepare_approval(
            request,
            action="PLAN",
            target=host,
            mission_id=resolved_mission,
            goal=resolved_goal,
            kind="plan",
            operator=operator,
            source=source,
            reason=reason,
        )
        authorization = self._human_from_request(request)
        self._store_authorization(authorization)
        payload = {
            "type": "human_plan_authorization",
            "status": "approved",
            "approval_id": request.approval_id,
            "mission_id": request.mission_id,
            "target": request.target,
            "goal": request.goal,
            "approved_at": _format_datetime(now),
            "approved_by": operator,
            "source": source,
            "reason": reason,
            "authorization": authorization.to_dict(),
        }
        self.audit.append(payload)
        return payload

    def approve_action(
        self,
        action: Any,
        target: Any,
        *,
        operator: str = "local-operator",
        source: str = "operator",
        reason: str = "",
        expires_at: Any = None,
        goal: Optional[str] = None,
        mission_id: Optional[str] = None,
        findings_hash: str = "",
        max_uses: int = 1,
        approval_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._assert_approval_integrity()
        action_name = str(action).strip().upper()
        if not action_name:
            raise ValueError("action must not be empty")
        host = _host(target) or str(target or "").strip().lower()
        if not host:
            raise ValueError("target must not be empty")
        now = self.clock()
        resolved_goal = str(goal or "RECON").strip().upper()
        resolved_mission = str(mission_id or self.mission_id or "")
        if approval_id:
            request = self.approval_channel.get(str(approval_id))
            if request is None:
                raise ValueError(f"approval not found: {approval_id}")
        else:
            expiry = _as_datetime(expires_at)
            if expiry is None:
                expiry = now + timedelta(seconds=self.approval_ttl_seconds)
            request = ApprovalRequest.create(
                action_name,
                host,
                mission_id=resolved_mission,
                goal=resolved_goal,
                kind="action",
                authorization_scope="action",
                targets=[host],
                actions=[action_name],
                findings_hash=findings_hash,
                requested_by=operator,
                mandate_id=self.mandate_id,
                expires_at=expiry,
                max_uses=max_uses,
                reason=reason,
                now=now,
            )
            request = self.approval_channel.request(request)
        request = self._prepare_approval(
            request,
            action=action_name,
            target=host,
            mission_id=resolved_mission,
            goal=resolved_goal,
            kind="action",
            operator=operator,
            source=source,
            reason=reason,
        )
        authorization = self._human_from_request(request)
        self._action_authorizations[authorization.approval_id] = authorization
        payload = {
            "type": "human_authorization",
            "status": "approved",
            "approval_id": request.approval_id,
            "approval_status": request.effective_status(self.clock()),
            "action": request.action,
            "target": request.target,
            "goal": request.goal,
            "mission_id": request.mission_id,
            "mandate_id": request.mandate_id,
            "approved_at": _format_datetime(now),
            "approved_by": operator,
            "source": source,
            "reason": reason,
            "expires_at": request.expires_at,
            "issued_at": request.issued_at,
            "use_limit": request.use_limit,
            "used_count": request.used_count,
            "max_uses": request.max_uses,
            "use_count": request.use_count,
        }
        self.audit.append(payload)
        return payload

    def evaluate(
        self,
        action: Any,
        goal: Any = "RECON",
        findings: Any = None,
        *,
        target: Any = None,
        cvss: Any = None,
        stealth: Any = None,
        identity: Any = None,
        interactive: Optional[bool] = None,
        phase: Optional[int] = None,
        budget_reservation: Optional[Mapping[str, Any]] = None,
        requests: Any = None,
        concurrency: Any = None,
        detection_score: Any = None,
        destructive_potential: Any = None,
        attestation: Any = None,
        attestation_evidence: Optional[Mapping[str, Any]] = None,
        machine: Any = None,
        dns_txt: Any = None,
        http_header: Any = None,
        theme: Any = None,
        window: Any = None,
        signed_window: Any = None,
        destructive_window: Any = None,
        window_id: Any = None,
        window_store: Any = None,
        signed_window_store: Any = None,
        window_store_path: Any = None,
        window_dir: Any = None,
        window_key: Any = None,
        window_key_path: Optional[Any] = None,
        window_actor: str = "",
        window_theme: Any = None,
    ) -> GateDecision:
        self._evaluation_cache_key = ""
        self._evaluation_epoch = int(self._epoch)
        self._evaluation_policy_version = self.policy_version
        self._evaluation_reason_code = ""
        self._evaluation_scope_decision = None
        self._evaluation_scope_version = 0
        self._evaluation_scope_version_hash = ""
        self._evaluation_budget_cost = 1
        self._evaluation_budget_concurrency = 1
        self._evaluation_budget_destructive = 0.0
        self._evaluation_budget_detection = None
        self._evaluation_allow_detection_recovery = False
        self._evaluation_circuit_guard = None
        self._evaluation_probe_released = False
        self._evaluation_probe_kept = False
        try:
            decision = self._evaluate_impl(
                action,
                goal,
                findings,
                target=target,
                cvss=cvss,
                stealth=stealth,
                identity=identity,
                interactive=interactive,
                phase=phase,
                budget_reservation=budget_reservation,
                requests=requests,
                concurrency=concurrency,
                detection_score=detection_score,
                destructive_potential=destructive_potential,
                attestation=attestation,
                attestation_evidence=attestation_evidence,
                machine=machine,
                dns_txt=dns_txt,
                http_header=http_header,
                theme=theme if theme is not None else window_theme,
                window=window,
                signed_window=signed_window,
                destructive_window=destructive_window,
                window_id=window_id,
                window_store=window_store,
                signed_window_store=signed_window_store,
                window_store_path=window_store_path,
                window_dir=window_dir,
                window_key=window_key,
                window_key_path=window_key_path,
                window_actor=window_actor,
            )
        finally:
            if not self._evaluation_probe_kept:
                self._release_evaluation_probe("evaluation_finished")
            self._evaluation_cache_key = ""
            self._evaluation_epoch = int(self._epoch)
            self._evaluation_policy_version = ""
            self._evaluation_reason_code = ""
            self._evaluation_scope_decision = None
            self._evaluation_scope_version = 0
            self._evaluation_scope_version_hash = ""
            self._evaluation_allow_detection_recovery = False
            self._evaluation_circuit_guard = None
            self._evaluation_probe_released = False
            self._evaluation_probe_kept = False
        return decision

    def _assess_verdict(
        self,
        action: Any,
        goal: Any,
        findings: Any,
        *,
        target: Any,
        cvss: Any,
        stealth: Any,
        identity: Any,
    ) -> Tuple[RiskVerdict, List[str], float, ExecutionProfile, ImpactClass]:
        verdict = self.manager.assess(
            action,
            goal,
            findings,
            target=target,
            cvss=cvss,
            stealth=stealth,
            identity=identity,
        )
        action_name = verdict.action
        reasons = list(verdict.reasons)
        profile_record: Optional[ActionProfile] = None
        try:
            profile_record = self.destruction_policy.profile_for(action_name)
        except DestructionPolicyError:
            profile_record = None
        minimum_level = (
            self._minimum_level_for_authorization_tier(
                profile_record.authorization_tier
            )
            if profile_record is not None
            else 0.0
        )
        ceiling = self.policy.ceiling_for(action_name)
        level = min(
            ceiling,
            float(self.grant.cap),
            max(
                float(verdict.intensity),
                float(self.grant.floor),
                minimum_level,
            ),
        )
        level = max(0.0, min(10.0, level))
        profile = self._profile_for(level, action_name)
        impact = self._impact_for(action_name)
        return verdict, reasons, level, profile, impact

    def _mandate_max_tier(self) -> int:
        if self.mandate is None:
            return 3
        try:
            return int(self.mandate.tier_limits.get("max_tier", 3))
        except (TypeError, ValueError):
            return 0

    def _mandate_denied(
        self,
        error: MandateError,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
    ) -> GateDecision:
        code = getattr(error, "error_code", "mandate_invalid") or "mandate_invalid"
        message = str(error)
        status = (
            "awaiting_mandate" if isinstance(error, MandateMissing) else "mandate_invalid"
        )
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            code,
            reasons + [f"mandate rejected ({code}): {message}"],
            mode=ExecutionMode.DENY,
            impact_class=impact,
            operator_notice=f"{status}: {code}: {message}",
            reason_code=code,
            mandate_status=status,
        )

    def _window_key_args(
        self,
        key: Any = None,
        key_path: Optional[Any] = None,
    ) -> Tuple[Any, Optional[Any]]:
        if key is not None or key_path is not None:
            return key, key_path
        if self.window_key is not None or self.window_key_path is not None:
            return self.window_key, self.window_key_path
        return self._mandate_key, self._mandate_key_path

    def _window_store_for(
        self,
        *,
        store: Any = None,
        store_path: Any = None,
        window_dir: Any = None,
    ) -> Any:
        mandate_id = self.mandate.mandate_id if self.mandate is not None else ""
        selected = store if store is not None else self.window_store
        if selected is not None:
            if callable(getattr(selected, "consume", None)) and callable(
                getattr(selected, "ensure_issued", None)
            ):
                return selected
            if isinstance(selected, (str, Path)):
                candidate = Path(selected).expanduser()
                try:
                    if candidate.exists() and candidate.is_dir():
                        if not mandate_id:
                            raise WindowMandateDenied(
                                "mandate_id is required for a window store directory"
                            )
                        return WindowStore(candidate, mandate_id=mandate_id)
                    return WindowStore(candidate)
                except DestructiveWindowError:
                    raise
                except OSError as exc:
                    raise WindowMalformed(
                        f"invalid window store path: {exc}"
                    ) from exc
            raise WindowMalformed("window_store must be a store or filesystem path")
        path = store_path if store_path is not None else self.window_store_path
        if path is not None:
            candidate = Path(path).expanduser()
            try:
                if candidate.exists() and candidate.is_dir():
                    if not mandate_id:
                        raise WindowMandateDenied(
                            "mandate_id is required for a window store directory"
                        )
                    return WindowStore(candidate, mandate_id=mandate_id)
                return WindowStore(candidate)
            except DestructiveWindowError:
                raise
            except OSError as exc:
                raise WindowMalformed(
                    f"invalid window store path: {exc}"
                ) from exc
        directory = window_dir if window_dir is not None else self.window_dir
        if directory is not None:
            if not mandate_id:
                raise WindowMandateDenied(
                    "mandate_id is required for a window store directory"
                )
            return WindowStore(mandate_id=mandate_id, base_dir=directory)
        if not mandate_id:
            raise WindowMandateDenied(
                "mandate is required to resolve the destructive window store"
            )
        return WindowStore(mandate_id=mandate_id)

    @staticmethod
    def _window_input_value(value: Any) -> Any:
        path: Optional[Path] = None
        if isinstance(value, Path):
            path = value.expanduser()
        elif isinstance(value, str) and not value.lstrip().startswith(("{", '"')):
            try:
                candidate = Path(value).expanduser()
                if candidate.is_symlink() or candidate.is_file():
                    path = candidate
            except (OSError, ValueError):
                path = None
        if path is None:
            return value
        try:
            if path.is_symlink():
                raise WindowMalformed("window file must not be a symlink")
            if not path.is_file():
                raise WindowMalformed("window file does not exist")
            if path.stat().st_size > 1_048_576:
                raise WindowMalformed("window file is too large")
            return path.read_bytes()
        except DestructiveWindowError:
            raise
        except OSError as exc:
            raise WindowMalformed(f"cannot read window file: {exc}") from exc

    def _check_signed_window(
        self,
        payload: Any,
        *,
        store: Any,
        window_id: Any,
        key: Any,
        key_path: Optional[Any],
        actor: str,
        theme: Any,
        target_host: str,
        action_name: str,
        action_tier: int,
        now: datetime,
        consume: bool,
    ) -> Tuple[Any, Any, WindowVerification]:
        mandate = self.mandate
        if mandate is None:
            raise WindowMandateDenied(
                "a verified mandate is required for signed destructive windows"
            )
        if payload is None:
            stored = store.get(str(window_id))
            if stored is None:
                raise WindowNotFound(f"window not found: {window_id}")
            payload = stored
        payload = self._window_input_value(payload)
        verification = verify_destructive_window(
            payload,
            key,
            now,
            mandate,
            key_path=key_path,
            policy=self.destruction_policy,
            policy_hash=self.policy_hash,
            target=target_host,
            theme=theme,
            action=action_name,
            tier=action_tier,
            store=store,
            consume=bool(consume),
            actor=str(actor or self.window_actor or "operator"),
            mission_id=self.mission_id,
            expected_mandate_id=mandate.mandate_id,
            expected_nonce=mandate.nonce,
            expected_window_id=(
                str(window_id) if window_id not in (None, "") else None
            ),
            clock_skew_seconds=self._mandate_clock_skew_seconds,
        )
        return store, payload, verification

    def _signed_window_denied(
        self,
        verification: WindowVerification,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        target: str = "",
    ) -> GateDecision:
        code = str(verification.reason_code or "window_invalid")
        detail = f"signed window denied ({code}): {verification.reason}"
        self._trigger_tier3_window_suspension(
            code,
            action_name=verdict.action,
            target=target,
            detail=detail,
        )
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            "signed_window_denied",
            reasons + [detail],
            mode=ExecutionMode.DENY,
            impact_class=impact,
            operator_notice=detail,
            reason_code=code,
            window=verification.to_dict(),
            window_verified=False,
        )

    def _signed_window_error_denied(
        self,
        exc: BaseException,
        *,
        verdict: RiskVerdict,
        profile: ExecutionProfile,
        level: float,
        reasons: List[str],
        impact: ImpactClass,
        target: str = "",
    ) -> GateDecision:
        code = str(
            getattr(exc, "error_code", None)
            or getattr(exc, "code", None)
            or "window_invalid"
        )
        detail = f"signed window denied ({code}): {exc}"
        self._trigger_tier3_window_suspension(
            code,
            action_name=verdict.action,
            target=target,
            detail=detail,
        )
        return self._finalize(
            GateStatus.DENY,
            verdict,
            profile,
            level,
            "signed_window_denied",
            reasons + [detail],
            mode=ExecutionMode.DENY,
            impact_class=impact,
            operator_notice=detail,
            reason_code=code,
            window_verified=False,
        )

    def _evaluate_impl(
        self,
        action: Any,
        goal: Any = "RECON",
        findings: Any = None,
        *,
        target: Any = None,
        cvss: Any = None,
        stealth: Any = None,
        identity: Any = None,
        interactive: Optional[bool] = None,
        phase: Optional[int] = None,
        budget_reservation: Optional[Mapping[str, Any]] = None,
        requests: Any = None,
        concurrency: Any = None,
        detection_score: Any = None,
        destructive_potential: Any = None,
        attestation: Any = None,
        attestation_evidence: Optional[Mapping[str, Any]] = None,
        machine: Any = None,
        dns_txt: Any = None,
        http_header: Any = None,
        theme: Any = None,
        window: Any = None,
        signed_window: Any = None,
        destructive_window: Any = None,
        window_id: Any = None,
        window_store: Any = None,
        signed_window_store: Any = None,
        window_store_path: Any = None,
        window_dir: Any = None,
        window_key: Any = None,
        window_key_path: Optional[Any] = None,
        window_actor: str = "",
    ) -> GateDecision:
        target_host = _host(target) or str(target or "")
        now = self.clock()
        action_preview: Optional[str]
        try:
            normalizer = getattr(self.manager, "_normalize_action", None)
            action_preview = (
                normalizer(action)
                if callable(normalizer)
                else str(action or "").strip().upper()
            )
        except Exception:
            action_preview = None
        try:
            goal_normalizer = getattr(self.manager, "_normalize_goal", None)
            goal_preview = (
                goal_normalizer(goal)
                if callable(goal_normalizer)
                else str(goal or "").strip().upper()
            )
        except Exception:
            goal_preview = str(goal or "").strip().upper()
        if action_preview is None:
            return self._destruction_policy_denied(
                str(action or ""),
                goal,
                reason="action is not recognized by the risk policy",
                reason_code="unknown_action",
            )
        action_profile: Optional[ActionProfile] = None
        if action_preview != "PLAN":
            try:
                action_profile = self.destruction_policy.profile_for(action_preview)
            except DestructionPolicyError as exc:
                return self._destruction_policy_denied(
                    action_preview,
                    goal,
                    reason=str(exc),
                    reason_code="destruction_profile_missing",
                )
        try:
            reservation_data = budget_reservation
            if reservation_data is not None and not isinstance(
                reservation_data, Mapping
            ):
                coerced_reservation = self._coerce_budget_estimate(
                    reservation_data
                )
                if coerced_reservation is None:
                    raise ValueError("budget reservation must be an object")
                reservation_data = coerced_reservation.to_dict()
            default_estimate = self._default_budget_estimate(
                action_preview, goal_preview
            )
            budget_cost = self._budget_request_cost(
                reservation_data,
                requests,
                default=default_estimate.requests,
            )
            budget_concurrency = int(
                self._budget_concurrency(
                    reservation_data,
                    concurrency,
                    default=default_estimate.concurrency,
                )
                or default_estimate.concurrency
            )
            budget_destructive = self._budget_destructive(
                reservation_data,
                destructive_potential,
                default=default_estimate.destructive_potential,
            )
            budget_detection = self._budget_detection(
                reservation_data, detection_score, stealth
            )
            if budget_detection is None:
                budget_detection = default_estimate.detection_score
            budget_parse_issue: Optional[Tuple[str, str]] = None
        except ValueError as exc:
            budget_cost = 1
            budget_concurrency = 1
            budget_destructive = 0.0
            budget_detection = None
            budget_parse_issue = ("budget_exceeded", f"invalid budget reservation: {exc}")
        self._evaluation_budget_cost = budget_cost
        self._evaluation_budget_concurrency = budget_concurrency
        self._evaluation_budget_destructive = budget_destructive
        self._evaluation_budget_detection = budget_detection

        policy_fingerprint = self._policy_fingerprint()
        epoch, policy_fingerprint = self._sync_cache_epoch(policy_fingerprint)
        self._evaluation_epoch = int(epoch)
        policy_version = self.policy_version
        self._evaluation_policy_version = policy_version
        self.refresh_mandate()
        mandate_error = self.mandate_error
        if mandate_error is not None:
            verdict, reasons, level, profile, impact = self._assess_verdict(
                action,
                goal,
                findings,
                target=target,
                cvss=cvss,
                stealth=stealth,
                identity=identity,
            )
            return self._mandate_denied(
                mandate_error,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
            )

        cache_key = ""
        action_fingerprint = ""
        scope_decision: Optional[ScopeDecision] = None
        budget_issue: Optional[Tuple[str, str]] = budget_parse_issue
        skip_budget = action_preview == "PLAN"
        pre_tier = (
            int(action_profile.authorization_tier)
            if action_profile is not None
            else 0
        )
        pre_max_tier = self._mandate_max_tier()
        tier_exceeded = self.mandate is not None and pre_tier > pre_max_tier

        evidence_kwargs: Dict[str, Any] = {}
        if attestation is not None:
            evidence_kwargs["attestation"] = attestation
        if attestation_evidence is not None:
            evidence_kwargs["attestation_evidence"] = attestation_evidence
        if machine is not None:
            evidence_kwargs["machine"] = machine
        if dns_txt is not None:
            evidence_kwargs["dns_txt"] = dns_txt
        if http_header is not None:
            evidence_kwargs["http_header"] = http_header

        if action_preview is not None:
            scope_decision = self._evaluate_scope(
                action_preview,
                target_host,
                active=action_preview != "PASSIVE",
                tier=None,
                **evidence_kwargs,
            )
            self._evaluation_scope_decision = scope_decision
            epoch, policy_fingerprint = self._sync_cache_epoch(
                policy_fingerprint,
                scope_decision,
                target_host,
            )
            policy_version = self.policy_version
            self._evaluation_epoch = int(epoch)
            self._evaluation_policy_version = policy_version
            action_fingerprint = self._action_fingerprint(
                action=action_preview,
                goal=goal_preview,
                findings=findings,
                target_host=target_host,
                cvss=cvss,
                stealth=stealth,
                identity=identity,
                phase=phase,
                scope_decision=scope_decision,
            )
            cache_key = self._current_cache_key(
                target_host,
                action_fingerprint,
                policy_version,
                epoch,
            )
            self._evaluation_cache_key = cache_key
            self._last_scope_decision = scope_decision
            allow_cache = (
                scope_decision.allowed
                and not self.grant.is_expired(now)
                and not tier_exceeded
                and budget_issue is None
                and pre_tier != 3
                and self._circuit_is_closed()
            )
            if allow_cache:
                try:
                    cache_guard = self._circuit_guard_result(
                        action=action_preview or "",
                        detection_score=budget_detection,
                    )
                except BudgetIntegrityError:
                    cache_guard = None
                if cache_guard is not None:
                    self._evaluation_circuit_guard = cache_guard
                    if not cache_guard.allowed:
                        allow_cache = False
                    elif (
                        budget_issue is None
                        and self.mandate is not None
                        and not skip_budget
                    ):
                        budget_issue = self._budget_issue(
                            requests_cost=budget_cost,
                            concurrency_needed=budget_concurrency,
                            detection_score=budget_detection,
                            destructive_potential=budget_destructive,
                            allow_detection_recovery=cache_guard.probe,
                        )
                        if budget_issue is not None:
                            allow_cache = False
                else:
                    allow_cache = False
            if allow_cache:
                cached = self._cache_get(
                    cache_key,
                    now=now,
                    policy_version=policy_version,
                    policy_fingerprint=policy_fingerprint,
                    epoch=epoch,
                    target=target_host,
                    action_fingerprint=action_fingerprint,
                )
                if cached is not None:
                    try:
                        self._assert_approval_integrity()
                    except Exception:
                        self._cache_invalidate("approval_integrity")
                        cached = None
                    if cached is not None:
                        if action_preview == "PLAN":
                            return self._cache_hit_decision(
                                cached,
                                key=cache_key,
                                policy_version=policy_version,
                                epoch=epoch,
                            )
                        consume_issue = self._consume_budget(
                            requests_cost=int(self._evaluation_budget_cost),
                            concurrency_needed=self._evaluation_budget_concurrency,
                            detection_score=self._evaluation_budget_detection,
                            destructive_potential=self._evaluation_budget_destructive,
                            action=action_preview,
                            allow_detection_recovery=bool(
                                cache_guard and cache_guard.probe
                            ),
                        )
                        if consume_issue is None:
                            return self._cache_hit_decision(
                                cached,
                                key=cache_key,
                                policy_version=policy_version,
                                epoch=epoch,
                            )
                        budget_issue = consume_issue

        verdict, reasons, level, profile, impact = self._assess_verdict(
            action,
            goal,
            findings,
            target=target,
            cvss=cvss,
            stealth=stealth,
            identity=identity,
        )
        action_name = verdict.action
        try:
            action_tier = self._authorization_tier(action_name)
        except DestructionPolicyError as exc:
            return self._destruction_policy_denied(
                action_name,
                goal,
                reason=str(exc),
                reason_code="destruction_profile_missing",
            )

        if scope_decision is None:
            scope_decision = self._evaluate_scope(
                action_name,
                target_host,
                active=action_name != "PASSIVE",
                tier=None,
                **evidence_kwargs,
            )
            self._evaluation_scope_decision = scope_decision
        if not scope_decision.allowed:
            tier3_scope_denial = (
                action_tier == 3
                and scope_decision.reason_code
                in ("attestation_missing", "attestation_invalid")
            )
            source = "tier_denied" if tier3_scope_denial else "scope_denied"
            reason_code = "tier_denied" if tier3_scope_denial else scope_decision.reason_code
            detail = (
                f"tier 3 denied ({scope_decision.reason_code}): "
                f"{scope_decision.reason}"
                if tier3_scope_denial
                else f"scope denied ({scope_decision.reason_code}): "
                f"{scope_decision.reason}"
            )
            return self._finalize(
                GateStatus.DENY,
                verdict,
                profile,
                level,
                source,
                reasons + [detail],
                mode=ExecutionMode.DENY,
                impact_class=impact,
                operator_notice=detail,
                reason_code=reason_code,
            )

        try:
            self._assert_approval_integrity()
        except Exception as exc:
            self._evaluation_reason_code = "integrity_error"
            return self._integrity_denied(
                exc,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )

        max_tier = self._mandate_max_tier()
        if self.mandate is not None and action_tier > max_tier:
            message = (
                f"action tier {action_tier} exceeds mandate max_tier {max_tier} "
                f"for {action_name}"
            )
            return self._finalize(
                GateStatus.DENY,
                verdict,
                profile,
                level,
                "tier_denied",
                reasons + [message],
                mode=ExecutionMode.DENY,
                impact_class=impact,
                operator_notice=message,
                reason_code="tier_denied",
            )

        hard_deny = action_name in self.policy.hard_deny_actions or verdict.denied
        tier3_auto_allowed = False
        tier3_denial: Optional[ScopeDecision] = None
        selected_window = (
            window
            if window is not None
            else signed_window
            if signed_window is not None
            else destructive_window
        )
        window_requested = selected_window is not None or window_id not in (None, "")
        selected_window_store = (
            window_store if window_store is not None else signed_window_store
        )
        window_store_used: Any = None
        window_payload: Any = None
        window_verification: Optional[WindowVerification] = None
        window_verified = False
        effective_window_key, effective_window_key_path = self._window_key_args(
            window_key, window_key_path
        )
        effective_window_actor = str(window_actor or self.window_actor or "operator")
        if action_tier == 3 and window_requested:
            try:
                window_store_used = self._window_store_for(
                    store=selected_window_store,
                    store_path=window_store_path,
                    window_dir=window_dir,
                )
                window_store_used, window_payload, window_verification = (
                    self._check_signed_window(
                        selected_window,
                        store=window_store_used,
                        window_id=window_id,
                        key=effective_window_key,
                        key_path=effective_window_key_path,
                        actor=effective_window_actor,
                        theme=theme,
                        target_host=target_host,
                        action_name=action_name,
                        action_tier=action_tier,
                        now=now,
                        consume=False,
                    )
                )
            except (DestructiveWindowError, MandateError, OSError, ValueError) as exc:
                return self._signed_window_error_denied(
                    exc,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    target=target_host,
                )
            if not window_verification.verified:
                return self._signed_window_denied(
                    window_verification,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    target=target_host,
                )
            window_verified = True
        if action_tier == 3 and not window_verified:
            attested_scope = self._evaluate_scope(
                action_name,
                target_host,
                active=action_name != "PASSIVE",
                tier=3,
                **evidence_kwargs,
            )
            auto_attested = bool(
                attested_scope.allowed
                and (
                    AUTO_APPROVED_LABEL in attested_scope.labels
                    or attested_scope.attestation is not None
                )
            )
            if auto_attested:
                tier3_auto_allowed = True
                scope_decision = attested_scope
                self._evaluation_scope_decision = attested_scope
            else:
                tier3_denial = attested_scope
                if not hard_deny:
                    reason_code = "tier_denied"
                    detail = (
                        f"tier 3 denied ({attested_scope.reason_code}): "
                        f"{attested_scope.reason}"
                        if not attested_scope.allowed
                        else "tier 3 denied: ephemeral attestation label missing"
                    )
                    return self._finalize(
                        GateStatus.DENY,
                        verdict,
                        profile,
                        level,
                        "tier_denied",
                        reasons + [detail],
                        mode=ExecutionMode.DENY,
                        impact_class=impact,
                        operator_notice=detail,
                        reason_code=reason_code,
                    )

        if tier3_auto_allowed:
            guard, guard_denial = self._evaluation_circuit_guard_result(
                action_name,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
                detection_score=budget_detection,
            )
            if guard_denial is not None:
                return guard_denial
            if (
                budget_issue is None
                and self.mandate is not None
                and not skip_budget
            ):
                budget_issue = self._budget_issue(
                    requests_cost=budget_cost,
                    concurrency_needed=budget_concurrency,
                    detection_score=budget_detection,
                    destructive_potential=budget_destructive,
                    allow_detection_recovery=bool(guard and guard.probe),
                )
            if budget_issue is not None:
                return self._budget_issue_decision(
                    budget_issue,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    phase=phase,
                )
            budget_denial = self._consume_for_decision(
                action_name,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
            if budget_denial is not None:
                return budget_denial
            labels = list(scope_decision.labels)
            if AUTO_APPROVED_LABEL not in labels:
                labels.append(AUTO_APPROVED_LABEL)
            return self._finalize(
                GateStatus.ALLOW_LOG,
                verdict,
                profile,
                level,
                "ephemeral_attestation",
                reasons
                + [
                    "tier 3 action authorized by ephemeral attestation "
                    f"({AUTO_APPROVED_LABEL})"
                ],
                impact_class=impact,
                labels=labels,
                attestation=(
                    scope_decision.attestation
                    if isinstance(scope_decision.attestation, dict)
                    else None
                ),
                ephemeral=True,
                reason_code="ephemeral_attestation_verified",
            )

        if window_verified:
            guard, guard_denial = self._evaluation_circuit_guard_result(
                action_name,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
                detection_score=budget_detection,
            )
            if guard_denial is not None:
                return guard_denial
            if (
                budget_issue is None
                and self.mandate is not None
                and not skip_budget
            ):
                budget_issue = self._budget_issue(
                    requests_cost=budget_cost,
                    concurrency_needed=budget_concurrency,
                    detection_score=budget_detection,
                    destructive_potential=budget_destructive,
                    allow_detection_recovery=bool(guard and guard.probe),
                )
            if budget_issue is not None:
                return self._budget_issue_decision(
                    budget_issue,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    phase=phase,
                )
            try:
                (
                    window_store_used,
                    window_payload,
                    consumed_verification,
                ) = self._check_signed_window(
                    window_payload,
                    store=window_store_used,
                    window_id=window_id,
                    key=effective_window_key,
                    key_path=effective_window_key_path,
                    actor=effective_window_actor,
                    theme=theme,
                    target_host=target_host,
                    action_name=action_name,
                    action_tier=action_tier,
                    now=now,
                    consume=True,
                )
            except (DestructiveWindowError, MandateError, OSError, ValueError) as exc:
                return self._signed_window_error_denied(
                    exc,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    target=target_host,
                )
            if not consumed_verification.verified:
                return self._signed_window_denied(
                    consumed_verification,
                    verdict=verdict,
                    profile=profile,
                    level=level,
                    reasons=reasons,
                    impact=impact,
                    target=target_host,
                )
            budget_denial = self._consume_for_decision(
                action_name,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
            if budget_denial is not None:
                return budget_denial
            labels = list(scope_decision.labels)
            if SIGNED_WINDOW_LABEL not in labels:
                labels.append(SIGNED_WINDOW_LABEL)
            detail = (
                f"tier 3 action authorized by signed window "
                f"{consumed_verification.window_id} ({SIGNED_WINDOW_LABEL})"
            )
            return self._finalize(
                GateStatus.ALLOW_LOG,
                verdict,
                profile,
                level,
                "signed_window",
                reasons + [detail],
                impact_class=impact,
                labels=labels,
                window=consumed_verification.to_dict(),
                window_verified=True,
                reason_code="signed_window_verified",
            )

        if hard_deny:
            hard_reasons = reasons + [
                f"hard-denied action {action_name} requires a signed window "
                "and ephemeral attestation (ADR-0004); plan approval and "
                "manual override cannot authorize it"
            ]
            if tier3_denial is not None:
                hard_reasons.append(
                    "tier 3 ephemeral attestation not verified: "
                    f"{tier3_denial.reason_code}"
                )
            return self._finalize(
                GateStatus.DENY,
                verdict,
                profile,
                level,
                "hard_deny",
                hard_reasons,
                mode=ExecutionMode.DENY,
                impact_class=impact,
                reason_code="hard_deny",
            )
        guard, guard_denial = self._evaluation_circuit_guard_result(
            action_name,
            verdict=verdict,
            profile=profile,
            level=level,
            reasons=reasons,
            impact=impact,
            phase=phase,
            detection_score=budget_detection,
        )
        if guard_denial is not None:
            return guard_denial
        if (
            budget_issue is None
            and self.mandate is not None
            and not skip_budget
        ):
            budget_issue = self._budget_issue(
                requests_cost=budget_cost,
                concurrency_needed=budget_concurrency,
                detection_score=budget_detection,
                destructive_potential=budget_destructive,
                allow_detection_recovery=bool(guard and guard.probe),
            )
        if budget_issue is not None:
            return self._budget_issue_decision(
                budget_issue,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
        try:
            authorization, rejection = self._resolve_human_for(
                action_name,
                target_host,
                verdict.goal,
                consume=True,
            )
        except Exception as exc:
            self._evaluation_reason_code = "integrity_error"
            return self._integrity_denied(
                exc,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
        if rejection is not None:
            return self._rejected_human(
                rejection,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
        if authorization is not None:
            budget_denial = self._consume_for_decision(
                action_name,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
            if budget_denial is not None:
                return budget_denial
            brief = self._brief(
                action_name,
                target_host,
                verdict.goal,
                verdict,
                profile,
                reasons,
                phase,
                approval_id=authorization.approval_id,
            )
            return self._human_allow(
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
                authorization=authorization,
                notice=f"authorized by human {authorization.operator}",
                brief=brief,
            )

        if self.grant.is_expired(now):
            return self._request_human(
                action=action_name,
                target=target_host,
                goal=verdict.goal,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons + ["operator grant has expired"],
                phase=phase,
                impact=impact,
                interactive=interactive,
                request_reason="operator grant expired; explicit human decision required",
            )

        if self.safe_mode and action_name not in self.policy.safe_mode_allowlist:
            return self._request_human(
                action=action_name,
                target=target_host,
                goal=verdict.goal,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons + [f"safe_mode restricts action {action_name}"],
                phase=phase,
                impact=impact,
                interactive=interactive,
                request_reason=f"safe mode requires a human decision for {action_name}",
            )

        if verdict.identity_blocked:
            return self._request_human(
                action=action_name,
                target=target_host,
                goal=verdict.goal,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                phase=phase,
                impact=impact,
                interactive=interactive,
                request_reason="identity check requires a human decision",
            )

        if verdict.applied_tier in (Tier.CRITICAL, Tier.CATASTROPHIC):
            return self._request_human(
                action=action_name,
                target=target_host,
                goal=verdict.goal,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                phase=phase,
                impact=impact,
                interactive=interactive,
                request_reason=f"{verdict.applied_tier.value} action requires human approval",
            )

        if verdict.applied_tier == Tier.HIGH:
            budget_denial = self._consume_for_decision(
                action_name,
                verdict=verdict,
                profile=profile,
                level=level,
                reasons=reasons,
                impact=impact,
                phase=phase,
            )
            if budget_denial is not None:
                return budget_denial
            decision = self._finalize(
                GateStatus.ALLOW_LOG,
                verdict,
                profile,
                level,
                DecisionSource.AUTO.value,
                reasons + ["high-risk action allowed with logging"],
                impact_class=impact,
            )
            if (
                cache_key
                and policy_version
                and scope_decision.allowed
                and action_tier != 3
            ):
                self._cache_put(
                    cache_key,
                    decision,
                    now=now,
                    policy_version=policy_version,
                    policy_fingerprint=policy_fingerprint,
                    epoch=epoch,
                    target=target_host,
                    action_fingerprint=action_fingerprint,
                )
            return decision

        budget_denial = self._consume_for_decision(
            action_name,
            verdict=verdict,
            profile=profile,
            level=level,
            reasons=reasons,
            impact=impact,
            phase=phase,
        )
        if budget_denial is not None:
            return budget_denial
        decision = self._finalize(
            GateStatus.ALLOW,
            verdict,
            profile,
            level,
            DecisionSource.AUTO.value,
            reasons + ["action allowed"],
            impact_class=impact,
        )
        if (
            cache_key
            and policy_version
            and scope_decision.allowed
            and action_tier != 3
        ):
            self._cache_put(
                cache_key,
                decision,
                now=now,
                policy_version=policy_version,
                policy_fingerprint=policy_fingerprint,
                epoch=epoch,
                target=target_host,
                action_fingerprint=action_fingerprint,
            )
        return decision

    def authorize(self, *args: Any, **kwargs: Any) -> GateDecision:
        return self.evaluate(*args, **kwargs)

    def require(self, *args: Any, **kwargs: Any) -> GateDecision:
        decision = self.evaluate(*args, **kwargs)
        if not decision.allowed:
            raise GateBlocked(decision)
        return decision

    def record_feedback(self, decision: GateDecision, feedback: ExecutionFeedback) -> Dict[str, Any]:
        config = self.policy.autonomous
        action = decision.verdict.action
        integrity_error = ""
        if self.mandate is not None:
            try:
                status = self.budget_status()
            except Exception as exc:
                status = {"state": "integrity_error", "integrity_error": str(exc)}
            if str(status.get("state", "ok") or "ok") == "integrity_error":
                integrity_error = str(
                    status.get("integrity_error")
                    or "risk budget integrity error"
                )
                if "Integrity-Error" not in integrity_error:
                    integrity_error = f"Integrity-Error: {integrity_error}"
        if integrity_error:
            self._maybe_downgrade_mode(
                "integrity_error", integrity_error, action=action
            )
        factor = self._adaptive_factors.get(action, 1.0)
        reduction_codes = set(int(code) for code in config.get("reduction_status_codes", []))
        latency_threshold = float(config.get("latency_threshold_ms", 5000))
        detector = DetectionScore(
            self.policy.detection_score,
            score=float(self._detection_score),
            stable_successes=int(self._successes.get(action, 0) or 0),
        )
        update = detector.observe(
            DetectionSignal(
                success=bool(feedback.success),
                status_code=feedback.status_code,
                waf_challenge=bool(feedback.waf_detected),
                latency_ms=feedback.latency_ms,
                connection_reset=bool(getattr(feedback, "connection_reset", False)),
                error=feedback.error,
            )
        )
        reduction = (
            update.resistance
            or (feedback.status_code is not None and int(feedback.status_code) in reduction_codes)
            or feedback.waf_detected
            or (
                feedback.latency_ms is not None
                and float(feedback.latency_ms) >= latency_threshold
            )
            or (feedback.success is False and feedback.error is not None)
        )
        rate_increased = False
        if update.resistance:
            self._detection_score = float(update.score)
        elif reduction:
            self._detection_score = min(1.0, float(update.score) + 0.1)
        else:
            self._detection_score = float(update.score)
        if reduction:
            step_down = float(config.get("step_down", 0.5))
            factor = max(float(config.get("min_factor", 0.25)), factor * step_down)
            self._successes[action] = 0
        elif feedback.success:
            if update.can_increase_rate:
                new_factor = min(
                    1.0, factor + float(config.get("step_up", 0.25))
                )
                rate_increased = new_factor > factor
                factor = new_factor
                detector.acknowledge_increase()
                self._successes[action] = 0
            else:
                self._successes[action] = detector.stable_successes
        else:
            self._successes[action] = 0
        if self.mandate is not None and not integrity_error:
            try:
                budget = self._get_risk_budget()
                if budget is None:
                    raise BudgetIntegrityError(
                        "risk budget is unavailable for feedback persistence"
                    )
                updater = getattr(budget, "update_detection_score", None)
                if not callable(updater):
                    raise BudgetIntegrityError(
                        "risk budget does not support detection score updates"
                    )
                score = float(self._detection_score)
                try:
                    persisted = updater(score, reason="feedback")
                except TypeError:
                    persisted = updater(score)
                if isinstance(persisted, Mapping):
                    self._budget_requests_used = int(
                        persisted.get(
                            "requests_used", self._budget_requests_used
                        )
                        or 0
                    )
                    persisted_score = persisted.get("detection_score")
                    self._detection_score = float(
                        score if persisted_score is None else persisted_score
                    )
            except Exception as exc:
                message = str(exc)
                if "Integrity-Error" not in message:
                    message = f"Integrity-Error: {message}"
                integrity_error = message
        if not integrity_error:
            try:
                breaker = self._get_circuit_breaker()
                breaker_kwargs: Dict[str, Any] = {
                    "success": bool(feedback.success),
                    "status_code": feedback.status_code,
                    "resistance": bool(reduction),
                    "detection_score": float(self._detection_score),
                    "autonomy_mode": self._autonomy_mode(),
                    "now": self.clock(),
                    "epoch": self._epoch,
                    "action": action,
                }
                if self.mandate is not None:
                    status = self.budget_status()
                    breaker_kwargs["budget_status"] = status
                    breaker_kwargs["detection_ceiling"] = float(
                        status.get("detection_score_max", 0.0) or 0.0
                    )
                else:
                    breaker_kwargs["detection_ceiling"] = 1.0
                breaker.observe_feedback(**breaker_kwargs)
            except Exception as exc:
                message = str(exc)
                if "Integrity-Error" not in message:
                    message = f"Integrity-Error: {message}"
                integrity_error = message
        self._adaptive_factors[action] = round(factor, 4)
        self._epoch += 1
        self._cache_invalidate("feedback_changed")
        self._evaluation_cache_key = ""
        self._last_scope_decision = None
        self._last_policy_fingerprint = self._policy_fingerprint()
        self._last_context_fingerprint = self._context_fingerprint()
        detection = update.to_dict()
        detection["score"] = round(float(self._detection_score), 4)
        detection["stable_successes"] = int(detector.stable_successes)
        detection["rate_increased"] = rate_increased
        breaker_status = self.circuit_breaker_status()
        breaker_state = str(breaker_status.get("state", "") or "")
        if breaker_state in ("suspended", "stopped"):
            self._maybe_downgrade_mode(
                str(
                    breaker_status.get("reason_code", "")
                    or breaker_state
                ),
                str(
                    breaker_status.get("reason", "")
                    or f"branch circuit {breaker_state}"
                ),
                action=action,
            )
        result = {
            "applied": reduction,
            "factor": self._adaptive_factors[action],
            "action": action,
            "detection_score": round(float(self._detection_score), 4),
            "previous_detection_score": round(
                float(update.previous_score), 4
            ),
            "detection_signals": list(update.signals),
            "detection_policy_version": detector.policy.version,
            "detection": detection,
            "rate_increased": rate_increased,
            "feedback": feedback.to_dict(),
            "integrity_error": integrity_error,
            "circuit_breaker": breaker_status,
        }
        self.audit.append({"type": "feedback", **result})
        return result
