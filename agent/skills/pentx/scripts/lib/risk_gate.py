#!/usr/bin/env python3
"""Execution gate with a fail-closed scope precondition.

The gate scores risk and selects a conservative execution profile.  Scope is
evaluated first and cannot be overridden by a human authorization, manual
override, or expired grant.  After scope succeeds, the human authorization and
the remaining safety policies are evaluated.
"""

from __future__ import annotations

import json
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from approvals import (
    ApprovalChannel,
    ApprovalLedger,
    ApprovalRequest,
    ApprovalStatus,
    LocalApprovalChannel,
)
from execution_policy import (
    AdaptiveDirective,
    DecisionSource,
    ExecutionBrief,
    ExecutionMode,
    HumanAuthorization,
    ImpactClass,
    impact_for_action,
    is_irreversible,
)
from risk_engine import RiskManager, RiskVerdict
from risk_policy import Tier
from scope_context import (
    ScopeContext,
    ScopeDecision,
    host as canonical_host,
    host_in_scope,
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
    return GatePolicy(
        hard_deny_actions=frozenset(str(item).upper() for item in raw["hard_deny_actions"]),
        safe_mode_allowlist=frozenset(str(item).upper() for item in raw["safe_mode_allowlist"]),
        ceilings=ceilings,
        default_ceiling=default_ceiling,
        tier_levels=dict(raw["tier_levels"]),
        profiles=list(raw["profiles"]),
        approval=dict(raw.get("approval", {})),
        autonomous=dict(raw.get("autonomous", {})),
    )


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
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": bool(self.success),
            "latency_ms": self.latency_ms,
            "status_code": self.status_code,
            "waf_detected": bool(self.waf_detected),
            "error": self.error,
        }


@dataclass
class OperatorGrant:
    operator_id: str = "operator"
    cap: Any = "Critical"
    floor: Any = "Medium"
    autonomy: str = "assisted"
    scope: List[str] = field(default_factory=list)
    expires_at: Optional[str] = None
    manual_overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    quick_approval: bool = False
    autonomous: bool = False

    def validate(self, now: Optional[datetime] = None) -> None:
        observed = now or utc_now()
        if self.autonomy == "adaptive":
            self.autonomy = "assisted"
        if self.autonomy not in ("assisted", "full"):
            raise InvalidOperatorGrant("autonomy must be assisted or full")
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
            return True
        return host_in_scope(target, self.scope)

    def override_for(
        self,
        action: str,
        target: Any,
        now: Optional[datetime] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        name = str(action or "").strip().upper()
        override = self.manual_overrides.get(name)
        if not override:
            return None, f"no manual override configured for {name}"
        raw_expiry = override.get("expires_at")
        expiry = _as_datetime(raw_expiry)
        if raw_expiry not in (None, "") and expiry is None:
            return None, f"invalid manual override expiry for {name}"
        if expiry is not None and expiry <= (now or utc_now()):
            return None, f"manual override for {name} has expired"
        expected = _host(target)
        allowed = {
            _host(item)
            for item in (override.get("scope") or self.scope or [])
            if _host(item)
        }
        if expected and allowed and expected not in allowed:
            return None, f"manual override for {name} does not cover {expected}"
        payload = dict(override)
        payload.setdefault("operator", self.operator_id)
        payload.setdefault("action", name)
        payload["acknowledged"] = True
        return payload, None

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
        }


@dataclass
class GateAudit:
    path: Path

    def append(self, payload: Dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as handle:
            handle.write(json.dumps(payload, sort_keys=True, default=str) + "\n")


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

    @property
    def allowed(self) -> bool:
        return self.status in (GateStatus.ALLOW, GateStatus.ALLOW_LOG)

    @property
    def canonical_tier(self) -> str:
        return getattr(self.verdict.applied_tier, "value", str(self.verdict.applied_tier))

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
        }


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
        audit: Optional[GateAudit] = None,
        quick_approval_prompt: Optional[Callable[[Any], bool]] = None,
        approval_channel: Optional[ApprovalChannel] = None,
        approval_ledger_path: Optional[str] = None,
        approval_ttl_seconds: float = 900,
        clock: Optional[Callable[[], datetime]] = None,
        human_authorization: Optional[Any] = None,
        scope_context: Optional[Any] = None,
        scope_resolver: Optional[Callable[[str], Any]] = None,
        mission_id: str = "",
        session_id: str = "",
        **legacy: Any,
    ):
        del legacy
        self.manager = manager or RiskManager()
        self.policy = gate_policy or load_gate_policy()
        self.grant = operator_grant or OperatorGrant()
        self.grant.cap = self.policy.resolve_level(self.grant.cap, "cap")
        self.grant.floor = self.policy.resolve_level(self.grant.floor, "floor")
        if float(self.grant.floor) > float(self.grant.cap):
            raise InvalidOperatorGrant("operator grant floor must not exceed cap")
        self.grant.validate(now=(clock or utc_now)())
        self.safe_mode = bool(safe_mode)
        self.clock = clock or utc_now
        self.audit = audit or GateAudit(Path("output") / "gate-audit.jsonl")
        self.quick_approval_prompt = quick_approval_prompt or self._default_prompt
        if approval_channel is None:
            path = (
                Path(approval_ledger_path)
                if approval_ledger_path
                else self.audit.path.parent / "approvals.jsonl"
            )
            approval_channel = LocalApprovalChannel(ApprovalLedger(path))
        self.approval_channel = approval_channel
        self.approval_ttl_seconds = max(1.0, float(approval_ttl_seconds))
        self._adaptive_factors: Dict[str, float] = {}
        self._successes: Dict[str, int] = {}
        self._action_authorizations: Dict[str, HumanAuthorization] = {}
        self.human_authorization = self._coerce_authorization(human_authorization)
        self.scope_context = scope_context
        self.scope_resolver = scope_resolver
        self._scope_contexts: Dict[str, ScopeContext] = {}
        self.mission_id = str(mission_id or "")
        self.session_id = str(session_id or "")
        self._validate_policy_consistency()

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

    def _evaluate_scope(
        self,
        action: str,
        target_host: str,
        *,
        active: bool = True,
    ) -> ScopeDecision:
        context = self._scope_context_for(target_host)
        resolver = self.scope_resolver or getattr(context, "_resolver", None)
        decision = context.evaluate(
            target_host,
            action=action,
            resolver=resolver,
            active=active,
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
                )
        self.audit.append(
            {
                "type": "scope_decision",
                "action": action,
                "target": target_host,
                "scope": decision.to_dict(),
            }
        )
        return decision

    def _profile_for(self, level: float, action: str) -> ExecutionProfile:
        raw = self.policy.profile_for_level(level)
        factor = self._adaptive_factors.get(action, 1.0)
        return ExecutionProfile(
            level=level,
            tier=str(raw["tier"]),
            concurrency=max(1, int(round(int(raw["concurrency"]) * factor))),
            rate_limit=max(0.1, round(float(raw["rate_limit"]) * factor, 2)),
            timeout=int(raw["timeout"]),
            payload_depth=str(raw["payload_depth"]),
            validation_level=str(raw["validation_level"]),
            reporting_level=str(raw["reporting_level"]),
            dry_run=bool(raw.get("dry_run", False)),
            autonomous_factor=factor,
            notes=[],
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
            impact=getattr(impact_for_action(action), "value", ""),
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

    def _authorization_revoked(self, approval_id: str) -> bool:
        if not approval_id:
            return False
        try:
            request = self.approval_channel.get(str(approval_id))
        except Exception:
            return False
        if request is None:
            return False
        return request.effective_status(self.clock()) in (
            ApprovalStatus.DENIED.value,
            ApprovalStatus.REVOKED.value,
        )

    def _find_human_for(
        self,
        action: str,
        target: str,
        goal: str,
    ) -> Optional[HumanAuthorization]:
        if self.human_authorization:
            if self._authorization_revoked(self.human_authorization.approval_id):
                self.human_authorization = None
            elif self.human_authorization.covers(action, target, goal):
                return self.human_authorization
        for authorization in list(self._action_authorizations.values()):
            if self._authorization_revoked(authorization.approval_id):
                self._action_authorizations.pop(authorization.approval_id, None)
                continue
            if authorization.covers(action, target, goal):
                return authorization
        mission_id = self.mission_id or None
        try:
            plan = self.approval_channel.find_matching(
                action="PLAN",
                target=None if mission_id else target,
                mission_id=mission_id,
                goal=goal,
                kind="plan",
                statuses=(ApprovalStatus.APPROVED.value,),
            )
            if plan is not None:
                authorization = self._human_from_request(plan)
                self.human_authorization = authorization
                return authorization
            record = self.approval_channel.find_matching(
                action=action,
                target=target,
                mission_id=mission_id,
                goal=goal,
                kind="action",
                statuses=(ApprovalStatus.APPROVED.value,),
            )
            if record is not None:
                authorization = self._human_from_request(record)
                self._action_authorizations[authorization.approval_id] = authorization
                try:
                    self.approval_channel.consume(
                        record.approval_id,
                        action=action,
                        target=target,
                        mission_id=mission_id,
                        goal=goal,
                    )
                except Exception:
                    pass
                return authorization
        except Exception:
            return None
        return None

    def set_human_authorization(self, value: Any) -> None:
        self.human_authorization = self._coerce_authorization(value)

    def refresh_human_authorization(self, *, target: Any = None, goal: Optional[str] = None) -> Optional[HumanAuthorization]:
        if self.human_authorization:
            if self._authorization_revoked(self.human_authorization.approval_id):
                self.human_authorization = None
            elif self.human_authorization.active:
                return self.human_authorization
        mission_id = self.mission_id or None
        try:
            plan = self.approval_channel.find_matching(
                action="PLAN",
                target=None if mission_id else target,
                mission_id=mission_id,
                goal=goal,
                kind="plan",
                statuses=(ApprovalStatus.APPROVED.value,),
            )
        except Exception:
            return None
        if plan is None:
            return None
        self.human_authorization = self._human_from_request(plan)
        return self.human_authorization

    def human_covers(
        self,
        action: Any,
        target: Any = None,
        goal: Optional[str] = None,
    ) -> bool:
        """Return True when a human authorization already covers the action."""
        action_name = str(action or "").strip().upper()
        resolved_goal = str(goal or "").upper()
        return self._find_human_for(action_name, _host(target) or str(target or ""), resolved_goal) is not None

    def register_human_authorization(self, value: Any) -> Optional[HumanAuthorization]:
        authorization = self._coerce_authorization(value)
        if authorization is None:
            return None
        if authorization.scope == "mission":
            self.human_authorization = authorization
        else:
            self._action_authorizations[authorization.approval_id] = authorization
        return authorization

    def activate_approval(self, approval_id: str) -> Optional[HumanAuthorization]:
        """Adopt an approved journal request as a live human authorization."""
        try:
            request = self.approval_channel.get(str(approval_id))
        except Exception:
            return None
        if request is None:
            return None
        if request.effective_status(self.clock()) != ApprovalStatus.APPROVED.value:
            return None
        authorization = self._human_from_request(request)
        return self.register_human_authorization(authorization)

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
    ) -> GateDecision:
        impact = impact_class or impact_for_action(verdict.action)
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
            operator_notice=operator_notice,
            human_authority=human_authority,
            authorization=authorization,
            execution_brief=dict(execution_brief or {}),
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
            expires_at=expiry,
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
                    request = self.approval_channel.decide(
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
                authorization = self._human_from_request(request)
                self._action_authorizations[authorization.approval_id] = authorization
                if kind == "plan":
                    self.human_authorization = authorization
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
            authorization = self._human_from_request(request)
            self._action_authorizations[authorization.approval_id] = authorization
            if kind == "plan":
                self.human_authorization = authorization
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
        target_host = _host(target) or str(target or "")
        verdict = self.manager.assess("PASSIVE", goal, target=target)
        level = min(
            float(self.policy.ceiling_for("PASSIVE")),
            float(self.grant.cap),
            max(float(verdict.intensity), float(self.grant.floor)),
        )
        profile = self._profile_for(level, "PASSIVE")
        scope_decision = self._evaluate_scope("PLAN", target_host, active=False)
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
            if not request.matches(
                action="PLAN",
                target=host,
                mission_id=resolved_mission,
                goal=resolved_goal,
                kind="plan",
            ):
                raise ValueError("approval does not match the mission plan")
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
                expires_at=now + timedelta(seconds=self.approval_ttl_seconds),
                reason=reason,
                now=now,
            )
            request = self.approval_channel.request(request)
        request = self.approval_channel.decide(
            request.approval_id,
            "approve",
            actor=operator,
            source=source,
            reason=reason,
            metadata={
                "source": source,
                "approved_at": _format_datetime(now),
                "brief": "mission plan approval",
            },
        )
        authorization = self._human_from_request(request)
        self.human_authorization = authorization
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
            if not request.matches(
                action=action_name,
                target=host,
                mission_id=resolved_mission,
                goal=resolved_goal,
            ):
                raise ValueError("approval does not match the action context")
            if request.effective_status(now) != ApprovalStatus.APPROVED.value:
                request = self.approval_channel.decide(
                    request.approval_id,
                    "approve",
                    actor=operator,
                    source=source,
                    reason=reason,
                )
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
                expires_at=expiry,
                max_uses=max_uses,
                reason=reason,
                now=now,
            )
            request = self.approval_channel.request(request)
            request = self.approval_channel.decide(
                request.approval_id,
                "approve",
                actor=operator,
                source=source,
                reason=reason,
                metadata={"source": source, "approved_at": _format_datetime(now)},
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
            "approved_at": _format_datetime(now),
            "approved_by": operator,
            "source": source,
            "reason": reason,
            "expires_at": request.expires_at,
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
    ) -> GateDecision:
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
        target_host = _host(target) or str(target or "")
        now = self.clock()
        reasons = list(verdict.reasons)
        ceiling = self.policy.ceiling_for(action_name)
        level = min(
            ceiling,
            float(self.grant.cap),
            max(float(verdict.intensity), float(self.grant.floor)),
        )
        level = max(0.0, min(10.0, level))
        profile = self._profile_for(level, action_name)
        impact = impact_for_action(action_name)

        scope_decision = self._evaluate_scope(
            action_name,
            target_host,
            active=action_name != "PASSIVE",
        )
        if not scope_decision.allowed:
            return self._finalize(
                GateStatus.DENY,
                verdict,
                profile,
                level,
                "scope_denied",
                reasons
                + [
                    f"scope denied ({scope_decision.reason_code}): "
                    f"{scope_decision.reason}"
                ],
                mode=ExecutionMode.DENY,
                impact_class=impact,
            )

        authorization = self._find_human_for(action_name, target_host, verdict.goal)
        if authorization is not None:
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

        hard_deny = action_name in self.policy.hard_deny_actions or verdict.denied
        if hard_deny:
            override, override_error = self.grant.override_for(action_name, target_host, now)
            if override is not None:
                return self._finalize(
                    GateStatus.ALLOW_LOG,
                    verdict,
                    profile,
                    level,
                    DecisionSource.OVERRIDE.value,
                    reasons + [f"manual override accepted for {action_name}"],
                    override=override,
                    mode=ExecutionMode.EXECUTE_NOTICE,
                    impact_class=impact,
                )
            if override_error:
                reasons.append(override_error)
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
                request_reason=f"{action_name} requires explicit human approval",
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
            return self._finalize(
                GateStatus.ALLOW_LOG,
                verdict,
                profile,
                level,
                DecisionSource.AUTO.value,
                reasons + ["high-risk action allowed with logging"],
            )

        return self._finalize(
            GateStatus.ALLOW,
            verdict,
            profile,
            level,
            DecisionSource.AUTO.value,
            reasons + ["action allowed"],
        )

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
        factor = self._adaptive_factors.get(action, 1.0)
        success_count = self._successes.get(action, 0)
        reduction_codes = set(int(code) for code in config.get("reduction_status_codes", []))
        latency_threshold = float(config.get("latency_threshold_ms", 5000))
        reduction = (
            (feedback.status_code is not None and int(feedback.status_code) in reduction_codes)
            or feedback.waf_detected
            or (
                feedback.latency_ms is not None
                and float(feedback.latency_ms) >= latency_threshold
            )
            or (feedback.success is False and feedback.error is not None)
        )
        if reduction:
            step_down = float(config.get("step_down", 0.5))
            factor = max(float(config.get("min_factor", 0.25)), factor * step_down)
            self._successes[action] = 0
        elif feedback.success:
            success_count += 1
            self._successes[action] = success_count
            if success_count >= int(config.get("successes_before_up", 5)):
                factor = min(1.0, factor + float(config.get("step_up", 0.25)))
                self._successes[action] = 0
        self._adaptive_factors[action] = round(factor, 4)
        result = {
            "applied": reduction,
            "factor": self._adaptive_factors[action],
            "action": action,
            "feedback": feedback.to_dict(),
        }
        self.audit.append({"type": "feedback", **result})
        return result
