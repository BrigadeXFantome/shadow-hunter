#!/usr/bin/env python3
"""Adaptive execution policy shared by the gate, executor and phases."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional

from destruction_policy import (
    ActionProfile,
    DestructionPolicy,
    DestructionPolicyError,
    authorization_tier_for as _authorization_tier_for,
    coerce_destruction_policy,
    profile_for_action,
)
from detection_score import is_connection_reset_error


class ImpactClass(str, Enum):
    REVERSIBLE = "reversible"
    DEGRADING = "degrading"
    IRREVERSIBLE = "irreversible"
    CATASTROPHIC = "catastrophic"


class ExecutionMode(str, Enum):
    EXECUTE = "execute"
    EXECUTE_ADAPTIVE = "execute_adaptive"
    EXECUTE_NOTICE = "execute_notice"
    OPERATOR_DECISION = "operator_decision"
    DENY = "deny"


IMPACT_BY_ACTION = {
    "PASSIVE": ImpactClass.REVERSIBLE,
    "SCAN": ImpactClass.REVERSIBLE,
    "PROBE": ImpactClass.REVERSIBLE,
    "VALIDATE": ImpactClass.REVERSIBLE,
    "EXPLOIT_SQLI": ImpactClass.DEGRADING,
    "EXPLOIT_XSS": ImpactClass.DEGRADING,
    "EXPLOIT_SSRF": ImpactClass.DEGRADING,
    "EXPLOIT_LFI": ImpactClass.DEGRADING,
    "EXPLOIT_RCE": ImpactClass.DEGRADING,
    "EXPLOIT_OTHER": ImpactClass.DEGRADING,
    "CRED_BRUTE": ImpactClass.DEGRADING,
    "SESSION_HIJACK": ImpactClass.DEGRADING,
    "LATERAL": ImpactClass.DEGRADING,
    "CRED_HARVEST": ImpactClass.DEGRADING,
    "CONFIG_CHANGE": ImpactClass.DEGRADING,
    "DATA_ACCESS": ImpactClass.DEGRADING,
    "PERSISTENCE": ImpactClass.IRREVERSIBLE,
    "TAKEOVER": ImpactClass.IRREVERSIBLE,
    "DOS": ImpactClass.CATASTROPHIC,
    "DATA_DESTRUCTION": ImpactClass.CATASTROPHIC,
    "SUPPLY_CHAIN": ImpactClass.CATASTROPHIC,
}

IMPACT_ORDER = {
    ImpactClass.REVERSIBLE: 1,
    ImpactClass.DEGRADING: 2,
    ImpactClass.IRREVERSIBLE: 3,
    ImpactClass.CATASTROPHIC: 4,
}


def impact_for_action(action: Any, policy: Any = None) -> ImpactClass:
    name = str(action or "").strip().upper()
    if policy is not None:
        profile = coerce_destruction_policy(policy).profile_for(name)
        if profile.authorization_tier <= 1:
            return ImpactClass.REVERSIBLE
        if profile.authorization_tier == 2:
            return ImpactClass.DEGRADING
        legacy = IMPACT_BY_ACTION.get(name)
        if legacy in (ImpactClass.IRREVERSIBLE, ImpactClass.CATASTROPHIC):
            return legacy
        if profile.blast_radius == "global":
            return ImpactClass.CATASTROPHIC
        return ImpactClass.IRREVERSIBLE
    return IMPACT_BY_ACTION.get(name, ImpactClass.DEGRADING)


def authorization_tier_for_action(action: Any, policy: Any = None) -> int:
    return _authorization_tier_for(action, policy=policy)


def is_irreversible(impact: ImpactClass) -> bool:
    return impact in (ImpactClass.IRREVERSIBLE, ImpactClass.CATASTROPHIC)


def reduce_profile(profile: Any, factor: float = 0.5) -> Any:
    """Return a conservative copy of an execution profile."""
    if profile is None:
        return None
    factor = max(0.1, min(1.0, float(factor)))
    base = float(getattr(profile, "autonomous_factor", 1.0) or 1.0)
    try:
        return replace(
            profile,
            concurrency=max(1, int(getattr(profile, "concurrency", 1) * factor)),
            rate_limit=max(0.1, round(float(getattr(profile, "rate_limit", 1.0)) * factor, 2)),
            timeout=max(5, int(getattr(profile, "timeout", 10))),
            autonomous_factor=round(base * factor, 4),
            notes=list(getattr(profile, "notes", [])) + ["reduced after resistance"],
        )
    except Exception:
        return profile


@dataclass
class ResistanceSignal:
    status_codes: List[int] = field(default_factory=list)
    waf_detected: bool = False
    rate_limited: bool = False
    auth_challenge: bool = False
    connection_reset: bool = False
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    notes: List[str] = field(default_factory=list)

    @property
    def detected(self) -> bool:
        return bool(
            self.waf_detected
            or self.rate_limited
            or self.auth_challenge
            or self.connection_reset
            or self.error
            or any(code >= 400 for code in self.status_codes)
            or (self.latency_ms is not None and self.latency_ms >= 5000)
        )

    @property
    def requires_reduction(self) -> bool:
        return bool(
            self.waf_detected
            or self.rate_limited
            or self.auth_challenge
            or self.connection_reset
            or any(code in (403, 429, 503) for code in self.status_codes)
            or (self.latency_ms is not None and self.latency_ms >= 5000)
            or self.error
        )

    @classmethod
    def from_http_observations(
        cls,
        observations: Iterable[Dict[str, Any]],
        *,
        error: Optional[str] = None,
    ) -> "ResistanceSignal":
        codes: List[int] = []
        notes: List[str] = []
        waf = False
        rate_limited = False
        auth_challenge = False
        connection_reset = is_connection_reset_error(error)
        transport_error: Optional[str] = None
        latency: Optional[float] = None
        waf_tokens = (
            "cloudflare",
            "akamai",
            "sucuri",
            "imperva",
            "incapsula",
            "f5",
            "big-ip",
            "barracuda",
            "fortiweb",
            "aws waf",
        )
        for row in observations or []:
            if not isinstance(row, dict):
                continue
            try:
                code = int(row.get("status", 0) or 0)
            except (TypeError, ValueError):
                code = 0
            if code:
                codes.append(code)
                if code == 429:
                    rate_limited = True
                    notes.append("target rate-limited the action (429)")
                elif code == 503:
                    rate_limited = True
                    notes.append("target returned 503 during the action")
                elif code == 403:
                    notes.append("target denied the action (403)")
                elif code in (401, 407):
                    auth_challenge = True
                    notes.append(f"target requested authentication ({code})")
            row_error = row.get("error")
            if row_error:
                if is_connection_reset_error(row_error):
                    connection_reset = True
                    notes.append("connection reset observed")
                elif not transport_error:
                    transport_error = "transport error during request"
                    notes.append(transport_error)
            headers = row.get("headers") or {}
            if isinstance(headers, dict):
                normalized = {
                    str(key).lower(): str(value).lower()
                    for key, value in headers.items()
                }
                if normalized.get("cf-ray") or normalized.get("x-sucuri-id"):
                    waf = True
                if normalized.get("x-akamai-transformed") or normalized.get("x-akamai-request-id"):
                    waf = True
                server = normalized.get("server", "")
                if any(token in server for token in waf_tokens):
                    waf = True
            try:
                raw_latency = row.get("latency_ms")
                if raw_latency is None:
                    raise TypeError("missing latency")
                observed_latency = float(raw_latency)
            except (TypeError, ValueError):
                observed_latency = None
            if observed_latency is not None:
                latency = max(latency or 0.0, observed_latency)
        if waf:
            notes.append("WAF/edge protection signature detected")
        if connection_reset and is_connection_reset_error(error):
            notes.append("connection reset observed")
        if latency is not None and latency >= 5000:
            notes.append(f"high latency observed ({latency:.0f} ms)")
        return cls(
            status_codes=sorted(set(codes)),
            waf_detected=waf,
            rate_limited=rate_limited,
            auth_challenge=auth_challenge,
            connection_reset=connection_reset,
            latency_ms=latency,
            error=error or transport_error,
            notes=list(dict.fromkeys(notes)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_codes": list(self.status_codes),
            "waf_detected": self.waf_detected,
            "rate_limited": self.rate_limited,
            "auth_challenge": self.auth_challenge,
            "connection_reset": self.connection_reset,
            "latency_ms": round(self.latency_ms, 3) if self.latency_ms is not None else None,
            "error": self.error,
            "notes": list(self.notes),
            "detected": self.detected,
            "requires_reduction": self.requires_reduction,
        }


@dataclass
class AdaptiveDirective:
    mode: ExecutionMode
    profile: Any
    impact_class: ImpactClass
    constraints: Dict[str, Any] = field(default_factory=dict)
    retry_budget: int = 0
    fallback_actions: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    operator_notice: Optional[str] = None
    resistance: Optional[ResistanceSignal] = None

    def to_dict(self) -> Dict[str, Any]:
        profile = self.profile
        if hasattr(profile, "to_dict"):
            profile = profile.to_dict()
        return {
            "mode": self.mode.value,
            "profile": profile,
            "impact_class": self.impact_class.value,
            "constraints": dict(self.constraints),
            "retry_budget": int(self.retry_budget),
            "fallback_actions": list(self.fallback_actions),
            "reasons": list(self.reasons),
            "operator_notice": self.operator_notice,
            "resistance": self.resistance.to_dict() if self.resistance else None,
        }


class DecisionSource(str, Enum):
    AUTO = "auto"
    HUMAN = "human"
    OVERRIDE = "override"


@dataclass
class HumanAuthorization:
    """A bounded human decision for covered non-hard-deny actions.

    It never outranks scope, ledger integrity, expiry, or the hard-deny rules.
    """

    approval_id: str
    operator: str
    targets: List[str] = field(default_factory=list)
    goal: str = ""
    scope: str = "mission"
    actions: List[str] = field(default_factory=list)
    mission_id: str = ""
    brief: str = ""
    source: str = "tty"
    approved_at: str = ""
    revoked_at: str = ""

    @property
    def active(self) -> bool:
        return not bool(self.revoked_at)

    def covers(self, action: Any = None, target: Any = None, goal: Any = None) -> bool:
        if not self.active:
            return False
        if self.goal and goal and str(goal).strip().upper() != self.goal.upper():
            return False
        if self.scope == "mission":
            return True
        if self.targets:
            from scope_context import host

            wanted = host(target)
            allowed = [host(item) for item in self.targets if host(item)]
            if wanted and allowed and not any(
                wanted == item or wanted.endswith(f".{item}") for item in allowed
            ):
                return False
        name = str(action or "").strip().upper()
        return bool(name and name in self.actions)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "operator": self.operator,
            "targets": list(self.targets),
            "goal": self.goal,
            "scope": self.scope,
            "actions": list(self.actions),
            "mission_id": self.mission_id,
            "brief": self.brief,
            "source": self.source,
            "approved_at": self.approved_at,
            "revoked_at": self.revoked_at,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "HumanAuthorization":
        return cls(
            approval_id=str(raw.get("approval_id", "")),
            operator=str(raw.get("operator", "")),
            targets=[str(item) for item in raw.get("targets", [])],
            goal=str(raw.get("goal", "")),
            scope=str(raw.get("scope", "mission")),
            actions=[str(item).upper() for item in raw.get("actions", [])],
            mission_id=str(raw.get("mission_id", "")),
            brief=str(raw.get("brief", "")),
            source=str(raw.get("source", "tty")),
            approved_at=str(raw.get("approved_at", "")),
            revoked_at=str(raw.get("revoked_at", "")),
        )


@dataclass
class ExecutionBrief:
    target: str
    goal: str
    action: str = "PLAN"
    phase: Optional[int] = None
    targets: List[str] = field(default_factory=list)
    scope: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    quarantined: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    sub_actions: List[str] = field(default_factory=list)
    tier: str = ""
    composite: float = 0.0
    impact: str = ""
    profile: str = ""
    reasons: List[str] = field(default_factory=list)
    approval_id: str = ""
    expires_at: str = ""

    def summary(self) -> str:
        lines = [
            "[HUMAN_APPROVAL_REQUEST]",
            f"Action: {self.action}",
            f"Goal: {self.goal}",
            f"Target: {self.target}",
        ]
        if self.targets:
            lines.append(f"Targets: {', '.join(self.targets)}")
        lines.append(
            f"Scope: {', '.join(self.scope) or '(none)'} | "
            f"Excluded: {', '.join(self.excluded) or '(none)'}"
        )
        if self.quarantined:
            lines.append(f"Quarantined/visible: {', '.join(self.quarantined)}")
        if self.ports:
            lines.append(f"Ports: {', '.join(str(item) for item in self.ports)}")
        if self.sub_actions:
            lines.append(f"Sub-actions: {', '.join(self.sub_actions)}")
        if self.tier:
            lines.append(
                f"Risk: {self.tier} composite={self.composite:.2f} "
                f"impact={self.impact or 'n/a'} profile={self.profile or 'n/a'}"
            )
        if self.reasons:
            lines.append("Reasons: " + "; ".join(self.reasons[-4:]))
        if self.approval_id:
            lines.append(f"Approval ID: {self.approval_id}")
        if self.expires_at:
            lines.append(f"Requested at: {self.expires_at}")
        lines.append("Approve this plan/action? [y/N]")
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "goal": self.goal,
            "action": self.action,
            "phase": self.phase,
            "targets": list(self.targets),
            "scope": list(self.scope),
            "excluded": list(self.excluded),
            "quarantined": list(self.quarantined),
            "ports": list(self.ports),
            "sub_actions": list(self.sub_actions),
            "tier": self.tier,
            "composite": round(float(self.composite), 4),
            "impact": self.impact,
            "profile": self.profile,
            "reasons": list(self.reasons),
            "approval_id": self.approval_id,
            "expires_at": self.expires_at,
        }
