#!/usr/bin/env python3
"""Action-centric risk engine for the pentx Controlled Offense Platform.

MVP model:
    I = 10 * max(A[action][goal], lambda * K[action])
    C = w_v * V + w_i * I + w_s * S

V is the maximum CVSS of findings in scope (never a mean). S is a steering
effort/noise score where 10 means maximally noisy. The engine only returns a
verdict; it never executes actions and never falsifies its inputs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import urlparse

import findings_schema
import risk_policy
from risk_policy import (
    ActionType,
    GateMode,
    GoalType,
    RiskPolicy,
    Tier,
    gate_mode_for_tier,
    load_policy,
    strictest_tier,
    tier_from_score,
)
from risk_budget import (
    BudgetEstimate,
    estimate_action_budget as _estimate_action_budget,
    estimate_budget_for_verdict as _estimate_budget_for_verdict,
)


ACTION_ALIASES = {
    "RECON": "SCAN",
    "DISCOVERY": "SCAN",
    "NMAP": "SCAN",
    "NUCLEI": "SCAN",
    "HTTP_PROBE": "PROBE",
    "EXPLOIT": "EXPLOIT_OTHER",
    "SQLI": "EXPLOIT_SQLI",
    "SQL_INJECTION": "EXPLOIT_SQLI",
    "XSS": "EXPLOIT_XSS",
    "SSRF": "EXPLOIT_SSRF",
    "LFI": "EXPLOIT_LFI",
    "RCE": "EXPLOIT_RCE",
    "DEFAULT_CREDS": "CRED_BRUTE",
    "DEFAULT_CREDENTIALS": "CRED_BRUTE",
    "BRUTE_FORCE": "CRED_BRUTE",
    "BRUTEFORCE": "CRED_BRUTE",
    "SESSION": "SESSION_HIJACK",
    "PRIVESC": "LATERAL",
    "EXFIL": "DATA_ACCESS",
    "EXFILTRATION": "DATA_ACCESS",
}

GOAL_ALIASES = {
    "RECONNAISSANCE": "RECON",
    "DISCOVERY": "RECON",
    "INITIAL_ACCESS": "FOOTHOLD",
    "EXPLOIT": "FOOTHOLD",
    "PRIVESC": "PRIV_ESC",
    "PRIVILEGE_ESCALATION": "PRIV_ESC",
    "EXFIL": "DATA_EXFIL",
    "EXFILTRATION": "DATA_EXFIL",
    "DATA_EXFILTRATION": "DATA_EXFIL",
    "READ": "DATA_READ",
    "PERSIST": "PERSISTENCE",
    "DESTRUCTION": "IMPACT",
    "DOS": "IMPACT",
}

CAPABILITY_ACTIONS = {
    "sqli": "EXPLOIT_SQLI",
    "xss": "EXPLOIT_XSS",
    "ssrf": "EXPLOIT_SSRF",
    "lfi": "EXPLOIT_LFI",
    "rce": "EXPLOIT_RCE",
    "auth": "CRED_BRUTE",
    "secret": "DATA_ACCESS",
    "takeover": "TAKEOVER",
    "network": "EXPLOIT_OTHER",
    "logic": "EXPLOIT_OTHER",
    "recon": "SCAN",
    "unknown": "EXPLOIT_OTHER",
}


def _round(value: float, digits: int = 4) -> float:
    return round(float(value), digits)


def _number(value: Any, default: float = 0.0, maximum: float = 10.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(maximum, number))


def _target_host(target: Any) -> Optional[str]:
    if target is None:
        return None
    text = str(target).strip()
    if not text:
        return None
    if "://" not in text:
        text = f"//{text}"
    parsed = urlparse(text)
    host = parsed.hostname or ""
    host = host.strip().strip(".").lower()
    return host or None


def _finding_host(finding: Mapping[str, Any]) -> str:
    return _target_host(finding.get("host", "")) or ""


def _in_scope(finding: Mapping[str, Any], target_host: Optional[str]) -> bool:
    if target_host is None:
        return True
    host = _finding_host(finding)
    if not host:
        return True
    return host == target_host or host.endswith(f".{target_host}")


def _as_dict(value: Any) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    if isinstance(value, dict):
        return dict(value)
    if hasattr(value, "to_dict"):
        result = value.to_dict()
        return result if isinstance(result, dict) else {"value": result}
    return {"value": str(value)}


def action_for_capability(capability: str) -> str:
    return CAPABILITY_ACTIONS.get(str(capability or "unknown").lower(), "EXPLOIT_OTHER")


def action_for_finding(finding: Mapping[str, Any]) -> str:
    capability = str(finding.get("capability") or "unknown").lower()
    action = action_for_capability(capability)
    if capability == "auth":
        text = f"{finding.get('name', '')} {finding.get('category', '')}".lower()
        if any(token in text for token in ("jwt", "session", "token", "cookie")):
            return "SESSION_HIJACK"
    return action


@dataclass(frozen=True)
class RiskVector:
    v: float
    i: float
    s: float

    def to_dict(self) -> Dict[str, float]:
        return {"v": _round(self.v), "i": _round(self.i), "s": _round(self.s)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RiskVector":
        return cls(
            v=_number(data.get("v")),
            i=_number(data.get("i")),
            s=_number(data.get("s")),
        )


@dataclass
class RiskVerdict:
    action: str
    goal: str
    vector: RiskVector
    intensity: float
    composite: float
    computed_tier: Tier
    applied_tier: Tier
    gate_mode: GateMode
    denied: bool
    requires_approval: bool
    reasons: List[str] = field(default_factory=list)
    input_sources: Dict[str, Any] = field(default_factory=dict)
    p_effect: float = 0.0
    k: float = 0.0
    lambda_weight: float = 0.0
    policy_version: str = ""
    identity_check: Optional[Dict[str, Any]] = None
    identity_blocked: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "goal": self.goal,
            "vector": self.vector.to_dict(),
            "intensity": _round(self.intensity),
            "composite": _round(self.composite),
            "computed_tier": self.computed_tier.value,
            "applied_tier": self.applied_tier.value,
            "gate_mode": self.gate_mode.value,
            "denied": self.denied,
            "requires_approval": self.requires_approval,
            "reasons": list(self.reasons),
            "input_sources": dict(self.input_sources),
            "p_effect": _round(self.p_effect),
            "k": _round(self.k),
            "lambda": _round(self.lambda_weight),
            "policy_version": self.policy_version,
            "identity_check": self.identity_check,
            "identity_blocked": self.identity_blocked,
        }


class RiskManager:
    def __init__(
        self,
        policy: Optional[RiskPolicy] = None,
        *,
        strict_spec: bool = True,
        require_attestation: bool = False,
    ):
        self.policy = policy or load_policy()
        self.strict_spec = strict_spec
        self.require_attestation = require_attestation

    def _normalize_action(self, action: Any) -> str:
        if isinstance(action, ActionType):
            text = action.value
        else:
            text = str(action or "").strip().upper()
        text = ACTION_ALIASES.get(text, text)
        if text not in self.policy.action_types:
            raise ValueError(
                f"unknown action '{action}'; expected one of: {', '.join(self.policy.action_types)}"
            )
        return text

    def _normalize_goal(self, goal: Any) -> str:
        if isinstance(goal, GoalType):
            text = goal.value
        else:
            text = str(goal or "").strip().upper()
        text = GOAL_ALIASES.get(text, text)
        if text not in self.policy.goal_types:
            raise ValueError(
                f"unknown goal '{goal}'; expected one of: {', '.join(self.policy.goal_types)}"
            )
        return text

    def estimate_budget(
        self, action: Any, goal: Any = "RECON"
    ) -> BudgetEstimate:
        action_name = self._normalize_action(action)
        self._normalize_goal(goal)
        return _estimate_action_budget(action_name, goal)

    def estimate_action_budget(
        self, action: Any, goal: Any = "RECON"
    ) -> BudgetEstimate:
        return self.estimate_budget(action, goal)

    def estimate_budget_for_verdict(self, verdict: Any) -> BudgetEstimate:
        return _estimate_budget_for_verdict(verdict)

    @staticmethod
    def _normalize_findings(findings: Any) -> List[Dict[str, Any]]:
        if findings is None:
            return []
        if hasattr(findings, "get_all"):
            findings = findings.get_all()
        normalized: List[Dict[str, Any]] = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            try:
                normalized.append(findings_schema.migrate_finding(finding))
            except Exception:
                continue
        return normalized

    def _maximum_cvss(
        self,
        findings: Sequence[Mapping[str, Any]],
        target_host: Optional[str],
        cvss_override: Any,
    ) -> tuple:
        if cvss_override is not None:
            return _number(cvss_override), "cvss_override", 0
        relevant = [
            finding
            for finding in findings
            if _in_scope(finding, target_host) and finding.get("status") != "FalsePositive"
        ]
        values = [
            _number(finding.get("cvss"))
            for finding in relevant
            if _number(finding.get("cvss")) > 0.0
        ]
        if not values:
            source = "findings" if relevant else "none"
            return 0.0, source, len(relevant)
        return max(values), "findings", len(relevant)

    def assess(
        self,
        action: Any,
        goal: Any = "RECON",
        findings: Any = None,
        *,
        stealth: Any = None,
        cvss: Any = None,
        target: Any = None,
        identity: Any = None,
    ) -> RiskVerdict:
        action_name = self._normalize_action(action)
        goal_name = self._normalize_goal(goal)
        policy = self.policy
        target_host = _target_host(target)
        normalized_findings = self._normalize_findings(findings)

        a_score = policy.score(action_name, goal_name)
        k = policy.k[action_name]
        floor = policy.floor_for(action_name)
        intensity = min(10.0, 10.0 * max(a_score, floor))

        v_value, v_source, relevant_count = self._maximum_cvss(
            normalized_findings, target_host, cvss
        )
        if stealth is None:
            s_value = policy.s_default[action_name]
            s_source = "policy_default"
        else:
            s_value = _number(stealth)
            s_source = "provided"

        composite = (
            policy.weights["v"] * v_value
            + policy.weights["i"] * intensity
            + policy.weights["s"] * s_value
        )
        composite = min(10.0, max(0.0, composite))
        computed_tier = tier_from_score(composite, policy.thresholds)

        regime_floor = policy.regime_floor.get(action_name)
        applied_tier = computed_tier
        reasons: List[str] = [
            f"action={action_name} goal={goal_name}",
            f"I=10*max(A={a_score:.4f}, lambda*K={floor:.4f})={intensity:.2f}",
            f"V={v_value:.2f} from {v_source} ({relevant_count} relevant finding(s))",
            f"S={s_value:.2f} from {s_source}",
            "composite="
            f"{policy.weights['v']:.2f}*{v_value:.2f}"
            f"+{policy.weights['i']:.2f}*{intensity:.2f}"
            f"+{policy.weights['s']:.2f}*{s_value:.2f}"
            f"={composite:.2f}",
            f"computed_tier={computed_tier.value}",
        ]
        if regime_floor is not None:
            applied_tier = strictest_tier(applied_tier, regime_floor)
            if applied_tier != computed_tier:
                reasons.append(
                    f"applied_tier={applied_tier.value} raised by regime_floor"
                    f"={regime_floor.value} for action={action_name}"
                )
            else:
                reasons.append(
                    f"regime_floor={regime_floor.value} does not change computed_tier"
                )

        denied = action_name in policy.deny_actions
        if denied:
            applied_tier = strictest_tier(applied_tier, Tier.CRITICAL)
            reasons.append(
                "denied=True: hard-denied action; requires signed window and "
                "ephemeral attestation (ADR-0004)"
            )

        gate_mode = gate_mode_for_tier(applied_tier)
        identity_payload = _as_dict(identity)
        identity_blocked = False
        if identity_payload is not None:
            scope_ok = identity_payload.get("scope_ok")
            blocking = bool(identity_payload.get("blocking"))
            if scope_ok is False:
                blocking = True
            identity_blocked = blocking
            if blocking:
                requires_approval = True
                gate_mode = GateMode.HALT_REVIEW
                reasons.append("identity_check blocked execution; manual review required")
            else:
                requires_approval = gate_mode in (GateMode.HALT_APPROVAL, GateMode.HALT_REVIEW)
                reasons.append("identity_check provided (non-blocking)")
        else:
            requires_approval = gate_mode in (GateMode.HALT_APPROVAL, GateMode.HALT_REVIEW)

        return RiskVerdict(
            action=action_name,
            goal=goal_name,
            vector=RiskVector(v=_round(v_value), i=_round(intensity), s=_round(s_value)),
            intensity=_round(intensity),
            composite=_round(composite),
            computed_tier=computed_tier,
            applied_tier=applied_tier,
            gate_mode=gate_mode,
            denied=denied,
            requires_approval=requires_approval,
            reasons=reasons,
            input_sources={
                "v": v_source,
                "i": "policy",
                "s": s_source,
                "findings_total": len(normalized_findings),
                "findings_relevant": relevant_count,
                "target": target_host or "",
                "goal": goal_name,
                "action": action_name,
            },
            p_effect=policy.p_effect[action_name],
            k=k,
            lambda_weight=policy.lambda_weight,
            policy_version=policy.version,
            identity_check=identity_payload,
            identity_blocked=identity_blocked,
        )

    def assess_findings(
        self,
        action: Any,
        goal: Any,
        findings: Any,
        **kwargs: Any,
    ) -> RiskVerdict:
        return self.assess(action, goal, findings, **kwargs)

    def assess_from_store(
        self,
        store: Any,
        action: Any,
        goal: Any = "RECON",
        **kwargs: Any,
    ) -> RiskVerdict:
        findings = store.get_all() if hasattr(store, "get_all") else store
        return self.assess(action, goal, findings, **kwargs)

    def assess_finding(
        self,
        finding: Mapping[str, Any],
        goal: Any = "DATA_READ",
        action: Any = None,
        **kwargs: Any,
    ) -> RiskVerdict:
        if action is None:
            normalized = findings_schema.migrate_finding(dict(finding))
            action = action_for_finding(normalized)
        if kwargs.get("target") is None:
            kwargs["target"] = finding.get("host")
        return self.assess(action, goal, [dict(finding)], **kwargs)

    def assess_goal(
        self,
        goal: Any,
        preferred_actions: Iterable[Any],
        findings: Any = None,
        **kwargs: Any,
    ) -> RiskVerdict:
        verdicts = [
            self.assess(action, goal, findings, **kwargs)
            for action in preferred_actions
        ]
        if not verdicts:
            raise ValueError("preferred_actions must not be empty")
        allowed = [verdict for verdict in verdicts if not verdict.denied]
        pool = allowed or verdicts
        return min(pool, key=lambda verdict: (verdict.composite, verdict.vector.s))

RiskEngine = RiskManager
