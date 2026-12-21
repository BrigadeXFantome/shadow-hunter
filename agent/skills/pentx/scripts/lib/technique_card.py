#!/usr/bin/env python3
"""Deterministic technique cards used by the mission planner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from action_registry import ActionRegistry, ActionSpec
from destruction_policy import DestructionPolicyError, profile_for_action


CARD_VERSION = 1


_DEFAULT_META: Dict[str, Dict[str, Any]] = {
    "recon.surface": {
        "name": "Surface and asset reconnaissance",
        "domain": "discovery",
        "priority": 100,
        "skills": ("recon",),
        "effects": ("asset_discovery",),
    },
    "scan.discovery": {
        "name": "Service and content discovery",
        "domain": "discovery",
        "priority": 90,
        "skills": ("scan", "enumeration"),
        "effects": ("service_exposure", "content_discovery"),
    },
    "vuln.assess": {
        "name": "Vulnerability assessment and proof",
        "domain": "validation",
        "priority": 80,
        "skills": ("vulnerability-validation",),
        "effects": ("validated_finding",),
    },
    "exploit.validate": {
        "name": "Exploitation validation",
        "domain": "exploitation",
        "priority": 70,
        "skills": ("exploitation",),
        "effects": ("impact_proof",),
    },
    "report.generate": {
        "name": "Consolidated reporting",
        "domain": "reporting",
        "priority": 10,
        "skills": ("reporting",),
        "effects": ("report_artifact",),
    },
}


def _as_tuple(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


@dataclass(frozen=True)
class TechniqueCard:
    technique_id: str
    name: str
    domain: str
    phase: int
    action_id: str
    risk_action: str
    description: str = ""
    prerequisites: Tuple[str, ...] = ()
    required_capabilities: Tuple[str, ...] = ()
    target_signals: Tuple[str, ...] = ()
    produces_effects: Tuple[str, ...] = ()
    skills: Tuple[str, ...] = ()
    priority: int = 50
    terminal: bool = False
    requires_confirmed: bool = False
    executable: bool = True
    tags: Tuple[str, ...] = ()
    version: int = CARD_VERSION
    destruction_profile: Optional[Any] = None

    def __post_init__(self) -> None:
        if not str(self.technique_id).strip():
            raise ValueError("technique_id must not be empty")
        if not str(self.name).strip():
            raise ValueError("name must not be empty")
        if not str(self.domain).strip():
            raise ValueError("domain must not be empty")
        if not str(self.action_id).strip():
            raise ValueError("action_id must not be empty")
        try:
            phase = int(self.phase)
        except (TypeError, ValueError):
            raise ValueError("phase must be an integer")
        if phase < 0:
            raise ValueError("phase must be non-negative")
        if self.terminal and phase < 1:
            raise ValueError("terminal cards require a positive phase")
        if self.destruction_profile is None:
            try:
                object.__setattr__(
                    self, "destruction_profile", profile_for_action(self.risk_action)
                )
            except DestructionPolicyError:
                object.__setattr__(self, "destruction_profile", None)

    def resolve_destruction_profile(self, policy: Any = None) -> Any:
        if policy is None and self.destruction_profile is not None:
            return self.destruction_profile
        return profile_for_action(self.risk_action, policy=policy)

    @classmethod
    def from_action(cls, action: ActionSpec) -> "TechniqueCard":
        meta = _DEFAULT_META.get(action.action_id, {})
        return cls(
            technique_id=str(meta.get("technique_id", action.action_id)),
            name=str(meta.get("name", action.description or action.action_id)),
            domain=str(meta.get("domain", "custom")),
            phase=int(action.phase),
            action_id=str(action.action_id),
            risk_action=str(action.risk_action),
            description=str(action.description or ""),
            required_capabilities=_as_tuple(meta.get("required_capabilities")),
            target_signals=_as_tuple(meta.get("target_signals")),
            produces_effects=_as_tuple(meta.get("effects")),
            skills=_as_tuple(meta.get("skills")),
            priority=int(meta.get("priority", 50)),
            terminal=bool(action.terminal),
            requires_confirmed=bool(action.requires_confirmed),
            tags=("default",) if action.action_id in _DEFAULT_META else ("custom",),
            destruction_profile=getattr(action, "destruction_profile", None),
        )

    def applicable(self, profile: Any = None) -> bool:
        if not self.executable:
            return False
        if profile is None:
            return True
        if self.required_capabilities and not all(
            getattr(profile, "has_capability", lambda _: False)(name)
            for name in self.required_capabilities
        ):
            return False
        if self.target_signals and not any(
            self.signal_matches(profile, signal) for signal in self.target_signals
        ):
            return False
        return True

    def signal_matches(self, profile: Any, signal: Any) -> bool:
        text = str(signal or "").strip().lower()
        if not text:
            return False
        if text == "web":
            return bool(getattr(profile, "is_web", False))
        if text == "api":
            return "api" in list(getattr(profile, "auth_surfaces", []) or [])
        if text == "auth":
            return bool(getattr(profile, "auth_surfaces", []))
        if text == "waf":
            return bool(getattr(profile, "waf", []))
        if text == "cdn":
            return bool(getattr(profile, "cdn", []))
        if text == "tls":
            if str(getattr(profile, "scheme", "")).lower() == "https":
                return True
            services = list(getattr(profile, "services", []) or [])
            return any(
                bool(getattr(item, "tls", False))
                or int(getattr(item, "port", 0) or 0) in (443, 8443, 9443)
                for item in services
            )
        prefix, _, value = text.partition(":")
        value = value.strip()
        if not prefix or not value:
            return False
        if prefix == "tech":
            return bool(getattr(profile, "has_technology", lambda _: False)(value))
        if prefix == "capability":
            return bool(getattr(profile, "has_capability", lambda _: False)(value))
        if prefix == "effect":
            return value in list(getattr(profile, "capabilities", []) or [])
        if prefix == "service":
            services = list(getattr(profile, "services", []) or [])
            return any(
                value
                in (
                    f"{getattr(item, 'service', '')} {getattr(item, 'version', '')}"
                ).lower()
                for item in services
            )
        if prefix == "port":
            try:
                wanted = int(value)
            except ValueError:
                return False
            return wanted in [
                int(item)
                for item in (getattr(profile, "ports", []) or [])
                if str(item).isdigit()
            ] or any(
                int(getattr(item, "port", 0) or 0) == wanted
                for item in (getattr(profile, "services", []) or [])
            )
        if prefix == "scheme":
            return str(getattr(profile, "scheme", "")).lower() == value
        if prefix == "domain":
            host = str(getattr(profile, "host", "")).strip().lower()
            return bool(host) and (host == value or host.endswith(f".{value}"))
        return False

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "version": int(self.version),
            "technique_id": self.technique_id,
            "name": self.name,
            "domain": self.domain,
            "phase": int(self.phase),
            "action_id": self.action_id,
            "risk_action": self.risk_action,
            "description": self.description,
            "prerequisites": list(self.prerequisites),
            "required_capabilities": list(self.required_capabilities),
            "target_signals": list(self.target_signals),
            "produces_effects": list(self.produces_effects),
            "skills": list(self.skills),
            "priority": int(self.priority),
            "terminal": bool(self.terminal),
            "requires_confirmed": bool(self.requires_confirmed),
            "executable": bool(self.executable),
            "tags": list(self.tags),
        }
        if self.destruction_profile is not None:
            payload["destruction_profile"] = self.destruction_profile.to_dict()
        return payload


def catalog_for_registry(registry: Optional[ActionRegistry] = None) -> Tuple[TechniqueCard, ...]:
    active = registry or ActionRegistry()
    cards = [TechniqueCard.from_action(action) for action in active.all()]
    return tuple(
        sorted(cards, key=lambda card: (card.phase, -card.priority, card.technique_id))
    )


DEFAULT_TECHNIQUE_CARDS = catalog_for_registry()


def cards_by_action(cards: Iterable[TechniqueCard]) -> Dict[str, TechniqueCard]:
    return {card.action_id: card for card in cards}


def cards_by_domain(cards: Iterable[TechniqueCard]) -> Dict[str, List[TechniqueCard]]:
    grouped: Dict[str, List[TechniqueCard]] = {}
    for card in cards:
        grouped.setdefault(card.domain, []).append(card)
    return {
        domain: sorted(rows, key=lambda card: (card.phase, -card.priority))
        for domain, rows in sorted(grouped.items())
    }
