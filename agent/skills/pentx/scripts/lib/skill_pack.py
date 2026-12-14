#!/usr/bin/env python3
"""Selectable technique packs for stratified mission planning."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from action_registry import ActionRegistry, ActionSpec
from technique_card import TechniqueCard, catalog_for_registry


@dataclass(frozen=True)
class SkillPack:
    pack_id: str
    name: str
    description: str
    cards: Tuple[TechniqueCard, ...] = ()
    default: bool = False
    tags: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not str(self.pack_id).strip():
            raise ValueError("pack_id must not be empty")
        if not str(self.name).strip():
            raise ValueError("name must not be empty")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "name": self.name,
            "description": self.description,
            "default": bool(self.default),
            "tags": list(self.tags),
            "techniques": [card.technique_id for card in self.cards],
        }


def _card(
    technique_id: str,
    name: str,
    domain: str,
    phase: int,
    action_id: str,
    risk_action: str,
    *,
    signals: Tuple[str, ...] = (),
    skills: Tuple[str, ...] = (),
    priority: int = 50,
) -> TechniqueCard:
    return TechniqueCard(
        technique_id=technique_id,
        name=name,
        domain=domain,
        phase=phase,
        action_id=action_id,
        risk_action=risk_action,
        target_signals=signals,
        skills=skills,
        priority=priority,
        tags=("pack", domain),
    )


_WEB_CARDS = (
    _card(
        "web.http_surface",
        "HTTP surface review",
        "web",
        3,
        "web.http_surface",
        "VALIDATE",
        signals=("web",),
        skills=("web", "http"),
        priority=96,
    ),
    _card(
        "web.tls_posture",
        "TLS and transport posture",
        "web",
        3,
        "web.tls_posture",
        "SCAN",
        signals=("tls",),
        skills=("web", "tls"),
        priority=94,
    ),
    _card(
        "web.auth_flow",
        "Authentication flow validation",
        "web",
        3,
        "web.auth_flow",
        "VALIDATE",
        signals=("auth",),
        skills=("web", "authentication"),
        priority=86,
    ),
)

_API_CARDS = (
    _card(
        "api.schema",
        "API schema and endpoint discovery",
        "api",
        1,
        "api.schema",
        "SCAN",
        signals=("api",),
        skills=("api", "enumeration"),
        priority=97,
    ),
    _card(
        "api.authz",
        "API authorization validation",
        "api",
        3,
        "api.authz",
        "VALIDATE",
        signals=("api",),
        skills=("api", "authorization"),
        priority=88,
    ),
)

_CLOUD_CARDS = (
    _card(
        "cloud.metadata",
        "Cloud provider and metadata exposure",
        "cloud",
        1,
        "cloud.metadata",
        "SCAN",
        signals=("tech:aws", "tech:azure", "tech:gcp"),
        skills=("cloud", "recon"),
        priority=99,
    ),
    _card(
        "cloud.storage",
        "Cloud storage exposure",
        "cloud",
        2,
        "cloud.storage",
        "SCAN",
        signals=("tech:aws", "tech:azure", "tech:gcp"),
        skills=("cloud", "storage"),
        priority=89,
    ),
)

_INFRA_CARDS = (
    _card(
        "infra.remote_access",
        "Remote access service review",
        "infrastructure",
        2,
        "infra.remote_access",
        "SCAN",
        signals=("port:22", "port:445", "port:3389", "port:5985"),
        skills=("infrastructure", "remote-access"),
        priority=94,
    ),
    _card(
        "infra.network_services",
        "Network service inventory",
        "infrastructure",
        2,
        "infra.network_services",
        "SCAN",
        signals=("service:ssh", "service:smb", "service:rdp", "service:winrm"),
        skills=("infrastructure", "services"),
        priority=95,
    ),
)


def built_in_packs(registry: Optional[ActionRegistry] = None) -> Tuple[SkillPack, ...]:
    registry = registry or ActionRegistry()
    core = SkillPack(
        pack_id="core",
        name="Core mission",
        description="Default recon, validation, exploitation and reporting flow",
        cards=tuple(catalog_for_registry(registry)),
        default=True,
        tags=("default",),
    )
    return (
        core,
        SkillPack(
            pack_id="web",
            name="Web application",
            description="Executable HTTP surface, TLS and authentication techniques",
            cards=_WEB_CARDS,
            tags=("web",),
        ),
        SkillPack(
            pack_id="api",
            name="API",
            description="Executable API schema, endpoint and authorization techniques",
            cards=_API_CARDS,
            tags=("api",),
        ),
        SkillPack(
            pack_id="cloud",
            name="Cloud",
            description="Executable cloud provider, metadata and storage techniques",
            cards=_CLOUD_CARDS,
            tags=("cloud",),
        ),
        SkillPack(
            pack_id="infrastructure",
            name="Infrastructure",
            description="Executable remote access and network service techniques",
            cards=_INFRA_CARDS,
            tags=("infrastructure",),
        ),
    )


class SkillPackRegistry:
    def __init__(
        self,
        registry: Optional[ActionRegistry] = None,
        packs: Optional[Iterable[SkillPack]] = None,
    ):
        self.registry = registry or ActionRegistry()
        selected = tuple(packs) if packs is not None else built_in_packs(self.registry)
        self._packs: Dict[str, SkillPack] = {}
        for pack in selected:
            key = pack.pack_id.strip().lower()
            if key in self._packs:
                raise ValueError(f"duplicate skill pack: {pack.pack_id}")
            self._packs[key] = pack

    def ids(self) -> List[str]:
        return list(self._packs)

    def default_ids(self) -> List[str]:
        defaults = [pack.pack_id for pack in self._packs.values() if pack.default]
        if defaults:
            return defaults
        return ["core"] if "core" in self._packs else []

    def get(self, pack_id: Any) -> Optional[SkillPack]:
        return self._packs.get(str(pack_id or "").strip().lower())

    def resolve(self, pack_ids: Optional[Iterable[Any]] = None) -> List[str]:
        requested = [
            str(item or "").strip().lower()
            for item in (pack_ids or [])
            if str(item or "").strip()
        ]
        if not requested:
            requested = self.default_ids()
        if "all" in requested:
            resolved = self.ids()
        else:
            resolved = []
            for pack_id in requested:
                if pack_id not in self._packs:
                    available = ", ".join(self.ids())
                    raise ValueError(
                        f"unknown skill pack: {pack_id} (available: {available})"
                    )
                resolved.append(pack_id)
        if "core" in self._packs and "core" not in resolved:
            resolved.insert(0, "core")
        seen = set()
        ordered = []
        for pack_id in resolved:
            if pack_id not in seen:
                seen.add(pack_id)
                ordered.append(pack_id)
        return ordered

    def cards_for(self, pack_ids: Optional[Iterable[Any]] = None) -> List[TechniqueCard]:
        cards: List[TechniqueCard] = []
        seen = set()
        for pack_id in self.resolve(pack_ids):
            pack = self._packs[pack_id]
            for card in pack.cards:
                if card.technique_id in seen:
                    continue
                seen.add(card.technique_id)
                cards.append(card)
        return cards

    def actions_for(
        self,
        pack_ids: Optional[Iterable[Any]] = None,
    ) -> List[ActionSpec]:
        actions: Dict[str, ActionSpec] = {}
        for pack_id in self.resolve(pack_ids):
            pack = self._packs[pack_id]
            for card in pack.cards:
                action_id = card.action_id
                if action_id in self.registry or action_id in actions:
                    continue
                actions[action_id] = ActionSpec(
                    action_id=action_id,
                    phase=int(card.phase),
                    risk_action=card.risk_action,
                    description=card.name,
                    terminal=bool(card.terminal),
                    requires_confirmed=bool(card.requires_confirmed),
                    metadata={
                        "technique_id": card.technique_id,
                        "skill_pack": pack_id,
                    },
                )
        return list(actions.values())

    def describe(self) -> List[Dict[str, Any]]:
        return [self._packs[pack_id].to_dict() for pack_id in self.ids()]
