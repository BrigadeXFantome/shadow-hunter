#!/usr/bin/env python3
"""Deterministic routing from technique cards to executable actions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from action_registry import ActionRegistry, ActionSpec
from technique_card import TechniqueCard, catalog_for_registry


@dataclass(frozen=True)
class RouteDecision:
    card: TechniqueCard
    action: ActionSpec
    reasons: Tuple[str, ...] = ()

    @property
    def technique_id(self) -> str:
        return self.card.technique_id

    @property
    def action_id(self) -> str:
        return self.action.action_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.card.technique_id,
            "name": self.card.name,
            "domain": self.card.domain,
            "phase": int(self.card.phase),
            "action_id": self.action.action_id,
            "risk_action": self.action.risk_action,
            "skills": list(self.card.skills),
            "priority": int(self.card.priority),
            "reasons": list(self.reasons),
        }


def _confirmed(findings: Iterable[Any]) -> bool:
    for finding in findings or []:
        if isinstance(finding, dict) and finding.get("status") == "Confirmed":
            return True
    return False


class SkillRouter:
    def __init__(
        self,
        registry: Optional[ActionRegistry] = None,
        cards: Optional[Iterable[TechniqueCard]] = None,
    ):
        self.registry = registry or ActionRegistry()
        self.cards = tuple(
            cards if cards is not None else catalog_for_registry(self.registry)
        )

    def _ordered(self) -> List[TechniqueCard]:
        return sorted(
            self.cards,
            key=lambda card: (card.phase, -card.priority, card.technique_id),
        )

    def _action(self, card: TechniqueCard) -> Optional[ActionSpec]:
        action = self.registry.get(card.action_id)
        if action is not None:
            return action
        return None

    @staticmethod
    def _progress(state: Any, coverage: Any) -> bool:
        completed = list(getattr(state, "completed_actions", []) or []) if state else []
        if completed:
            return True
        if coverage is not None and hasattr(coverage, "covered_actions"):
            return bool(coverage.covered_actions())
        return False

    def candidates(
        self,
        profile: Any = None,
        coverage: Any = None,
        state: Any = None,
        findings: Iterable[Any] = (),
        *,
        include_terminal: bool = True,
    ) -> List[RouteDecision]:
        findings_list = list(findings or [])
        has_confirmed = _confirmed(findings_list)
        progress = self._progress(state, coverage)
        decisions: List[RouteDecision] = []
        for card in self._ordered():
            action = self._action(card)
            if action is None:
                continue
            if coverage is not None and not coverage.available(card):
                continue
            if profile is not None and not card.applicable(profile):
                continue
            if card.terminal and not include_terminal:
                continue
            if card.terminal and not progress:
                continue
            if (card.requires_confirmed or action.requires_confirmed) and not has_confirmed:
                continue
            reasons = [
                f"phase={card.phase}",
                f"priority={card.priority}",
                f"coverage={coverage.status_for_technique(card.technique_id) if coverage is not None else 'unknown'}",
            ]
            if card.skills:
                reasons.append(f"skills={','.join(card.skills)}")
            if card.terminal:
                reasons.append("terminal")
            if card.requires_confirmed or action.requires_confirmed:
                reasons.append("confirmed finding available")
            if profile is not None and card.target_signals:
                reasons.append("target profile matched")
            decisions.append(RouteDecision(card, action, tuple(reasons)))
        return decisions

    def route(
        self,
        profile: Any = None,
        coverage: Any = None,
        state: Any = None,
        findings: Iterable[Any] = (),
        *,
        include_terminal: bool = True,
    ) -> Optional[RouteDecision]:
        decisions = self.candidates(
            profile,
            coverage,
            state,
            findings,
            include_terminal=include_terminal,
        )
        return decisions[0] if decisions else None

    def next_action(
        self,
        profile: Any = None,
        coverage: Any = None,
        state: Any = None,
        findings: Iterable[Any] = (),
        *,
        include_terminal: bool = True,
    ) -> Optional[ActionSpec]:
        decision = self.route(
            profile,
            coverage,
            state,
            findings,
            include_terminal=include_terminal,
        )
        return decision.action if decision is not None else None

    def plan(
        self,
        profile: Any = None,
        coverage: Any = None,
        state: Any = None,
        findings: Iterable[Any] = (),
    ) -> List[RouteDecision]:
        return self.candidates(
            profile,
            coverage,
            state,
            findings,
            include_terminal=True,
        )
