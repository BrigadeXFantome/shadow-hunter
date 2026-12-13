#!/usr/bin/env python3
"""Deterministic action planner for the mission OODA loop."""

from __future__ import annotations

from typing import Any, Iterable, List, Optional

from action_registry import ActionRegistry, ActionSpec
from skill_router import SkillRouter
from technique_card import TechniqueCard, catalog_for_registry


class Planner:
    def __init__(
        self,
        registry: Optional[ActionRegistry] = None,
        cards: Optional[Iterable[TechniqueCard]] = None,
        router: Optional[SkillRouter] = None,
    ):
        self.registry = registry or ActionRegistry()
        if router is not None:
            self.router = router
            self.cards = tuple(router.cards)
        else:
            self.cards = tuple(
                cards if cards is not None else catalog_for_registry(self.registry)
            )
            self.router = SkillRouter(self.registry, self.cards)

    @staticmethod
    def _completed(state: Any) -> set:
        return set(getattr(state, "completed_actions", []) or [])

    @staticmethod
    def _confirmed(findings: Iterable[Any]) -> bool:
        for finding in findings or []:
            if isinstance(finding, dict) and finding.get("status") == "Confirmed":
                return True
        return False

    @staticmethod
    def _human_authorized(state: Any, action: str = "EXPLOIT_OTHER") -> bool:
        if getattr(state, "human_authorization", None):
            return True
        wanted = str(action or "").strip().upper()
        for raw in getattr(state, "human_authorizations", []) or []:
            if not isinstance(raw, dict):
                continue
            authorization = raw.get("authorization") or {}
            if isinstance(authorization, dict):
                if authorization.get("scope") == "mission":
                    return True
                if wanted in [str(item).upper() for item in authorization.get("actions", [])]:
                    return True
            if str(raw.get("action", "")).strip().upper() == wanted:
                return True
        return False

    def _applicable(self, action: ActionSpec, state: Any, findings: List[dict]) -> bool:
        if action.action_id == "exploit.validate":
            if getattr(state, "no_exploit", False):
                return False
            if getattr(state, "safe_mode", False) and not self._human_authorized(state):
                return False
            return self._confirmed(findings)
        return True

    def _ordered_actions(
        self,
        state: Any,
        findings: List[Any],
        profile: Any = None,
        coverage: Any = None,
        *,
        include_terminal: bool = True,
    ) -> List[ActionSpec]:
        if coverage is None:
            return self.registry.all()
        decisions = self.router.candidates(
            profile,
            coverage,
            state,
            findings,
            include_terminal=include_terminal,
        )
        return [decision.action for decision in decisions]

    def next_action(
        self,
        state: Any,
        findings: Iterable[Any] = (),
        profile: Any = None,
        coverage: Any = None,
    ) -> Optional[ActionSpec]:
        completed = self._completed(state)
        findings_list = list(findings or [])

        for action in self._ordered_actions(
            state,
            findings_list,
            profile,
            coverage,
            include_terminal=True,
        ):
            if action.action_id in completed:
                continue
            if not self._applicable(action, state, findings_list):
                continue
            if action.terminal:
                previous = [item for item in completed if item != action.action_id]
                if previous or len(completed) > 0:
                    return action
                continue
            return action
        return None

    def pending_core(
        self,
        state: Any,
        findings: Iterable[Any] = (),
        profile: Any = None,
        coverage: Any = None,
    ) -> List[ActionSpec]:
        completed = self._completed(state)
        findings_list = list(findings or [])
        return [
            action
            for action in self._ordered_actions(
                state,
                findings_list,
                profile,
                coverage,
                include_terminal=False,
            )
            if action.action_id not in completed
            and not action.terminal
            and self._applicable(action, state, findings_list)
        ]
