#!/usr/bin/env python3
"""Action catalogue for the default-first pentx mission loop."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from destruction_policy import DestructionPolicyError, profile_for_action


@dataclass(frozen=True)
class ActionSpec:
    action_id: str
    phase: int
    risk_action: str
    description: str
    terminal: bool = False
    requires_confirmed: bool = False
    requires_live_hosts: bool = False
    metadata: Dict[str, str] = field(default_factory=dict)
    destruction_profile: Optional[Any] = None

    def __post_init__(self) -> None:
        if self.destruction_profile is None:
            try:
                object.__setattr__(
                    self, "destruction_profile", profile_for_action(self.risk_action)
                )
            except DestructionPolicyError:
                object.__setattr__(self, "destruction_profile", None)

    def profile(self, policy: Any = None) -> Any:
        if policy is None and self.destruction_profile is not None:
            return self.destruction_profile
        return profile_for_action(self.risk_action, policy=policy)

    resolve_destruction_profile = profile


DEFAULT_ACTIONS = (
    ActionSpec(
        "recon.surface",
        1,
        "SCAN",
        "Discover assets, live hosts and exposed surface",
    ),
    ActionSpec(
        "scan.discovery",
        2,
        "SCAN",
        "Deep service and content discovery",
        requires_live_hosts=True,
    ),
    ActionSpec(
        "vuln.assess",
        3,
        "VALIDATE",
        "Validate vulnerabilities and capture proof-of-concept evidence",
    ),
    ActionSpec(
        "exploit.validate",
        4,
        "EXPLOIT_OTHER",
        "Perform approved exploitation validation and impact proof",
        requires_confirmed=True,
    ),
    ActionSpec(
        "report.generate",
        5,
        "PASSIVE",
        "Generate the consolidated mission report",
        terminal=True,
    ),
)


class ActionRegistry:
    def __init__(self, actions: Optional[Iterable[ActionSpec]] = None):
        self._actions: Dict[str, ActionSpec] = {}
        for action in actions or DEFAULT_ACTIONS:
            self.register(action)

    def register(self, action: ActionSpec) -> None:
        if not action.action_id:
            raise ValueError("action_id must not be empty")
        self._actions[action.action_id] = action

    def get(self, action_id: str) -> Optional[ActionSpec]:
        return self._actions.get(str(action_id))

    def profile_for(self, action_id: str, policy: Any = None) -> Any:
        action = self.get(action_id)
        if action is None:
            from destruction_policy import UnknownActionProfileError

            raise UnknownActionProfileError(f"unknown action: {action_id}")
        return action.profile(policy=policy)

    destruction_profile = profile_for

    def all(self) -> List[ActionSpec]:
        return sorted(self._actions.values(), key=lambda action: action.phase)

    def first(self) -> Optional[ActionSpec]:
        actions = self.all()
        return actions[0] if actions else None

    def __contains__(self, action_id: object) -> bool:
        return str(action_id) in self._actions
