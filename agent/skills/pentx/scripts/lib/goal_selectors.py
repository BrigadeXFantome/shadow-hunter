#!/usr/bin/env python3
"""Structured, deterministic goal selectors for the pentx planner."""

from __future__ import annotations

from collections.abc import Iterable as IterableABC
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from asset_graph import NODE_TYPES
from graph_events import ensure_no_secrets, require_text


GOAL_SELECTOR_VERSION = "1.0"
MAX_SELECTOR_ID_LENGTH = 128
MAX_TARGET_ID_LENGTH = 256
MAX_RATIONALE_LENGTH = 512

DEFAULT_GOAL_PRIORITY = 50
MIN_GOAL_PRIORITY = 0
MAX_GOAL_PRIORITY = 100
DEFAULT_MAX_RISK_TIER = 3
MIN_RISK_TIER = 0
MAX_RISK_TIER = 3


class GoalSelectorError(ValueError):
    """Raised when goal selector data is invalid or unsupported."""

    reason_code = "goal_selector_invalid"


class GoalKind(str, Enum):
    """Closed set of goals the planner can select."""

    REDUCE_UNCERTAINTY = "reduce_uncertainty"
    VALIDATE_IMPACT = "validate_impact"
    PROVE_IDENTITY = "prove_identity"
    PROVE_SERVICE_EXPOSURE = "prove_service_exposure"
    MAP_SERVICE = "map_service"
    DISCOVER_NEIGHBORS = "discover_neighbors"


GOAL_TARGET_TYPES: Mapping[GoalKind, frozenset[str]] = MappingProxyType(
    {
        GoalKind.REDUCE_UNCERTAINTY: NODE_TYPES,
        GoalKind.VALIDATE_IMPACT: frozenset(
            {"Data", "BusinessAsset", "Service", "Host", "Endpoint", "Finding"}
        ),
        GoalKind.PROVE_IDENTITY: frozenset({"Identity"}),
        GoalKind.PROVE_SERVICE_EXPOSURE: frozenset({"Service", "Endpoint", "Host"}),
        GoalKind.MAP_SERVICE: frozenset({"Service", "Host", "Endpoint"}),
        GoalKind.DISCOVER_NEIGHBORS: frozenset(
            {"Host", "Service", "Identity", "Data", "BusinessAsset", "Endpoint"}
        ),
    }
)

CONFLICTING_KIND_PAIRS: frozenset[frozenset[GoalKind]] = frozenset(
    frozenset((GoalKind.VALIDATE_IMPACT, kind))
    for kind in GoalKind
    if kind is not GoalKind.VALIDATE_IMPACT
)

_REJECTION_REASONS = frozenset({"duplicate_goal_kind", "incompatible_goal_kinds"})
_RESOLUTIONS = frozenset({"higher_priority", "stable_tie_break", "operator_override"})


def _text(value: Any, name: str, *, maximum: int) -> str:
    try:
        parsed = require_text(value, name, max_length=maximum)
        ensure_no_secrets(parsed)
    except Exception as exc:
        raise GoalSelectorError(str(exc)) from exc
    return parsed


def _optional_text(value: Any, name: str, *, maximum: int) -> str:
    if value is None:
        return ""
    if value == "":
        return ""
    return _text(value, name, maximum=maximum)


def _integer(value: Any, name: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise GoalSelectorError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise GoalSelectorError(f"{name} is outside the allowed range")
    return int(value)


def _goal_kind(value: Any) -> GoalKind:
    if isinstance(value, GoalKind):
        return value
    if not isinstance(value, str):
        raise GoalSelectorError("kind must be a string")
    try:
        return GoalKind(value)
    except ValueError as exc:
        raise GoalSelectorError(f"unsupported goal kind: {value}") from exc


def _target_type(value: Any) -> str:
    parsed = _text(value, "target_type", maximum=64)
    if parsed not in NODE_TYPES:
        raise GoalSelectorError(f"unsupported target_type: {parsed}")
    return parsed


@dataclass(frozen=True)
class GoalSelector:
    """One structured planner goal bound to a graph target."""

    selector_id: str
    kind: GoalKind
    target_type: str
    target_id: str
    priority: int = DEFAULT_GOAL_PRIORITY
    max_risk_tier: int = DEFAULT_MAX_RISK_TIER

    def __post_init__(self) -> None:
        selector_id = _text(
            self.selector_id,
            "selector_id",
            maximum=MAX_SELECTOR_ID_LENGTH,
        )
        kind = _goal_kind(self.kind)
        target_type = _target_type(self.target_type)
        target_id = _text(
            self.target_id,
            "target_id",
            maximum=MAX_TARGET_ID_LENGTH,
        )
        priority = _integer(
            self.priority,
            "priority",
            minimum=MIN_GOAL_PRIORITY,
            maximum=MAX_GOAL_PRIORITY,
        )
        max_risk_tier = _integer(
            self.max_risk_tier,
            "max_risk_tier",
            minimum=MIN_RISK_TIER,
            maximum=MAX_RISK_TIER,
        )
        allowed = GOAL_TARGET_TYPES[kind]
        if target_type not in allowed:
            raise GoalSelectorError(
                f"target_type {target_type} is not valid for goal kind {kind.value}"
            )
        object.__setattr__(self, "selector_id", selector_id)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "target_type", target_type)
        object.__setattr__(self, "target_id", target_id)
        object.__setattr__(self, "priority", priority)
        object.__setattr__(self, "max_risk_tier", max_risk_tier)

    @property
    def target_key(self) -> Tuple[str, str]:
        return (self.target_type, self.target_id)

    @classmethod
    def from_value(cls, value: Any) -> "GoalSelector":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise GoalSelectorError("goal selector must be an object")
        allowed = {name for name in cls.__dataclass_fields__}
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise GoalSelectorError(f"unknown goal selector field: {unknown[0]}")
        required = ("selector_id", "kind", "target_type", "target_id")
        missing = [name for name in required if name not in value]
        if missing:
            raise GoalSelectorError(f"goal selector missing field: {missing[0]}")
        cleaned = {key: value[key] for key in allowed if key in value}
        try:
            return cls(**cleaned)
        except GoalSelectorError:
            raise
        except Exception as exc:
            raise GoalSelectorError(str(exc)) from exc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "selector_id": self.selector_id,
            "kind": self.kind.value,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "priority": self.priority,
            "max_risk_tier": self.max_risk_tier,
        }


@dataclass(frozen=True)
class GoalRejection:
    """Explicit record explaining why a selector lost a conflict."""

    selector_id: str
    reason: str
    conflicting_selector_id: str
    resolution: str

    def __post_init__(self) -> None:
        selector_id = _text(
            self.selector_id,
            "selector_id",
            maximum=MAX_SELECTOR_ID_LENGTH,
        )
        conflicting_selector_id = _text(
            self.conflicting_selector_id,
            "conflicting_selector_id",
            maximum=MAX_SELECTOR_ID_LENGTH,
        )
        reason = _text(self.reason, "reason", maximum=64)
        resolution = _text(self.resolution, "resolution", maximum=64)
        if reason not in _REJECTION_REASONS:
            raise GoalSelectorError(f"unsupported rejection reason: {reason}")
        if resolution not in _RESOLUTIONS:
            raise GoalSelectorError(f"unsupported conflict resolution: {resolution}")
        object.__setattr__(self, "selector_id", selector_id)
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "conflicting_selector_id", conflicting_selector_id)
        object.__setattr__(self, "resolution", resolution)

    def to_dict(self) -> Dict[str, str]:
        return {
            "selector_id": self.selector_id,
            "reason": self.reason,
            "conflicting_selector_id": self.conflicting_selector_id,
            "resolution": self.resolution,
        }


@dataclass(frozen=True)
class GoalSelection:
    """Deterministic result of selecting non-conflicting planner goals."""

    selected: Tuple[GoalSelector, ...]
    rejected: Tuple[GoalRejection, ...] = ()
    override_applied: bool = False
    override_selector_id: str = ""
    rationale: str = ""
    version: str = GOAL_SELECTOR_VERSION

    def __post_init__(self) -> None:
        selected = tuple(self.selected)
        rejected = tuple(self.rejected)
        if any(not isinstance(item, GoalSelector) for item in selected):
            raise GoalSelectorError("selected goals must contain GoalSelector values")
        if any(not isinstance(item, GoalRejection) for item in rejected):
            raise GoalSelectorError("rejected goals must contain GoalRejection values")
        version = _text(self.version, "version", maximum=32)
        if version != GOAL_SELECTOR_VERSION:
            raise GoalSelectorError(f"unsupported goal selection version: {version}")
        if type(self.override_applied) is not bool:
            raise GoalSelectorError("override_applied must be a boolean")
        override_selector_id = _optional_text(
            self.override_selector_id,
            "override_selector_id",
            maximum=MAX_SELECTOR_ID_LENGTH,
        )
        if self.override_applied and not override_selector_id:
            raise GoalSelectorError(
                "override_selector_id is required when override_applied is true"
            )
        if override_selector_id and not self.override_applied:
            raise GoalSelectorError(
                "override_applied must be true when override_selector_id is set"
            )
        rationale = _optional_text(
            self.rationale,
            "rationale",
            maximum=MAX_RATIONALE_LENGTH,
        )
        selected_ids = [item.selector_id for item in selected]
        rejected_ids = [item.selector_id for item in rejected]
        if len(set(selected_ids)) != len(selected_ids):
            raise GoalSelectorError("selected goals contain duplicate selector IDs")
        if len(set(rejected_ids)) != len(rejected_ids):
            raise GoalSelectorError("rejected goals contain duplicate selector IDs")
        if set(selected_ids) & set(rejected_ids):
            raise GoalSelectorError("a selector cannot be both selected and rejected")
        object.__setattr__(self, "selected", selected)
        object.__setattr__(self, "rejected", rejected)
        object.__setattr__(self, "override_selector_id", override_selector_id)
        object.__setattr__(self, "rationale", rationale)
        object.__setattr__(self, "version", version)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "selected": [item.to_dict() for item in self.selected],
            "rejected": [item.to_dict() for item in self.rejected],
            "override_applied": self.override_applied,
            "override_selector_id": self.override_selector_id,
            "rationale": self.rationale,
        }


def _same_target(left: GoalSelector, right: GoalSelector) -> bool:
    return left.target_key == right.target_key


def _conflict_reason(left: GoalSelector, right: GoalSelector) -> str:
    if left.kind is right.kind:
        return "duplicate_goal_kind"
    return "incompatible_goal_kinds"


def _goals_conflict(left: GoalSelector, right: GoalSelector) -> bool:
    if not _same_target(left, right):
        return False
    if left.kind is right.kind:
        return True
    return frozenset((left.kind, right.kind)) in CONFLICTING_KIND_PAIRS


class GoalSelectorSet:
    """Validated, immutable set of goal selectors with deterministic selection."""

    def __init__(self, selectors: Iterable[Any] = ()) -> None:
        if isinstance(selectors, (str, bytes, Mapping)) or not isinstance(
            selectors, IterableABC
        ):
            raise GoalSelectorError("goal selectors must be an iterable of objects")
        parsed = []
        seen = set()
        for raw in selectors:
            selector = GoalSelector.from_value(raw)
            if selector.selector_id in seen:
                raise GoalSelectorError(
                    f"duplicate selector_id: {selector.selector_id}"
                )
            seen.add(selector.selector_id)
            parsed.append(selector)
        parsed.sort(key=lambda item: (-item.priority, item.selector_id))
        self._selectors = tuple(parsed)

    @property
    def selectors(self) -> Tuple[GoalSelector, ...]:
        return self._selectors

    def __len__(self) -> int:
        return len(self._selectors)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, GoalSelectorSet):
            return NotImplemented
        return self._selectors == other._selectors

    def __hash__(self) -> int:
        return hash(self._selectors)

    @classmethod
    def from_value(cls, value: Any) -> "GoalSelectorSet":
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            allowed = {"version", "selectors"}
            unknown = sorted(str(key) for key in value if str(key) not in allowed)
            if unknown:
                raise GoalSelectorError(
                    f"unknown goal selector set field: {unknown[0]}"
                )
            version = value.get("version", GOAL_SELECTOR_VERSION)
            if version != GOAL_SELECTOR_VERSION:
                raise GoalSelectorError(
                    f"unsupported goal selector version: {version}"
                )
            raw = value.get("selectors", [])
        else:
            raw = value
        if isinstance(raw, (str, bytes, Mapping)) or not isinstance(
            raw, IterableABC
        ):
            raise GoalSelectorError("goal selectors must be an iterable of objects")
        return cls(raw)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": GOAL_SELECTOR_VERSION,
            "selectors": [item.to_dict() for item in self._selectors],
        }

    def select(self, *, override_selector_id: Optional[str] = None) -> GoalSelection:
        override_id = ""
        if override_selector_id is not None:
            override_id = _text(
                override_selector_id,
                "override_selector_id",
                maximum=MAX_SELECTOR_ID_LENGTH,
            )
            if not any(
                item.selector_id == override_id for item in self._selectors
            ):
                raise GoalSelectorError(
                    f"override selector_id not found: {override_id}"
                )
        ordered = sorted(
            self._selectors,
            key=lambda item: (
                0 if item.selector_id == override_id else 1,
                -item.priority,
                item.selector_id,
            ),
        )
        selected: List[GoalSelector] = []
        rejected: List[GoalRejection] = []
        for selector in ordered:
            conflicts = [chosen for chosen in selected if _goals_conflict(chosen, selector)]
            if not conflicts:
                selected.append(selector)
                continue
            blocker = conflicts[0]
            if override_id and blocker.selector_id == override_id:
                resolution = "operator_override"
            elif blocker.priority > selector.priority:
                resolution = "higher_priority"
            else:
                resolution = "stable_tie_break"
            rejected.append(
                GoalRejection(
                    selector_id=selector.selector_id,
                    reason=_conflict_reason(blocker, selector),
                    conflicting_selector_id=blocker.selector_id,
                    resolution=resolution,
                )
            )
        if not selected and not rejected:
            rationale = "no goal selectors"
        else:
            parts = [f"selected {len(selected)} goal(s)"]
            if override_id:
                parts.append(f"operator_override={override_id}")
            if rejected:
                parts.append(f"rejected {len(rejected)} conflicting goal(s)")
            rationale = "; ".join(parts)
        return GoalSelection(
            selected=tuple(selected),
            rejected=tuple(rejected),
            override_applied=bool(override_id),
            override_selector_id=override_id,
            rationale=rationale,
        )


def select_goals(
    selectors: Any,
    *,
    override_selector_id: Optional[str] = None,
) -> GoalSelection:
    """Validate selectors and return the deterministic selection result."""

    return GoalSelectorSet.from_value(selectors).select(
        override_selector_id=override_selector_id
    )
