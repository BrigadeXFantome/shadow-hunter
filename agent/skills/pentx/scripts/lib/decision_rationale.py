#!/usr/bin/env python3
"""Versioned, fail-closed rationale records for planner decisions."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Tuple

from business_impact import (
    BusinessImpactError,
    ImpactWeightingTrace,
)
from goal_selectors import GoalSelector, GoalSelectorError
from graph_events import ensure_no_secrets, require_text, validate_json_value
from path_search import (
    PathSearchError,
    PathSearchResult,
    PathStep,
    PrunedEdge,
    SearchPath,
)


DECISION_RATIONALE_VERSION = "1.2"
SUPPORTED_DECISION_RATIONALE_VERSIONS = frozenset({"1.0", "1.1", "1.2"})
IMPACT_WEIGHTING_RATIONALE_VERSION = "1.2"
MAX_ACTION_ID_LENGTH = 256
MAX_TARGET_LENGTH = 2048
MAX_REASON_LENGTH = 64
MAX_RATIONALE_LENGTH = 4096
MAX_VERSION_LENGTH = 128
MAX_POLICY_VERSION_LENGTH = 64
MAX_SCOPE_LENGTH = 16384
MAX_STEPS = 1000
MAX_COST = 1_000_000_000_000.0

ACTION_REJECTION_REASONS = frozenset(
    {
        "destruction_profile_missing",
        "capability_unavailable",
        "not_applicable",
        "invalid_min_confidence",
        "confidence_below_minimum",
        "detection_score_exceeded",
        "requests_budget_exceeded",
        "concurrency_budget_exceeded",
        "destructive_budget_exceeded",
        "cost_unavailable",
        "later_phase",
        "lower_expected_value",
        "higher_risk_at_equal_value",
        "higher_expected_cost",
        "action_id_tie_break",
        "no_alternative_feasible",
    }
)
PATH_REJECTION_REASONS = frozenset(
    {
        "higher_path_cost",
        "more_hops_at_equal_cost",
        "path_id_tie_break",
    }
)
REJECTION_REASONS = ACTION_REJECTION_REASONS | PATH_REJECTION_REASONS
FALLBACK_REASON_PRIORITY = (
    "graph_degraded",
    "planner_decision_budget",
    "cost_unavailable",
    "path_limit_exceeded",
    "invalid_policy",
    "invalid_detection_score",
    "invalid_value_metadata",
    "invalid_confidence_metadata",
    "degraded_mode",
)
FALLBACK_REASONS = frozenset(FALLBACK_REASON_PRIORITY)


class DecisionRationaleError(ValueError):
    """Raised when a decision rationale is invalid or internally inconsistent."""

    reason_code = "decision_rationale_invalid"


def _text(
    value: Any,
    name: str,
    *,
    maximum: int,
    allow_empty: bool = False,
) -> str:
    try:
        parsed = require_text(
            value,
            name,
            max_length=maximum,
            allow_empty=allow_empty,
        )
        ensure_no_secrets(parsed)
    except Exception as exc:
        raise DecisionRationaleError(str(exc)) from exc
    return parsed


def _optional_text(value: Any, name: str, *, maximum: int) -> str:
    if value is None or value == "":
        return ""
    return _text(value, name, maximum=maximum)


def _integer(
    value: Any,
    name: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int:
        raise DecisionRationaleError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise DecisionRationaleError(f"{name} is outside the allowed range")
    return int(value)


def _optional_integer(
    value: Any,
    name: str,
    *,
    minimum: int,
    maximum: int,
) -> Optional[int]:
    if value is None:
        return None
    return _integer(value, name, minimum=minimum, maximum=maximum)


def _number(
    value: Any,
    name: str,
    *,
    minimum: float,
    maximum: Optional[float] = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DecisionRationaleError(f"{name} must be numeric")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < minimum:
        raise DecisionRationaleError(f"{name} is outside the allowed range")
    if maximum is not None and parsed > maximum:
        raise DecisionRationaleError(f"{name} is outside the allowed range")
    return parsed


def _optional_number(
    value: Any,
    name: str,
    *,
    minimum: float,
    maximum: Optional[float] = None,
) -> Optional[float]:
    if value is None:
        return None
    return _number(value, name, minimum=minimum, maximum=maximum)


def _sorted_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _sorted_json(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_sorted_json(item) for item in value]
    return value


def _normalize_json_mapping(value: Any, name: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise DecisionRationaleError(f"{name} must be an object")
    raw = dict(value)
    try:
        validate_json_value(raw)
        ensure_no_secrets(raw)
    except Exception as exc:
        raise DecisionRationaleError(f"{name} is invalid") from exc
    return _sorted_json(raw)


def _search_path_from_value(raw: Any) -> SearchPath:
    if isinstance(raw, SearchPath):
        return raw
    if not isinstance(raw, Mapping):
        raise DecisionRationaleError("path must be an object")
    allowed = {"node_ids", "edge_ids", "steps", "total_cost", "hops"}
    unknown = sorted(str(key) for key in raw if str(key) not in allowed)
    if unknown:
        raise DecisionRationaleError(f"unknown path field: {unknown[0]}")
    required = ("node_ids", "edge_ids", "steps", "total_cost")
    missing = [key for key in required if key not in raw]
    if missing:
        raise DecisionRationaleError(f"path missing field: {missing[0]}")
    node_ids = raw.get("node_ids")
    edge_ids = raw.get("edge_ids")
    steps_raw = raw.get("steps")
    if not isinstance(node_ids, (list, tuple)) or not isinstance(
        edge_ids, (list, tuple)
    ):
        raise DecisionRationaleError("path node_ids and edge_ids must be lists")
    if not isinstance(steps_raw, (list, tuple)):
        raise DecisionRationaleError("path steps must be a list")
    if len(steps_raw) > MAX_STEPS:
        raise DecisionRationaleError("path has too many steps")
    hops = raw.get("hops")
    if hops is not None:
        hops_value = _integer(hops, "hops", minimum=0, maximum=MAX_STEPS)
        if hops_value != len(edge_ids):
            raise DecisionRationaleError("path hops does not match edge_ids")
    steps = []
    for item in steps_raw:
        if isinstance(item, PathStep):
            steps.append(item)
            continue
        if not isinstance(item, Mapping):
            raise DecisionRationaleError("path step must be an object")
        allowed_step = {
            "edge_id",
            "from_id",
            "to_id",
            "action_id",
            "cost",
            "tier",
            "confidence",
        }
        unknown_step = sorted(
            str(key) for key in item if str(key) not in allowed_step
        )
        if unknown_step:
            raise DecisionRationaleError(
                f"unknown path step field: {unknown_step[0]}"
            )
        try:
            steps.append(
                PathStep(
                    edge_id=item["edge_id"],
                    from_id=item["from_id"],
                    to_id=item["to_id"],
                    action_id=item["action_id"],
                    cost=item["cost"],
                    tier=item.get("tier", 0),
                    confidence=item.get("confidence", 1.0),
                )
            )
        except PathSearchError as exc:
            raise DecisionRationaleError("path step is invalid") from exc
    try:
        return SearchPath(
            node_ids=tuple(node_ids),
            edge_ids=tuple(edge_ids),
            steps=tuple(steps),
            total_cost=raw["total_cost"],
        )
    except PathSearchError as exc:
        raise DecisionRationaleError("path is invalid") from exc


def _path_search_from_value(raw: Any) -> PathSearchResult:
    if isinstance(raw, PathSearchResult):
        return raw
    if not isinstance(raw, Mapping):
        raise DecisionRationaleError("path_search must be an object")
    allowed = {
        "version",
        "status",
        "algorithm",
        "goal",
        "path",
        "alternatives",
        "pruned",
        "reason",
        "expansions",
        "graph_version",
        "policy_version",
        "scope_fingerprint",
        "degraded",
    }
    unknown = sorted(str(key) for key in raw if str(key) not in allowed)
    if unknown:
        raise DecisionRationaleError(
            f"unknown path_search field: {unknown[0]}"
        )
    required = (
        "version",
        "status",
        "algorithm",
        "goal",
        "path",
        "alternatives",
        "pruned",
        "reason",
        "expansions",
        "graph_version",
        "policy_version",
        "scope_fingerprint",
        "degraded",
    )
    missing = [key for key in required if key not in raw]
    if missing:
        raise DecisionRationaleError(
            f"path_search missing field: {missing[0]}"
        )
    raw_alternatives = raw.get("alternatives")
    raw_pruned = raw.get("pruned")
    if not isinstance(raw_alternatives, (list, tuple)) or not isinstance(
        raw_pruned, (list, tuple)
    ):
        raise DecisionRationaleError(
            "path_search alternatives and pruned must be lists"
        )
    paths = []
    if raw.get("path") is not None:
        paths.append(_search_path_from_value(raw.get("path")))
    for item in raw_alternatives:
        paths.append(_search_path_from_value(item))
    pruned = []
    for item in raw_pruned:
        if isinstance(item, PrunedEdge):
            pruned.append(item)
            continue
        if not isinstance(item, Mapping):
            raise DecisionRationaleError("pruned edge must be an object")
        unknown_pruned = sorted(
            str(key) for key in item if str(key) not in {"edge_id", "reason"}
        )
        if unknown_pruned:
            raise DecisionRationaleError(
                f"unknown pruned edge field: {unknown_pruned[0]}"
            )
        try:
            pruned.append(
                PrunedEdge(edge_id=item["edge_id"], reason=item["reason"])
            )
        except PathSearchError as exc:
            raise DecisionRationaleError("pruned edge is invalid") from exc
    try:
        goal = GoalSelector.from_value(raw.get("goal"))
    except GoalSelectorError as exc:
        raise DecisionRationaleError("path_search goal is invalid") from exc
    try:
        return PathSearchResult(
            status=raw["status"],
            goal=goal,
            algorithm=raw["algorithm"],
            paths=tuple(paths),
            pruned=tuple(pruned),
            reason=raw["reason"],
            expansions=raw["expansions"],
            graph_version=raw["graph_version"],
            policy_version=raw["policy_version"],
            scope_fingerprint=raw["scope_fingerprint"],
            degraded=raw["degraded"],
            version=raw["version"],
        )
    except PathSearchError as exc:
        raise DecisionRationaleError("path_search is invalid") from exc


@dataclass(frozen=True)
class RejectedAlternative:
    """One rejected action or path with a closed reason code."""

    action_id: str
    reason: str
    target: str = ""
    expected_cost: Optional[float] = None
    expected_value: Optional[float] = None
    tier: Optional[int] = None
    min_confidence: Optional[float] = None
    reservation: Dict[str, Any] = field(default_factory=dict)
    path: Optional[SearchPath] = None

    def __post_init__(self) -> None:
        action_id = _text(
            self.action_id,
            "action_id",
            maximum=MAX_ACTION_ID_LENGTH,
        )
        reason = _text(self.reason, "reason", maximum=MAX_REASON_LENGTH)
        if reason not in REJECTION_REASONS:
            raise DecisionRationaleError(
                f"unsupported rejected alternative reason: {reason}"
            )
        target = _optional_text(
            self.target,
            "target",
            maximum=MAX_TARGET_LENGTH,
        )
        expected_cost = _optional_number(
            self.expected_cost,
            "expected_cost",
            minimum=0.0,
            maximum=MAX_COST,
        )
        expected_value = _optional_number(
            self.expected_value,
            "expected_value",
            minimum=0.0,
            maximum=MAX_COST,
        )
        tier = _optional_integer(self.tier, "tier", minimum=0, maximum=3)
        min_confidence = _optional_number(
            self.min_confidence,
            "min_confidence",
            minimum=0.0,
            maximum=1.0,
        )
        reservation = _normalize_json_mapping(self.reservation, "reservation")
        path = None
        if self.path is not None:
            path = _search_path_from_value(self.path)
            if reason not in PATH_REJECTION_REASONS:
                raise DecisionRationaleError(
                    "path alternative requires a path rejection reason"
                )
            if expected_cost is None:
                expected_cost = round(float(path.total_cost), 6)
            elif round(expected_cost, 6) != round(float(path.total_cost), 6):
                raise DecisionRationaleError(
                    "path alternative cost must match path total_cost"
                )
            if not target:
                target = path.node_ids[-1]
        elif reason in PATH_REJECTION_REASONS:
            raise DecisionRationaleError(
                "path rejection reason requires a rejected path"
            )
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "target", target)
        object.__setattr__(self, "expected_cost", expected_cost)
        object.__setattr__(self, "expected_value", expected_value)
        object.__setattr__(self, "tier", tier)
        object.__setattr__(self, "min_confidence", min_confidence)
        object.__setattr__(self, "reservation", reservation)
        object.__setattr__(self, "path", path)

    @property
    def reason_rejected(self) -> str:
        return self.reason

    @classmethod
    def from_value(cls, value: Any) -> "RejectedAlternative":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise DecisionRationaleError("rejected alternative must be an object")
        allowed = {name for name in cls.__dataclass_fields__}
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise DecisionRationaleError(
                f"unknown rejected alternative field: {unknown[0]}"
            )
        missing = [name for name in ("action_id", "reason") if name not in value]
        if missing:
            raise DecisionRationaleError(
                f"rejected alternative missing field: {missing[0]}"
            )
        path = value.get("path")
        parsed_path = None if path is None else _search_path_from_value(path)
        try:
            return cls(
                action_id=value["action_id"],
                reason=value["reason"],
                target=value.get("target", ""),
                expected_cost=value.get("expected_cost"),
                expected_value=value.get("expected_value"),
                tier=value.get("tier"),
                min_confidence=value.get("min_confidence"),
                reservation=value.get("reservation", {}),
                path=parsed_path,
            )
        except DecisionRationaleError:
            raise
        except Exception as exc:
            raise DecisionRationaleError(
                "rejected alternative is invalid"
            ) from exc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "target": self.target,
            "reason": self.reason,
            "expected_cost": (
                None
                if self.expected_cost is None
                else round(float(self.expected_cost), 6)
            ),
            "expected_value": (
                None
                if self.expected_value is None
                else round(float(self.expected_value), 6)
            ),
            "tier": None if self.tier is None else int(self.tier),
            "min_confidence": (
                None
                if self.min_confidence is None
                else round(float(self.min_confidence), 4)
            ),
            "reservation": dict(self.reservation),
            "path": None if self.path is None else self.path.to_dict(),
        }


@dataclass(frozen=True)
class DecisionRationale:
    """Complete, deterministic record of a planner decision and its rejects."""

    action_id: str
    target: str
    expected_cost: float
    expected_value: float
    tier: int
    min_confidence: float
    reservation: Dict[str, Any]
    alternatives: Tuple[RejectedAlternative, ...]
    rationale: str
    goal: Optional[GoalSelector] = None
    path: Optional[SearchPath] = None
    path_search: Optional[PathSearchResult] = None
    degraded: bool = False
    fallback_reason: str = ""
    graph_degraded: bool = False
    policy_version: str = "1.0"
    graph_version: str = ""
    scope_fingerprint: str = ""
    impact_weighting: Optional[ImpactWeightingTrace] = None
    version: str = DECISION_RATIONALE_VERSION

    def __post_init__(self) -> None:
        action_id = _text(
            self.action_id,
            "action_id",
            maximum=MAX_ACTION_ID_LENGTH,
        )
        target = _optional_text(
            self.target,
            "target",
            maximum=MAX_TARGET_LENGTH,
        )
        expected_cost = _number(
            self.expected_cost,
            "expected_cost",
            minimum=0.0,
            maximum=MAX_COST,
        )
        expected_value = _number(
            self.expected_value,
            "expected_value",
            minimum=0.0,
            maximum=MAX_COST,
        )
        tier = _integer(self.tier, "tier", minimum=0, maximum=3)
        min_confidence = _number(
            self.min_confidence,
            "min_confidence",
            minimum=0.0,
            maximum=1.0,
        )
        reservation = _normalize_json_mapping(self.reservation, "reservation")
        raw_alternatives = tuple(self.alternatives)
        if any(
            not isinstance(item, RejectedAlternative)
            for item in raw_alternatives
        ):
            raise DecisionRationaleError(
                "alternatives must contain RejectedAlternative values"
            )
        if not raw_alternatives:
            raise DecisionRationaleError(
                "at least one rejected alternative is required"
            )
        rationale = _text(
            self.rationale,
            "rationale",
            maximum=MAX_RATIONALE_LENGTH,
        )
        goal: Optional[GoalSelector] = None
        if self.goal is not None:
            try:
                goal = GoalSelector.from_value(self.goal)
            except GoalSelectorError as exc:
                raise DecisionRationaleError("goal is invalid") from exc
        path: Optional[SearchPath] = None
        if self.path is not None:
            path = _search_path_from_value(self.path)
        path_search: Optional[PathSearchResult] = None
        if self.path_search is not None:
            path_search = _path_search_from_value(self.path_search)
        if path_search is not None:
            if path_search.found:
                if path is None:
                    path = path_search.path
                elif path != path_search.path:
                    raise DecisionRationaleError(
                        "path must match path_search selected path"
                    )
            elif path is not None:
                raise DecisionRationaleError(
                    "non-found path_search must not include a path"
                )
            if path_search.graph_version and not self.graph_version:
                object.__setattr__(
                    self, "graph_version", path_search.graph_version
                )
            elif path_search.graph_version != str(self.graph_version):
                raise DecisionRationaleError(
                    "graph_version must match path_search graph_version"
                )
            if path_search.scope_fingerprint and not self.scope_fingerprint:
                object.__setattr__(
                    self, "scope_fingerprint", path_search.scope_fingerprint
                )
            elif (
                path_search.scope_fingerprint
                and path_search.scope_fingerprint != str(self.scope_fingerprint)
            ):
                raise DecisionRationaleError(
                    "scope_fingerprint must match path_search scope_fingerprint"
                )
        degraded = self.degraded
        if type(degraded) is not bool:
            raise DecisionRationaleError("degraded must be a boolean")
        if path_search is not None and path_search.degraded and not degraded:
            raise DecisionRationaleError(
                "degraded must reflect a degraded path search"
            )
        fallback_reason = _optional_text(
            self.fallback_reason,
            "fallback_reason",
            maximum=MAX_REASON_LENGTH,
        )
        if fallback_reason and fallback_reason not in FALLBACK_REASONS:
            raise DecisionRationaleError(
                f"unsupported fallback reason: {fallback_reason}"
            )
        if fallback_reason and not degraded:
            raise DecisionRationaleError(
                "fallback_reason requires degraded=true"
            )
        graph_degraded = self.graph_degraded
        if type(graph_degraded) is not bool:
            raise DecisionRationaleError("graph_degraded must be a boolean")
        if graph_degraded and not degraded:
            raise DecisionRationaleError(
                "graph_degraded requires degraded=true"
            )
        policy_version = _text(
            self.policy_version,
            "policy_version",
            maximum=MAX_POLICY_VERSION_LENGTH,
        )
        graph_version = _optional_text(
            self.graph_version,
            "graph_version",
            maximum=MAX_VERSION_LENGTH,
        )
        scope_fingerprint = _optional_text(
            self.scope_fingerprint,
            "scope_fingerprint",
            maximum=MAX_SCOPE_LENGTH,
        )
        version = _text(self.version, "version", maximum=32)
        if version not in SUPPORTED_DECISION_RATIONALE_VERSIONS:
            raise DecisionRationaleError(
                f"unsupported decision rationale version: {version}"
            )
        impact_weighting: Optional[ImpactWeightingTrace] = None
        if self.impact_weighting is not None:
            try:
                impact_weighting = (
                    self.impact_weighting
                    if isinstance(self.impact_weighting, ImpactWeightingTrace)
                    else ImpactWeightingTrace.from_value(self.impact_weighting)
                )
            except BusinessImpactError as exc:
                raise DecisionRationaleError(
                    "impact_weighting is invalid"
                ) from exc
            if version != IMPACT_WEIGHTING_RATIONALE_VERSION:
                raise DecisionRationaleError(
                    "impact_weighting requires decision rationale version 1.2"
                )
        selected_cost = round(expected_cost, 6)
        selected_value = round(expected_value, 6)
        for alternative in raw_alternatives:
            self._validate_alternative(
                alternative,
                action_id=action_id,
                expected_cost=selected_cost,
                expected_value=selected_value,
                tier=tier,
                path=path,
            )
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "target", target)
        object.__setattr__(self, "expected_cost", selected_cost)
        object.__setattr__(self, "expected_value", selected_value)
        object.__setattr__(self, "tier", tier)
        object.__setattr__(self, "min_confidence", min_confidence)
        object.__setattr__(self, "reservation", reservation)
        object.__setattr__(self, "alternatives", raw_alternatives)
        object.__setattr__(self, "rationale", rationale)
        object.__setattr__(self, "goal", goal)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "path_search", path_search)
        object.__setattr__(self, "degraded", degraded)
        object.__setattr__(self, "fallback_reason", fallback_reason)
        object.__setattr__(self, "graph_degraded", graph_degraded)
        object.__setattr__(self, "policy_version", policy_version)
        object.__setattr__(self, "graph_version", graph_version)
        object.__setattr__(self, "scope_fingerprint", scope_fingerprint)
        object.__setattr__(self, "impact_weighting", impact_weighting)
        object.__setattr__(self, "version", version)

    @staticmethod
    def _validate_alternative(
        alternative: RejectedAlternative,
        *,
        action_id: str,
        expected_cost: float,
        expected_value: float,
        tier: int,
        path: Optional[SearchPath],
    ) -> None:
        reason = alternative.reason
        if alternative.path is not None:
            if path is None:
                raise DecisionRationaleError(
                    "path alternative requires a selected path"
                )
            alt_cost = round(float(alternative.path.total_cost), 6)
            selected_cost = round(float(path.total_cost), 6)
            if reason == "higher_path_cost":
                if not (alt_cost > selected_cost + 1e-9):
                    raise DecisionRationaleError(
                        "higher_path_cost alternative must cost more"
                    )
            elif reason == "more_hops_at_equal_cost":
                if (
                    abs(alt_cost - selected_cost) > 1e-9
                    or alternative.path.hops <= path.hops
                ):
                    raise DecisionRationaleError(
                        "more_hops_at_equal_cost alternative is inconsistent"
                    )
            elif reason == "path_id_tie_break":
                alt_key = (alternative.path.node_ids, alternative.path.edge_ids)
                selected_key = (path.node_ids, path.edge_ids)
                if (
                    abs(alt_cost - selected_cost) > 1e-9
                    or alternative.path.hops != path.hops
                    or alt_key <= selected_key
                ):
                    raise DecisionRationaleError(
                        "path_id_tie_break alternative is inconsistent"
                    )
            return
        if reason == "lower_expected_value":
            if alternative.expected_value is None or not (
                alternative.expected_value < expected_value - 1e-9
            ):
                raise DecisionRationaleError(
                    "lower_expected_value alternative is inconsistent"
                )
        elif reason == "higher_risk_at_equal_value":
            if (
                alternative.expected_value is None
                or abs(alternative.expected_value - expected_value) > 1e-9
                or alternative.tier is None
                or alternative.tier <= tier
            ):
                raise DecisionRationaleError(
                    "higher_risk_at_equal_value alternative is inconsistent"
                )
        elif reason == "higher_expected_cost":
            if (
                alternative.expected_cost is None
                or not (
                    alternative.expected_cost > expected_cost + 1e-9
                )
                or (
                    alternative.expected_value is not None
                    and abs(alternative.expected_value - expected_value) > 1e-9
                )
                or (
                    alternative.tier is not None
                    and alternative.tier != tier
                )
            ):
                raise DecisionRationaleError(
                    "higher_expected_cost alternative is inconsistent"
                )
        elif reason == "action_id_tie_break":
            if (
                alternative.action_id <= action_id
                or alternative.expected_cost is None
                or abs(alternative.expected_cost - expected_cost) > 1e-9
                or alternative.expected_value is None
                or abs(alternative.expected_value - expected_value) > 1e-9
                or alternative.tier != tier
            ):
                raise DecisionRationaleError(
                    "action_id_tie_break alternative is inconsistent"
                )

    @classmethod
    def from_value(cls, value: Any) -> "DecisionRationale":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise DecisionRationaleError("decision rationale must be an object")
        allowed = {name for name in cls.__dataclass_fields__}
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise DecisionRationaleError(
                f"unknown decision rationale field: {unknown[0]}"
            )
        required = (
            "action_id",
            "target",
            "expected_cost",
            "expected_value",
            "tier",
            "min_confidence",
            "reservation",
            "alternatives",
            "rationale",
        )
        missing = [key for key in required if key not in value]
        if missing:
            raise DecisionRationaleError(
                f"decision rationale missing field: {missing[0]}"
            )
        raw_alternatives = value.get("alternatives")
        if not isinstance(raw_alternatives, (list, tuple)):
            raise DecisionRationaleError("alternatives must be a list")
        alternatives = tuple(
            RejectedAlternative.from_value(item) for item in raw_alternatives
        )
        goal = value.get("goal")
        parsed_goal = None
        if goal is not None:
            try:
                parsed_goal = GoalSelector.from_value(goal)
            except GoalSelectorError as exc:
                raise DecisionRationaleError("goal is invalid") from exc
        path = value.get("path")
        parsed_path = None if path is None else _search_path_from_value(path)
        path_search = value.get("path_search")
        parsed_search = (
            None
            if path_search is None
            else _path_search_from_value(path_search)
        )
        raw_impact_weighting = value.get("impact_weighting")
        parsed_impact_weighting = None
        if raw_impact_weighting is not None:
            try:
                parsed_impact_weighting = ImpactWeightingTrace.from_value(
                    raw_impact_weighting
                )
            except BusinessImpactError as exc:
                raise DecisionRationaleError(
                    "impact_weighting is invalid"
                ) from exc
        try:
            return cls(
                action_id=value["action_id"],
                target=value["target"],
                expected_cost=value["expected_cost"],
                expected_value=value["expected_value"],
                tier=value["tier"],
                min_confidence=value["min_confidence"],
                reservation=value["reservation"],
                alternatives=alternatives,
                rationale=value["rationale"],
                goal=parsed_goal,
                path=parsed_path,
                path_search=parsed_search,
                degraded=value.get("degraded", False),
                fallback_reason=value.get("fallback_reason", ""),
                graph_degraded=value.get("graph_degraded", False),
                policy_version=value.get("policy_version", "1.0"),
                graph_version=value.get("graph_version", ""),
                scope_fingerprint=value.get("scope_fingerprint", ""),
                impact_weighting=parsed_impact_weighting,
                version=value.get("version", DECISION_RATIONALE_VERSION),
            )
        except DecisionRationaleError:
            raise
        except Exception as exc:
            raise DecisionRationaleError(
                "decision rationale is invalid"
            ) from exc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "action_id": self.action_id,
            "target": self.target,
            "expected_cost": round(float(self.expected_cost), 6),
            "expected_value": round(float(self.expected_value), 6),
            "tier": int(self.tier),
            "min_confidence": round(float(self.min_confidence), 4),
            "reservation": dict(self.reservation),
            "goal": None if self.goal is None else self.goal.to_dict(),
            "path": None if self.path is None else self.path.to_dict(),
            "path_search": (
                None
                if self.path_search is None
                else self.path_search.to_dict()
            ),
            "alternatives": [
                alternative.to_dict() for alternative in self.alternatives
            ],
            "rationale": self.rationale,
            "degraded": bool(self.degraded),
            "fallback_reason": self.fallback_reason,
            "graph_degraded": bool(self.graph_degraded),
            "policy_version": self.policy_version,
            "graph_version": self.graph_version,
            "scope_fingerprint": self.scope_fingerprint,
            "impact_weighting": (
                None
                if self.impact_weighting is None
                else self.impact_weighting.to_dict()
            ),
        }

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )


def decision_rationale_payload(plan: Any) -> Optional[Dict[str, Any]]:
    """Return a validated rationale payload from a Plan or mapping plan."""

    raw = getattr(plan, "decision_rationale", None)
    if raw is None and isinstance(plan, Mapping):
        raw = plan.get("decision_rationale")
    if raw is None:
        return None
    if isinstance(raw, DecisionRationale):
        return raw.to_dict()
    return DecisionRationale.from_value(raw).to_dict()
