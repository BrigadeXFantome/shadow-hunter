#!/usr/bin/env python3
"""Deterministic cost-aware action planner for the mission OODA loop."""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

import confidence
from action_registry import ActionRegistry, ActionSpec
from business_impact import (
    BusinessImpactError,
    BusinessImpactWeighting,
    ImpactCriterion,
    ImpactWeightingTrace,
    coerce_business_impact_weighting,
)
from decision_rationale import (
    FALLBACK_REASON_PRIORITY,
    DecisionRationale,
    RejectedAlternative,
)
from destruction_policy import DestructionPolicyError
from dynamic_cost import CostInputs, CostUnavailableError
from execution_policy import authorization_tier_for_action, coerce_destruction_policy
from path_search import (
    PathCostEvaluationError,
    PathSearchError,
    PathSearchResult,
    search_path,
)
from risk_budget import estimate_action_budget
from skill_router import SkillRouter
from technique_card import TechniqueCard, catalog_for_registry


PLANNER_POLICY_VERSION = "1.0"


_CONFIDENCE_BY_RISK_ACTION: Dict[str, float] = {
    "PASSIVE": 0.30,
    "SCAN": 0.30,
    "PROBE": 0.30,
    "VALIDATE": 0.30,
    "EXPLOIT_SQLI": 0.80,
    "EXPLOIT_RCE": 0.90,
    "PERSISTENCE": 0.90,
    "TAKEOVER": 0.90,
    "DOS": 0.90,
    "DATA_DESTRUCTION": 0.90,
    "SUPPLY_CHAIN": 0.90,
}

_EVIDENCE_RISK_ACTIONS = frozenset(
    {
        "CRED_BRUTE",
        "CRED_HARVEST",
        "SESSION_HIJACK",
        "LATERAL",
        "CONFIG_CHANGE",
        "DATA_ACCESS",
        "PERSISTENCE",
        "TAKEOVER",
        "DOS",
        "DATA_DESTRUCTION",
        "SUPPLY_CHAIN",
    }
)


def _number(value: Any, name: str, minimum: float, maximum: Optional[float] = None) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be numeric")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not math.isfinite(parsed) or parsed < minimum:
        raise ValueError(f"{name} is outside the allowed range")
    if maximum is not None and parsed > maximum:
        raise ValueError(f"{name} is outside the allowed range")
    return parsed


def _integer(value: Any, name: str, minimum: int = 0) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if parsed < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return parsed


@dataclass(frozen=True)
class PlannerPolicy:
    version: str = PLANNER_POLICY_VERSION
    base_cost: float = 0.05
    tier_cost: float = 0.04
    request_cost: float = 0.01
    destructive_cost: float = 0.04
    resistance_base_cost: float = 0.20
    resistance_tier_cost: float = 0.05
    minimum_value: float = 0.01
    maximum_value: float = 1.0

    def __post_init__(self) -> None:
        if not str(self.version).strip() or len(str(self.version)) > 64:
            raise ValueError("version must be a non-empty string up to 64 characters")
        for name in (
            "base_cost",
            "tier_cost",
            "request_cost",
            "destructive_cost",
            "resistance_base_cost",
            "resistance_tier_cost",
        ):
            _number(getattr(self, name), name, 0.0)
        minimum = _number(self.minimum_value, "minimum_value", 0.0)
        _number(self.maximum_value, "maximum_value", minimum, 1.0)
        if minimum <= 0.0:
            raise ValueError("minimum_value must be positive")

    @classmethod
    def from_value(cls, value: Any = None) -> "PlannerPolicy":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise ValueError("planner policy must be an object")
        allowed = {
            "version",
            "base_cost",
            "tier_cost",
            "request_cost",
            "destructive_cost",
            "resistance_base_cost",
            "resistance_tier_cost",
            "minimum_value",
            "maximum_value",
        }
        unknown = sorted(set(str(key) for key in value) - allowed)
        if unknown:
            raise ValueError(f"unknown planner policy field: {unknown[0]}")
        return cls(**{key: value[key] for key in allowed if key in value})

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": str(self.version),
            "base_cost": float(self.base_cost),
            "tier_cost": float(self.tier_cost),
            "request_cost": float(self.request_cost),
            "destructive_cost": float(self.destructive_cost),
            "resistance_base_cost": float(self.resistance_base_cost),
            "resistance_tier_cost": float(self.resistance_tier_cost),
            "minimum_value": float(self.minimum_value),
            "maximum_value": float(self.maximum_value),
        }


@dataclass(frozen=True)
class PlanAlternative:
    action_id: str
    reason_rejected: str
    expected_cost: Optional[float] = None
    expected_value: Optional[float] = None
    tier: Optional[int] = None
    min_confidence: Optional[float] = None
    reservation: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "action_id": str(self.action_id),
            "reason_rejected": str(self.reason_rejected),
        }
        if self.expected_cost is not None:
            payload["expected_cost"] = float(self.expected_cost)
        if self.expected_value is not None:
            payload["expected_value"] = float(self.expected_value)
        if self.tier is not None:
            payload["tier"] = int(self.tier)
        if self.min_confidence is not None:
            payload["min_confidence"] = float(self.min_confidence)
        if self.reservation:
            payload["reservation"] = dict(self.reservation)
        return payload


@dataclass(frozen=True)
class _CostCacheEntry:
    key: Tuple[Any, ...]
    cost: float
    expires_at: float
    policy_version: str
    graph_version: str
    scope_fingerprint: str


class PlannerCostCache:
    """Bounded cost cache keyed by policy, scope, and graph version."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        max_entries: int = 256,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.ttl_seconds = min(max(0.001, float(ttl_seconds)), 3600.0)
        self.max_entries = min(max(1, int(max_entries)), 4096)
        self.clock = clock or time.monotonic
        self._entries: "OrderedDict[Tuple[Any, ...], _CostCacheEntry]" = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.expirations = 0
        self.invalidations = 0
        self.corruptions = 0
        self.last_invalidation_reason = ""

    @property
    def size(self) -> int:
        try:
            return len(self._entries)
        except Exception:
            return 0

    def __len__(self) -> int:
        return self.size

    @staticmethod
    def make_key(
        action_id: Any,
        *,
        policy_version: Any = "",
        graph_version: Any = "",
        scope_fingerprint: Any = "",
        detection: Any = 0.0,
        tier: Any = 0,
        requests: Any = 1,
        concurrency: Any = 1,
        destructive: Any = 0.0,
    ) -> Tuple[Any, ...]:
        return (
            str(action_id),
            str(policy_version),
            str(graph_version),
            str(scope_fingerprint),
            round(float(detection), 6),
            int(tier),
            int(requests),
            int(concurrency),
            round(float(destructive), 6),
        )

    def _prune(self, now: float) -> None:
        expired = []
        for key, entry in list(self._entries.items()):
            if not isinstance(entry, _CostCacheEntry) or not isinstance(
                entry.expires_at, (int, float)
            ):
                expired.append(key)
                self.corruptions += 1
            elif now >= float(entry.expires_at):
                expired.append(key)
                self.expirations += 1
        for key in expired:
            self._entries.pop(key, None)

    def get(
        self,
        key: Tuple[Any, ...],
        *,
        policy_version: Any = "",
        graph_version: Any = "",
        scope_fingerprint: Any = "",
        now: Optional[float] = None,
    ) -> Optional[float]:
        try:
            observed = float(self.clock() if now is None else now)
            self._prune(observed)
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return None
            if (
                not isinstance(entry, _CostCacheEntry)
                or entry.key != key
                or not isinstance(entry.cost, (int, float))
                or not math.isfinite(float(entry.cost))
                or entry.policy_version != str(policy_version)
                or entry.graph_version != str(graph_version)
                or entry.scope_fingerprint != str(scope_fingerprint)
            ):
                self.corruptions += 1
                self._entries.pop(key, None)
                self.misses += 1
                return None
            if observed >= float(entry.expires_at):
                self.expirations += 1
                self._entries.pop(key, None)
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return float(entry.cost)
        except Exception:
            self.corruptions += 1
            self.misses += 1
            try:
                self._entries.pop(key, None)
            except Exception:
                pass
            return None

    def put(
        self,
        key: Tuple[Any, ...],
        cost: float,
        *,
        policy_version: Any = "",
        graph_version: Any = "",
        scope_fingerprint: Any = "",
        now: Optional[float] = None,
        ttl_seconds: Optional[float] = None,
    ) -> bool:
        try:
            if not math.isfinite(float(cost)) or float(cost) < 0.0:
                return False
            observed = float(self.clock() if now is None else now)
            ttl = self.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
            ttl = min(max(0.001, ttl), self.ttl_seconds)
            self._prune(observed)
            if key not in self._entries and len(self._entries) >= self.max_entries:
                while len(self._entries) >= self.max_entries:
                    self._entries.popitem(last=False)
                    self.evictions += 1
            self._entries[key] = _CostCacheEntry(
                key=tuple(key),
                cost=float(cost),
                expires_at=observed + ttl,
                policy_version=str(policy_version),
                graph_version=str(graph_version),
                scope_fingerprint=str(scope_fingerprint),
            )
            self._entries.move_to_end(key)
            return True
        except Exception:
            self.corruptions += 1
            return False

    def invalidate(self, reason: str = "") -> None:
        try:
            self._entries.clear()
        except Exception:
            self._entries = OrderedDict()
        self.invalidations += 1
        self.last_invalidation_reason = str(reason or "")

    def clear(self) -> None:
        self.invalidate("clear")

    def stats(self) -> Dict[str, Any]:
        total = self.hits + self.misses
        return {
            "size": self.size,
            "max_entries": self.max_entries,
            "ttl_seconds": self.ttl_seconds,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": (float(self.hits) / total) if total else 0.0,
            "evictions": self.evictions,
            "expirations": self.expirations,
            "invalidations": self.invalidations,
            "corruptions": self.corruptions,
            "last_invalidation_reason": self.last_invalidation_reason,
        }


@dataclass(frozen=True)
class Plan:
    action: ActionSpec
    target: str
    expected_cost: float
    expected_value: float
    tier: int
    min_confidence: float
    reservation: Dict[str, Any]
    alternatives: Tuple[PlanAlternative, ...]
    rationale: str
    degraded: bool = False
    fallback_reason: str = ""
    graph_degraded: bool = False
    policy_version: str = PLANNER_POLICY_VERSION
    detection_score: float = 0.0
    disambiguation: bool = False
    disambiguation_reason: str = ""
    decision_rationale: Optional[DecisionRationale] = None

    @property
    def action_id(self) -> str:
        return self.action.action_id

    @property
    def disambiguation_needed(self) -> bool:
        return bool(self.disambiguation)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action.action_id,
            "action": {
                "action_id": self.action.action_id,
                "phase": int(self.action.phase),
                "risk_action": str(self.action.risk_action),
                "terminal": bool(self.action.terminal),
            },
            "target": str(self.target),
            "expected_cost": round(float(self.expected_cost), 6),
            "expected_value": round(float(self.expected_value), 6),
            "tier": int(self.tier),
            "min_confidence": round(float(self.min_confidence), 4),
            "reservation": dict(self.reservation),
            "alternatives": [alternative.to_dict() for alternative in self.alternatives],
            "rationale": str(self.rationale),
            "degraded": bool(self.degraded),
            "fallback_reason": str(self.fallback_reason),
            "graph_degraded": bool(self.graph_degraded),
            "policy_version": str(self.policy_version),
            "detection_score": round(float(self.detection_score), 4),
            "disambiguation": bool(self.disambiguation),
            "disambiguation_needed": bool(self.disambiguation),
            "disambiguation_reason": str(self.disambiguation_reason),
            "decision_rationale": (
                None
                if self.decision_rationale is None
                else self.decision_rationale.to_dict()
            ),
        }


@dataclass(frozen=True)
class _BudgetSnapshot:
    active: bool = False
    requests_remaining: Optional[int] = None
    concurrency_available: Optional[int] = None
    destructive_remaining: Optional[float] = None
    detection_score_max: float = 1.0
    current_detection_score: float = 0.0


@dataclass(frozen=True)
class _Candidate:
    action: ActionSpec
    expected_cost: float
    expected_value: float
    tier: int
    min_confidence: float
    reservation: Dict[str, Any]
    rejection: str = ""


class Planner:
    def __init__(
        self,
        registry: Optional[ActionRegistry] = None,
        cards: Optional[Iterable[TechniqueCard]] = None,
        router: Optional[SkillRouter] = None,
        destruction_policy: Any = None,
        cost_cache: Optional[Any] = None,
    ):
        self.registry = registry or ActionRegistry()
        self.destruction_policy = coerce_destruction_policy(destruction_policy)
        self.cost_cache = cost_cache if cost_cache is not None else PlannerCostCache()
        if router is not None:
            self.router = router
            self.cards = tuple(router.cards)
        else:
            self.cards = tuple(
                cards if cards is not None else catalog_for_registry(self.registry)
            )
            self.router = SkillRouter(self.registry, self.cards)
        self._cards_by_action: Dict[str, TechniqueCard] = {}
        for card in self.cards:
            self._cards_by_action.setdefault(card.action_id, card)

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
        budget: Any = None,
        detection_score: Any = None,
        policy: Any = None,
        graph_confidence: Any = None,
        graph: Any = None,
        now: Any = None,
        confidence_policy: Any = None,
        graph_version: Any = None,
        scope_fingerprint: Any = None,
        degraded_mode: bool = False,
        graph_degraded: bool = False,
        performance_budget: Any = None,
        business_impact: Any = None,
    ) -> Optional[ActionSpec]:
        current = self.plan(
            state,
            findings,
            profile,
            coverage,
            budget=budget,
            detection_score=detection_score,
            policy=policy,
            graph_confidence=graph_confidence,
            graph=graph,
            now=now,
            confidence_policy=confidence_policy,
            graph_version=graph_version,
            scope_fingerprint=scope_fingerprint,
            degraded_mode=degraded_mode,
            graph_degraded=graph_degraded,
            performance_budget=performance_budget,
            business_impact=business_impact,
        )
        return current.action if current is not None else None

    @staticmethod
    def _risk_action(action: ActionSpec) -> str:
        return str(action.risk_action or "").strip().upper()

    @classmethod
    def _tier_for_action(cls, action: ActionSpec, policy: Any = None) -> int:
        name = cls._risk_action(action)
        if name == "PLAN":
            return 0
        return authorization_tier_for_action(name, policy=policy)

    @classmethod
    def _min_confidence_for_action(cls, action: ActionSpec) -> Tuple[float, bool]:
        metadata = action.metadata if isinstance(action.metadata, Mapping) else {}
        raw = metadata.get("min_confidence")
        if raw is not None:
            try:
                return _number(raw, "min_confidence", 0.0, 1.0), False
            except ValueError:
                return 1.0, True
        name = cls._risk_action(action)
        return float(confidence.min_confidence_for_action(name)), False

    @classmethod
    def _expected_value_for_action(
        cls,
        action: ActionSpec,
        card: Optional[TechniqueCard],
        policy: PlannerPolicy,
    ) -> Tuple[float, bool]:
        metadata = action.metadata if isinstance(action.metadata, Mapping) else {}
        raw = metadata.get("expected_value")
        if raw is not None:
            try:
                return (
                    _number(
                        raw,
                        "expected_value",
                        policy.minimum_value,
                        policy.maximum_value,
                    ),
                    False,
                )
            except ValueError:
                fallback = max(
                    policy.minimum_value,
                    min(policy.maximum_value, 0.5),
                )
                return fallback, True
        base = (
            float(card.priority) / 100.0
            if card is not None
            else 0.5
        )
        return max(policy.minimum_value, min(policy.maximum_value, base)), False

    @staticmethod
    def _requires_evidence(action: ActionSpec) -> bool:
        name = Planner._risk_action(action)
        return bool(
            action.requires_confirmed
            or name.startswith("EXPLOIT_")
            or name in _EVIDENCE_RISK_ACTIONS
        )

    @staticmethod
    def _graph_confidence_lookup(
        graph_confidence: Any,
        finding: Mapping[str, Any],
    ) -> Tuple[bool, Any]:
        if not isinstance(graph_confidence, Mapping):
            return False, None
        for key_name in ("key", "finding_key", "node_id", "id"):
            raw_key = finding.get(key_name)
            if raw_key in (None, ""):
                continue
            key = str(raw_key)
            if key in graph_confidence:
                return True, graph_confidence.get(key)
        return False, None

    @classmethod
    def _confidence_entry_value(
        cls,
        entry: Any,
        fallback: float,
    ) -> float:
        if isinstance(entry, Mapping):
            if "confidence" not in entry:
                return 0.0
            raw = entry.get("confidence")
        elif hasattr(entry, "confidence") and not callable(
            getattr(entry, "confidence")
        ):
            raw = getattr(entry, "confidence")
        else:
            raw = entry
        try:
            return _number(raw, "graph confidence", 0.0, 1.0)
        except ValueError:
            return 0.0 if entry is not None else fallback

    @classmethod
    def _actual_confidence(
        cls,
        action: ActionSpec,
        findings: Iterable[Any],
        *,
        graph_confidence: Any = None,
        graph: Any = None,
        now: Any = None,
        confidence_policy: Any = None,
    ) -> float:
        if not cls._requires_evidence(action):
            return 1.0
        findings_list = list(findings or [])
        mapping: Any = graph_confidence
        if mapping is not None and not isinstance(mapping, Mapping):
            if hasattr(mapping, "nodes") and hasattr(mapping, "edges"):
                graph = mapping
                mapping = None
        if mapping is None and graph is not None:
            mapping = confidence.confidence_map_from_graph(
                graph, findings_list, now=now, policy=confidence_policy
            )
        best = 0.0
        for finding in findings_list:
            if not isinstance(finding, Mapping):
                continue
            if str(finding.get("status", "")) != "Confirmed":
                continue
            raw = finding.get("confidence")
            if raw is None:
                raw_value = 1.0
            else:
                try:
                    raw_value = _number(raw, "finding confidence", 0.0, 1.0)
                except ValueError:
                    raw_value = 0.0
            has_graph, entry = cls._graph_confidence_lookup(mapping, finding)
            if has_graph:
                value = cls._confidence_entry_value(entry, raw_value)
            else:
                value = raw_value
            if value > best:
                best = value
        return best

    @classmethod
    def _detection_value(cls, detection_score: Any) -> Tuple[float, bool]:
        if detection_score is None:
            return 0.0, False
        if isinstance(detection_score, bool):
            return 1.0, True
        raw: Any = detection_score
        if isinstance(detection_score, Mapping):
            if "score" in detection_score:
                raw = detection_score.get("score")
            elif "detection_score" in detection_score:
                raw = detection_score.get("detection_score")
            else:
                return 1.0, True
        elif hasattr(detection_score, "score") and not callable(getattr(detection_score, "score")):
            raw = getattr(detection_score, "score")
        try:
            return _number(raw, "detection_score", 0.0, 1.0), False
        except ValueError:
            return 1.0, True

    @classmethod
    def _budget_field(
        cls,
        budget: Mapping[str, Any],
        limits: Mapping[str, Any],
        names: Tuple[str, ...],
    ) -> Any:
        for name in names:
            if name in budget and budget.get(name) is not None:
                return budget.get(name)
            if name in limits and limits.get(name) is not None:
                return limits.get(name)
        return None

    @classmethod
    def _budget_snapshot(cls, budget: Any) -> Tuple[Optional[_BudgetSnapshot], str]:
        if budget is None:
            return _BudgetSnapshot(active=False), ""
        raw = budget
        if not isinstance(raw, Mapping):
            for method_name in ("status", "snapshot", "get_status", "budget_status"):
                method = getattr(raw, method_name, None)
                if callable(method):
                    try:
                        raw = method()
                    except Exception as exc:
                        return None, f"budget_unavailable:{type(exc).__name__}"
                    break
            if not isinstance(raw, Mapping):
                return None, "budget_invalid"
        if not raw:
            return None, "budget_invalid"
        state = str(raw.get("state", "ok") or "ok")
        if state != "ok":
            return None, f"budget_{state}"
        limits_raw = raw.get("limits")
        limits = limits_raw if isinstance(limits_raw, Mapping) else {}
        try:
            requests_limit_raw = cls._budget_field(
                raw, limits, ("requests_limit", "requests")
            )
            settled_raw = cls._budget_field(
                raw, limits, ("requests_settled", "requests_used", "settled_requests")
            )
            reserved_raw = cls._budget_field(
                raw, limits, ("requests_reserved", "reserved_requests")
            )
            committed_raw = raw.get("requests_committed")
            remaining_raw = raw.get("requests_remaining")
            requests_limit = (
                _integer(requests_limit_raw, "requests_limit")
                if requests_limit_raw is not None
                else None
            )
            settled = _integer(settled_raw, "requests_settled") if settled_raw is not None else 0
            reserved = (
                _integer(reserved_raw, "requests_reserved") if reserved_raw is not None else 0
            )
            if remaining_raw is not None:
                requests_remaining: Optional[int] = _integer(
                    remaining_raw, "requests_remaining"
                )
            elif committed_raw is not None and requests_limit is not None:
                requests_remaining = max(
                    0, requests_limit - _integer(committed_raw, "requests_committed")
                )
            elif requests_limit is not None:
                requests_remaining = max(0, requests_limit - settled - reserved)
            else:
                requests_remaining = None

            concurrency_limit_raw = cls._budget_field(
                raw, limits, ("concurrency_limit", "concurrency")
            )
            concurrency_reserved_raw = raw.get("concurrency_reserved")
            concurrency_available_raw = raw.get("concurrency_available")
            if concurrency_available_raw is not None:
                concurrency_available: Optional[int] = _integer(
                    concurrency_available_raw, "concurrency_available"
                )
            elif concurrency_limit_raw is not None:
                reserved_concurrency = (
                    _integer(concurrency_reserved_raw, "concurrency_reserved")
                    if concurrency_reserved_raw is not None
                    else 0
                )
                concurrency_available = max(
                    0, _integer(concurrency_limit_raw, "concurrency_limit") - reserved_concurrency
                )
            else:
                concurrency_available = None

            destructive_limit_raw = cls._budget_field(
                raw, limits, ("destructive_limit", "destructive_potential")
            )
            destructive_settled_raw = cls._budget_field(
                raw, limits, ("destructive_settled", "settled_destructive")
            )
            destructive_reserved_raw = cls._budget_field(
                raw, limits, ("destructive_reserved", "reserved_destructive")
            )
            destructive_remaining_raw = raw.get("destructive_remaining")
            if destructive_remaining_raw is not None:
                destructive_remaining: Optional[float] = _number(
                    destructive_remaining_raw, "destructive_remaining", 0.0
                )
            elif destructive_limit_raw is not None:
                settled_destructive = (
                    _number(destructive_settled_raw, "destructive_settled", 0.0)
                    if destructive_settled_raw is not None
                    else 0.0
                )
                reserved_destructive = (
                    _number(destructive_reserved_raw, "destructive_reserved", 0.0)
                    if destructive_reserved_raw is not None
                    else 0.0
                )
                destructive_remaining = max(
                    0.0,
                    _number(destructive_limit_raw, "destructive_limit", 0.0)
                    - settled_destructive
                    - reserved_destructive,
                )
            else:
                destructive_remaining = None

            score_max_raw = cls._budget_field(
                raw, limits, ("detection_score_max",)
            )
            detection_score_max = (
                _number(score_max_raw, "detection_score_max", 0.0, 1.0)
                if score_max_raw is not None
                else 1.0
            )
            current_raw = raw.get("detection_score", 0.0)
            current = _number(current_raw, "budget detection_score", 0.0, 1.0)
        except ValueError as exc:
            return None, f"budget_invalid:{exc}"
        return (
            _BudgetSnapshot(
                active=True,
                requests_remaining=requests_remaining,
                concurrency_available=concurrency_available,
                destructive_remaining=destructive_remaining,
                detection_score_max=detection_score_max,
                current_detection_score=current,
            ),
            "",
        )

    @staticmethod
    def _reservation_for(action: ActionSpec) -> Tuple[int, int, float]:
        estimate = estimate_action_budget(action.risk_action)
        return (
            int(estimate.requests),
            int(estimate.concurrency),
            float(estimate.destructive_potential),
        )

    def _cost_for(
        self,
        action: ActionSpec,
        policy: PlannerPolicy,
        detection: float,
        tier: int,
        requests: int,
        destructive: float,
    ) -> float:
        base = (
            policy.base_cost
            + policy.tier_cost * tier
            + policy.request_cost * requests
            + policy.destructive_cost * destructive
        )
        resistance = detection * (
            policy.resistance_base_cost + policy.resistance_tier_cost * max(1, tier)
        )
        return round(base + resistance, 6)

    def _budget_rejection(
        self,
        snapshot: _BudgetSnapshot,
        detection: float,
        requests: int,
        concurrency: int,
        destructive: float,
    ) -> str:
        if not snapshot.active:
            return ""
        effective_score = max(
            detection,
            float(snapshot.current_detection_score),
        )
        if effective_score > snapshot.detection_score_max + 1e-9:
            return "detection_score_exceeded"
        if (
            snapshot.requests_remaining is not None
            and requests > snapshot.requests_remaining
        ):
            return "requests_budget_exceeded"
        if (
            snapshot.concurrency_available is not None
            and concurrency > snapshot.concurrency_available
        ):
            return "concurrency_budget_exceeded"
        if (
            snapshot.destructive_remaining is not None
            and destructive > snapshot.destructive_remaining + 1e-9
        ):
            return "destructive_budget_exceeded"
        return ""

    @staticmethod
    def _target_for(state: Any, profile: Any) -> str:
        target = str(getattr(state, "target", "") or "")
        if target:
            return target
        return str(getattr(profile, "target", "") or getattr(profile, "host", "") or "")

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

    def invalidate_cost_cache(self, reason: str = "") -> None:
        invalidate = getattr(self.cost_cache, "invalidate", None)
        if callable(invalidate):
            invalidate(reason)

    def cost_cache_stats(self) -> Dict[str, Any]:
        stats = getattr(self.cost_cache, "stats", None)
        if not callable(stats):
            return {}
        try:
            value = stats()
        except Exception:
            return {}
        return dict(value) if isinstance(value, Mapping) else {}

    @staticmethod
    def _select_fallback_reason(reasons: Iterable[str]) -> str:
        present = {str(reason) for reason in reasons if reason}
        for reason in FALLBACK_REASON_PRIORITY:
            if reason in present:
                return reason
        return ""

    @staticmethod
    def _planner_budget_exceeded(performance_budget: Any, started: float) -> bool:
        if performance_budget is None:
            return False
        elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
        if isinstance(performance_budget, Mapping):
            if performance_budget.get("enforce_degraded", True) is False:
                return False
            raw = performance_budget.get("planner_decision_ms")
            if raw is None or isinstance(raw, bool):
                return False
            try:
                limit = float(raw)
            except (TypeError, ValueError):
                return False
            if not math.isfinite(limit) or limit <= 0.0:
                return False
            return elapsed_ms > limit
        if getattr(performance_budget, "enforce_degraded", True) is False:
            return False
        method = getattr(performance_budget, "planner_exceeded", None)
        if not callable(method):
            return False
        try:
            result = method(elapsed_ms)
        except Exception:
            return False
        if isinstance(result, tuple):
            return bool(result[0]) if result else False
        return bool(result)

    @staticmethod
    def _path_cost_unavailable(path_result: Any) -> bool:
        if path_result is None or getattr(path_result, "status", "") != "no_path":
            return False
        pruned = getattr(path_result, "pruned", ()) or ()
        return any(
            getattr(item, "reason", "") == "cost_unavailable"
            for item in pruned
        )

    @staticmethod
    def _impact_cost_provider(
        cost_provider: Callable[[Any], Any],
        graph: Any,
        weighting: BusinessImpactWeighting,
        scope: str,
    ) -> Callable[[Any], Any]:
        criteria: Dict[str, ImpactCriterion] = {}

        def weighted_provider(edge: Any) -> Any:
            raw = cost_provider(edge)
            if raw is None:
                return None
            inputs = (
                raw if isinstance(raw, CostInputs) else CostInputs.from_value(raw)
            )
            try:
                node = graph.get_node(edge.to_id)
            except Exception:
                return raw
            if not weighting.resolver.is_impact_bearing(node):
                return raw
            key = str(getattr(node, "id", ""))
            criterion = criteria.get(key)
            if criterion is None:
                try:
                    criterion = weighting.for_node(node, scope)
                except Exception as exc:
                    raise CostUnavailableError(
                        "business impact unavailable",
                        reason="cost_unavailable",
                        action_id=inputs.action_id,
                    ) from exc
                criteria[key] = criterion
            if criterion.weighted_score is None:
                raise CostUnavailableError(
                    "business impact is not quantified",
                    reason="cost_unavailable",
                    action_id=inputs.action_id,
                )
            combined = round(
                max(
                    float(inputs.business_impact),
                    float(criterion.weighted_score),
                ),
                6,
            )
            if combined == inputs.business_impact:
                return raw
            payload = inputs.to_dict()
            payload["business_impact"] = combined
            return CostInputs.from_value(payload)

        return weighted_provider

    @staticmethod
    def _impact_weighting_trace(
        graph: Any,
        goal: Any,
        weighting: BusinessImpactWeighting,
        scope: str,
        path_result: Optional[PathSearchResult],
    ) -> ImpactWeightingTrace:
        raw_target_id = getattr(goal, "target_id", None)
        if raw_target_id is None and isinstance(goal, Mapping):
            raw_target_id = goal.get("target_id")
        target: Optional[ImpactCriterion] = None
        if raw_target_id is not None:
            try:
                target_node = graph.get_node(str(raw_target_id))
            except Exception:
                target_node = None
            if (
                target_node is not None
                and weighting.resolver.is_impact_bearing(target_node)
            ):
                target = weighting.for_node(target_node, scope)
        path_criteria: List[ImpactCriterion] = []
        truncated = False
        if (
            path_result is not None
            and getattr(path_result, "found", False)
            and path_result.path is not None
        ):
            for node_id in path_result.path.node_ids:
                try:
                    node = graph.get_node(node_id)
                except Exception:
                    continue
                if weighting.resolver.is_impact_bearing(node):
                    path_criteria.append(weighting.for_node(node, scope))
            if len(path_criteria) > 64:
                path_criteria = path_criteria[:64]
                truncated = True
        return weighting.trace(
            target=target,
            path=path_criteria,
            path_truncated=truncated,
        )

    def plan(
        self,
        state: Any,
        findings: Iterable[Any] = (),
        profile: Any = None,
        coverage: Any = None,
        budget: Any = None,
        detection_score: Any = None,
        policy: Any = None,
        graph_confidence: Any = None,
        graph: Any = None,
        now: Any = None,
        confidence_policy: Any = None,
        graph_version: Any = None,
        scope_fingerprint: Any = None,
        degraded_mode: bool = False,
        graph_degraded: bool = False,
        performance_budget: Any = None,
        goal: Any = None,
        source_id: Any = None,
        cost_provider: Optional[Callable[[Any], Any]] = None,
        path_limits: Any = None,
        path_algorithm: str = "auto",
        path_k: int = 2,
        path_heuristic: Optional[Callable[[str], Any]] = None,
        path_engine: Any = None,
        business_impact: Any = None,
    ) -> Optional[Plan]:
        started = time.monotonic()
        graph_degraded_active = bool(graph_degraded)
        fallback_reasons: List[str] = []
        if degraded_mode:
            fallback_reasons.append("degraded_mode")
        if graph_degraded_active:
            fallback_reasons.append("graph_degraded")
        cache_graph_version = (
            str(graph_version)
            if graph_version is not None
            else str(getattr(graph, "graph_version", "") or "")
        )
        cache_scope_fingerprint = str(scope_fingerprint or "")
        try:
            resolved_policy = PlannerPolicy.from_value(policy)
        except Exception:
            resolved_policy = PlannerPolicy()
            fallback_reasons.append("invalid_policy")
        weighting: Optional[BusinessImpactWeighting] = None
        if business_impact is not None:
            try:
                weighting = coerce_business_impact_weighting(business_impact)
            except Exception:
                fallback_reasons.append("cost_unavailable")
                weighting = None

        snapshot, budget_error = self._budget_snapshot(budget)
        if snapshot is None:
            return None

        detection, detection_degraded = self._detection_value(detection_score)
        if detection_degraded:
            fallback_reasons.append("invalid_detection_score")
        if snapshot.active and snapshot.current_detection_score > detection:
            detection = snapshot.current_detection_score

        completed = self._completed(state)
        findings_list = list(findings or [])
        progress = bool(completed)
        candidates: List[_Candidate] = []
        for action in self._ordered_actions(
            state,
            findings_list,
            profile,
            coverage,
            include_terminal=True,
        ):
            if action.action_id in completed:
                continue
            if action.terminal and not progress:
                continue
            try:
                tier = self._tier_for_action(action, self.destruction_policy)
            except DestructionPolicyError:
                candidates.append(
                    _Candidate(
                        action=action,
                        expected_cost=0.0,
                        expected_value=0.0,
                        tier=3,
                        min_confidence=0.0,
                        reservation={},
                        rejection="destruction_profile_missing",
                    )
                )
                continue
            if profile is not None:
                card = self._cards_by_action.get(action.action_id)
                if card is not None and not card.applicable(profile):
                    candidates.append(
                        _Candidate(
                            action=action,
                            expected_cost=0.0,
                            expected_value=0.0,
                            tier=tier,
                            min_confidence=0.0,
                            reservation={},
                            rejection="capability_unavailable",
                        )
                    )
                    continue

            card = self._cards_by_action.get(action.action_id)
            expected_value, value_degraded = self._expected_value_for_action(
                action, card, resolved_policy
            )
            if value_degraded:
                fallback_reasons.append("invalid_value_metadata")
            min_confidence, confidence_config_degraded = (
                self._min_confidence_for_action(action)
            )
            if confidence_config_degraded:
                fallback_reasons.append("invalid_confidence_metadata")
            try:
                requests, concurrency, destructive = self._reservation_for(action)
                cache_key = self.cost_cache.make_key(
                    action.action_id,
                    policy_version=resolved_policy.version,
                    graph_version=cache_graph_version,
                    scope_fingerprint=cache_scope_fingerprint,
                    detection=detection,
                    tier=tier,
                    requests=requests,
                    concurrency=concurrency,
                    destructive=destructive,
                )
                cached_cost = self.cost_cache.get(
                    cache_key,
                    policy_version=resolved_policy.version,
                    graph_version=cache_graph_version,
                    scope_fingerprint=cache_scope_fingerprint,
                )
                if cached_cost is not None:
                    expected_cost = float(cached_cost)
                else:
                    expected_cost = self._cost_for(
                        action,
                        resolved_policy,
                        detection,
                        tier,
                        requests,
                        destructive,
                    )
                    self.cost_cache.put(
                        cache_key,
                        expected_cost,
                        policy_version=resolved_policy.version,
                        graph_version=cache_graph_version,
                        scope_fingerprint=cache_scope_fingerprint,
                    )
            except Exception:
                requests, concurrency, destructive = 1, 1, 0.0
                expected_cost = 0.0
                fallback_reasons.append("cost_unavailable")

            reservation = {
                "requests": int(requests),
                "concurrency": int(concurrency),
                "destructive_potential": round(float(destructive), 6),
            }
            rejection = ""
            if not self._applicable(action, state, findings_list):
                rejection = "not_applicable"
            elif confidence_config_degraded:
                rejection = "invalid_min_confidence"
            else:
                actual_confidence = self._actual_confidence(
                    action,
                    findings_list,
                    graph_confidence=graph_confidence,
                    graph=graph,
                    now=now,
                    confidence_policy=confidence_policy,
                )
                if actual_confidence + 1e-9 < min_confidence:
                    rejection = "confidence_below_minimum"
            if not rejection:
                rejection = self._budget_rejection(
                    snapshot,
                    detection,
                    requests,
                    concurrency,
                    destructive,
                )
            if not rejection and expected_cost <= 0.0:
                rejection = "cost_unavailable"
            candidates.append(
                _Candidate(
                    action=action,
                    expected_cost=float(expected_cost),
                    expected_value=float(expected_value),
                    tier=int(tier),
                    min_confidence=float(min_confidence),
                    reservation=reservation,
                    rejection=rejection,
                )
            )

        confidence_blocked = [
            candidate
            for candidate in candidates
            if candidate.rejection == "confidence_below_minimum"
        ]
        feasible = [candidate for candidate in candidates if not candidate.rejection]
        if not feasible:
            return None
        first_phase = min(int(candidate.action.phase) for candidate in feasible)
        phase_group = [
            candidate
            for candidate in feasible
            if int(candidate.action.phase) == first_phase
        ]

        def _rank(candidate: _Candidate) -> Tuple[float, int, float, str]:
            return (
                -round(candidate.expected_value, 6),
                candidate.tier,
                round(candidate.expected_cost, 6),
                candidate.action.action_id,
            )

        selected = min(phase_group, key=_rank)
        disambiguation_reason = (
            "confidence_below_minimum"
            if confidence_blocked and not self._requires_evidence(selected.action)
            else ""
        )
        alternatives: List[PlanAlternative] = []
        selected_value = round(selected.expected_value, 6)
        selected_cost = round(selected.expected_cost, 6)
        for candidate in candidates:
            if candidate is selected:
                continue
            reason = candidate.rejection
            candidate_value = round(candidate.expected_value, 6)
            candidate_cost = round(candidate.expected_cost, 6)
            if not reason:
                if int(candidate.action.phase) > first_phase:
                    reason = "later_phase"
                elif candidate_value < selected_value:
                    reason = "lower_expected_value"
                elif (
                    candidate_value == selected_value
                    and candidate.tier > selected.tier
                ):
                    reason = "higher_risk_at_equal_value"
                elif candidate_cost > selected_cost:
                    reason = "higher_expected_cost"
                else:
                    reason = "action_id_tie_break"
            alternatives.append(
                PlanAlternative(
                    action_id=candidate.action.action_id,
                    reason_rejected=reason,
                    expected_cost=(
                        round(candidate.expected_cost, 6)
                        if candidate.expected_cost > 0.0
                        else None
                    ),
                    expected_value=(
                        round(candidate.expected_value, 6)
                        if candidate.expected_value > 0.0
                        else None
                    ),
                    tier=candidate.tier,
                    min_confidence=candidate.min_confidence,
                    reservation=dict(candidate.reservation),
                )
            )
        if not alternatives:
            alternatives.append(
                PlanAlternative(
                    action_id="halt",
                    reason_rejected="no other executable alternative was feasible",
                )
            )

        budget_blocked = self._planner_budget_exceeded(
            performance_budget, started
        )
        if budget_blocked:
            fallback_reasons.append("planner_decision_budget")
        path_result: Optional[PathSearchResult] = None
        if goal is not None:
            if graph is None:
                raise PathSearchError("goal requires graph")
            if source_id is None:
                raise PathSearchError("goal requires source_id")
            if not callable(cost_provider):
                raise PathSearchError("goal requires cost_provider")
            skip_path = bool(
                graph_degraded_active
                or budget_blocked
                or fallback_reasons
            )
            if not skip_path:
                search_provider = cost_provider
                if weighting is not None and weighting.enabled:
                    search_provider = Planner._impact_cost_provider(
                        cost_provider,
                        graph,
                        weighting,
                        cache_scope_fingerprint,
                    )
                try:
                    path_result = search_path(
                        graph,
                        goal=goal,
                        source_id=source_id,
                        cost_provider=search_provider,
                        engine=path_engine,
                        algorithm=path_algorithm,
                        k=path_k,
                        limits=path_limits,
                        heuristic=path_heuristic,
                    )
                except PathCostEvaluationError:
                    fallback_reasons.append("cost_unavailable")
                    path_result = None
                if path_result is not None:
                    if path_result.degraded:
                        fallback_reasons.append("path_limit_exceeded")
                    elif self._path_cost_unavailable(path_result):
                        fallback_reasons.append("cost_unavailable")
                    if self._planner_budget_exceeded(
                        performance_budget, started
                    ):
                        fallback_reasons.append("planner_decision_budget")
                        path_result = None
        if self._planner_budget_exceeded(performance_budget, started):
            fallback_reasons.append("planner_decision_budget")
            path_result = None
        impact_trace: Optional[ImpactWeightingTrace] = None
        if weighting is not None and graph is not None and goal is not None:
            try:
                impact_trace = Planner._impact_weighting_trace(
                    graph,
                    goal,
                    weighting,
                    cache_scope_fingerprint,
                    path_result,
                )
            except BusinessImpactError:
                fallback_reasons.append("cost_unavailable")
                impact_trace = None
                path_result = None
            if (
                weighting.enabled
                and impact_trace is not None
                and impact_trace.missing_required
            ):
                fallback_reasons.append("cost_unavailable")
                path_result = None
        fallback_reason = self._select_fallback_reason(fallback_reasons)
        degraded = bool(fallback_reason)

        target = self._target_for(state, profile)
        decision_alternatives: List[RejectedAlternative] = []
        for alternative in alternatives:
            reason = alternative.reason_rejected
            if reason == "no other executable alternative was feasible":
                reason = "no_alternative_feasible"
            decision_alternatives.append(
                RejectedAlternative(
                    action_id=alternative.action_id,
                    reason=reason,
                    target="" if alternative.action_id == "halt" else target,
                    expected_cost=alternative.expected_cost,
                    expected_value=alternative.expected_value,
                    tier=alternative.tier,
                    min_confidence=alternative.min_confidence,
                    reservation=dict(alternative.reservation),
                )
            )
        if path_result is not None and path_result.path is not None:
            selected_path = path_result.path
            for path_alternative in path_result.alternatives:
                if round(path_alternative.total_cost, 6) > round(
                    selected_path.total_cost, 6
                ):
                    reason = "higher_path_cost"
                elif path_alternative.hops > selected_path.hops:
                    reason = "more_hops_at_equal_cost"
                else:
                    reason = "path_id_tie_break"
                first_step = (
                    path_alternative.steps[0] if path_alternative.steps else None
                )
                decision_alternatives.append(
                    RejectedAlternative(
                        action_id=(
                            first_step.action_id
                            if first_step is not None
                            else "path"
                        ),
                        reason=reason,
                        expected_cost=round(path_alternative.total_cost, 6),
                        tier=(
                            max(
                                step.tier for step in path_alternative.steps
                            )
                            if path_alternative.steps
                            else None
                        ),
                        min_confidence=(
                            min(
                                step.confidence
                                for step in path_alternative.steps
                            )
                            if path_alternative.steps
                            else None
                        ),
                        path=path_alternative,
                    )
                )

        parts = [
            f"selected {selected.action.action_id} at phase {first_phase}",
            f"cost={selected.expected_cost:.6f}",
            f"value={selected.expected_value:.6f}",
            f"tier={selected.tier}",
            f"min_confidence={selected.min_confidence:.2f}",
            f"detection_score={detection:.4f}",
        ]
        if budget_error:
            parts.append(budget_error)
        if snapshot.active:
            remaining = (
                "unbounded"
                if snapshot.requests_remaining is None
                else str(snapshot.requests_remaining)
            )
            parts.append(f"budget_requests_remaining={remaining}")
        if disambiguation_reason:
            parts.append(f"disambiguation_required={disambiguation_reason}")
        if path_result is not None:
            if path_result.found and path_result.path is not None:
                parts.append("path_status=found")
                parts.append(f"path_cost={path_result.path.total_cost:.6f}")
                parts.append(f"path_hops={path_result.path.hops}")
                if path_result.alternatives:
                    parts.append(
                        f"path_alternatives={len(path_result.alternatives)}"
                    )
            else:
                parts.append(f"path_status={path_result.status}")
        if degraded:
            parts.append("degraded_fallback")
            if fallback_reason:
                parts.append(f"fallback_reason={fallback_reason}")
        if graph_degraded_active:
            parts.append("graph_degraded=true")
        if impact_trace is not None:
            parts.append(f"impact_weight={impact_trace.weight:.2f}")
            if impact_trace.target is not None:
                parts.append(
                    f"impact_label={impact_trace.target.impact_label}"
                )
            if impact_trace.applied:
                parts.append("impact_weighting=applied")
        rationale = "; ".join(parts)
        decision_rationale = DecisionRationale(
            action_id=selected.action.action_id,
            target=target,
            expected_cost=selected.expected_cost,
            expected_value=selected.expected_value,
            tier=selected.tier,
            min_confidence=selected.min_confidence,
            reservation=dict(selected.reservation),
            alternatives=tuple(decision_alternatives),
            rationale=rationale,
            goal=None if path_result is None else path_result.goal,
            path=None if path_result is None else path_result.path,
            path_search=path_result,
            degraded=degraded,
            fallback_reason=fallback_reason,
            graph_degraded=graph_degraded_active,
            policy_version=resolved_policy.version,
            graph_version=(
                path_result.graph_version
                if path_result is not None
                else cache_graph_version
            ),
            scope_fingerprint=(
                (path_result.scope_fingerprint or cache_scope_fingerprint)
                if path_result is not None
                else cache_scope_fingerprint
            ),
            impact_weighting=impact_trace,
        )
        return Plan(
            action=selected.action,
            target=target,
            expected_cost=selected.expected_cost,
            expected_value=selected.expected_value,
            tier=selected.tier,
            min_confidence=selected.min_confidence,
            reservation=dict(selected.reservation),
            alternatives=tuple(alternatives),
            rationale=rationale,
            degraded=degraded,
            fallback_reason=fallback_reason,
            graph_degraded=graph_degraded_active,
            policy_version=resolved_policy.version,
            detection_score=detection,
            disambiguation=bool(disambiguation_reason),
            disambiguation_reason=disambiguation_reason,
            decision_rationale=decision_rationale,
        )
