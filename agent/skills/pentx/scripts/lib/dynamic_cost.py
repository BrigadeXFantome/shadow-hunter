#!/usr/bin/env python3
"""Versioned, lazy, fail-closed dynamic cost engine for the pentx planner."""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Mapping, Optional, Tuple


DYNAMIC_COST_POLICY_VERSION = "1.0"
DEFAULT_GRAPH_VERSION = "0"
MAX_CACHE_ENTRIES = 4096
MAX_CACHE_TTL_SECONDS = 3600.0

BLAST_RADIUS_SCORES: Mapping[str, float] = MappingProxyType(
    {
        "none": 0.0,
        "single_target": 0.25,
        "target_set": 0.60,
        "global": 1.0,
    }
)


class DynamicCostError(ValueError):
    """Base class for dynamic cost validation and evaluation failures."""

    reason_code = "dynamic_cost_error"


class CostPolicyError(DynamicCostError):
    """Raised when a dynamic cost policy is invalid or unsupported."""

    reason_code = "cost_policy_invalid"


class CostInputError(DynamicCostError):
    """Raised when cost inputs or engine configuration are invalid."""

    reason_code = "cost_input_invalid"


class CostUnavailableError(DynamicCostError):
    """Raised when a cost cannot safely be computed for an action."""

    reason_code = "cost_unavailable"

    def __init__(
        self,
        message: str,
        *,
        reason: str = "cost_unavailable",
        action_id: str = "",
    ) -> None:
        super().__init__(message)
        self.reason = str(reason or "cost_unavailable")
        self.action_id = str(action_id or "")


def _number(
    value: Any,
    name: str,
    minimum: float,
    maximum: Optional[float] = None,
    *,
    error: type[DynamicCostError] = CostInputError,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error(f"{name} must be numeric")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < minimum:
        raise error(f"{name} is outside the allowed range")
    if maximum is not None and parsed > maximum:
        raise error(f"{name} is outside the allowed range")
    return parsed


def _integer(
    value: Any,
    name: str,
    minimum: int,
    maximum: int,
    *,
    error: type[DynamicCostError] = CostInputError,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise error(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise error(f"{name} is outside the allowed range")
    return int(value)


def _text(
    value: Any,
    name: str,
    *,
    maximum: int,
    error: type[DynamicCostError] = CostInputError,
) -> str:
    if not isinstance(value, str):
        raise error(f"{name} must be a string")
    parsed = value.strip()
    if not parsed or len(parsed) > maximum:
        raise error(f"{name} must be a non-empty string up to {maximum} characters")
    return parsed


def _scope_text(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise CostInputError("scope_fingerprint must be a string")
    parsed = value.strip()
    if len(parsed) > 256:
        raise CostInputError("scope_fingerprint is too long")
    return parsed


def _graph_version(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        raise CostInputError("graph_version must be a non-empty string or non-negative integer")
    if isinstance(value, int):
        if value < 0:
            raise CostInputError("graph_version must be non-negative")
        return str(value)
    if isinstance(value, str):
        parsed = value.strip()
        if not parsed or len(parsed) > 128:
            raise CostInputError(
                "graph_version must be a non-empty string up to 128 characters"
            )
        return parsed
    raise CostInputError("graph_version must be a non-empty string or non-negative integer")


def _bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise CostInputError(f"{name} must be a boolean")
    return bool(value)


@dataclass(frozen=True)
class DynamicCostPolicy:
    version: str = DYNAMIC_COST_POLICY_VERSION
    base_cost: float = 0.05
    exposure_weight: float = 0.20
    path_length_weight: float = 0.02
    resistance_weight: float = 0.35
    uncertainty_weight: float = 0.25
    information_gain_weight: float = 0.10
    impact_weight: float = 0.20
    blast_radius_weight: float = 0.20
    budget_weight: float = 0.15
    tier_weight: float = 0.10
    request_weight: float = 0.01
    destructive_weight: float = 0.04
    minimum_cost: float = 0.000001

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "version",
            _text(self.version, "version", maximum=64, error=CostPolicyError),
        )
        for name in (
            "base_cost",
            "exposure_weight",
            "path_length_weight",
            "resistance_weight",
            "uncertainty_weight",
            "information_gain_weight",
            "impact_weight",
            "blast_radius_weight",
            "budget_weight",
            "tier_weight",
            "request_weight",
            "destructive_weight",
        ):
            object.__setattr__(
                self,
                name,
                _number(
                    getattr(self, name),
                    name,
                    0.0,
                    1_000_000.0,
                    error=CostPolicyError,
                ),
            )
        minimum = _number(
            self.minimum_cost,
            "minimum_cost",
            0.000001,
            1_000_000.0,
            error=CostPolicyError,
        )
        if minimum <= 0.0:
            raise CostPolicyError("minimum_cost must be positive")
        object.__setattr__(self, "minimum_cost", minimum)

    @classmethod
    def from_value(cls, value: Any = None) -> "DynamicCostPolicy":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise CostPolicyError("dynamic cost policy must be an object")
        allowed = {field_name for field_name in cls.__dataclass_fields__}
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise CostPolicyError(f"unknown dynamic cost policy field: {unknown[0]}")
        cleaned = {key: value[key] for key in allowed if key in value}
        try:
            return cls(**cleaned)
        except CostPolicyError:
            raise
        except Exception as exc:
            raise CostPolicyError(str(exc)) from exc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": str(self.version),
            "base_cost": float(self.base_cost),
            "exposure_weight": float(self.exposure_weight),
            "path_length_weight": float(self.path_length_weight),
            "resistance_weight": float(self.resistance_weight),
            "uncertainty_weight": float(self.uncertainty_weight),
            "information_gain_weight": float(self.information_gain_weight),
            "impact_weight": float(self.impact_weight),
            "blast_radius_weight": float(self.blast_radius_weight),
            "budget_weight": float(self.budget_weight),
            "tier_weight": float(self.tier_weight),
            "request_weight": float(self.request_weight),
            "destructive_weight": float(self.destructive_weight),
            "minimum_cost": float(self.minimum_cost),
        }


@dataclass(frozen=True)
class CostInputs:
    action_id: str
    tier: int = 0
    exposure: float = 0.0
    path_length: int = 0
    resistance_score: float = 0.0
    confidence: float = 1.0
    information_gain: float = 0.0
    business_impact: float = 0.0
    blast_radius: str = "none"
    budget_pressure: float = 0.0
    requests: int = 1
    destructive_potential: float = 0.0
    tool_available: bool = True
    capability_available: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "action_id",
            _text(self.action_id, "action_id", maximum=128),
        )
        object.__setattr__(
            self,
            "tier",
            _integer(self.tier, "tier", 0, 3),
        )
        object.__setattr__(
            self,
            "path_length",
            _integer(self.path_length, "path_length", 0, 1000),
        )
        object.__setattr__(
            self,
            "requests",
            _integer(self.requests, "requests", 1, 100_000),
        )
        for name in (
            "exposure",
            "resistance_score",
            "confidence",
            "information_gain",
            "business_impact",
            "budget_pressure",
            "destructive_potential",
        ):
            object.__setattr__(
                self,
                name,
                _number(getattr(self, name), name, 0.0, 1.0),
            )
        if not isinstance(self.blast_radius, str) or self.blast_radius not in BLAST_RADIUS_SCORES:
            allowed = ", ".join(sorted(BLAST_RADIUS_SCORES))
            raise CostInputError(f"blast_radius must be one of {allowed}")
        object.__setattr__(
            self,
            "tool_available",
            _bool(self.tool_available, "tool_available"),
        )
        object.__setattr__(
            self,
            "capability_available",
            _bool(self.capability_available, "capability_available"),
        )

    @classmethod
    def from_value(cls, value: Any) -> "CostInputs":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise CostInputError("cost inputs must be an object")
        allowed = {field_name for field_name in cls.__dataclass_fields__}
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise CostInputError(f"unknown cost input field: {unknown[0]}")
        if "action_id" not in value:
            raise CostInputError("missing cost input field: action_id")
        cleaned = {key: value[key] for key in allowed if key in value}
        try:
            return cls(**cleaned)
        except CostInputError:
            raise
        except Exception as exc:
            raise CostInputError(str(exc)) from exc

    def cache_fingerprint(self) -> Tuple[Any, ...]:
        return (
            self.action_id,
            self.tier,
            self.exposure,
            self.path_length,
            self.resistance_score,
            self.confidence,
            self.information_gain,
            self.business_impact,
            self.blast_radius,
            self.budget_pressure,
            self.requests,
            self.destructive_potential,
            self.tool_available,
            self.capability_available,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": str(self.action_id),
            "tier": int(self.tier),
            "exposure": float(self.exposure),
            "path_length": int(self.path_length),
            "resistance_score": float(self.resistance_score),
            "confidence": float(self.confidence),
            "information_gain": float(self.information_gain),
            "business_impact": float(self.business_impact),
            "blast_radius": str(self.blast_radius),
            "budget_pressure": float(self.budget_pressure),
            "requests": int(self.requests),
            "destructive_potential": float(self.destructive_potential),
            "tool_available": bool(self.tool_available),
            "capability_available": bool(self.capability_available),
        }


@dataclass(frozen=True)
class CostBreakdown:
    base: float
    exposure: float
    path_length: float
    resistance: float
    uncertainty: float
    information_gain_discount: float
    impact: float
    blast_radius: float
    budget: float
    tier: float
    requests: float
    destructive: float
    subtotal: float
    total: float
    floor_applied: bool

    def __post_init__(self) -> None:
        for name in (
            "base",
            "exposure",
            "path_length",
            "resistance",
            "uncertainty",
            "information_gain_discount",
            "impact",
            "blast_radius",
            "budget",
            "tier",
            "requests",
            "destructive",
            "subtotal",
            "total",
        ):
            _number(getattr(self, name), name, 0.0)
        if self.total <= 0.0:
            raise DynamicCostError("total cost must be positive")
        if type(self.floor_applied) is not bool:
            raise DynamicCostError("floor_applied must be a boolean")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "base": round(float(self.base), 6),
            "exposure": round(float(self.exposure), 6),
            "path_length": round(float(self.path_length), 6),
            "resistance": round(float(self.resistance), 6),
            "uncertainty": round(float(self.uncertainty), 6),
            "information_gain_discount": round(
                float(self.information_gain_discount), 6
            ),
            "impact": round(float(self.impact), 6),
            "blast_radius": round(float(self.blast_radius), 6),
            "budget": round(float(self.budget), 6),
            "tier": round(float(self.tier), 6),
            "requests": round(float(self.requests), 6),
            "destructive": round(float(self.destructive), 6),
            "subtotal": round(float(self.subtotal), 6),
            "total": round(float(self.total), 6),
            "floor_applied": bool(self.floor_applied),
        }


@dataclass(frozen=True)
class CostEstimate:
    action_id: str
    cost: float
    breakdown: CostBreakdown
    inputs: CostInputs
    policy_version: str
    graph_version: str
    scope_fingerprint: str = ""
    degraded: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "action_id",
            _text(self.action_id, "action_id", maximum=128),
        )
        cost = _number(self.cost, "cost", 0.000001, 1_000_000_000.0)
        if not isinstance(self.breakdown, CostBreakdown):
            raise DynamicCostError("breakdown must be a CostBreakdown")
        if not isinstance(self.inputs, CostInputs):
            raise DynamicCostError("inputs must be CostInputs")
        if self.action_id != self.inputs.action_id:
            raise DynamicCostError("estimate action_id must match cost inputs")
        if round(cost, 6) != round(float(self.breakdown.total), 6):
            raise DynamicCostError("estimate cost must match breakdown total")
        if type(self.degraded) is not bool:
            raise DynamicCostError("degraded must be a boolean")
        object.__setattr__(self, "cost", cost)
        object.__setattr__(
            self,
            "policy_version",
            _text(self.policy_version, "policy_version", maximum=64),
        )
        object.__setattr__(
            self,
            "graph_version",
            _text(self.graph_version, "graph_version", maximum=128),
        )
        object.__setattr__(
            self,
            "scope_fingerprint",
            _scope_text(self.scope_fingerprint),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": str(self.action_id),
            "cost": round(float(self.cost), 6),
            "breakdown": self.breakdown.to_dict(),
            "inputs": self.inputs.to_dict(),
            "policy_version": str(self.policy_version),
            "graph_version": str(self.graph_version),
            "scope_fingerprint": str(self.scope_fingerprint),
            "degraded": bool(self.degraded),
        }


@dataclass(frozen=True)
class _DynamicCostCacheEntry:
    key: Tuple[Any, ...]
    estimate: CostEstimate
    expires_at: float
    policy_version: str
    graph_version: str
    scope_fingerprint: str


def _is_finite_non_negative(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
        and float(value) >= 0.0
    )


def _valid_estimate(estimate: Any) -> bool:
    if not isinstance(estimate, CostEstimate):
        return False
    if not _is_finite_non_negative(estimate.cost) or float(estimate.cost) <= 0.0:
        return False
    breakdown = getattr(estimate, "breakdown", None)
    if not isinstance(breakdown, CostBreakdown):
        return False
    for name in (
        "base",
        "exposure",
        "path_length",
        "resistance",
        "uncertainty",
        "information_gain_discount",
        "impact",
        "blast_radius",
        "budget",
        "tier",
        "requests",
        "destructive",
        "subtotal",
        "total",
    ):
        if not _is_finite_non_negative(getattr(breakdown, name, None)):
            return False
    if not _is_finite_non_negative(breakdown.total) or float(breakdown.total) <= 0.0:
        return False
    if round(float(estimate.cost), 6) != round(float(breakdown.total), 6):
        return False
    if not isinstance(estimate.inputs, CostInputs):
        return False
    if estimate.action_id != estimate.inputs.action_id:
        return False
    return True


class DynamicCostCache:
    """Bounded LRU/TTL cache keyed by policy, graph version, scope, and inputs."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        max_entries: int = 256,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise ValueError("ttl_seconds must be numeric")
        ttl = float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0.0:
            raise ValueError("ttl_seconds must be positive")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise ValueError("max_entries must be an integer")
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if clock is not None and not callable(clock):
            raise ValueError("clock must be callable")
        self.ttl_seconds = min(max(0.001, ttl), MAX_CACHE_TTL_SECONDS)
        self.max_entries = min(max_entries, MAX_CACHE_ENTRIES)
        self.clock = clock or time.monotonic
        self._entries: "OrderedDict[Tuple[Any, ...], _DynamicCostCacheEntry]" = (
            OrderedDict()
        )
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
        inputs: Any,
        *,
        policy_version: Any = "",
        graph_version: Any = "",
        scope_fingerprint: Any = "",
    ) -> Tuple[Any, ...]:
        normalized = CostInputs.from_value(inputs)
        return (
            "dynamic_cost_v1",
            str(policy_version),
            str(graph_version),
            str(scope_fingerprint),
            normalized.cache_fingerprint(),
        )

    def _prune(self, now: float) -> None:
        expired: list[Tuple[Any, ...]] = []
        for key, entry in list(self._entries.items()):
            if not isinstance(entry, _DynamicCostCacheEntry) or not isinstance(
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
        policy_version: Any,
        graph_version: Any,
        scope_fingerprint: Any = "",
        expected_inputs: Optional[CostInputs] = None,
        now: Optional[float] = None,
    ) -> Optional[CostEstimate]:
        try:
            observed = float(self.clock() if now is None else now)
            if not math.isfinite(observed):
                raise ValueError("invalid cache clock")
            self._prune(observed)
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return None
            if not isinstance(entry, _DynamicCostCacheEntry) or entry.key != key:
                self.corruptions += 1
                self._entries.pop(key, None)
                self.misses += 1
                return None
            estimate = entry.estimate
            if not isinstance(estimate, CostEstimate) or not _valid_estimate(estimate):
                self.corruptions += 1
                self._entries.pop(key, None)
                self.misses += 1
                return None
            if (
                entry.policy_version != str(policy_version)
                or entry.graph_version != str(graph_version)
                or entry.scope_fingerprint != str(scope_fingerprint)
                or estimate.policy_version != str(policy_version)
                or estimate.graph_version != str(graph_version)
                or estimate.scope_fingerprint != str(scope_fingerprint)
                or (
                    expected_inputs is not None
                    and estimate.inputs != expected_inputs
                )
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
            return estimate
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
        estimate: Any,
        *,
        policy_version: Any,
        graph_version: Any,
        scope_fingerprint: Any = "",
        now: Optional[float] = None,
        ttl_seconds: Optional[float] = None,
    ) -> bool:
        try:
            if not _valid_estimate(estimate):
                self.corruptions += 1
                return False
            if (
                estimate.policy_version != str(policy_version)
                or estimate.graph_version != str(graph_version)
                or estimate.scope_fingerprint != str(scope_fingerprint)
            ):
                self.corruptions += 1
                return False
            observed = float(self.clock() if now is None else now)
            if not math.isfinite(observed):
                raise ValueError("invalid cache clock")
            ttl = self.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
            if not math.isfinite(ttl) or ttl <= 0.0:
                self.corruptions += 1
                return False
            ttl = min(ttl, self.ttl_seconds)
            self._prune(observed)
            if key not in self._entries and len(self._entries) >= self.max_entries:
                while len(self._entries) >= self.max_entries:
                    self._entries.popitem(last=False)
                    self.evictions += 1
            self._entries[key] = _DynamicCostCacheEntry(
                key=tuple(key),
                estimate=estimate,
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


class DynamicCostEngine:
    """Compute lazy, deterministic, versioned action costs with bounded caching."""

    def __init__(
        self,
        policy: Any = None,
        *,
        graph_version: Any = DEFAULT_GRAPH_VERSION,
        scope_fingerprint: Any = "",
        cache: Optional[DynamicCostCache] = None,
        ttl_seconds: float = 60.0,
        max_entries: int = 256,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._policy = DynamicCostPolicy.from_value(policy)
        self._graph_version = _graph_version(graph_version)
        self._scope_fingerprint = _scope_text(scope_fingerprint)
        if cache is not None:
            if not isinstance(cache, DynamicCostCache):
                raise CostInputError("cache must be a DynamicCostCache")
            self.cache = cache
        else:
            self.cache = DynamicCostCache(
                ttl_seconds=ttl_seconds,
                max_entries=max_entries,
                clock=clock,
            )

    @property
    def policy(self) -> DynamicCostPolicy:
        return self._policy

    @property
    def graph_version(self) -> str:
        return self._graph_version

    @property
    def scope_fingerprint(self) -> str:
        return self._scope_fingerprint

    def set_policy(self, policy: Any) -> bool:
        updated = DynamicCostPolicy.from_value(policy)
        if updated == self._policy:
            return False
        self._policy = updated
        self.cache.invalidate("policy_changed")
        return True

    def set_graph_version(self, graph_version: Any) -> bool:
        updated = _graph_version(graph_version)
        if updated == self._graph_version:
            return False
        self._graph_version = updated
        self.cache.invalidate("graph_version_changed")
        return True

    def set_scope_fingerprint(self, scope_fingerprint: Any) -> bool:
        updated = _scope_text(scope_fingerprint)
        if updated == self._scope_fingerprint:
            return False
        self._scope_fingerprint = updated
        self.cache.invalidate("scope_changed")
        return True

    def invalidate(self, reason: str = "") -> None:
        self.cache.invalidate(reason)

    def cache_stats(self) -> Dict[str, Any]:
        return self.cache.stats()

    def cache_key(self, inputs: Any) -> Tuple[Any, ...]:
        normalized = CostInputs.from_value(inputs)
        return self.cache.make_key(
            normalized,
            policy_version=self._policy.version,
            graph_version=self._graph_version,
            scope_fingerprint=self._scope_fingerprint,
        )

    def _compute_breakdown(self, inputs: CostInputs) -> CostBreakdown:
        policy = self._policy
        base = round(policy.base_cost, 6)
        exposure = round(policy.exposure_weight * inputs.exposure, 6)
        path_length = round(policy.path_length_weight * inputs.path_length, 6)
        resistance = round(policy.resistance_weight * inputs.resistance_score, 6)
        uncertainty = round(policy.uncertainty_weight * (1.0 - inputs.confidence), 6)
        information_gain_discount = round(
            policy.information_gain_weight * inputs.information_gain, 6
        )
        impact = round(policy.impact_weight * inputs.business_impact, 6)
        blast_radius = round(
            policy.blast_radius_weight * BLAST_RADIUS_SCORES[inputs.blast_radius], 6
        )
        budget = round(policy.budget_weight * inputs.budget_pressure, 6)
        tier = round(policy.tier_weight * inputs.tier, 6)
        requests = round(policy.request_weight * inputs.requests, 6)
        destructive = round(
            policy.destructive_weight * inputs.destructive_potential, 6
        )
        positive = (
            base
            + exposure
            + path_length
            + resistance
            + uncertainty
            + impact
            + blast_radius
            + budget
            + tier
            + requests
            + destructive
        )
        raw_total = positive - information_gain_discount
        subtotal = round(max(0.0, raw_total), 6)
        total = round(max(policy.minimum_cost, raw_total), 6)
        return CostBreakdown(
            base=base,
            exposure=exposure,
            path_length=path_length,
            resistance=resistance,
            uncertainty=uncertainty,
            information_gain_discount=information_gain_discount,
            impact=impact,
            blast_radius=blast_radius,
            budget=budget,
            tier=tier,
            requests=requests,
            destructive=destructive,
            subtotal=subtotal,
            total=total,
            floor_applied=raw_total < policy.minimum_cost,
        )

    def evaluate(self, inputs: Any, *, now: Optional[float] = None) -> CostEstimate:
        normalized = CostInputs.from_value(inputs)
        if not normalized.tool_available:
            raise CostUnavailableError(
                f"tool unavailable for action {normalized.action_id}",
                reason="tool_unavailable",
                action_id=normalized.action_id,
            )
        if not normalized.capability_available:
            raise CostUnavailableError(
                f"capability unavailable for action {normalized.action_id}",
                reason="capability_unavailable",
                action_id=normalized.action_id,
            )
        try:
            key = self.cache.make_key(
                normalized,
                policy_version=self._policy.version,
                graph_version=self._graph_version,
                scope_fingerprint=self._scope_fingerprint,
            )
            cached = self.cache.get(
                key,
                policy_version=self._policy.version,
                graph_version=self._graph_version,
                scope_fingerprint=self._scope_fingerprint,
                expected_inputs=normalized,
                now=now,
            )
            if cached is not None:
                return cached
            breakdown = self._compute_breakdown(normalized)
            estimate = CostEstimate(
                action_id=normalized.action_id,
                cost=breakdown.total,
                breakdown=breakdown,
                inputs=normalized,
                policy_version=self._policy.version,
                graph_version=self._graph_version,
                scope_fingerprint=self._scope_fingerprint,
            )
            self.cache.put(
                key,
                estimate,
                policy_version=self._policy.version,
                graph_version=self._graph_version,
                scope_fingerprint=self._scope_fingerprint,
                now=now,
            )
            return estimate
        except DynamicCostError:
            raise
        except Exception as exc:
            raise DynamicCostError("dynamic cost evaluation failed") from exc

    def cost(self, inputs: Any, *, now: Optional[float] = None) -> float:
        return float(self.evaluate(inputs, now=now).cost)
