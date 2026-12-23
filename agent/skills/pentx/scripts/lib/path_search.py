#!/usr/bin/env python3
"""Deterministic, fail-closed path search over AssetGraph and DynamicCostEngine."""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from asset_graph import AssetGraph, GraphEdge
from dynamic_cost import (
    CostInputs,
    CostUnavailableError,
    DynamicCostEngine,
    DynamicCostError,
)
from goal_selectors import GoalSelector, GoalSelectorError
from graph_events import ensure_no_secrets, require_text


PATH_SEARCH_VERSION = "1.0"
DEFAULT_MAX_EXPANSIONS = 100_000
MAX_EXPANSION_LIMIT = 1_000_000
DEFAULT_MAX_HOPS = 1000
MAX_HOPS = 1000
DEFAULT_K = 1
MAX_K = 10
MAX_ID_LENGTH = 256
MAX_ACTION_ID_LENGTH = 128
MAX_VERSION_LENGTH = 128
MAX_POLICY_VERSION_LENGTH = 64
MAX_SCOPE_LENGTH = 256
MAX_REASON_LENGTH = 128
MAX_TOTAL_COST = 1_000_000_000_000.0

AUTO_ALGORITHM = "auto"
DIJKSTRA_ALGORITHM = "dijkstra"
ASTAR_ALGORITHM = "astar"
K_SHORTEST_ALGORITHM = "k_shortest"
SUPPORTED_ALGORITHMS = frozenset(
    {AUTO_ALGORITHM, DIJKSTRA_ALGORITHM, ASTAR_ALGORITHM, K_SHORTEST_ALGORITHM}
)
RESOLVED_ALGORITHMS = frozenset(
    {DIJKSTRA_ALGORITHM, ASTAR_ALGORITHM, K_SHORTEST_ALGORITHM}
)

STATUS_FOUND = "found"
STATUS_NO_PATH = "no_path"
STATUS_LIMIT_EXCEEDED = "limit_exceeded"
RESULT_STATUSES = frozenset(
    {STATUS_FOUND, STATUS_NO_PATH, STATUS_LIMIT_EXCEEDED}
)

PRUNE_REASONS = frozenset(
    {
        "risk_tier_exceeded",
        "confidence_below_min",
        "capability_unavailable",
        "tool_unavailable",
        "cost_unavailable",
        "max_hops_exceeded",
        "max_total_cost_exceeded",
        "target_inactive",
    }
)


class PathSearchError(ValueError):
    """Raised when path search inputs or configuration are invalid."""

    reason_code = "path_search_invalid"


class PathCostEvaluationError(PathSearchError):
    """Raised when costs cannot be evaluated during a valid path search."""

    reason_code = "cost_unavailable"


class _ExpansionLimitReached(Exception):
    """Internal control-flow signal for a bounded search."""


def _text(
    value: Any,
    name: str,
    *,
    maximum: int,
) -> str:
    try:
        parsed = require_text(value, name, max_length=maximum)
        ensure_no_secrets(parsed)
    except Exception as exc:
        raise PathSearchError(str(exc)) from exc
    return parsed


def _optional_text(
    value: Any,
    name: str,
    *,
    maximum: int,
) -> str:
    if value is None or value == "":
        return ""
    return _text(value, name, maximum=maximum)


def _integer(value: Any, name: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise PathSearchError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise PathSearchError(f"{name} is outside the allowed range")
    return int(value)


def _number(
    value: Any,
    name: str,
    *,
    minimum: float,
    maximum: Optional[float] = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PathSearchError(f"{name} must be numeric")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < minimum:
        raise PathSearchError(f"{name} is outside the allowed range")
    if maximum is not None and parsed > maximum:
        raise PathSearchError(f"{name} is outside the allowed range")
    return parsed


def _algorithm(value: Any) -> str:
    if not isinstance(value, str) or value not in SUPPORTED_ALGORITHMS:
        raise PathSearchError("unsupported path search algorithm")
    return value


def _resolve_algorithm(
    algorithm: str,
    k: int,
    heuristic: Optional[Callable[[str], Any]],
) -> str:
    if algorithm == AUTO_ALGORITHM:
        if k > 1:
            resolved = K_SHORTEST_ALGORITHM
        elif heuristic is not None:
            resolved = ASTAR_ALGORITHM
        else:
            resolved = DIJKSTRA_ALGORITHM
    else:
        resolved = algorithm
    if resolved != ASTAR_ALGORITHM and heuristic is not None:
        raise PathSearchError("heuristic is only supported for astar")
    if resolved == ASTAR_ALGORITHM and heuristic is None:
        raise PathSearchError("astar requires a callable heuristic")
    if k > 1 and resolved != K_SHORTEST_ALGORITHM:
        raise PathSearchError("k > 1 requires the k_shortest algorithm")
    return resolved


def _unavailable_reason(reason: Any) -> str:
    text = str(reason or "")
    if text in {"tool_unavailable", "capability_unavailable"}:
        return text
    return "cost_unavailable"


@dataclass(frozen=True)
class PathSearchLimits:
    """Bounded resource limits for one path search request."""

    max_expansions: int = DEFAULT_MAX_EXPANSIONS
    max_hops: int = DEFAULT_MAX_HOPS
    min_confidence: float = 0.0
    max_total_cost: Optional[float] = None

    def __post_init__(self) -> None:
        max_expansions = _integer(
            self.max_expansions,
            "max_expansions",
            minimum=1,
            maximum=MAX_EXPANSION_LIMIT,
        )
        max_hops = _integer(
            self.max_hops,
            "max_hops",
            minimum=0,
            maximum=MAX_HOPS,
        )
        min_confidence = _number(
            self.min_confidence,
            "min_confidence",
            minimum=0.0,
            maximum=1.0,
        )
        max_total_cost: Optional[float] = None
        if self.max_total_cost is not None:
            max_total_cost = _number(
                self.max_total_cost,
                "max_total_cost",
                minimum=0.0,
                maximum=MAX_TOTAL_COST,
            )
        object.__setattr__(self, "max_expansions", max_expansions)
        object.__setattr__(self, "max_hops", max_hops)
        object.__setattr__(self, "min_confidence", min_confidence)
        object.__setattr__(self, "max_total_cost", max_total_cost)

    @classmethod
    def from_value(cls, value: Any = None) -> "PathSearchLimits":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise PathSearchError("path search limits must be an object")
        allowed = {name for name in cls.__dataclass_fields__}
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise PathSearchError(f"unknown path search limit field: {unknown[0]}")
        cleaned = {key: value[key] for key in allowed if key in value}
        try:
            return cls(**cleaned)
        except PathSearchError:
            raise
        except Exception as exc:
            raise PathSearchError(str(exc)) from exc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_expansions": int(self.max_expansions),
            "max_hops": int(self.max_hops),
            "min_confidence": float(self.min_confidence),
            "max_total_cost": (
                None
                if self.max_total_cost is None
                else float(self.max_total_cost)
            ),
        }


@dataclass(frozen=True)
class PathStep:
    """One traversed edge in a deterministic path."""

    edge_id: str
    from_id: str
    to_id: str
    action_id: str
    cost: float
    tier: int = 0
    confidence: float = 1.0

    def __post_init__(self) -> None:
        edge_id = _text(self.edge_id, "edge_id", maximum=MAX_ID_LENGTH)
        from_id = _text(self.from_id, "from_id", maximum=MAX_ID_LENGTH)
        to_id = _text(self.to_id, "to_id", maximum=MAX_ID_LENGTH)
        action_id = _text(
            self.action_id,
            "action_id",
            maximum=MAX_ACTION_ID_LENGTH,
        )
        cost = _number(self.cost, "cost", minimum=0.0, maximum=MAX_TOTAL_COST)
        if cost <= 0.0:
            raise PathSearchError("cost must be positive")
        tier = _integer(self.tier, "tier", minimum=0, maximum=3)
        confidence = _number(
            self.confidence,
            "confidence",
            minimum=0.0,
            maximum=1.0,
        )
        object.__setattr__(self, "edge_id", edge_id)
        object.__setattr__(self, "from_id", from_id)
        object.__setattr__(self, "to_id", to_id)
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "cost", round(cost, 6))
        object.__setattr__(self, "tier", tier)
        object.__setattr__(self, "confidence", confidence)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "from_id": self.from_id,
            "to_id": self.to_id,
            "action_id": self.action_id,
            "cost": round(float(self.cost), 6),
            "tier": int(self.tier),
            "confidence": round(float(self.confidence), 6),
        }


@dataclass(frozen=True)
class SearchPath:
    """A validated, simple path with per-edge cost provenance."""

    node_ids: Tuple[str, ...]
    edge_ids: Tuple[str, ...]
    steps: Tuple[PathStep, ...]
    total_cost: float

    def __post_init__(self) -> None:
        node_ids = tuple(self.node_ids)
        edge_ids = tuple(self.edge_ids)
        steps = tuple(self.steps)
        if not node_ids:
            raise PathSearchError("path must contain at least one node")
        if len(edge_ids) != len(node_ids) - 1 or len(steps) != len(edge_ids):
            raise PathSearchError("path edges and steps must match nodes")
        if len(set(node_ids)) != len(node_ids):
            raise PathSearchError("path must be simple")
        normalized_nodes = tuple(
            _text(node_id, "node_id", maximum=MAX_ID_LENGTH)
            for node_id in node_ids
        )
        normalized_edges = tuple(
            _text(edge_id, "edge_id", maximum=MAX_ID_LENGTH)
            for edge_id in edge_ids
        )
        if len(set(normalized_nodes)) != len(normalized_nodes):
            raise PathSearchError("path must be simple")
        for index, step in enumerate(steps):
            if not isinstance(step, PathStep):
                raise PathSearchError("path steps must be PathStep values")
            if step.edge_id != normalized_edges[index]:
                raise PathSearchError("path step edge does not match edge_ids")
            if step.from_id != normalized_nodes[index]:
                raise PathSearchError("path step source does not match node_ids")
            if step.to_id != normalized_nodes[index + 1]:
                raise PathSearchError("path step target does not match node_ids")
        total_cost = _number(
            self.total_cost,
            "total_cost",
            minimum=0.0,
            maximum=MAX_TOTAL_COST * MAX_HOPS,
        )
        expected = round(sum(step.cost for step in steps), 6)
        if round(total_cost, 6) != expected:
            raise PathSearchError("path total cost does not match steps")
        object.__setattr__(self, "node_ids", normalized_nodes)
        object.__setattr__(self, "edge_ids", normalized_edges)
        object.__setattr__(self, "steps", steps)
        object.__setattr__(self, "total_cost", round(total_cost, 6))

    @property
    def hops(self) -> int:
        return len(self.edge_ids)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_ids": list(self.node_ids),
            "edge_ids": list(self.edge_ids),
            "steps": [step.to_dict() for step in self.steps],
            "total_cost": round(float(self.total_cost), 6),
            "hops": self.hops,
        }


@dataclass(frozen=True)
class PrunedEdge:
    """An edge excluded from search with a closed, auditable reason."""

    edge_id: str
    reason: str

    def __post_init__(self) -> None:
        edge_id = _text(self.edge_id, "edge_id", maximum=MAX_ID_LENGTH)
        reason = _text(self.reason, "reason", maximum=64)
        if reason not in PRUNE_REASONS:
            raise PathSearchError(f"unsupported prune reason: {reason}")
        object.__setattr__(self, "edge_id", edge_id)
        object.__setattr__(self, "reason", reason)

    def to_dict(self) -> Dict[str, str]:
        return {"edge_id": self.edge_id, "reason": self.reason}


@dataclass(frozen=True)
class PathSearchResult:
    """Versioned result of a deterministic path search."""

    status: str
    goal: GoalSelector
    algorithm: str
    paths: Tuple[SearchPath, ...] = ()
    pruned: Tuple[PrunedEdge, ...] = ()
    reason: str = ""
    expansions: int = 0
    graph_version: str = ""
    policy_version: str = ""
    scope_fingerprint: str = ""
    degraded: bool = False
    version: str = PATH_SEARCH_VERSION

    def __post_init__(self) -> None:
        status = _text(self.status, "status", maximum=32)
        if status not in RESULT_STATUSES:
            raise PathSearchError(f"unsupported path search status: {status}")
        if not isinstance(self.goal, GoalSelector):
            raise PathSearchError("goal must be a GoalSelector")
        algorithm = _text(self.algorithm, "algorithm", maximum=32)
        if algorithm not in RESOLVED_ALGORITHMS:
            raise PathSearchError(f"unsupported resolved algorithm: {algorithm}")
        paths = tuple(self.paths)
        if any(not isinstance(item, SearchPath) for item in paths):
            raise PathSearchError("paths must contain SearchPath values")
        paths = tuple(
            sorted(
                paths,
                key=lambda item: (
                    item.total_cost,
                    item.hops,
                    item.node_ids,
                    item.edge_ids,
                ),
            )
        )
        if status == STATUS_FOUND and not paths:
            raise PathSearchError("found result requires at least one path")
        if status != STATUS_FOUND and paths:
            raise PathSearchError("non-found result must not contain paths")
        pruned = tuple(self.pruned)
        if any(not isinstance(item, PrunedEdge) for item in pruned):
            raise PathSearchError("pruned must contain PrunedEdge values")
        unique_pruned = {
            (item.edge_id, item.reason): item for item in pruned
        }
        pruned = tuple(
            unique_pruned[key] for key in sorted(unique_pruned)
        )
        reason = _optional_text(
            self.reason,
            "reason",
            maximum=MAX_REASON_LENGTH,
        )
        if status != STATUS_FOUND and not reason:
            raise PathSearchError("non-found result requires a reason")
        expansions = _integer(
            self.expansions,
            "expansions",
            minimum=0,
            maximum=MAX_EXPANSION_LIMIT,
        )
        graph_version = _text(
            self.graph_version,
            "graph_version",
            maximum=MAX_VERSION_LENGTH,
        )
        policy_version = _text(
            self.policy_version,
            "policy_version",
            maximum=MAX_POLICY_VERSION_LENGTH,
        )
        scope_fingerprint = _optional_text(
            self.scope_fingerprint,
            "scope_fingerprint",
            maximum=MAX_SCOPE_LENGTH,
        )
        if type(self.degraded) is not bool:
            raise PathSearchError("degraded must be a boolean")
        if self.degraded != (status == STATUS_LIMIT_EXCEEDED):
            raise PathSearchError("degraded must match limit_exceeded status")
        version = _text(self.version, "version", maximum=32)
        if version != PATH_SEARCH_VERSION:
            raise PathSearchError(
                f"unsupported path search result version: {version}"
            )
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "algorithm", algorithm)
        object.__setattr__(self, "paths", paths)
        object.__setattr__(self, "pruned", pruned)
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "expansions", expansions)
        object.__setattr__(self, "graph_version", graph_version)
        object.__setattr__(self, "policy_version", policy_version)
        object.__setattr__(self, "scope_fingerprint", scope_fingerprint)
        object.__setattr__(self, "version", version)

    @property
    def found(self) -> bool:
        return self.status == STATUS_FOUND

    @property
    def path(self) -> Optional[SearchPath]:
        return self.paths[0] if self.paths else None

    @property
    def alternatives(self) -> Tuple[SearchPath, ...]:
        return self.paths[1:]

    def to_dict(self) -> Dict[str, Any]:
        path = self.path
        return {
            "version": self.version,
            "status": self.status,
            "algorithm": self.algorithm,
            "goal": self.goal.to_dict(),
            "path": None if path is None else path.to_dict(),
            "alternatives": [
                alternative.to_dict() for alternative in self.alternatives
            ],
            "pruned": [item.to_dict() for item in self.pruned],
            "reason": self.reason,
            "expansions": int(self.expansions),
            "graph_version": self.graph_version,
            "policy_version": self.policy_version,
            "scope_fingerprint": self.scope_fingerprint,
            "degraded": bool(self.degraded),
        }


@dataclass(frozen=True)
class _EdgeCost:
    edge: GraphEdge
    target_id: str
    cost: float
    action_id: str
    tier: int
    confidence: float


class _SearchContext:
    def __init__(
        self,
        *,
        graph: AssetGraph,
        goal: GoalSelector,
        engine: DynamicCostEngine,
        cost_provider: Callable[[GraphEdge], Any],
        limits: PathSearchLimits,
        heuristic: Optional[Callable[[str], Any]],
    ) -> None:
        self.graph = graph
        self.goal = goal
        self.engine = engine
        self.cost_provider = cost_provider
        self.limits = limits
        self.heuristic = heuristic
        self.graph_version = str(graph.graph_version)
        self.policy_version = str(engine.policy.version)
        self.scope_fingerprint = str(engine.scope_fingerprint)
        self.expansions = 0
        self._edge_cache: Dict[str, Optional[_EdgeCost]] = {}
        self._neighbor_cache: Dict[str, Tuple[_EdgeCost, ...]] = {}
        self._heuristic_cache: Dict[str, float] = {}
        self._pruned: Dict[Tuple[str, str], PrunedEdge] = {}

    def record_pruned(self, edge_id: str, reason: str) -> None:
        key = (edge_id, reason)
        if key not in self._pruned:
            self._pruned[key] = PrunedEdge(edge_id=edge_id, reason=reason)

    def sorted_pruned(self) -> Tuple[PrunedEdge, ...]:
        return tuple(self._pruned[key] for key in sorted(self._pruned))

    def heuristic_value(self, node_id: str) -> float:
        if self.heuristic is None:
            return 0.0
        if node_id in self._heuristic_cache:
            return self._heuristic_cache[node_id]
        try:
            raw = self.heuristic(node_id)
        except Exception as exc:
            raise PathSearchError("heuristic evaluation failed") from exc
        value = _number(raw, "heuristic", minimum=0.0)
        self._heuristic_cache[node_id] = value
        return value

    def validate_heuristic(self, source_id: str, target_id: str) -> None:
        if self.heuristic is None:
            return
        self.heuristic_value(source_id)
        if self.heuristic_value(target_id) != 0.0:
            raise PathSearchError("heuristic must be zero at the goal target")

    def _target_node(self, node_id: str) -> Optional[Any]:
        try:
            return self.graph.get_node(node_id)
        except Exception:
            return None

    def _evaluate_edge(self, edge: GraphEdge) -> Optional[_EdgeCost]:
        if edge.id in self._edge_cache:
            return self._edge_cache[edge.id]
        if self._target_node(edge.to_id) is None:
            self.record_pruned(edge.id, "target_inactive")
            self._edge_cache[edge.id] = None
            return None
        try:
            raw = self.cost_provider(edge)
        except CostUnavailableError as exc:
            self.record_pruned(edge.id, _unavailable_reason(exc.reason))
            self._edge_cache[edge.id] = None
            return None
        except Exception as exc:
            raise PathCostEvaluationError(
                "edge cost provider failed"
            ) from exc
        if raw is None:
            self.record_pruned(edge.id, "cost_unavailable")
            self._edge_cache[edge.id] = None
            return None
        try:
            inputs = CostInputs.from_value(raw)
        except DynamicCostError as exc:
            raise PathCostEvaluationError(
                "edge cost inputs are invalid"
            ) from exc
        if not inputs.tool_available:
            self.record_pruned(edge.id, "tool_unavailable")
            self._edge_cache[edge.id] = None
            return None
        if not inputs.capability_available:
            self.record_pruned(edge.id, "capability_unavailable")
            self._edge_cache[edge.id] = None
            return None
        if inputs.tier > self.goal.max_risk_tier:
            self.record_pruned(edge.id, "risk_tier_exceeded")
            self._edge_cache[edge.id] = None
            return None
        if inputs.confidence < self.limits.min_confidence:
            self.record_pruned(edge.id, "confidence_below_min")
            self._edge_cache[edge.id] = None
            return None
        try:
            estimate = self.engine.evaluate(inputs)
        except CostUnavailableError as exc:
            self.record_pruned(edge.id, _unavailable_reason(exc.reason))
            self._edge_cache[edge.id] = None
            return None
        except DynamicCostError as exc:
            raise PathCostEvaluationError(
                "edge cost evaluation failed"
            ) from exc
        if (
            estimate.policy_version != self.policy_version
            or estimate.graph_version != self.graph_version
            or estimate.scope_fingerprint != self.scope_fingerprint
        ):
            raise PathCostEvaluationError("edge cost version mismatch")
        cost = estimate.cost
        if (
            isinstance(cost, bool)
            or not isinstance(cost, (int, float))
            or not math.isfinite(float(cost))
            or float(cost) <= 0.0
        ):
            raise PathCostEvaluationError("edge cost is invalid")
        try:
            ensure_no_secrets(inputs.action_id)
        except Exception as exc:
            raise PathSearchError("edge cost action_id is invalid") from exc
        evaluated = _EdgeCost(
            edge=edge,
            target_id=edge.to_id,
            cost=round(float(cost), 6),
            action_id=inputs.action_id,
            tier=inputs.tier,
            confidence=float(inputs.confidence),
        )
        self._edge_cache[edge.id] = evaluated
        return evaluated

    def neighbors(self, node_id: str) -> Tuple[_EdgeCost, ...]:
        if node_id in self._neighbor_cache:
            return self._neighbor_cache[node_id]
        try:
            edges = self.graph.edges(from_id=node_id)
        except Exception as exc:
            raise PathSearchError("graph edge lookup failed") from exc
        result: List[_EdgeCost] = []
        for edge in sorted(edges, key=lambda item: item.id):
            evaluated = self._evaluate_edge(edge)
            if evaluated is not None:
                result.append(evaluated)
        cached = tuple(result)
        self._neighbor_cache[node_id] = cached
        return cached

    def build_path(
        self,
        node_ids: Tuple[str, ...],
        edge_ids: Tuple[str, ...],
        total_cost: float,
    ) -> SearchPath:
        steps: List[PathStep] = []
        for index, edge_id in enumerate(edge_ids):
            evaluated = self._edge_cache.get(edge_id)
            if evaluated is None:
                raise PathSearchError("path edge cost is missing")
            steps.append(
                PathStep(
                    edge_id=edge_id,
                    from_id=node_ids[index],
                    to_id=node_ids[index + 1],
                    action_id=evaluated.action_id,
                    cost=evaluated.cost,
                    tier=evaluated.tier,
                    confidence=evaluated.confidence,
                )
            )
        return SearchPath(
            node_ids=node_ids,
            edge_ids=edge_ids,
            steps=tuple(steps),
            total_cost=round(float(total_cost), 6),
        )

    def shortest_path(
        self,
        source_id: str,
        target_id: str,
        *,
        forbidden_nodes: frozenset[str] = frozenset(),
        forbidden_edges: frozenset[str] = frozenset(),
        heuristic: Optional[Callable[[str], Any]] = None,
    ) -> Optional[SearchPath]:
        if source_id in forbidden_nodes or target_id in forbidden_nodes:
            return None
        if source_id == target_id:
            return self.build_path((source_id,), (), 0.0)
        best: Dict[str, Tuple[float, int]] = {source_id: (0.0, 0)}
        parents: Dict[str, Tuple[str, str]] = {}
        heap: List[Tuple[float, float, int, str]] = []
        start_h = 0.0
        if heuristic is not None:
            start_h = self.heuristic_value(source_id)
        heapq.heappush(heap, (start_h, 0.0, 0, source_id))
        while heap:
            _, cost, hops, node_id = heapq.heappop(heap)
            if best.get(node_id) != (cost, hops):
                continue
            if self.expansions >= self.limits.max_expansions:
                raise _ExpansionLimitReached()
            self.expansions += 1
            if node_id == target_id:
                reversed_nodes = [target_id]
                reversed_edges: List[str] = []
                current = target_id
                while current != source_id:
                    parent, edge_id = parents[current]
                    reversed_edges.append(edge_id)
                    reversed_nodes.append(parent)
                    current = parent
                reversed_nodes.reverse()
                reversed_edges.reverse()
                return self.build_path(
                    tuple(reversed_nodes),
                    tuple(reversed_edges),
                    cost,
                )
            for evaluated in self.neighbors(node_id):
                if evaluated.edge.id in forbidden_edges:
                    continue
                next_node = evaluated.target_id
                if next_node in forbidden_nodes:
                    continue
                next_hops = hops + 1
                if next_hops > self.limits.max_hops:
                    self.record_pruned(
                        evaluated.edge.id,
                        "max_hops_exceeded",
                    )
                    continue
                next_cost = round(cost + evaluated.cost, 6)
                if (
                    self.limits.max_total_cost is not None
                    and next_cost > self.limits.max_total_cost
                ):
                    self.record_pruned(
                        evaluated.edge.id,
                        "max_total_cost_exceeded",
                    )
                    continue
                existing = best.get(next_node)
                if existing is not None and (
                    next_cost > existing[0]
                    or (
                        next_cost == existing[0]
                        and next_hops >= existing[1]
                    )
                ):
                    continue
                best[next_node] = (next_cost, next_hops)
                parents[next_node] = (node_id, evaluated.edge.id)
                next_h = 0.0
                if heuristic is not None:
                    next_h = self.heuristic_value(next_node)
                heapq.heappush(
                    heap,
                    (next_cost + next_h, next_cost, next_hops, next_node),
                )
        return None

    def k_shortest_paths(
        self,
        source_id: str,
        target_id: str,
        k: int,
    ) -> Tuple[SearchPath, ...]:
        first = self.shortest_path(source_id, target_id)
        if first is None:
            return ()
        accepted: List[SearchPath] = [first]
        accepted_keys: Set[Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
            (first.node_ids, first.edge_ids)
        }
        candidate_heap: List[
            Tuple[
                float,
                int,
                Tuple[str, ...],
                Tuple[str, ...],
                int,
            ]
        ] = []
        candidates: Dict[
            Tuple[Tuple[str, ...], Tuple[str, ...]],
            SearchPath,
        ] = {}
        candidate_order = 0
        while len(accepted) < k:
            previous = accepted[-1]
            root_cost = 0.0
            for spur_index in range(len(previous.node_ids) - 1):
                if spur_index > 0:
                    root_cost = round(
                        root_cost + previous.steps[spur_index - 1].cost,
                        6,
                    )
                root_nodes = previous.node_ids[: spur_index + 1]
                root_edges = previous.edge_ids[:spur_index]
                spur_node = root_nodes[-1]
                removed_edges: Set[str] = set()
                for path in accepted:
                    if (
                        len(path.node_ids) > spur_index + 1
                        and path.node_ids[: spur_index + 1] == root_nodes
                    ):
                        removed_edges.add(path.edge_ids[spur_index])
                forbidden_nodes = frozenset(root_nodes[:-1])
                spur_path = self.shortest_path(
                    spur_node,
                    target_id,
                    forbidden_nodes=forbidden_nodes,
                    forbidden_edges=frozenset(removed_edges),
                )
                if spur_path is None:
                    continue
                total_nodes = root_nodes + spur_path.node_ids[1:]
                total_edges = root_edges + spur_path.edge_ids
                if len(set(total_nodes)) != len(total_nodes):
                    continue
                key = (total_nodes, total_edges)
                if key in accepted_keys or key in candidates:
                    continue
                total_cost = round(root_cost + spur_path.total_cost, 6)
                combined = self.build_path(total_nodes, total_edges, total_cost)
                candidates[key] = combined
                heapq.heappush(
                    candidate_heap,
                    (
                        combined.total_cost,
                        combined.hops,
                        combined.node_ids,
                        combined.edge_ids,
                        candidate_order,
                    ),
                )
                candidate_order += 1
            if not candidate_heap:
                break
            _, _, node_ids, edge_ids, _ = heapq.heappop(candidate_heap)
            key = (node_ids, edge_ids)
            next_path = candidates.pop(key, None)
            if next_path is None:
                continue
            if key in accepted_keys:
                continue
            accepted.append(next_path)
            accepted_keys.add(key)
        return tuple(accepted[:k])

    def no_path_reason(self) -> str:
        if not self._pruned:
            return "target_unreachable"
        reasons = sorted({item.reason for item in self._pruned.values()})
        if len(reasons) == 1:
            return reasons[0]
        return "all_paths_pruned"


def search_path(
    graph: AssetGraph,
    *,
    goal: Any,
    source_id: Any,
    cost_provider: Callable[[GraphEdge], Any],
    engine: Optional[DynamicCostEngine] = None,
    algorithm: Any = AUTO_ALGORITHM,
    k: Any = DEFAULT_K,
    limits: Any = None,
    heuristic: Optional[Callable[[str], Any]] = None,
) -> PathSearchResult:
    """Search a deterministic optimal (or k-shortest) path to a goal target."""

    if not isinstance(graph, AssetGraph):
        raise PathSearchError("graph must be an AssetGraph")
    try:
        selector = GoalSelector.from_value(goal)
    except GoalSelectorError as exc:
        raise PathSearchError("goal selector is invalid") from exc
    source = _text(source_id, "source_id", maximum=MAX_ID_LENGTH)
    try:
        graph.get_node(source)
    except Exception as exc:
        raise PathSearchError("source node not found") from exc
    try:
        target_node = graph.get_node(selector.target_id)
    except Exception as exc:
        raise PathSearchError("goal target node not found") from exc
    if target_node.type != selector.target_type:
        raise PathSearchError("goal target type does not match graph node")
    resolved_limits = PathSearchLimits.from_value(limits)
    requested_k = _integer(k, "k", minimum=1, maximum=MAX_K)
    if heuristic is not None and not callable(heuristic):
        raise PathSearchError("heuristic must be callable")
    requested_algorithm = _algorithm(algorithm)
    resolved_algorithm = _resolve_algorithm(
        requested_algorithm,
        requested_k,
        heuristic,
    )
    if not callable(cost_provider):
        raise PathSearchError("cost_provider must be callable")
    if engine is None:
        resolved_engine = DynamicCostEngine(
            graph_version=graph.graph_version,
        )
    else:
        if not isinstance(engine, DynamicCostEngine):
            raise PathSearchError("engine must be a DynamicCostEngine")
        resolved_engine = engine
    if resolved_engine.graph_version != str(graph.graph_version):
        raise PathSearchError(
            "cost engine graph_version does not match graph"
        )
    context = _SearchContext(
        graph=graph,
        goal=selector,
        engine=resolved_engine,
        cost_provider=cost_provider,
        limits=resolved_limits,
        heuristic=heuristic if resolved_algorithm == ASTAR_ALGORITHM else None,
    )
    if resolved_algorithm == ASTAR_ALGORITHM:
        context.validate_heuristic(source, selector.target_id)
    paths: Tuple[SearchPath, ...]
    try:
        if resolved_algorithm == DIJKSTRA_ALGORITHM:
            found = context.shortest_path(source, selector.target_id)
            paths = () if found is None else (found,)
        elif resolved_algorithm == ASTAR_ALGORITHM:
            found = context.shortest_path(
                source,
                selector.target_id,
                heuristic=heuristic,
            )
            paths = () if found is None else (found,)
        else:
            paths = context.k_shortest_paths(
                source,
                selector.target_id,
                requested_k,
            )
    except _ExpansionLimitReached:
        return PathSearchResult(
            status=STATUS_LIMIT_EXCEEDED,
            goal=selector,
            algorithm=resolved_algorithm,
            paths=(),
            pruned=context.sorted_pruned(),
            reason="max_expansions_exceeded",
            expansions=context.expansions,
            graph_version=context.graph_version,
            policy_version=context.policy_version,
            scope_fingerprint=context.scope_fingerprint,
            degraded=True,
        )
    if not paths:
        return PathSearchResult(
            status=STATUS_NO_PATH,
            goal=selector,
            algorithm=resolved_algorithm,
            paths=(),
            pruned=context.sorted_pruned(),
            reason=context.no_path_reason(),
            expansions=context.expansions,
            graph_version=context.graph_version,
            policy_version=context.policy_version,
            scope_fingerprint=context.scope_fingerprint,
            degraded=False,
        )
    return PathSearchResult(
        status=STATUS_FOUND,
        goal=selector,
        algorithm=resolved_algorithm,
        paths=paths,
        pruned=context.sorted_pruned(),
        reason="",
        expansions=context.expansions,
        graph_version=context.graph_version,
        policy_version=context.policy_version,
        scope_fingerprint=context.scope_fingerprint,
        degraded=False,
    )
