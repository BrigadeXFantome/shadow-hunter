#!/usr/bin/env python3
"""Deterministic, policy-versioned confidence model for pentx graph facts."""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    TypeGuard,
    Union,
)


CONFIDENCE_POLICY_VERSION = "1.0"
DEFAULT_HALF_LIFE_DAYS = 14.0
DEFAULT_TRUST = 0.5
CONFLICT_PENALTY = 0.25
SOURCE_FAMILY_CAP = 0.90
STALE_THRESHOLD = 0.5
DEFAULT_MIN_CONFIDENCE = 0.30
MAX_CONTRIBUTIONS = 32

FACT_HALF_LIFE_DAYS: Mapping[str, float] = MappingProxyType(
    {
        "Host": 30.0,
        "Service": 7.0,
        "Endpoint": 3.0,
        "Finding": 14.0,
        "Evidence": 14.0,
        "Identity": 30.0,
        "Data": 30.0,
        "Technique": 90.0,
        "BusinessAsset": 90.0,
    }
)

MIN_CONFIDENCE_BY_ACTION: Mapping[str, float] = MappingProxyType(
    {
        "PASSIVE": 0.30,
        "SCAN": 0.30,
        "PROBE": 0.30,
        "VALIDATE": 0.30,
        "SCAN_PORT": 0.30,
        "HTTP_PROBE": 0.30,
        "EXPLOIT_SQLI": 0.80,
        "EXPLOIT_OTHER": 0.80,
        "EXPLOIT_RCE": 0.90,
        "PERSISTENCE": 0.90,
        "TAKEOVER": 0.90,
        "DOS": 0.90,
        "DESTRUCTION": 0.90,
        "DATA_DESTRUCTION": 0.90,
        "SUPPLY_CHAIN": 0.90,
    }
)


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _is_number(value: Any) -> TypeGuard[Union[int, float]]:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def _parse_time(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def source_family(source: Any) -> str:
    text = str(source or "").strip().lower()
    if not text:
        return "unknown"
    for separator in (".", ":", "/"):
        if separator in text:
            text = text.split(separator, 1)[0]
    return text or "unknown"


def fact_half_life_days(fact_type: Any, policy: Optional["ConfidencePolicy"] = None) -> float:
    active = policy or ConfidencePolicy()
    name = str(fact_type or "").strip()
    value = active.half_life_days.get(name)
    if value is None:
        value = active.half_life_days.get(name.lower())
    if value is None:
        return float(active.default_half_life_days)
    return float(value)


def freshness_for(
    observed_at: Any,
    now: Any,
    fact_type: Any = "",
    policy: Optional["ConfidencePolicy"] = None,
) -> Tuple[float, float]:
    active = policy or ConfidencePolicy()
    current = _parse_time(now) or datetime.now(timezone.utc)
    observed = _parse_time(observed_at)
    if observed is None:
        return 0.0, float("inf")
    age_days = max(0.0, (current - observed).total_seconds() / 86400.0)
    half_life = fact_half_life_days(fact_type, active)
    if half_life <= 0.0:
        return (1.0 if age_days == 0.0 else 0.0), age_days
    decay = 0.5 ** (age_days / half_life)
    return _clamp(decay), age_days


def min_confidence_for_action(action: Any, metadata: Optional[Mapping[str, Any]] = None) -> float:
    if isinstance(action, Mapping):
        if metadata is None:
            metadata = action
        risk_action = action.get("risk_action") or action.get("action") or ""
    else:
        risk_action = action
    if isinstance(risk_action, Mapping):
        risk_action = risk_action.get("risk_action") or risk_action.get("action") or ""
    name = str(risk_action or "").strip().upper()
    if isinstance(metadata, Mapping) and metadata.get("min_confidence") is not None:
        raw = metadata.get("min_confidence")
        try:
            if _is_number(raw):
                value = float(raw)
                if 0.0 <= value <= 1.0:
                    return value
            raise ValueError("invalid min_confidence")
        except (TypeError, ValueError):
            return 1.0
    if name in MIN_CONFIDENCE_BY_ACTION:
        return float(MIN_CONFIDENCE_BY_ACTION[name])
    if name.startswith("EXPLOIT_"):
        return 0.80
    return float(DEFAULT_MIN_CONFIDENCE)


@dataclass(frozen=True)
class ConfidencePolicy:
    version: str = CONFIDENCE_POLICY_VERSION
    half_life_days: Mapping[str, float] = field(
        default_factory=lambda: MappingProxyType(dict(FACT_HALF_LIFE_DAYS))
    )
    default_half_life_days: float = DEFAULT_HALF_LIFE_DAYS
    default_trust: float = DEFAULT_TRUST
    conflict_penalty: float = CONFLICT_PENALTY
    source_family_cap: float = SOURCE_FAMILY_CAP
    stale_threshold: float = STALE_THRESHOLD
    source_trust: Mapping[str, float] = field(
        default_factory=lambda: MappingProxyType({})
    )
    max_contributions: int = MAX_CONTRIBUTIONS

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("confidence policy version is required")
        if len(self.version) > 128:
            raise ValueError("confidence policy version is too long")
        if not _is_number(self.default_half_life_days) or float(self.default_half_life_days) <= 0.0:
            raise ValueError("default_half_life_days must be positive")
        for name in ("default_trust", "conflict_penalty", "source_family_cap", "stale_threshold"):
            value = getattr(self, name)
            if not _is_number(value) or not 0.0 <= float(value) <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1")
        try:
            max_items = int(self.max_contributions)
        except (TypeError, ValueError) as exc:
            raise ValueError("max_contributions must be an integer") from exc
        if max_items < 1 or max_items > 256:
            raise ValueError("max_contributions must be between 1 and 256")
        object.__setattr__(self, "max_contributions", max_items)
        half_lives = {
            str(key): float(value)
            for key, value in dict(self.half_life_days or {}).items()
            if _is_number(value) and float(value) > 0.0
        }
        object.__setattr__(self, "half_life_days", MappingProxyType(half_lives))
        trusts = {
            str(key).strip().lower(): _clamp(float(value))
            for key, value in dict(self.source_trust or {}).items()
            if str(key).strip() and _is_number(value)
        }
        object.__setattr__(self, "source_trust", MappingProxyType(trusts))

    @classmethod
    def from_value(cls, value: Any = None) -> "ConfidencePolicy":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise ValueError("confidence policy must be an object")
        allowed = {
            "version",
            "half_life_days",
            "default_half_life_days",
            "default_trust",
            "conflict_penalty",
            "source_family_cap",
            "stale_threshold",
            "source_trust",
            "max_contributions",
        }
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise ValueError(f"unknown confidence policy field: {unknown[0]}")
        return cls(**{key: value[key] for key in allowed if key in value})

    def trust_for_source(self, source: Any) -> float:
        key = str(source or "").strip().lower()
        if key in self.source_trust:
            return float(self.source_trust[key])
        family = source_family(source)
        if family in self.source_trust:
            return float(self.source_trust[family])
        return float(self.default_trust)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": str(self.version),
            "half_life_days": {
                str(key): float(value)
                for key, value in sorted(self.half_life_days.items())
            },
            "default_half_life_days": float(self.default_half_life_days),
            "default_trust": float(self.default_trust),
            "conflict_penalty": float(self.conflict_penalty),
            "source_family_cap": float(self.source_family_cap),
            "stale_threshold": float(self.stale_threshold),
            "source_trust": {
                str(key): float(value)
                for key, value in sorted(self.source_trust.items())
            },
            "max_contributions": int(self.max_contributions),
        }


@dataclass(frozen=True)
class ConfidenceContribution:
    source: str
    family: str
    artifact: str
    confidence: float
    trust: float
    observed_at: str
    age_days: float
    freshness: float
    weighted_confidence: float
    effective_confidence: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "family": self.family,
            "artifact": self.artifact,
            "confidence": round(float(self.confidence), 6),
            "trust": round(float(self.trust), 6),
            "observed_at": self.observed_at,
            "age_days": round(float(self.age_days), 6) if math.isfinite(self.age_days) else None,
            "freshness": round(float(self.freshness), 6),
            "weighted_confidence": round(float(self.weighted_confidence), 6),
            "effective_confidence": round(float(self.effective_confidence), 6),
        }


@dataclass(frozen=True)
class ConfidenceResult:
    confidence: float
    raw_confidence: float
    combined_confidence: float
    freshness: float
    conflict_state: str
    conflict_penalty: float
    stale: bool
    fact_type: str
    evaluated_at: str
    policy_version: str
    signal_count: int
    invalid_signals: int
    contributions: Tuple[ConfidenceContribution, ...]
    family_contributions: Tuple[Dict[str, Any], ...]
    truncated: bool = False

    @property
    def decay(self) -> float:
        return self.freshness

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "fact_type": self.fact_type,
            "evaluated_at": self.evaluated_at,
            "confidence": round(float(self.confidence), 6),
            "raw_confidence": round(float(self.raw_confidence), 6),
            "combined_confidence": round(float(self.combined_confidence), 6),
            "freshness": round(float(self.freshness), 6),
            "decay": round(float(self.freshness), 6),
            "conflict_state": self.conflict_state,
            "conflict_penalty": round(float(self.conflict_penalty), 6),
            "stale": bool(self.stale),
            "signal_count": int(self.signal_count),
            "invalid_signals": int(self.invalid_signals),
            "truncated": bool(self.truncated),
            "contributions": [item.to_dict() for item in self.contributions],
            "family_contributions": [copy.deepcopy(item) for item in self.family_contributions],
        }


def build_confidence_signal(
    source: Any,
    confidence: Any,
    trust: Any,
    observed_at: Any,
    *,
    artifact: Any = "",
    family: Any = "",
) -> Dict[str, Any]:
    signal: Dict[str, Any] = {
        "type": "confidence_signal",
        "source": str(source or ""),
        "confidence": confidence,
        "trust": trust,
        "observed_at": str(observed_at or ""),
        "artifact": str(artifact or ""),
    }
    if family:
        signal["family"] = str(family)
    return signal


def _artifact_value(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, Mapping):
        for key in ("sha256", "digest", "artifact", "artifact_sha256", "path"):
            value = raw.get(key)
            if value:
                return str(value).strip()
        return ""
    return str(raw).strip()


def _signal_mapping(signal: Any) -> Optional[Mapping[str, Any]]:
    if isinstance(signal, Mapping):
        if str(signal.get("type", "confidence_signal")) not in (
            "confidence_signal",
            "confidence",
        ):
            return None
        if signal.get("invalidated") is True:
            return None
        return signal
    if isinstance(signal, ConfidenceContribution):
        return {
            "source": signal.source,
            "confidence": signal.confidence,
            "trust": signal.trust,
            "observed_at": signal.observed_at,
            "artifact": signal.artifact,
            "family": signal.family,
        }
    if all(hasattr(signal, name) for name in ("source", "confidence")):
        return {
            "source": getattr(signal, "source"),
            "confidence": getattr(signal, "confidence"),
            "trust": getattr(signal, "trust", None),
            "observed_at": getattr(signal, "observed_at", None),
            "artifact": getattr(signal, "artifact", ""),
            "family": getattr(signal, "family", ""),
        }
    return None


def _extract_signals(signals: Iterable[Any]) -> Tuple[List[Mapping[str, Any]], int]:
    extracted: List[Mapping[str, Any]] = []
    invalid = 0
    for signal in signals or ():
        mapping = _signal_mapping(signal)
        if mapping is None:
            continue
        extracted.append(mapping)
    return extracted, invalid


def compute_confidence(
    signals: Iterable[Any],
    *,
    fact_type: str = "default",
    now: Any = None,
    conflict_state: str = "none",
    policy: Any = None,
) -> ConfidenceResult:
    active = ConfidencePolicy.from_value(policy)
    current = _parse_time(now) or datetime.now(timezone.utc)
    evaluated_at = _format_time(current)
    normalized_conflict = str(conflict_state or "none").strip().lower()
    if normalized_conflict not in ("none", "conflict", "resolved"):
        normalized_conflict = "none"
    raw_items, _ = _extract_signals(signals)
    candidates: List[ConfidenceContribution] = []
    invalid_signals = 0
    fact_label = str(fact_type or "default")
    for raw in raw_items:
        source = str(raw.get("source") or "").strip()
        raw_confidence = raw.get("confidence")
        if raw_confidence is None:
            raw_confidence = raw.get("probability")
        if not source or not _is_number(raw_confidence):
            invalid_signals += 1
            continue
        confidence = float(raw_confidence)
        if confidence < 0.0 or confidence > 1.0:
            invalid_signals += 1
            continue
        raw_trust = raw.get("trust")
        if raw_trust is None:
            trust = active.trust_for_source(source)
        elif _is_number(raw_trust) and 0.0 <= float(raw_trust) <= 1.0:
            trust = float(raw_trust)
        else:
            trust = 0.0
        observed_raw = raw.get("observed_at")
        if observed_raw in (None, ""):
            invalid_signals += 1
            continue
        observed_text = str(observed_raw)
        freshness, age_days = freshness_for(
            observed_text, current, fact_label, active
        )
        family = str(raw.get("family") or "").strip().lower() or source_family(source)
        artifact = _artifact_value(
            raw.get("artifact")
            if raw.get("artifact") not in (None, "")
            else raw.get("artifact_sha256")
            if raw.get("artifact_sha256") not in (None, "")
            else raw.get("sha256")
            if raw.get("sha256") not in (None, "")
            else raw.get("digest")
            if raw.get("digest") not in (None, "")
            else raw.get("hash")
        )
        weighted = _clamp(confidence * trust)
        effective = _clamp(weighted * freshness)
        candidates.append(
            ConfidenceContribution(
                source=source,
                family=family,
                artifact=artifact,
                confidence=confidence,
                trust=trust,
                observed_at=observed_text,
                age_days=age_days,
                freshness=freshness,
                weighted_confidence=weighted,
                effective_confidence=effective,
            )
        )

    candidates.sort(
        key=lambda item: (
            item.source,
            item.artifact,
            item.family,
            -item.effective_confidence,
            item.observed_at,
        )
    )
    deduped: Dict[Tuple[str, str], ConfidenceContribution] = {}
    for item in candidates:
        key = (item.source, item.artifact)
        existing = deduped.get(key)
        if existing is None or item.effective_confidence > existing.effective_confidence:
            deduped[key] = item
    unique = sorted(
        deduped.values(),
        key=lambda item: (
            item.family,
            item.source,
            item.artifact,
            -item.effective_confidence,
            item.observed_at,
        ),
    )
    if not unique:
        return ConfidenceResult(
            confidence=0.0,
            raw_confidence=0.0,
            combined_confidence=0.0,
            freshness=0.0,
            conflict_state=normalized_conflict,
            conflict_penalty=float(active.conflict_penalty)
            if normalized_conflict == "conflict"
            else 0.0,
            stale=True,
            fact_type=fact_label,
            evaluated_at=evaluated_at,
            policy_version=str(active.version),
            signal_count=0,
            invalid_signals=invalid_signals,
            contributions=(),
            family_contributions=(),
            truncated=False,
        )

    raw_product = 1.0
    family_raw: Dict[str, float] = {}
    family_sources: Dict[str, List[str]] = {}
    for item in unique:
        raw_product *= 1.0 - item.effective_confidence
        previous = family_raw.get(item.family, 0.0)
        family_raw[item.family] = 1.0 - (1.0 - previous) * (1.0 - item.effective_confidence)
        sources = family_sources.setdefault(item.family, [])
        if item.source not in sources:
            sources.append(item.source)
    raw_confidence = _clamp(1.0 - raw_product)
    family_entries: List[Dict[str, Any]] = []
    combined_product = 1.0
    for family in sorted(family_raw):
        uncapped = _clamp(family_raw[family])
        capped = min(uncapped, float(active.source_family_cap))
        combined_product *= 1.0 - capped
        family_entries.append(
            {
                "family": family,
                "confidence": round(uncapped, 6),
                "capped_confidence": round(capped, 6),
                "capped": bool(uncapped > capped + 1e-12),
                "sources": sorted(family_sources.get(family, [])),
            }
        )
    combined = _clamp(1.0 - combined_product)
    penalty = float(active.conflict_penalty) if normalized_conflict == "conflict" else 0.0
    final = _clamp(combined * (1.0 - penalty))
    freshness = max(item.freshness for item in unique)
    stale = freshness <= float(active.stale_threshold) + 1e-12
    max_items = int(active.max_contributions)
    truncated = len(unique) > max_items
    shown = tuple(unique[:max_items])
    return ConfidenceResult(
        confidence=final,
        raw_confidence=raw_confidence,
        combined_confidence=combined,
        freshness=freshness,
        conflict_state=normalized_conflict,
        conflict_penalty=penalty,
        stale=stale,
        fact_type=fact_label,
        evaluated_at=evaluated_at,
        policy_version=str(active.version),
        signal_count=len(unique),
        invalid_signals=invalid_signals,
        contributions=shown,
        family_contributions=tuple(family_entries),
        truncated=truncated,
    )


def extract_confidence_signals(signals: Iterable[Any]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for signal in signals or ():
        if isinstance(signal, Mapping) and signal.get("type") == "confidence_signal":
            if signal.get("invalidated") is True:
                continue
            results.append(copy.deepcopy(dict(signal)))
    return results


def noisy_or(probabilities: Iterable[Any]) -> float:
    remaining = 1.0
    for raw in probabilities or ():
        if not _is_number(raw):
            continue
        remaining *= 1.0 - _clamp(float(raw))
    return _clamp(1.0 - remaining)


def apply_freshness_decay(
    confidence_value: Any,
    observed_at: Any,
    now: Any,
    fact_type: Any = "",
    policy: Any = None,
) -> float:
    if not _is_number(confidence_value):
        return 0.0
    freshness, _ = freshness_for(observed_at, now, fact_type, policy)
    return _clamp(float(confidence_value)) * float(freshness)


def confidence_map_from_graph(
    graph: Any,
    findings: Iterable[Any] = (),
    *,
    now: Any = None,
    policy: Any = None,
) -> Dict[str, Dict[str, Any]]:
    if graph is None:
        return {}
    active_policy = ConfidencePolicy.from_value(policy) if policy is not None else None
    mapping: Dict[str, Dict[str, Any]] = {}
    finding_nodes = graph.nodes("Finding") if hasattr(graph, "nodes") else ()
    by_key: Dict[str, Any] = {}
    for node in finding_nodes:
        properties = getattr(node, "properties", {}) or {}
        key = properties.get("key") if isinstance(properties, Mapping) else None
        if key:
            by_key[str(key)] = node
    keys = []
    for finding in findings or ():
        if isinstance(finding, Mapping) and finding.get("key"):
            keys.append(str(finding.get("key")))
    for key in sorted(set(keys)):
        node = by_key.get(key)
        if node is None:
            try:
                from graph_ingest import finding_node_id

                node = graph.get_node(finding_node_id(key))
            except Exception:
                node = None
        if node is None:
            continue
        properties = getattr(node, "properties", {}) or {}
        model = (
            properties.get("confidence_model")
            if isinstance(properties, Mapping)
            else {}
        )
        if not isinstance(model, Mapping):
            model = {}
        confidence_value = float(getattr(node, "confidence", 0.0))
        source_value = str(getattr(node, "source", ""))
        trust_value = float(getattr(node, "trust", 0.0))
        if now is not None or active_policy is not None:
            signals = getattr(node, "signals", ()) or ()
            inputs = extract_confidence_signals(signals)
            if not inputs:
                existing_confidence = confidence_value
                artifact = ""
                for item in getattr(node, "provenance", ()) or ():
                    if isinstance(item, Mapping):
                        artifact = str(
                            item.get("artifact")
                            or item.get("artifact_sha256")
                            or ""
                        )
                        if artifact:
                            break
                inputs = [
                    build_confidence_signal(
                        source_value,
                        existing_confidence,
                        trust_value,
                        getattr(node, "observed_at", "") or "",
                        artifact=artifact,
                    )
                ]
            result = compute_confidence(
                inputs,
                fact_type=getattr(node, "type", ""),
                now=now,
                conflict_state=str(
                    getattr(node, "conflict_state", "none") or "none"
                ),
                policy=active_policy,
            )
            model = result.to_dict()
            confidence_value = float(result.confidence)
            contributions = result.contributions
            if contributions:
                primary = max(
                    contributions,
                    key=lambda item: (
                        item.effective_confidence,
                        item.confidence,
                        item.source,
                        item.artifact,
                    ),
                )
                source_value = primary.source or source_value
                trust_value = primary.trust
        mapping[key] = {
            "confidence": confidence_value,
            "source": source_value,
            "trust": trust_value,
            "conflict_state": str(
                getattr(node, "conflict_state", "none")
            ),
            "stale": bool(model.get("stale", False)),
            "freshness": float(model.get("freshness", 0.0))
            if isinstance(model.get("freshness"), (int, float))
            else 0.0,
            "policy_version": str(model.get("policy_version", "")),
            "finding_id": str(getattr(node, "id", "")),
        }
    return mapping


def stale_fact_ids(
    graph: Any,
    *,
    now: Any = None,
    policy: Any = None,
) -> Dict[str, List[str]]:
    active = ConfidencePolicy.from_value(policy)
    current = _parse_time(now) or datetime.now(timezone.utc)
    stale_nodes: List[str] = []
    stale_edges: List[str] = []
    for node in graph.nodes() if hasattr(graph, "nodes") else ():
        properties = getattr(node, "properties", {}) or {}
        model = properties.get("confidence_model") if isinstance(properties, Mapping) else None
        if isinstance(model, Mapping) and bool(model.get("stale")):
            stale_nodes.append(str(node.id))
            continue
        if isinstance(model, Mapping) and "stale" in model and now is None:
            continue
        freshness, _ = freshness_for(node.observed_at, current, node.type, active)
        if freshness <= float(active.stale_threshold) + 1e-12:
            stale_nodes.append(str(node.id))
    for edge in graph.edges() if hasattr(graph, "edges") else ():
        properties = getattr(edge, "properties", {}) or {}
        model = properties.get("confidence_model") if isinstance(properties, Mapping) else None
        if isinstance(model, Mapping) and bool(model.get("stale")):
            stale_edges.append(str(edge.id))
            continue
        if isinstance(model, Mapping) and "stale" in model and now is None:
            continue
        freshness, _ = freshness_for(edge.observed_at, current, edge.type, active)
        if freshness <= float(active.stale_threshold) + 1e-12:
            stale_edges.append(str(edge.id))
    return {"nodes": sorted(stale_nodes), "edges": sorted(stale_edges)}


__all__ = [
    "CONFIDENCE_POLICY_VERSION",
    "CONFLICT_PENALTY",
    "DEFAULT_HALF_LIFE_DAYS",
    "DEFAULT_MIN_CONFIDENCE",
    "DEFAULT_TRUST",
    "FACT_HALF_LIFE_DAYS",
    "MAX_CONTRIBUTIONS",
    "MIN_CONFIDENCE_BY_ACTION",
    "SOURCE_FAMILY_CAP",
    "STALE_THRESHOLD",
    "ConfidenceContribution",
    "ConfidencePolicy",
    "ConfidenceResult",
    "apply_freshness_decay",
    "build_confidence_signal",
    "compute_confidence",
    "confidence_map_from_graph",
    "extract_confidence_signals",
    "fact_half_life_days",
    "freshness_for",
    "min_confidence_for_action",
    "noisy_or",
    "source_family",
    "stale_fact_ids",
]
