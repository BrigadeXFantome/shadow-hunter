#!/usr/bin/env python3
"""In-memory, event-sourced asset graph model for pentx."""

from __future__ import annotations

import math
import os
import re
import tempfile
from contextvars import ContextVar
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from graph_events import (
    GENESIS_PREV_HASH,
    GRAPH_EVENT_SCHEMA_VERSION,
    MAX_ACTOR_LENGTH,
    MAX_PAYLOAD_BYTES,
    GraphError,
    GraphIntegrityError,
    GraphNotFoundError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
    IntegrityError,
    canonical_json,
    clear_validation_caches,
    compute_event_hash,
    ensure_no_secrets,
    format_timestamp,
    freeze_json,
    parse_timestamp,
    require_text,
    thaw_json,
    utc_now,
    validate_event_envelope,
    validate_json_value,
)


GRAPH_SCHEMA_VERSION = 1
MAX_LABEL_COUNT = 64
MAX_LABEL_LENGTH = 128
MAX_LABELS = MAX_LABEL_COUNT * MAX_LABEL_LENGTH
MAX_REASON_LENGTH = 512
MAX_POLICY_VERSION_LENGTH = 128
MAX_ID_LENGTH = 256
MAX_SOURCE_LENGTH = 256
MAX_PROVENANCE_ITEMS = 256
MAX_SIGNALS_ITEMS = 256
MAX_EVIDENCE_IDS = 512

NODE_TYPES = frozenset(
    {
        "Host",
        "Service",
        "Endpoint",
        "Identity",
        "Data",
        "Finding",
        "Technique",
        "Evidence",
        "BusinessAsset",
    }
)

EDGE_DIMENSIONS: Mapping[str, Tuple[str, ...]] = MappingProxyType(
    {
        "structural": ("hosts", "exposes", "resolves_to", "contains"),
        "behavioral": (
            "authenticates",
            "reads",
            "writes",
            "triggers",
            "depends_on",
        ),
        "contextual": ("owned_by", "impacts", "related_to", "observed_on"),
    }
)
EDGE_DIMENSION_BY_TYPE: Mapping[str, str] = MappingProxyType(
    {
        edge_type: dimension
        for dimension, edge_types in EDGE_DIMENSIONS.items()
        for edge_type in edge_types
    }
)
EDGE_TYPES = frozenset(EDGE_DIMENSION_BY_TYPE)
CONFLICT_STATES = frozenset({"none", "conflict", "resolved"})
DIRECTIONS = frozenset({"in", "out", "both"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SNAPSHOT_SECRETS_CHECKED: ContextVar[bool] = ContextVar(
    "_SNAPSHOT_SECRETS_CHECKED", default=False
)
_EMPTY_PROPERTIES: Mapping[str, Any] = MappingProxyType({})

_NODE_FIELDS = frozenset(
    {
        "id",
        "type",
        "version",
        "confidence",
        "source",
        "labels",
        "properties",
        "created_at",
        "updated_at",
        "observed_at",
        "trust",
        "provenance",
        "signals",
        "conflict_state",
        "evidence_ids",
        "invalidated",
        "invalidated_at",
        "invalidated_by",
        "invalidated_reason",
        "superseded_by",
    }
)
_NODE_UPSERT_FIELDS = frozenset(
    {
        "id",
        "type",
        "version",
        "confidence",
        "source",
        "labels",
        "properties",
        "created_at",
        "updated_at",
        "observed_at",
        "trust",
        "provenance",
        "signals",
        "conflict_state",
        "evidence_ids",
    }
)
_EDGE_FIELDS = frozenset(
    {
        "id",
        "from",
        "to",
        "type",
        "dimension",
        "version",
        "confidence",
        "source",
        "labels",
        "properties",
        "created_at",
        "updated_at",
        "observed_at",
        "trust",
        "provenance",
        "signals",
        "conflict_state",
        "evidence_ids",
        "invalidated",
        "invalidated_at",
        "invalidated_by",
        "invalidated_reason",
        "superseded_by",
    }
)
_EDGE_UPSERT_FIELDS = frozenset(
    {
        "id",
        "from",
        "to",
        "type",
        "dimension",
        "version",
        "confidence",
        "source",
        "labels",
        "properties",
        "created_at",
        "updated_at",
        "observed_at",
        "trust",
        "provenance",
        "signals",
        "conflict_state",
        "evidence_ids",
    }
)
_SNAPSHOT_FIELDS = frozenset(
    {
        "schema_version",
        "mission_id",
        "graph_version",
        "last_event_hash",
        "policy_version",
        "nodes",
        "edges",
    }
)
_NODE_FIELD_COUNT = len(_NODE_FIELDS)
_EDGE_FIELD_COUNT = len(_EDGE_FIELDS)
_TARGET_FIELDS = frozenset(
    {"target_type", "target_id", "node_id", "edge_id"}
)
_BUDGET_SIGNAL_FIELDS = frozenset(
    {
        "action",
        "target",
        "branch_id",
        "mission_id",
        "epoch",
        "schema_version",
        "policy_version",
        "detection_score",
        "previous_score",
        "signals",
        "resistance",
        "stable",
    }
)


def clear_graph_caches() -> None:
    _normalize_timestamp_cached.cache_clear()
    clear_validation_caches()


def _validate_node_type(value: Any) -> str:
    if type(value) is not str or value not in NODE_TYPES:
        if not isinstance(value, str) or value not in NODE_TYPES:
            raise GraphValidationError("node type is invalid")
    return value


def _validate_edge_type(value: Any) -> str:
    if type(value) is not str or value not in EDGE_TYPES:
        if not isinstance(value, str) or value not in EDGE_TYPES:
            raise GraphValidationError("edge type is invalid")
    return value


def _validate_dimension(value: Any, edge_type: str) -> str:
    expected = EDGE_DIMENSION_BY_TYPE[edge_type]
    if type(value) is str and value == expected:
        return value
    if type(value) is not str or value not in EDGE_DIMENSIONS:
        if not isinstance(value, str) or value not in EDGE_DIMENSIONS:
            raise GraphValidationError("edge dimension is invalid")
    if value != expected:
        raise GraphValidationError("edge dimension does not match edge type")
    return value


def _validate_confidence(value: Any, name: str = "confidence") -> float:
    kind = type(value)
    if kind is float and 0.0 <= value <= 1.0:
        return value
    if kind is int and 0 <= value <= 1:
        return float(value)
    if kind is bool or (
        kind is not int
        and kind is not float
        and (isinstance(value, bool) or not isinstance(value, (int, float)))
    ):
        raise GraphValidationError(f"{name} must be a number between 0 and 1")
    if kind is float:
        number = value
    elif kind is int:
        number = float(value)
    else:
        number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise GraphValidationError(f"{name} must be between 0 and 1")
    return number


def _validate_version(value: Any, name: str = "version") -> int:
    if type(value) is not int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise GraphValidationError(f"{name} must be an integer")
        value = int(value)
    if value < 1:
        raise GraphValidationError(f"{name} must be >= 1")
    return value


def _validate_conflict_state(value: Any) -> str:
    if type(value) is not str or value not in CONFLICT_STATES:
        if not isinstance(value, str) or value not in CONFLICT_STATES:
            raise GraphValidationError("conflict_state is invalid")
    return value


def _normalize_labels(value: Any, name: str = "labels") -> Tuple[str, ...]:
    if value is None:
        return ()
    kind = type(value)
    if kind is list or kind is tuple:
        if not value:
            return ()
    else:
        if not isinstance(value, (list, tuple)):
            raise GraphValidationError(f"{name} must be a list of strings")
        if not value:
            return ()
    if len(value) > MAX_LABEL_COUNT:
        raise GraphValidationError(f"{name} has too many entries")
    labels: List[str] = []
    seen: Set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise GraphValidationError(f"{name} entries must be non-empty strings")
        if len(item) > MAX_LABEL_LENGTH:
            raise GraphValidationError(f"{name} entry is too long")
        if _CONTROL_CHAR_RE.search(item) is not None:
            raise GraphValidationError(
                f"{name} entries must not contain control characters"
            )
        if item not in seen:
            seen.add(item)
            labels.append(item)
    return tuple(labels)


def _normalize_evidence_ids(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    kind = type(value)
    if kind is list or kind is tuple:
        if not value:
            return ()
    else:
        if not isinstance(value, (list, tuple)):
            raise GraphValidationError("evidence_ids must be a list of strings")
        if not value:
            return ()
    if len(value) > MAX_EVIDENCE_IDS:
        raise GraphValidationError("evidence_ids has too many entries")
    result: List[str] = []
    seen: Set[str] = set()
    for item in value:
        text = require_text(item, "evidence_ids item", max_length=MAX_ID_LENGTH)
        if text not in seen:
            seen.add(text)
            result.append(text)
    return tuple(result)


def _normalize_properties(value: Any) -> Mapping[str, Any]:
    if value is None:
        return _EMPTY_PROPERTIES
    kind = type(value)
    if kind is dict:
        if not value:
            return _EMPTY_PROPERTIES
    elif isinstance(value, MappingABC):
        if not value:
            return _EMPTY_PROPERTIES
    else:
        raise GraphValidationError("properties must be an object")
    plain = thaw_json(value)
    if type(plain) is not dict:
        raise GraphValidationError("properties must be an object")
    validate_json_value(plain)
    if len(canonical_json(plain)) > MAX_PAYLOAD_BYTES:
        raise GraphValidationError("properties are too large")
    ensure_no_secrets(plain)
    return freeze_json(plain)


def _normalize_provenance(value: Any) -> Tuple[Mapping[str, Any], ...]:
    if value is None:
        return ()
    kind = type(value)
    if kind is list or kind is tuple:
        if not value:
            return ()
    elif isinstance(value, (list, tuple)):
        if not value:
            return ()
    else:
        raise GraphValidationError("provenance must be a list of objects")
    if len(value) > MAX_PROVENANCE_ITEMS:
        raise GraphValidationError("provenance has too many entries")
    plain = thaw_json(value)
    validate_json_value(plain)
    ensure_no_secrets(plain)
    result: List[Mapping[str, Any]] = []
    for item in plain:
        if type(item) is not dict:
            raise GraphValidationError("provenance entries must be objects")
        result.append(freeze_json(item))
    return tuple(result)


def _normalize_signals(value: Any) -> Tuple[Any, ...]:
    if value is None:
        return ()
    kind = type(value)
    if kind is list or kind is tuple:
        if not value:
            return ()
    elif isinstance(value, (list, tuple)):
        if not value:
            return ()
    else:
        raise GraphValidationError("signals must be a list")
    if len(value) > MAX_SIGNALS_ITEMS:
        raise GraphValidationError("signals has too many entries")
    plain = thaw_json(value)
    validate_json_value(plain)
    if len(canonical_json(plain)) > MAX_PAYLOAD_BYTES:
        raise GraphValidationError("signals are too large")
    ensure_no_secrets(plain)
    return tuple(freeze_json(item) for item in plain)


def _normalize_timestamp_pair(
    value: Any,
    name: str,
    *,
    allow_empty: bool = False,
) -> Tuple[str, Optional[Any]]:
    if value is None or value == "":
        if allow_empty:
            return "", None
        raise GraphValidationError(f"{name} is required")
    if type(value) is not str:
        parse_timestamp(value, name)
    return _normalize_timestamp_cached(value, name)


@lru_cache(maxsize=4096)
def _normalize_timestamp_cached(value: str, name: str) -> Tuple[str, Any]:
    parsed = parse_timestamp(value, name)
    return format_timestamp(parsed), parsed


def _normalize_timestamp(
    value: Any,
    name: str,
    *,
    allow_empty: bool = False,
) -> str:
    return _normalize_timestamp_pair(
        value, name, allow_empty=allow_empty
    )[0]


def _normalize_policy_version(value: Any, *, allow_empty: bool = True) -> str:
    if value in (None, ""):
        if allow_empty:
            return ""
        raise GraphValidationError("policy_version is required")
    return require_text(
        value, "policy_version", max_length=MAX_POLICY_VERSION_LENGTH
    )


def _require_reason(value: Any, name: str = "reason") -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        raise GraphValidationError(f"{name} must be a string")
    if len(value) > MAX_REASON_LENGTH:
        raise GraphValidationError(f"{name} is too long")
    if _CONTROL_CHAR_RE.search(value) is not None:
        raise GraphValidationError(f"{name} must not contain control characters")
    return value


def _parse_event_time(event: Mapping[str, Any]) -> str:
    return _normalize_timestamp(event.get("timestamp"), "timestamp")


def _reject_unknown_fields(data: Mapping[str, Any], allowed: Iterable[str], kind: str) -> None:
    allowed_set = allowed if isinstance(allowed, (set, frozenset)) else set(allowed)
    if not data.keys() <= allowed_set:
        raise GraphValidationError(f"{kind} has unknown fields")


def _require_payload_fields(
    payload: Mapping[str, Any],
    *,
    required: Iterable[str],
    optional: Iterable[str] = (),
    event_type: str,
) -> None:
    required_set = set(required)
    allowed = required_set | set(optional)
    missing = required_set - set(payload)
    if missing:
        raise GraphValidationError(
            f"{event_type} payload missing fields: {', '.join(sorted(missing))}"
        )
    if set(payload) - allowed:
        raise GraphValidationError(f"{event_type} payload has unknown fields")


def _ensure_payload_dict(payload: Mapping[str, Any], event_type: str) -> Dict[str, Any]:
    if type(payload) is not dict:
        raise GraphValidationError(f"{event_type} payload must be an object")
    return payload


def _resolve_target(payload: Mapping[str, Any], event_type: str) -> Tuple[str, str]:
    has_typed = "target_type" in payload or "target_id" in payload
    has_node = "node_id" in payload
    has_edge = "edge_id" in payload
    if has_typed:
        if has_node or has_edge:
            raise GraphValidationError(f"{event_type} payload has ambiguous target")
        if "target_type" not in payload or "target_id" not in payload:
            raise GraphValidationError(f"{event_type} payload target is incomplete")
        target_type = payload["target_type"]
        if target_type not in ("node", "edge"):
            raise GraphValidationError(f"{event_type} target_type is invalid")
        target_id = payload["target_id"]
    elif has_node and not has_edge:
        target_type = "node"
        target_id = payload["node_id"]
    elif has_edge and not has_node:
        target_type = "edge"
        target_id = payload["edge_id"]
    else:
        raise GraphValidationError(f"{event_type} payload has no valid target")
    return str(target_type), require_text(
        target_id, "target_id", max_length=MAX_ID_LENGTH
    )


@dataclass(frozen=True, slots=True)
class GraphNode:
    id: str
    type: str
    version: int
    confidence: float
    source: str
    labels: Tuple[str, ...] = ()
    properties: Mapping[str, Any] = field(
        default_factory=lambda: _EMPTY_PROPERTIES
    )
    created_at: str = ""
    updated_at: str = ""
    observed_at: str = ""
    trust: float = 1.0
    provenance: Tuple[Mapping[str, Any], ...] = ()
    signals: Tuple[Any, ...] = ()
    conflict_state: str = "none"
    evidence_ids: Tuple[str, ...] = ()
    invalidated: bool = False
    invalidated_at: str = ""
    invalidated_by: str = ""
    invalidated_reason: str = ""
    superseded_by: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "id", require_text(self.id, "node.id", max_length=MAX_ID_LENGTH)
        )
        object.__setattr__(self, "type", _validate_node_type(self.type))
        object.__setattr__(self, "version", _validate_version(self.version))
        object.__setattr__(
            self, "confidence", _validate_confidence(self.confidence)
        )
        object.__setattr__(
            self,
            "source",
            require_text(self.source, "node.source", max_length=MAX_SOURCE_LENGTH),
        )
        object.__setattr__(self, "labels", _normalize_labels(self.labels))
        object.__setattr__(self, "properties", _normalize_properties(self.properties))
        created, created_dt = _normalize_timestamp_pair(
            self.created_at, "node.created_at"
        )
        updated, updated_dt = _normalize_timestamp_pair(
            self.updated_at, "node.updated_at"
        )
        if created_dt is None or updated_dt is None:
            raise GraphValidationError("node timestamps are required")
        if created_dt is None or updated_dt is None:
            raise GraphValidationError("node timestamps are required")
        if updated_dt < created_dt:
            raise GraphValidationError("node.updated_at precedes node.created_at")
        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "updated_at", updated)
        object.__setattr__(
            self,
            "observed_at",
            _normalize_timestamp(
                self.observed_at, "node.observed_at", allow_empty=True
            ),
        )
        object.__setattr__(
            self, "trust", _validate_confidence(self.trust, "trust")
        )
        object.__setattr__(
            self, "provenance", _normalize_provenance(self.provenance)
        )
        object.__setattr__(self, "signals", _normalize_signals(self.signals))
        conflict_state = self.conflict_state
        if type(conflict_state) is not str or conflict_state != "none":
            conflict_state = _validate_conflict_state(conflict_state)
        object.__setattr__(self, "conflict_state", conflict_state)
        object.__setattr__(
            self, "evidence_ids", _normalize_evidence_ids(self.evidence_ids)
        )
        if not isinstance(self.invalidated, bool):
            raise GraphValidationError("node.invalidated must be a boolean")
        invalidated_at, invalidated_dt = _normalize_timestamp_pair(
            self.invalidated_at, "node.invalidated_at", allow_empty=True
        )
        if self.invalidated and not invalidated_at:
            raise GraphValidationError("invalidated node requires invalidated_at")
        if invalidated_dt is not None and invalidated_dt < created_dt:
            raise GraphValidationError(
                "node.invalidated_at precedes node.created_at"
            )
        object.__setattr__(self, "invalidated_at", invalidated_at)
        if not isinstance(self.invalidated_by, str) or len(self.invalidated_by) > 256:
            raise GraphValidationError("node.invalidated_by is invalid")
        if self.invalidated_by:
            require_text(
                self.invalidated_by,
                "node.invalidated_by",
                max_length=MAX_ACTOR_LENGTH,
            )
        object.__setattr__(
            self,
            "invalidated_reason",
            _require_reason(self.invalidated_reason, "node.invalidated_reason"),
        )
        if type(self.superseded_by) is str and not self.superseded_by:
            superseded_by = ""
        else:
            superseded_by = require_text(
                self.superseded_by,
                "node.superseded_by",
                max_length=MAX_ID_LENGTH,
                allow_empty=True,
            )
        object.__setattr__(self, "superseded_by", superseded_by)
        if not _SNAPSHOT_SECRETS_CHECKED.get():
            ensure_no_secrets(self.to_dict())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "version": int(self.version),
            "confidence": float(self.confidence),
            "source": self.source,
            "labels": list(self.labels),
            "properties": thaw_json(self.properties),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "observed_at": self.observed_at,
            "trust": float(self.trust),
            "provenance": thaw_json(self.provenance),
            "signals": thaw_json(self.signals),
            "conflict_state": self.conflict_state,
            "evidence_ids": list(self.evidence_ids),
            "invalidated": bool(self.invalidated),
            "invalidated_at": self.invalidated_at,
            "invalidated_by": self.invalidated_by,
            "invalidated_reason": self.invalidated_reason,
            "superseded_by": self.superseded_by,
        }


@dataclass(frozen=True, slots=True)
class GraphEdge:
    id: str
    from_id: str
    to_id: str
    type: str
    dimension: str = ""
    version: int = 1
    confidence: float = 0.0
    source: str = ""
    labels: Tuple[str, ...] = ()
    properties: Mapping[str, Any] = field(
        default_factory=lambda: _EMPTY_PROPERTIES
    )
    created_at: str = ""
    updated_at: str = ""
    observed_at: str = ""
    trust: float = 1.0
    provenance: Tuple[Mapping[str, Any], ...] = ()
    signals: Tuple[Any, ...] = ()
    conflict_state: str = "none"
    evidence_ids: Tuple[str, ...] = ()
    invalidated: bool = False
    invalidated_at: str = ""
    invalidated_by: str = ""
    invalidated_reason: str = ""
    superseded_by: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "id", require_text(self.id, "edge.id", max_length=MAX_ID_LENGTH)
        )
        object.__setattr__(
            self,
            "from_id",
            require_text(self.from_id, "edge.from", max_length=MAX_ID_LENGTH),
        )
        object.__setattr__(
            self,
            "to_id",
            require_text(self.to_id, "edge.to", max_length=MAX_ID_LENGTH),
        )
        edge_type = _validate_edge_type(self.type)
        object.__setattr__(self, "type", edge_type)
        dimension = (
            EDGE_DIMENSION_BY_TYPE[edge_type]
            if self.dimension in (None, "")
            else _validate_dimension(self.dimension, edge_type)
        )
        object.__setattr__(self, "dimension", dimension)
        object.__setattr__(self, "version", _validate_version(self.version))
        object.__setattr__(
            self, "confidence", _validate_confidence(self.confidence)
        )
        object.__setattr__(
            self,
            "source",
            require_text(self.source, "edge.source", max_length=MAX_SOURCE_LENGTH),
        )
        object.__setattr__(self, "labels", _normalize_labels(self.labels))
        object.__setattr__(self, "properties", _normalize_properties(self.properties))
        created, created_dt = _normalize_timestamp_pair(
            self.created_at, "edge.created_at"
        )
        updated, updated_dt = _normalize_timestamp_pair(
            self.updated_at, "edge.updated_at"
        )
        if created_dt is None or updated_dt is None:
            raise GraphValidationError("edge timestamps are required")
        if created_dt is None or updated_dt is None:
            raise GraphValidationError("edge timestamps are required")
        if updated_dt < created_dt:
            raise GraphValidationError("edge.updated_at precedes edge.created_at")
        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "updated_at", updated)
        object.__setattr__(
            self,
            "observed_at",
            _normalize_timestamp(
                self.observed_at, "edge.observed_at", allow_empty=True
            ),
        )
        object.__setattr__(
            self, "trust", _validate_confidence(self.trust, "trust")
        )
        object.__setattr__(
            self, "provenance", _normalize_provenance(self.provenance)
        )
        object.__setattr__(self, "signals", _normalize_signals(self.signals))
        conflict_state = self.conflict_state
        if type(conflict_state) is not str or conflict_state != "none":
            conflict_state = _validate_conflict_state(conflict_state)
        object.__setattr__(self, "conflict_state", conflict_state)
        object.__setattr__(
            self, "evidence_ids", _normalize_evidence_ids(self.evidence_ids)
        )
        if not isinstance(self.invalidated, bool):
            raise GraphValidationError("edge.invalidated must be a boolean")
        invalidated_at, invalidated_dt = _normalize_timestamp_pair(
            self.invalidated_at, "edge.invalidated_at", allow_empty=True
        )
        if self.invalidated and not invalidated_at:
            raise GraphValidationError("invalidated edge requires invalidated_at")
        if invalidated_dt is not None and invalidated_dt < created_dt:
            raise GraphValidationError(
                "edge.invalidated_at precedes edge.created_at"
            )
        object.__setattr__(self, "invalidated_at", invalidated_at)
        if not isinstance(self.invalidated_by, str) or len(self.invalidated_by) > 256:
            raise GraphValidationError("edge.invalidated_by is invalid")
        if self.invalidated_by:
            require_text(
                self.invalidated_by,
                "edge.invalidated_by",
                max_length=MAX_ACTOR_LENGTH,
            )
        object.__setattr__(
            self,
            "invalidated_reason",
            _require_reason(self.invalidated_reason, "edge.invalidated_reason"),
        )
        if type(self.superseded_by) is str and not self.superseded_by:
            superseded_by = ""
        else:
            superseded_by = require_text(
                self.superseded_by,
                "edge.superseded_by",
                max_length=MAX_ID_LENGTH,
                allow_empty=True,
            )
        object.__setattr__(self, "superseded_by", superseded_by)
        if not _SNAPSHOT_SECRETS_CHECKED.get():
            ensure_no_secrets(self.to_dict())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "from": self.from_id,
            "to": self.to_id,
            "type": self.type,
            "dimension": self.dimension,
            "version": int(self.version),
            "confidence": float(self.confidence),
            "source": self.source,
            "labels": list(self.labels),
            "properties": thaw_json(self.properties),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "observed_at": self.observed_at,
            "trust": float(self.trust),
            "provenance": thaw_json(self.provenance),
            "signals": thaw_json(self.signals),
            "conflict_state": self.conflict_state,
            "evidence_ids": list(self.evidence_ids),
            "invalidated": bool(self.invalidated),
            "invalidated_at": self.invalidated_at,
            "invalidated_by": self.invalidated_by,
            "invalidated_reason": self.invalidated_reason,
            "superseded_by": self.superseded_by,
        }


_SNAPSHOT_TEXT_FIELDS = (
    "id",
    "source",
    "invalidated_by",
    "invalidated_reason",
    "superseded_by",
)
_EDGE_SNAPSHOT_TEXT_FIELDS = (
    "id",
    "from",
    "to",
    "source",
    "invalidated_by",
    "invalidated_reason",
    "superseded_by",
)


def _ensure_snapshot_no_secrets(
    plain: Mapping[str, Any], raw_nodes: Any, raw_edges: Any
) -> None:
    candidates: Set[str] = set()
    add = candidates.add
    node_fields = _NODE_FIELDS
    edge_fields = _EDGE_FIELDS
    node_field_count = _NODE_FIELD_COUNT
    edge_field_count = _EDGE_FIELD_COUNT
    for key in ("mission_id", "last_event_hash", "policy_version"):
        value = plain.get(key)
        if type(value) is str and value:
            add(value)
    for raw in raw_nodes if type(raw_nodes) is list else ():
        if type(raw) is not dict:
            ensure_no_secrets(raw)
            continue
        if len(raw) == node_field_count:
            try:
                value = raw["id"]
                if type(value) is not str:
                    raise TypeError
                add(value)
                value = raw["source"]
                if type(value) is not str:
                    raise TypeError
                add(value)
                value = raw["invalidated_by"]
                if type(value) is str and value:
                    add(value)
                value = raw["invalidated_reason"]
                if type(value) is str and value:
                    add(value)
                value = raw["superseded_by"]
                if type(value) is str and value:
                    add(value)
                for field_name in ("labels", "evidence_ids"):
                    values = raw[field_name]
                    if type(values) is not list and type(values) is not tuple:
                        raise TypeError
                    if values:
                        for item in values:
                            if type(item) is str and item:
                                add(item)
                for field_name in ("properties", "provenance", "signals"):
                    value = raw[field_name]
                    if value:
                        ensure_no_secrets(value)
            except (KeyError, TypeError):
                pass
            else:
                continue
        if not raw.keys() <= node_fields:
            for field_name in raw:
                if field_name not in node_fields:
                    ensure_no_secrets({field_name: raw[field_name]})
                    break
        for field_name in _SNAPSHOT_TEXT_FIELDS:
            value = raw.get(field_name)
            if type(value) is str and value:
                add(value)
        for field_name in ("labels", "evidence_ids"):
            value = raw.get(field_name)
            if type(value) is list or type(value) is tuple:
                for item in value:
                    if type(item) is str and item:
                        add(item)
        for field_name in ("properties", "provenance", "signals"):
            value = raw.get(field_name)
            if value:
                ensure_no_secrets(value)
    for raw in raw_edges if type(raw_edges) is list else ():
        if type(raw) is not dict:
            ensure_no_secrets(raw)
            continue
        if len(raw) == edge_field_count:
            try:
                value = raw["id"]
                if type(value) is not str:
                    raise TypeError
                add(value)
                value = raw["from"]
                if type(value) is not str:
                    raise TypeError
                add(value)
                value = raw["to"]
                if type(value) is not str:
                    raise TypeError
                add(value)
                value = raw["source"]
                if type(value) is not str:
                    raise TypeError
                add(value)
                value = raw["invalidated_by"]
                if type(value) is str and value:
                    add(value)
                value = raw["invalidated_reason"]
                if type(value) is str and value:
                    add(value)
                value = raw["superseded_by"]
                if type(value) is str and value:
                    add(value)
                for field_name in ("labels", "evidence_ids"):
                    values = raw[field_name]
                    if type(values) is not list and type(values) is not tuple:
                        raise TypeError
                    if values:
                        for item in values:
                            if type(item) is str and item:
                                add(item)
                for field_name in ("properties", "provenance", "signals"):
                    value = raw[field_name]
                    if value:
                        ensure_no_secrets(value)
            except (KeyError, TypeError):
                pass
            else:
                continue
        if not raw.keys() <= edge_fields:
            for field_name in raw:
                if field_name not in edge_fields:
                    ensure_no_secrets({field_name: raw[field_name]})
                    break
        for field_name in _EDGE_SNAPSHOT_TEXT_FIELDS:
            value = raw.get(field_name)
            if type(value) is str and value:
                add(value)
        for field_name in ("labels", "evidence_ids"):
            value = raw.get(field_name)
            if type(value) is list or type(value) is tuple:
                for item in value:
                    if type(item) is str and item:
                        add(item)
        for field_name in ("properties", "provenance", "signals"):
            value = raw.get(field_name)
            if value:
                ensure_no_secrets(value)
    if candidates:
        ensure_no_secrets(candidates)


@dataclass
class _Plan:
    kind: str
    node: Optional[GraphNode] = None
    edge: Optional[GraphEdge] = None
    edges: Tuple[GraphEdge, ...] = ()
    policy_version: Optional[str] = None


class AssetGraph:
    """Deterministic, indexed in-memory projection of graph events."""

    def __init__(
        self,
        *,
        mission_id: str,
        graph_version: int = 0,
        last_event_hash: str = GENESIS_PREV_HASH,
        policy_version: str = "",
        read_only: bool = False,
        read_only_reason: str = "",
    ):
        self._mission_id = require_text(
            mission_id, "mission_id", max_length=MAX_ID_LENGTH
        )
        self._graph_version = self._validate_graph_version(graph_version)
        self._last_event_hash = self._validate_anchor(
            last_event_hash, self._graph_version
        )
        self._policy_version = _normalize_policy_version(policy_version)
        self._nodes: Dict[str, GraphNode] = {}
        self._edges: Dict[str, GraphEdge] = {}
        self._nodes_by_type: Dict[str, Set[str]] = {
            node_type: set() for node_type in NODE_TYPES
        }
        self._edges_by_type: Dict[str, Set[str]] = {
            edge_type: set() for edge_type in EDGE_TYPES
        }
        self._edges_by_dimension: Dict[str, Set[str]] = {
            dimension: set() for dimension in EDGE_DIMENSIONS
        }
        self._edges_by_from: Dict[str, Set[str]] = {}
        self._edges_by_to: Dict[str, Set[str]] = {}
        self._active_edges: Set[str] = set()
        self._read_only = False
        self._read_only_reason = ""
        if read_only or read_only_reason:
            self.mark_read_only(read_only_reason or "graph is read-only")

    @staticmethod
    def _validate_graph_version(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise GraphValidationError("graph_version must be an integer")
        if value < 0:
            raise GraphValidationError("graph_version must be >= 0")
        return value

    @staticmethod
    def _validate_anchor(value: Any, graph_version: int) -> str:
        if graph_version == 0:
            if value in (None, ""):
                return GENESIS_PREV_HASH
            if value != GENESIS_PREV_HASH:
                raise GraphValidationError(
                    "empty graph anchor must be the genesis marker"
                )
            return GENESIS_PREV_HASH
        if not isinstance(value, str):
            raise GraphValidationError("last_event_hash must be a SHA-256 hash")
        parts = value.split(":", 1)
        if (
            len(parts) != 2
            or parts[0] != "sha256"
            or len(parts[1]) != 64
            or any(ch not in "0123456789abcdef" for ch in parts[1])
        ):
            raise GraphValidationError("last_event_hash must be a SHA-256 hash")
        return value

    @property
    def mission_id(self) -> str:
        return self._mission_id

    @property
    def graph_version(self) -> int:
        return self._graph_version

    @property
    def last_event_hash(self) -> str:
        return self._last_event_hash

    @property
    def policy_version(self) -> str:
        return self._policy_version

    @property
    def read_only(self) -> bool:
        return self._read_only

    @property
    def read_only_reason(self) -> str:
        return self._read_only_reason

    def mark_read_only(self, reason: str = "graph is read-only") -> None:
        self._read_only = True
        self._read_only_reason = str(reason or "graph is read-only")

    def _ensure_writable(self) -> None:
        if not self._read_only:
            return
        reason = self._read_only_reason or "graph is read-only"
        if "Integrity-Error" not in reason:
            reason = f"Integrity-Error: {reason}"
        raise GraphReadOnlyError(reason)

    def _active_node(self, node_id: str) -> GraphNode:
        node = self._nodes.get(node_id)
        if node is None or node.invalidated:
            raise GraphValidationError("node target is missing or inactive")
        return node

    def _active_edge(self, edge_id: str) -> GraphEdge:
        edge = self._edges.get(edge_id)
        if edge is None or edge.invalidated:
            raise GraphValidationError("edge target is missing or inactive")
        return edge

    def _prepare_node_upsert(
        self, raw: Mapping[str, Any], event: Mapping[str, Any], event_time: str
    ) -> GraphNode:
        if type(raw) is not dict:
            raise GraphValidationError("node_upserted node must be an object")
        _reject_unknown_fields(raw, _NODE_UPSERT_FIELDS, "node")
        if "id" not in raw or "type" not in raw:
            raise GraphValidationError("node requires id and type")
        node_id = require_text(raw.get("id"), "node.id", max_length=MAX_ID_LENGTH)
        node_type = _validate_node_type(raw.get("type"))
        existing = self._nodes.get(node_id)
        if existing is not None:
            if existing.invalidated:
                raise GraphValidationError("invalidated node cannot be upserted")
            if existing.type != node_type:
                raise GraphValidationError("node type cannot change")
            expected_version = existing.version + 1
        else:
            expected_version = 1
        if "version" in raw:
            version = _validate_version(raw.get("version"))
            if version != expected_version:
                raise GraphValidationError(
                    f"node version must be {expected_version}"
                )
        else:
            version = expected_version
        if "confidence" in raw:
            confidence = _validate_confidence(raw.get("confidence"))
        else:
            confidence = existing.confidence if existing is not None else 0.0
        if "source" in raw:
            source = require_text(
                raw.get("source"), "node.source", max_length=MAX_SOURCE_LENGTH
            )
        elif existing is not None:
            source = existing.source
        else:
            source = str(event["actor"])
        if "labels" in raw:
            labels = _normalize_labels(raw.get("labels"))
        else:
            labels = existing.labels if existing is not None else ()
        if "properties" in raw:
            properties = _normalize_properties(raw.get("properties"))
        else:
            properties = (
                existing.properties if existing is not None else MappingProxyType({})
            )
        incoming_created = raw.get("created_at")
        if incoming_created not in (None, ""):
            created_at = _normalize_timestamp(
                incoming_created, "node.created_at"
            )
            if existing is not None and created_at != existing.created_at:
                raise GraphValidationError("node created_at cannot change")
        elif existing is not None:
            created_at = existing.created_at
        else:
            created_at = event_time
        if "updated_at" in raw:
            updated_at = _normalize_timestamp(raw.get("updated_at"), "node.updated_at")
        else:
            updated_at = event_time
        if parse_timestamp(updated_at) < parse_timestamp(created_at):
            raise GraphValidationError("node.updated_at precedes node.created_at")
        if "observed_at" in raw:
            observed_at = _normalize_timestamp(
                raw.get("observed_at"), "node.observed_at", allow_empty=True
            )
        elif existing is not None:
            observed_at = existing.observed_at
        else:
            observed_at = event_time
        if "trust" in raw:
            trust = _validate_confidence(raw.get("trust"), "trust")
        else:
            trust = existing.trust if existing is not None else 1.0
        if "provenance" in raw:
            provenance = _normalize_provenance(raw.get("provenance"))
        else:
            provenance = existing.provenance if existing is not None else ()
        if "signals" in raw:
            signals = _normalize_signals(raw.get("signals"))
        else:
            signals = existing.signals if existing is not None else ()
        if "conflict_state" in raw:
            conflict_state = _validate_conflict_state(raw.get("conflict_state"))
        else:
            conflict_state = (
                existing.conflict_state if existing is not None else "none"
            )
        if "evidence_ids" in raw:
            evidence_ids = _normalize_evidence_ids(raw.get("evidence_ids"))
        else:
            evidence_ids = existing.evidence_ids if existing is not None else ()
        return GraphNode(
            id=node_id,
            type=node_type,
            version=version,
            confidence=confidence,
            source=source,
            labels=labels,
            properties=properties,
            created_at=created_at,
            updated_at=updated_at,
            observed_at=observed_at,
            trust=trust,
            provenance=provenance,
            signals=signals,
            conflict_state=conflict_state,
            evidence_ids=evidence_ids,
        )

    def _prepare_edge_upsert(
        self, raw: Mapping[str, Any], event: Mapping[str, Any], event_time: str
    ) -> GraphEdge:
        if type(raw) is not dict:
            raise GraphValidationError("edge_upserted edge must be an object")
        _reject_unknown_fields(raw, _EDGE_UPSERT_FIELDS, "edge")
        for field_name in ("id", "from", "to", "type"):
            if field_name not in raw:
                raise GraphValidationError(
                    f"edge requires {field_name}"
                )
        edge_id = require_text(raw.get("id"), "edge.id", max_length=MAX_ID_LENGTH)
        from_id = require_text(
            raw.get("from"), "edge.from", max_length=MAX_ID_LENGTH
        )
        to_id = require_text(raw.get("to"), "edge.to", max_length=MAX_ID_LENGTH)
        edge_type = _validate_edge_type(raw.get("type"))
        expected_dimension = EDGE_DIMENSION_BY_TYPE[edge_type]
        if "dimension" in raw:
            dimension = _validate_dimension(raw.get("dimension"), edge_type)
        else:
            dimension = expected_dimension
        self._active_node(from_id)
        self._active_node(to_id)
        existing = self._edges.get(edge_id)
        if existing is not None:
            if existing.invalidated:
                raise GraphValidationError("invalidated edge cannot be upserted")
            if (
                existing.from_id != from_id
                or existing.to_id != to_id
                or existing.type != edge_type
                or existing.dimension != dimension
            ):
                raise GraphValidationError("edge endpoints, type, or dimension cannot change")
            expected_version = existing.version + 1
        else:
            expected_version = 1
        if "version" in raw:
            version = _validate_version(raw.get("version"))
            if version != expected_version:
                raise GraphValidationError(
                    f"edge version must be {expected_version}"
                )
        else:
            version = expected_version
        if "confidence" in raw:
            confidence = _validate_confidence(raw.get("confidence"))
        else:
            confidence = existing.confidence if existing is not None else 0.0
        if "source" in raw:
            source = require_text(
                raw.get("source"), "edge.source", max_length=MAX_SOURCE_LENGTH
            )
        elif existing is not None:
            source = existing.source
        else:
            source = str(event["actor"])
        if "labels" in raw:
            labels = _normalize_labels(raw.get("labels"))
        else:
            labels = existing.labels if existing is not None else ()
        if "properties" in raw:
            properties = _normalize_properties(raw.get("properties"))
        else:
            properties = (
                existing.properties if existing is not None else MappingProxyType({})
            )
        incoming_created = raw.get("created_at")
        if incoming_created not in (None, ""):
            created_at = _normalize_timestamp(
                incoming_created, "edge.created_at"
            )
            if existing is not None and created_at != existing.created_at:
                raise GraphValidationError("edge created_at cannot change")
        elif existing is not None:
            created_at = existing.created_at
        else:
            created_at = event_time
        if "updated_at" in raw:
            updated_at = _normalize_timestamp(raw.get("updated_at"), "edge.updated_at")
        else:
            updated_at = event_time
        if parse_timestamp(updated_at) < parse_timestamp(created_at):
            raise GraphValidationError("edge.updated_at precedes edge.created_at")
        if "observed_at" in raw:
            observed_at = _normalize_timestamp(
                raw.get("observed_at"), "edge.observed_at", allow_empty=True
            )
        elif existing is not None:
            observed_at = existing.observed_at
        else:
            observed_at = event_time
        if "trust" in raw:
            trust = _validate_confidence(raw.get("trust"), "trust")
        else:
            trust = existing.trust if existing is not None else 1.0
        if "provenance" in raw:
            provenance = _normalize_provenance(raw.get("provenance"))
        else:
            provenance = existing.provenance if existing is not None else ()
        if "signals" in raw:
            signals = _normalize_signals(raw.get("signals"))
        else:
            signals = existing.signals if existing is not None else ()
        if "conflict_state" in raw:
            conflict_state = _validate_conflict_state(raw.get("conflict_state"))
        else:
            conflict_state = (
                existing.conflict_state if existing is not None else "none"
            )
        if "evidence_ids" in raw:
            evidence_ids = _normalize_evidence_ids(raw.get("evidence_ids"))
        else:
            evidence_ids = existing.evidence_ids if existing is not None else ()
        return GraphEdge(
            id=edge_id,
            from_id=from_id,
            to_id=to_id,
            type=edge_type,
            dimension=dimension,
            version=version,
            confidence=confidence,
            source=source,
            labels=labels,
            properties=properties,
            created_at=created_at,
            updated_at=updated_at,
            observed_at=observed_at,
            trust=trust,
            provenance=provenance,
            signals=signals,
            conflict_state=conflict_state,
            evidence_ids=evidence_ids,
        )

    def _prepare_node_invalidation(
        self,
        node: GraphNode,
        *,
        event_time: str,
        event: Mapping[str, Any],
        reason: str,
        invalidated_at: Optional[str] = None,
        superseded_by: str = "",
    ) -> _Plan:
        effective_invalidated_at = invalidated_at or event_time
        new_node = replace(
            node,
            version=node.version + 1,
            updated_at=event_time,
            invalidated=True,
            invalidated_at=effective_invalidated_at,
            invalidated_by=str(event["actor"]),
            invalidated_reason=reason or "invalidated",
            superseded_by=superseded_by,
        )
        incident_ids: Set[str] = set()
        incident_ids.update(self._edges_by_from.get(node.id, set()))
        incident_ids.update(self._edges_by_to.get(node.id, set()))
        updated_edges: List[GraphEdge] = []
        for edge_id in sorted(incident_ids):
            edge = self._edges.get(edge_id)
            if edge is None or edge.invalidated:
                continue
            updated_edges.append(
                replace(
                    edge,
                    version=edge.version + 1,
                    updated_at=event_time,
                    invalidated=True,
                    invalidated_at=effective_invalidated_at,
                    invalidated_by=str(event["actor"]),
                    invalidated_reason="endpoint invalidated",
                )
            )
        return _Plan(kind="invalidate_node", node=new_node, edges=tuple(updated_edges))

    def _prepare_edge_invalidation(
        self,
        edge: GraphEdge,
        *,
        event_time: str,
        event: Mapping[str, Any],
        reason: str,
        invalidated_at: Optional[str] = None,
        superseded_by: str = "",
    ) -> _Plan:
        effective_invalidated_at = invalidated_at or event_time
        new_edge = replace(
            edge,
            version=edge.version + 1,
            updated_at=event_time,
            invalidated=True,
            invalidated_at=effective_invalidated_at,
            invalidated_by=str(event["actor"]),
            invalidated_reason=reason or "invalidated",
            superseded_by=superseded_by,
        )
        return _Plan(kind="invalidate_edge", edge=new_edge)

    def _plan_event(
        self, event: Mapping[str, Any]
    ) -> _Plan:
        if int(event["graph_version"]) != self._graph_version + 1:
            raise GraphIntegrityError("graph version is not contiguous")
        if str(event["prev_hash"]) != self._last_event_hash:
            raise GraphIntegrityError("event prev_hash does not match graph state")
        event_type = str(event["type"])
        payload = _ensure_payload_dict(event["payload"], event_type)
        event_time = _parse_event_time(event)

        if event_type == "node_upserted":
            _require_payload_fields(
                payload, required=("node",), event_type=event_type
            )
            node = self._prepare_node_upsert(payload["node"], event, event_time)
            return _Plan(kind="upsert_node", node=node)

        if event_type == "node_invalidated":
            _require_payload_fields(
                payload,
                required=("node_id",),
                optional=("reason", "invalidated_at"),
                event_type=event_type,
            )
            node_id = require_text(
                payload.get("node_id"), "node_id", max_length=MAX_ID_LENGTH
            )
            node = self._active_node(node_id)
            reason = _require_reason(payload.get("reason")) or "invalidated"
            invalidated_at = event_time
            if "invalidated_at" in payload:
                invalidated_at = _normalize_timestamp(
                    payload.get("invalidated_at"), "invalidated_at"
                )
            return self._prepare_node_invalidation(
                node,
                event_time=event_time,
                event=event,
                reason=reason,
                invalidated_at=invalidated_at,
            )

        if event_type == "edge_upserted":
            _require_payload_fields(
                payload, required=("edge",), event_type=event_type
            )
            edge = self._prepare_edge_upsert(payload["edge"], event, event_time)
            return _Plan(kind="upsert_edge", edge=edge)

        if event_type == "edge_invalidated":
            _require_payload_fields(
                payload,
                required=("edge_id",),
                optional=("reason", "invalidated_at"),
                event_type=event_type,
            )
            edge_id = require_text(
                payload.get("edge_id"), "edge_id", max_length=MAX_ID_LENGTH
            )
            edge = self._active_edge(edge_id)
            reason = _require_reason(payload.get("reason")) or "invalidated"
            invalidated_at = event_time
            if "invalidated_at" in payload:
                invalidated_at = _normalize_timestamp(
                    payload.get("invalidated_at"), "invalidated_at"
                )
            return self._prepare_edge_invalidation(
                edge,
                event_time=event_time,
                event=event,
                reason=reason,
                invalidated_at=invalidated_at,
            )

        if event_type == "confidence_updated":
            _require_payload_fields(
                payload,
                required=("confidence",),
                optional=(
                    set(_TARGET_FIELDS)
                    | {
                        "source",
                        "trust",
                        "signals",
                        "provenance",
                        "observed_at",
                        "conflict_state",
                        "properties",
                    }
                ),
                event_type=event_type,
            )
            target_type, target_id = _resolve_target(payload, event_type)
            new_confidence = _validate_confidence(payload.get("confidence"))
            if target_type == "node":
                target_node = self._active_node(target_id)
                properties = target_node.properties
                if "properties" in payload:
                    incoming_props = thaw_json(
                        _normalize_properties(payload["properties"])
                    )
                    merged_props = thaw_json(target_node.properties)
                    merged_props.update(incoming_props)
                    properties = _normalize_properties(merged_props)
                source = (
                    require_text(
                        payload["source"],
                        "source",
                        max_length=MAX_SOURCE_LENGTH,
                    )
                    if "source" in payload
                    else target_node.source
                )
                trust = (
                    _validate_confidence(payload["trust"], "trust")
                    if "trust" in payload
                    else target_node.trust
                )
                signals = (
                    _normalize_signals(payload["signals"])
                    if "signals" in payload
                    else target_node.signals
                )
                provenance = target_node.provenance
                if "provenance" in payload:
                    provenance = provenance + _normalize_provenance(
                        payload["provenance"]
                    )
                observed_at = (
                    _normalize_timestamp(
                        payload["observed_at"], "observed_at"
                    )
                    if "observed_at" in payload
                    else event_time
                )
                conflict_state = (
                    _validate_conflict_state(payload["conflict_state"])
                    if "conflict_state" in payload
                    else target_node.conflict_state
                )
                updated_node = replace(
                    target_node,
                    version=target_node.version + 1,
                    confidence=new_confidence,
                    source=source,
                    trust=trust,
                    signals=signals,
                    provenance=provenance,
                    observed_at=observed_at,
                    conflict_state=conflict_state,
                    properties=properties,
                    updated_at=event_time,
                )
                return _Plan(kind="update_node", node=updated_node)
            target_edge = self._active_edge(target_id)
            properties = target_edge.properties
            if "properties" in payload:
                incoming_props = thaw_json(
                    _normalize_properties(payload["properties"])
                )
                merged_props = thaw_json(target_edge.properties)
                merged_props.update(incoming_props)
                properties = _normalize_properties(merged_props)
            source = (
                require_text(
                    payload["source"],
                    "source",
                    max_length=MAX_SOURCE_LENGTH,
                )
                if "source" in payload
                else target_edge.source
            )
            trust = (
                _validate_confidence(payload["trust"], "trust")
                if "trust" in payload
                else target_edge.trust
            )
            signals = (
                _normalize_signals(payload["signals"])
                if "signals" in payload
                else target_edge.signals
            )
            provenance = target_edge.provenance
            if "provenance" in payload:
                provenance = provenance + _normalize_provenance(
                    payload["provenance"]
                )
            observed_at = (
                _normalize_timestamp(payload["observed_at"], "observed_at")
                if "observed_at" in payload
                else event_time
            )
            conflict_state = (
                _validate_conflict_state(payload["conflict_state"])
                if "conflict_state" in payload
                else target_edge.conflict_state
            )
            updated_edge = replace(
                target_edge,
                version=target_edge.version + 1,
                confidence=new_confidence,
                source=source,
                trust=trust,
                signals=signals,
                provenance=provenance,
                observed_at=observed_at,
                conflict_state=conflict_state,
                properties=properties,
                updated_at=event_time,
            )
            return _Plan(kind="update_edge", edge=updated_edge)

        if event_type == "evidence_linked":
            _require_payload_fields(
                payload,
                required=("evidence_id", "target_type", "target_id")
                if ("target_type" in payload or "target_id" in payload)
                else ("evidence_id", "node_id")
                if "node_id" in payload
                else ("evidence_id", "edge_id"),
                optional=set(_TARGET_FIELDS),
                event_type=event_type,
            )
            if set(payload) - {"evidence_id"} - _TARGET_FIELDS:
                raise GraphValidationError(
                    "evidence_linked payload has unknown fields"
                )
            evidence_id = require_text(
                payload.get("evidence_id"),
                "evidence_id",
                max_length=MAX_ID_LENGTH,
            )
            evidence = self._active_node(evidence_id)
            if evidence.type != "Evidence":
                raise GraphValidationError(
                    "evidence_linked target evidence must be an Evidence node"
                )
            target_type, target_id = _resolve_target(payload, event_type)
            if target_type == "node":
                target_node = self._active_node(target_id)
                if evidence_id in target_node.evidence_ids:
                    raise GraphValidationError("evidence is already linked")
                updated_node = replace(
                    target_node,
                    version=target_node.version + 1,
                    evidence_ids=target_node.evidence_ids + (evidence_id,),
                    updated_at=event_time,
                )
                return _Plan(kind="update_node", node=updated_node)
            target_edge = self._active_edge(target_id)
            if evidence_id in target_edge.evidence_ids:
                raise GraphValidationError("evidence is already linked")
            updated_edge = replace(
                target_edge,
                version=target_edge.version + 1,
                evidence_ids=target_edge.evidence_ids + (evidence_id,),
                updated_at=event_time,
            )
            return _Plan(kind="update_edge", edge=updated_edge)

        if event_type == "fact_superseded":
            _require_payload_fields(
                payload,
                required=(),
                optional=(
                    set(_TARGET_FIELDS)
                    | {"superseded_by", "reason", "invalidated_at"}
                ),
                event_type=event_type,
            )
            target_type, target_id = _resolve_target(payload, event_type)
            superseded_by = ""
            if "superseded_by" in payload:
                superseded_by = require_text(
                    payload.get("superseded_by"),
                    "superseded_by",
                    max_length=MAX_ID_LENGTH,
                )
                if superseded_by == target_id:
                    raise GraphValidationError(
                        "fact cannot supersede itself"
                    )
                if target_type == "node":
                    self._active_node(superseded_by)
                else:
                    self._active_edge(superseded_by)
            reason = _require_reason(payload.get("reason")) or "superseded"
            invalidated_at = event_time
            if "invalidated_at" in payload:
                invalidated_at = _normalize_timestamp(
                    payload.get("invalidated_at"), "invalidated_at"
                )
            if target_type == "node":
                node = self._active_node(target_id)
                return self._prepare_node_invalidation(
                    node,
                    event_time=event_time,
                    event=event,
                    reason=reason,
                    invalidated_at=invalidated_at,
                    superseded_by=superseded_by,
                )
            edge = self._active_edge(target_id)
            return self._prepare_edge_invalidation(
                edge,
                event_time=event_time,
                event=event,
                reason=reason,
                invalidated_at=invalidated_at,
                superseded_by=superseded_by,
            )

        if event_type == "budget_signal":
            if set(payload) - _BUDGET_SIGNAL_FIELDS:
                raise GraphValidationError(
                    "budget_signal payload has unknown fields"
                )
            for key in ("action", "target", "branch_id", "policy_version"):
                if key in payload and payload[key] is not None:
                    if not isinstance(payload[key], str):
                        raise GraphValidationError(
                            f"budget_signal {key} must be a string"
                        )
            if "mission_id" in payload and payload["mission_id"] not in (None, ""):
                mission = require_text(
                    payload["mission_id"],
                    "budget_signal.mission_id",
                    max_length=MAX_ID_LENGTH,
                )
                if mission != self._mission_id:
                    raise GraphValidationError(
                        "budget_signal belongs to another mission"
                    )
            if "epoch" in payload and payload["epoch"] is not None:
                epoch = payload["epoch"]
                if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
                    raise GraphValidationError(
                        "budget_signal epoch must be a non-negative integer"
                    )
            if "schema_version" in payload and payload["schema_version"] is not None:
                schema_version = payload["schema_version"]
                if (
                    isinstance(schema_version, bool)
                    or not isinstance(schema_version, int)
                    or schema_version < 1
                ):
                    raise GraphValidationError(
                        "budget_signal schema_version must be a positive integer"
                    )
            for key in ("detection_score", "previous_score"):
                if key in payload and payload[key] is not None:
                    _validate_confidence(payload[key], f"budget_signal.{key}")
            if "signals" in payload and payload["signals"] is not None:
                signals = payload["signals"]
                if not isinstance(signals, list) or not all(
                    isinstance(item, str) for item in signals
                ):
                    raise GraphValidationError(
                        "budget_signal signals must be a list of strings"
                    )
            for key in ("resistance", "stable"):
                if key in payload and not isinstance(payload[key], bool):
                    raise GraphValidationError(
                        f"budget_signal {key} must be a boolean"
                    )
            return _Plan(kind="noop")

        if event_type == "policy_changed":
            _require_payload_fields(
                payload,
                required=("policy_version",),
                optional=("reason", "effective_at"),
                event_type=event_type,
            )
            policy_version = _normalize_policy_version(
                payload.get("policy_version"), allow_empty=False
            )
            if "reason" in payload:
                _require_reason(payload.get("reason"))
            if "effective_at" in payload:
                _normalize_timestamp(payload.get("effective_at"), "effective_at")
            return _Plan(kind="policy", policy_version=policy_version)

        raise GraphValidationError("unsupported graph event type")

    def validate_event(self, event: Mapping[str, Any]) -> None:
        data = validate_event_envelope(
            event,
            expected_mission_id=self._mission_id,
            verify_hash=True,
        )
        self._plan_event(data)

    def apply(self, event: Mapping[str, Any]) -> None:
        self._ensure_writable()
        data = validate_event_envelope(
            event,
            expected_mission_id=self._mission_id,
            verify_hash=True,
        )
        plan = self._plan_event(data)
        self._commit(plan, data)

    def _commit(self, plan: _Plan, event: Mapping[str, Any]) -> None:
        if plan.kind == "upsert_node":
            node = plan.node
            if node is None:
                raise GraphIntegrityError("missing node mutation plan")
            old = self._nodes.get(node.id)
            self._nodes[node.id] = node
            if old is None:
                self._nodes_by_type[node.type].add(node.id)
            elif old.type != node.type:
                self._nodes_by_type[old.type].discard(node.id)
                self._nodes_by_type[node.type].add(node.id)
        elif plan.kind == "update_node":
            node = plan.node
            if node is None:
                raise GraphIntegrityError("missing node update plan")
            self._nodes[node.id] = node
            self._nodes_by_type[node.type].add(node.id)
        elif plan.kind == "invalidate_node":
            node = plan.node
            if node is None:
                raise GraphIntegrityError("missing node invalidation plan")
            self._nodes[node.id] = node
            self._nodes_by_type[node.type].discard(node.id)
            for cascaded_edge in plan.edges:
                self._edges[cascaded_edge.id] = cascaded_edge
                self._remove_edge_indexes(cascaded_edge)
        elif plan.kind == "upsert_edge":
            edge = plan.edge
            if edge is None:
                raise GraphIntegrityError("missing edge mutation plan")
            self._edges[edge.id] = edge
            self._add_edge_indexes(edge)
        elif plan.kind == "update_edge":
            edge = plan.edge
            if edge is None:
                raise GraphIntegrityError("missing edge update plan")
            self._edges[edge.id] = edge
            self._add_edge_indexes(edge)
        elif plan.kind == "invalidate_edge":
            edge = plan.edge
            if edge is None:
                raise GraphIntegrityError("missing edge invalidation plan")
            self._edges[edge.id] = edge
            self._remove_edge_indexes(edge)
        elif plan.kind == "policy":
            self._policy_version = plan.policy_version or ""
        elif plan.kind == "noop":
            pass
        else:
            raise GraphIntegrityError("unknown graph mutation plan")
        self._graph_version = int(event["graph_version"])
        self._last_event_hash = str(event["hash"])

    def _add_edge_indexes(self, edge: GraphEdge) -> None:
        edge_id = edge.id
        self._active_edges.add(edge_id)
        self._edges_by_type[edge.type].add(edge_id)
        self._edges_by_dimension[edge.dimension].add(edge_id)
        from_edges = self._edges_by_from.get(edge.from_id)
        if from_edges is None:
            self._edges_by_from[edge.from_id] = {edge_id}
        else:
            from_edges.add(edge_id)
        to_edges = self._edges_by_to.get(edge.to_id)
        if to_edges is None:
            self._edges_by_to[edge.to_id] = {edge_id}
        else:
            to_edges.add(edge_id)

    def _remove_edge_indexes(self, edge: GraphEdge) -> None:
        self._active_edges.discard(edge.id)
        self._edges_by_type[edge.type].discard(edge.id)
        self._edges_by_dimension[edge.dimension].discard(edge.id)
        from_ids = self._edges_by_from.get(edge.from_id)
        if from_ids is not None:
            from_ids.discard(edge.id)
        to_ids = self._edges_by_to.get(edge.to_id)
        if to_ids is not None:
            to_ids.discard(edge.id)

    def get_node(
        self, node_id: str, *, include_invalidated: bool = False
    ) -> GraphNode:
        if not isinstance(node_id, str):
            raise GraphNotFoundError("node not found")
        node = self._nodes.get(node_id)
        if node is None or (node.invalidated and not include_invalidated):
            raise GraphNotFoundError("node not found")
        return node

    def get_edge(
        self, edge_id: str, *, include_invalidated: bool = False
    ) -> GraphEdge:
        if not isinstance(edge_id, str):
            raise GraphNotFoundError("edge not found")
        edge = self._edges.get(edge_id)
        if edge is None or (edge.invalidated and not include_invalidated):
            raise GraphNotFoundError("edge not found")
        return edge

    def nodes(
        self,
        node_type: Optional[str] = None,
        *,
        include_invalidated: bool = False,
    ) -> Tuple[GraphNode, ...]:
        if node_type is not None:
            _validate_node_type(node_type)
        if include_invalidated:
            selected = [
                node
                for node in self._nodes.values()
                if node_type is None or node.type == node_type
            ]
        elif node_type is not None:
            selected = [
                self._nodes[node_id]
                for node_id in self._nodes_by_type.get(node_type, set())
            ]
        else:
            selected = [
                node
                for node in self._nodes.values()
                if not node.invalidated
            ]
        selected.sort(key=lambda node: node.id)
        return tuple(selected)

    def _filtered_active_edges(
        self,
        *,
        edge_type: Optional[str],
        dimension: Optional[str],
        from_id: Optional[str],
        to_id: Optional[str],
    ) -> Set[str]:
        candidates = set(self._active_edges)
        if edge_type is not None:
            candidates &= self._edges_by_type.get(edge_type, set())
        if dimension is not None:
            candidates &= self._edges_by_dimension.get(dimension, set())
        if from_id is not None:
            candidates &= self._edges_by_from.get(from_id, set())
        if to_id is not None:
            candidates &= self._edges_by_to.get(to_id, set())
        return candidates

    def edges(
        self,
        *,
        edge_type: Optional[str] = None,
        dimension: Optional[str] = None,
        from_id: Optional[str] = None,
        to_id: Optional[str] = None,
        include_invalidated: bool = False,
    ) -> Tuple[GraphEdge, ...]:
        if edge_type is not None:
            _validate_edge_type(edge_type)
        if dimension is not None:
            if not isinstance(dimension, str) or dimension not in EDGE_DIMENSIONS:
                raise GraphValidationError("edge dimension is invalid")
        for value, name in ((from_id, "from_id"), (to_id, "to_id")):
            if value is not None and not isinstance(value, str):
                raise GraphValidationError(f"{name} must be a string")
        if include_invalidated:
            selected = [
                edge
                for edge in self._edges.values()
                if (edge_type is None or edge.type == edge_type)
                and (dimension is None or edge.dimension == dimension)
                and (from_id is None or edge.from_id == from_id)
                and (to_id is None or edge.to_id == to_id)
            ]
        else:
            candidate_ids = self._filtered_active_edges(
                edge_type=edge_type,
                dimension=dimension,
                from_id=from_id,
                to_id=to_id,
            )
            selected = [self._edges[edge_id] for edge_id in candidate_ids]
        selected.sort(key=lambda edge: edge.id)
        return tuple(selected)

    def neighbors(
        self,
        node_id: str,
        *,
        direction: str = "both",
        edge_type: Optional[str] = None,
        dimension: Optional[str] = None,
        include_invalidated: bool = False,
    ) -> Tuple[GraphNode, ...]:
        if direction not in DIRECTIONS:
            raise GraphValidationError("direction must be in, out, or both")
        self.get_node(node_id, include_invalidated=include_invalidated)
        if edge_type is not None:
            _validate_edge_type(edge_type)
        if dimension is not None and (
            not isinstance(dimension, str) or dimension not in EDGE_DIMENSIONS
        ):
            raise GraphValidationError("edge dimension is invalid")
        if include_invalidated:
            candidate_ids = {
                edge.id
                for edge in self._edges.values()
                if (edge_type is None or edge.type == edge_type)
                and (dimension is None or edge.dimension == dimension)
                and (
                    edge.from_id == node_id
                    or edge.to_id == node_id
                )
            }
        else:
            candidate_ids = set()
            if direction in ("out", "both"):
                candidate_ids.update(self._edges_by_from.get(node_id, set()))
            if direction in ("in", "both"):
                candidate_ids.update(self._edges_by_to.get(node_id, set()))
            if edge_type is not None:
                candidate_ids &= self._edges_by_type.get(edge_type, set())
            if dimension is not None:
                candidate_ids &= self._edges_by_dimension.get(dimension, set())
        neighbor_ids: Set[str] = set()
        for edge_id in candidate_ids:
            edge = self._edges.get(edge_id)
            if edge is None:
                continue
            if not include_invalidated and edge.invalidated:
                continue
            if edge.from_id == node_id and direction in ("out", "both"):
                neighbor_ids.add(edge.to_id)
            if edge.to_id == node_id and direction in ("in", "both"):
                neighbor_ids.add(edge.from_id)
        result: List[GraphNode] = []
        for neighbor_id in neighbor_ids:
            node = self._nodes.get(neighbor_id)
            if node is None:
                continue
            if not include_invalidated and node.invalidated:
                continue
            result.append(node)
        result.sort(key=lambda node: node.id)
        return tuple(result)

    def to_dict(self) -> Dict[str, Any]:
        nodes = [
            node.to_dict()
            for node in sorted(self._nodes.values(), key=lambda item: item.id)
        ]
        edges = [
            edge.to_dict()
            for edge in sorted(self._edges.values(), key=lambda item: item.id)
        ]
        return {
            "schema_version": GRAPH_SCHEMA_VERSION,
            "mission_id": self._mission_id,
            "graph_version": int(self._graph_version),
            "last_event_hash": self._last_event_hash,
            "policy_version": self._policy_version,
            "nodes": nodes,
            "edges": edges,
        }

    def export_snapshot(self) -> Dict[str, Any]:
        state = self.to_dict()
        validate_json_value(state, max_items=None)
        ensure_no_secrets(state)
        return state

    def export_json(self) -> str:
        return canonical_json(
            self.export_snapshot(), max_items=None
        ).decode("utf-8")

    def write_export(self, path: Any) -> Dict[str, Any]:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = self.export_json()
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=str(target.parent),
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(str(temp_path), str(target))
            os.chmod(target, 0o600)
        except Exception:
            try:
                if temp_path.exists():
                    temp_path.unlink()
            except OSError:
                pass
            raise
        return {
            "path": str(target),
            "format": "canonical-json",
            "schema_version": GRAPH_SCHEMA_VERSION,
            "mission_id": self._mission_id,
            "graph_version": int(self._graph_version),
            "last_event_hash": self._last_event_hash,
            "policy_version": self._policy_version,
            "nodes": len(self._nodes),
            "edges": len(self._edges),
        }

    @classmethod
    def from_snapshot(cls, snapshot: Mapping[str, Any]) -> "AssetGraph":
        if not isinstance(snapshot, MappingABC):
            raise GraphValidationError("snapshot must be an object")
        raw_nodes = snapshot.get("nodes")
        raw_edges = snapshot.get("edges")
        if (
            type(snapshot) is dict
            and type(raw_nodes) is list
            and type(raw_edges) is list
        ):
            plain = snapshot
        else:
            plain = thaw_json(snapshot)
        if type(plain) is not dict:
            raise GraphValidationError("snapshot must be an object")
        if plain.keys() != _SNAPSHOT_FIELDS:
            raise GraphValidationError("snapshot has missing or unknown fields")
        _ensure_snapshot_no_secrets(
            plain, plain.get("nodes"), plain.get("edges")
        )
        schema_version = plain.get("schema_version")
        if (
            isinstance(schema_version, bool)
            or schema_version != GRAPH_SCHEMA_VERSION
        ):
            raise GraphValidationError("unsupported graph snapshot schema version")
        mission_id = require_text(
            plain.get("mission_id"), "snapshot.mission_id", max_length=MAX_ID_LENGTH
        )
        graph_version = cls._validate_graph_version(plain.get("graph_version"))
        last_event_hash = cls._validate_anchor(
            plain.get("last_event_hash"), graph_version
        )
        policy_version = _normalize_policy_version(plain.get("policy_version"))
        raw_nodes = plain.get("nodes")
        raw_edges = plain.get("edges")
        if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
            raise GraphValidationError("snapshot nodes and edges must be lists")
        graph = cls(
            mission_id=mission_id,
            graph_version=graph_version,
            last_event_hash=last_event_hash,
            policy_version=policy_version,
        )
        token = _SNAPSHOT_SECRETS_CHECKED.set(True)
        nodes = graph._nodes
        edges = graph._edges
        nodes_by_type = graph._nodes_by_type
        active_edges = graph._active_edges
        edges_by_type = graph._edges_by_type
        edges_by_dimension = graph._edges_by_dimension
        edges_by_from = graph._edges_by_from
        edges_by_to = graph._edges_by_to
        node_from_snapshot = cls._node_from_snapshot
        edge_from_snapshot = cls._edge_from_snapshot
        thaw = thaw_json
        nodes_get = nodes.get
        from_get = edges_by_from.get
        to_get = edges_by_to.get
        active_edge_ids: List[str] = []
        active_edge_append = active_edge_ids.append
        edges_by_type_ids: Dict[str, List[str]] = {
            key: [] for key in edges_by_type
        }
        edges_by_dimension_ids: Dict[str, List[str]] = {
            key: [] for key in edges_by_dimension
        }
        nodes_by_type_add = {
            key: values.add for key, values in nodes_by_type.items()
        }
        edges_by_type_append = {
            key: values.append for key, values in edges_by_type_ids.items()
        }
        edges_by_dimension_append = {
            key: values.append
            for key, values in edges_by_dimension_ids.items()
        }
        try:
            for raw in raw_nodes:
                if type(raw) is not dict:
                    raw = thaw(raw)
                node = node_from_snapshot(raw)
                node_id = node.id
                if node_id in nodes:
                    raise GraphValidationError("snapshot contains duplicate node ids")
                if node.version > graph_version:
                    raise GraphValidationError(
                        "snapshot node version exceeds graph_version"
                    )
                nodes[node_id] = node
                if not node.invalidated:
                    nodes_by_type_add[node.type](node_id)
            for raw in raw_edges:
                if type(raw) is not dict:
                    raw = thaw(raw)
                edge = edge_from_snapshot(raw)
                edge_id = edge.id
                if edge_id in edges:
                    raise GraphValidationError("snapshot contains duplicate edge ids")
                if edge.version > graph_version:
                    raise GraphValidationError(
                        "snapshot edge version exceeds graph_version"
                    )
                from_id = edge.from_id
                to_id = edge.to_id
                from_node = nodes_get(from_id)
                to_node = nodes_get(to_id)
                if from_node is None or to_node is None:
                    raise GraphValidationError("snapshot edge references a missing node")
                invalidated = edge.invalidated
                if not invalidated and (
                    from_node.invalidated or to_node.invalidated
                ):
                    raise GraphValidationError(
                        "active snapshot edge references an invalidated node"
                    )
                edges[edge_id] = edge
                if not invalidated:
                    active_edge_append(edge_id)
                    edges_by_type_append[edge.type](edge_id)
                    edges_by_dimension_append[edge.dimension](edge_id)
                    from_edges = from_get(from_id)
                    if from_edges is None:
                        edges_by_from[from_id] = {edge_id}
                    else:
                        from_edges.add(edge_id)
                    to_edges = to_get(to_id)
                    if to_edges is None:
                        edges_by_to[to_id] = {edge_id}
                    else:
                        to_edges.add(edge_id)
            if active_edge_ids:
                active_edges.update(active_edge_ids)
            for key, values in edges_by_type_ids.items():
                if values:
                    edges_by_type[key].update(values)
            for key, values in edges_by_dimension_ids.items():
                if values:
                    edges_by_dimension[key].update(values)
        finally:
            _SNAPSHOT_SECRETS_CHECKED.reset(token)
        if graph_version == 0 and (graph._nodes or graph._edges):
            raise GraphValidationError("version 0 snapshot must be empty")
        return graph

    @staticmethod
    def _node_from_snapshot(raw: Any) -> GraphNode:
        if type(raw) is not dict:
            raise GraphValidationError("snapshot node must be an object")
        normalize_ts = _normalize_timestamp_pair
        raw_len = len(raw)
        is_full = raw_len == _NODE_FIELD_COUNT and raw.keys() == _NODE_FIELDS
        if not is_full:
            _reject_unknown_fields(raw, _NODE_FIELDS, "snapshot node")
            if raw_len != _NODE_FIELD_COUNT:
                for field_name in (
                    "id",
                    "type",
                    "version",
                    "source",
                    "created_at",
                    "updated_at",
                ):
                    if field_name not in raw:
                        raise GraphValidationError(
                            f"snapshot node missing field: {field_name}"
                        )
            is_full = raw_len == _NODE_FIELD_COUNT
        raw_id = raw["id"]
        if not (
            type(raw_id) is str
            and raw_id
            and raw_id.isalnum()
            and len(raw_id) <= MAX_ID_LENGTH
        ):
            node_id = require_text(
                raw_id, "node.id", max_length=MAX_ID_LENGTH
            )
        else:
            node_id = raw_id
        raw_type = raw["type"]
        if type(raw_type) is str and raw_type in NODE_TYPES:
            node_type = raw_type
        else:
            node_type = _validate_node_type(raw_type)
        raw_version = raw["version"]
        if type(raw_version) is int and raw_version >= 1:
            version = raw_version
        else:
            version = _validate_version(raw_version)
        raw_source = raw["source"]
        if not (
            type(raw_source) is str
            and raw_source
            and raw_source.isalnum()
            and len(raw_source) <= MAX_SOURCE_LENGTH
        ):
            source = require_text(
                raw_source, "node.source", max_length=MAX_SOURCE_LENGTH
            )
        else:
            source = raw_source
        created, created_dt = normalize_ts(
            raw["created_at"], "node.created_at"
        )
        updated, updated_dt = normalize_ts(
            raw["updated_at"], "node.updated_at"
        )
        labels: Tuple[str, ...]
        properties: Mapping[str, Any]
        provenance: Tuple[Mapping[str, Any], ...]
        signals: Tuple[Any, ...]
        evidence_ids: Tuple[str, ...]
        if is_full:
            raw_confidence = raw["confidence"]
            confidence_kind = type(raw_confidence)
            if confidence_kind is float and 0.0 <= raw_confidence <= 1.0:
                confidence = raw_confidence
            elif confidence_kind is int and 0 <= raw_confidence <= 1:
                confidence = float(raw_confidence)
            else:
                confidence = _validate_confidence(raw_confidence)
            raw_labels = raw["labels"]
            if raw_labels is None or (
                (type(raw_labels) is list or type(raw_labels) is tuple)
                and not raw_labels
            ):
                labels = ()
            else:
                labels = _normalize_labels(raw_labels)
            raw_properties = raw["properties"]
            if raw_properties is None or (
                type(raw_properties) is dict and not raw_properties
            ):
                properties = _EMPTY_PROPERTIES
            else:
                properties = _normalize_properties(raw_properties)
            raw_observed = raw["observed_at"]
            if raw_observed is None or raw_observed == "":
                observed_at = ""
            else:
                observed_at = normalize_ts(
                    raw_observed, "node.observed_at", allow_empty=True
                )[0]
            raw_trust = raw["trust"]
            trust_kind = type(raw_trust)
            if trust_kind is float and 0.0 <= raw_trust <= 1.0:
                trust = raw_trust
            elif trust_kind is int and 0 <= raw_trust <= 1:
                trust = float(raw_trust)
            else:
                trust = _validate_confidence(raw_trust, "trust")
            raw_provenance = raw["provenance"]
            if raw_provenance is None or (
                (type(raw_provenance) is list or type(raw_provenance) is tuple)
                and not raw_provenance
            ):
                provenance = ()
            else:
                provenance = _normalize_provenance(raw_provenance)
            raw_signals = raw["signals"]
            if raw_signals is None or (
                (type(raw_signals) is list or type(raw_signals) is tuple)
                and not raw_signals
            ):
                signals = ()
            else:
                signals = _normalize_signals(raw_signals)
            conflict_state = raw["conflict_state"]
            raw_evidence_ids = raw["evidence_ids"]
            if raw_evidence_ids is None or (
                (
                    type(raw_evidence_ids) is list
                    or type(raw_evidence_ids) is tuple
                )
                and not raw_evidence_ids
            ):
                evidence_ids = ()
            else:
                evidence_ids = _normalize_evidence_ids(raw_evidence_ids)
            invalidated = raw["invalidated"]
            invalidated_at_raw = raw["invalidated_at"]
            invalidated_by = raw["invalidated_by"]
            invalidated_reason_raw = raw["invalidated_reason"]
            superseded_by = raw["superseded_by"]
        else:
            confidence = _validate_confidence(raw.get("confidence", 0.0))
            labels = _normalize_labels(raw.get("labels", ()))
            properties = _normalize_properties(raw.get("properties", None))
            observed_at = _normalize_timestamp(
                raw.get("observed_at", ""), "node.observed_at", allow_empty=True
            )
            trust = _validate_confidence(raw.get("trust", 1.0), "trust")
            provenance = _normalize_provenance(raw.get("provenance", ()))
            signals = _normalize_signals(raw.get("signals", ()))
            conflict_state = raw.get("conflict_state", "none")
            evidence_ids = _normalize_evidence_ids(raw.get("evidence_ids", ()))
            invalidated = raw.get("invalidated", False)
            invalidated_at_raw = raw.get("invalidated_at", "")
            invalidated_by = raw.get("invalidated_by", "")
            invalidated_reason_raw = raw.get("invalidated_reason", "")
            superseded_by = raw.get("superseded_by", "")
        if created_dt is None or updated_dt is None:
            raise GraphValidationError("node timestamps are required")
        if updated_dt < created_dt:
            raise GraphValidationError("node.updated_at precedes node.created_at")
        if type(conflict_state) is not str or conflict_state != "none":
            conflict_state = _validate_conflict_state(conflict_state)
        if not isinstance(invalidated, bool):
            raise GraphValidationError("node.invalidated must be a boolean")
        if invalidated_at_raw is None or invalidated_at_raw == "":
            invalidated_at, invalidated_dt = "", None
        else:
            invalidated_at, invalidated_dt = normalize_ts(
                invalidated_at_raw, "node.invalidated_at", allow_empty=True
            )
        if invalidated and not invalidated_at:
            raise GraphValidationError("invalidated node requires invalidated_at")
        if invalidated_dt is not None and invalidated_dt < created_dt:
            raise GraphValidationError(
                "node.invalidated_at precedes node.created_at"
            )
        if not isinstance(invalidated_by, str) or len(invalidated_by) > 256:
            raise GraphValidationError("node.invalidated_by is invalid")
        if invalidated_by:
            invalidated_by = require_text(
                invalidated_by,
                "node.invalidated_by",
                max_length=MAX_ACTOR_LENGTH,
            )
        if invalidated_reason_raw is None or invalidated_reason_raw == "":
            invalidated_reason = ""
        else:
            invalidated_reason = _require_reason(
                invalidated_reason_raw, "node.invalidated_reason"
            )
        if type(superseded_by) is str and not superseded_by:
            superseded_by = ""
        else:
            superseded_by = require_text(
                superseded_by,
                "node.superseded_by",
                max_length=MAX_ID_LENGTH,
                allow_empty=True,
            )
        node = object.__new__(GraphNode)
        setattr_ = object.__setattr__
        setattr_(node, "id", node_id)
        setattr_(node, "type", node_type)
        setattr_(node, "version", version)
        setattr_(node, "confidence", confidence)
        setattr_(node, "source", source)
        setattr_(node, "labels", labels)
        setattr_(node, "properties", properties)
        setattr_(node, "created_at", created)
        setattr_(node, "updated_at", updated)
        setattr_(node, "observed_at", observed_at)
        setattr_(node, "trust", trust)
        setattr_(node, "provenance", provenance)
        setattr_(node, "signals", signals)
        setattr_(node, "conflict_state", conflict_state)
        setattr_(node, "evidence_ids", evidence_ids)
        setattr_(node, "invalidated", invalidated)
        setattr_(node, "invalidated_at", invalidated_at)
        setattr_(node, "invalidated_by", invalidated_by)
        setattr_(node, "invalidated_reason", invalidated_reason)
        setattr_(node, "superseded_by", superseded_by)
        return node

    @staticmethod
    def _edge_from_snapshot(raw: Any) -> GraphEdge:
        if type(raw) is not dict:
            raise GraphValidationError("snapshot edge must be an object")
        normalize_ts = _normalize_timestamp_pair
        raw_len = len(raw)
        is_full = raw_len == _EDGE_FIELD_COUNT and raw.keys() == _EDGE_FIELDS
        if not is_full:
            _reject_unknown_fields(raw, _EDGE_FIELDS, "snapshot edge")
            if raw_len != _EDGE_FIELD_COUNT:
                for field_name in (
                    "id",
                    "from",
                    "to",
                    "type",
                    "created_at",
                    "updated_at",
                ):
                    if field_name not in raw:
                        raise GraphValidationError(
                            f"snapshot edge missing field: {field_name}"
                        )
            is_full = raw_len == _EDGE_FIELD_COUNT
        raw_id = raw["id"]
        if not (
            type(raw_id) is str
            and raw_id
            and raw_id.isalnum()
            and len(raw_id) <= MAX_ID_LENGTH
        ):
            edge_id = require_text(
                raw_id, "edge.id", max_length=MAX_ID_LENGTH
            )
        else:
            edge_id = raw_id
        raw_from = raw["from"]
        if not (
            type(raw_from) is str
            and raw_from
            and raw_from.isalnum()
            and len(raw_from) <= MAX_ID_LENGTH
        ):
            from_id = require_text(
                raw_from, "edge.from", max_length=MAX_ID_LENGTH
            )
        else:
            from_id = raw_from
        raw_to = raw["to"]
        if not (
            type(raw_to) is str
            and raw_to
            and raw_to.isalnum()
            and len(raw_to) <= MAX_ID_LENGTH
        ):
            to_id = require_text(
                raw_to, "edge.to", max_length=MAX_ID_LENGTH
            )
        else:
            to_id = raw_to
        raw_type = raw["type"]
        if type(raw_type) is str and raw_type in EDGE_TYPES:
            edge_type = raw_type
        else:
            edge_type = _validate_edge_type(raw_type)
        created, created_dt = normalize_ts(
            raw["created_at"], "edge.created_at"
        )
        updated, updated_dt = normalize_ts(
            raw["updated_at"], "edge.updated_at"
        )
        labels: Tuple[str, ...]
        properties: Mapping[str, Any]
        provenance: Tuple[Mapping[str, Any], ...]
        signals: Tuple[Any, ...]
        evidence_ids: Tuple[str, ...]
        if is_full:
            raw_dimension = raw["dimension"]
            raw_version = raw["version"]
            if type(raw_version) is int and raw_version >= 1:
                version = raw_version
            else:
                version = _validate_version(raw_version)
            raw_confidence = raw["confidence"]
            confidence_kind = type(raw_confidence)
            if confidence_kind is float and 0.0 <= raw_confidence <= 1.0:
                confidence = raw_confidence
            elif confidence_kind is int and 0 <= raw_confidence <= 1:
                confidence = float(raw_confidence)
            else:
                confidence = _validate_confidence(raw_confidence)
            raw_source = raw["source"]
            if not (
                type(raw_source) is str
                and raw_source
                and raw_source.isalnum()
                and len(raw_source) <= MAX_SOURCE_LENGTH
            ):
                source = require_text(
                    raw_source, "edge.source", max_length=MAX_SOURCE_LENGTH
                )
            else:
                source = raw_source
            raw_labels = raw["labels"]
            if raw_labels is None or (
                (type(raw_labels) is list or type(raw_labels) is tuple)
                and not raw_labels
            ):
                labels = ()
            else:
                labels = _normalize_labels(raw_labels)
            raw_properties = raw["properties"]
            if raw_properties is None or (
                type(raw_properties) is dict and not raw_properties
            ):
                properties = _EMPTY_PROPERTIES
            else:
                properties = _normalize_properties(raw_properties)
            raw_observed = raw["observed_at"]
            if raw_observed is None or raw_observed == "":
                observed_at = ""
            else:
                observed_at = normalize_ts(
                    raw_observed, "edge.observed_at", allow_empty=True
                )[0]
            raw_trust = raw["trust"]
            trust_kind = type(raw_trust)
            if trust_kind is float and 0.0 <= raw_trust <= 1.0:
                trust = raw_trust
            elif trust_kind is int and 0 <= raw_trust <= 1:
                trust = float(raw_trust)
            else:
                trust = _validate_confidence(raw_trust, "trust")
            raw_provenance = raw["provenance"]
            if raw_provenance is None or (
                (type(raw_provenance) is list or type(raw_provenance) is tuple)
                and not raw_provenance
            ):
                provenance = ()
            else:
                provenance = _normalize_provenance(raw_provenance)
            raw_signals = raw["signals"]
            if raw_signals is None or (
                (type(raw_signals) is list or type(raw_signals) is tuple)
                and not raw_signals
            ):
                signals = ()
            else:
                signals = _normalize_signals(raw_signals)
            conflict_state = raw["conflict_state"]
            raw_evidence_ids = raw["evidence_ids"]
            if raw_evidence_ids is None or (
                (
                    type(raw_evidence_ids) is list
                    or type(raw_evidence_ids) is tuple
                )
                and not raw_evidence_ids
            ):
                evidence_ids = ()
            else:
                evidence_ids = _normalize_evidence_ids(raw_evidence_ids)
            invalidated = raw["invalidated"]
            invalidated_at_raw = raw["invalidated_at"]
            invalidated_by = raw["invalidated_by"]
            invalidated_reason_raw = raw["invalidated_reason"]
            superseded_by = raw["superseded_by"]
        else:
            raw_dimension = raw.get("dimension", "")
            version = _validate_version(raw.get("version", 1))
            confidence = _validate_confidence(raw.get("confidence", 0.0))
            source = require_text(
                raw.get("source", "snapshot"),
                "edge.source",
                max_length=MAX_SOURCE_LENGTH,
            )
            labels = _normalize_labels(raw.get("labels", ()))
            properties = _normalize_properties(raw.get("properties", None))
            observed_at = _normalize_timestamp(
                raw.get("observed_at", ""), "edge.observed_at", allow_empty=True
            )
            trust = _validate_confidence(raw.get("trust", 1.0), "trust")
            provenance = _normalize_provenance(raw.get("provenance", ()))
            signals = _normalize_signals(raw.get("signals", ()))
            conflict_state = raw.get("conflict_state", "none")
            evidence_ids = _normalize_evidence_ids(raw.get("evidence_ids", ()))
            invalidated = raw.get("invalidated", False)
            invalidated_at_raw = raw.get("invalidated_at", "")
            invalidated_by = raw.get("invalidated_by", "")
            invalidated_reason_raw = raw.get("invalidated_reason", "")
            superseded_by = raw.get("superseded_by", "")
        expected_dimension = EDGE_DIMENSION_BY_TYPE[edge_type]
        if raw_dimension is None or raw_dimension == "":
            dimension = expected_dimension
        elif type(raw_dimension) is str and raw_dimension == expected_dimension:
            dimension = raw_dimension
        else:
            dimension = _validate_dimension(raw_dimension, edge_type)
        if created_dt is None or updated_dt is None:
            raise GraphValidationError("edge timestamps are required")
        if updated_dt < created_dt:
            raise GraphValidationError("edge.updated_at precedes edge.created_at")
        if type(conflict_state) is not str or conflict_state != "none":
            conflict_state = _validate_conflict_state(conflict_state)
        if not isinstance(invalidated, bool):
            raise GraphValidationError("edge.invalidated must be a boolean")
        if invalidated_at_raw is None or invalidated_at_raw == "":
            invalidated_at, invalidated_dt = "", None
        else:
            invalidated_at, invalidated_dt = normalize_ts(
                invalidated_at_raw, "edge.invalidated_at", allow_empty=True
            )
        if invalidated and not invalidated_at:
            raise GraphValidationError("invalidated edge requires invalidated_at")
        if invalidated_dt is not None and invalidated_dt < created_dt:
            raise GraphValidationError(
                "edge.invalidated_at precedes edge.created_at"
            )
        if not isinstance(invalidated_by, str) or len(invalidated_by) > 256:
            raise GraphValidationError("edge.invalidated_by is invalid")
        if invalidated_by:
            invalidated_by = require_text(
                invalidated_by,
                "edge.invalidated_by",
                max_length=MAX_ACTOR_LENGTH,
            )
        if invalidated_reason_raw is None or invalidated_reason_raw == "":
            invalidated_reason = ""
        else:
            invalidated_reason = _require_reason(
                invalidated_reason_raw, "edge.invalidated_reason"
            )
        if type(superseded_by) is str and not superseded_by:
            superseded_by = ""
        else:
            superseded_by = require_text(
                superseded_by,
                "edge.superseded_by",
                max_length=MAX_ID_LENGTH,
                allow_empty=True,
            )
        edge = object.__new__(GraphEdge)
        setattr_ = object.__setattr__
        setattr_(edge, "id", edge_id)
        setattr_(edge, "from_id", from_id)
        setattr_(edge, "to_id", to_id)
        setattr_(edge, "type", edge_type)
        setattr_(edge, "dimension", dimension)
        setattr_(edge, "version", version)
        setattr_(edge, "confidence", confidence)
        setattr_(edge, "source", source)
        setattr_(edge, "labels", labels)
        setattr_(edge, "properties", properties)
        setattr_(edge, "created_at", created)
        setattr_(edge, "updated_at", updated)
        setattr_(edge, "observed_at", observed_at)
        setattr_(edge, "trust", trust)
        setattr_(edge, "provenance", provenance)
        setattr_(edge, "signals", signals)
        setattr_(edge, "conflict_state", conflict_state)
        setattr_(edge, "evidence_ids", evidence_ids)
        setattr_(edge, "invalidated", invalidated)
        setattr_(edge, "invalidated_at", invalidated_at)
        setattr_(edge, "invalidated_by", invalidated_by)
        setattr_(edge, "invalidated_reason", invalidated_reason)
        setattr_(edge, "superseded_by", superseded_by)
        return edge
