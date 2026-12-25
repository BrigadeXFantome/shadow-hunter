#!/usr/bin/env python3
"""Hash-chained, append-only graph event log for pentx."""

from __future__ import annotations

import copy
import fcntl
import hashlib
from collections.abc import Mapping as MappingABC
import hmac
import json
import math
import os
import re
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterator, List, Mapping, Optional, Set, Tuple, Union

from findings_schema import _configured_patterns_present, find_secret_patterns


GRAPH_EVENT_SCHEMA_VERSION = "1.0"
GENESIS_PREV_HASH = "genesis"
GRAPH_EVENTS_FILENAME = "graph-events.jsonl"
MAX_JSON_DEPTH = 12
MAX_JSON_ITEMS = 2000
MAX_JSON_STRING = 32 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_EVENT_BYTES = 96 * 1024
MAX_EVENT_ID_LENGTH = 256
MAX_MISSION_ID_LENGTH = 256
MAX_ACTOR_LENGTH = 128
MAX_TIMESTAMP_LENGTH = 64

EVENT_TYPES = frozenset(
    {
        "node_upserted",
        "node_invalidated",
        "edge_upserted",
        "edge_invalidated",
        "confidence_updated",
        "evidence_linked",
        "fact_superseded",
        "budget_signal",
        "policy_changed",
    }
)

_REQUIRED_EVENT_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "graph_version",
        "mission_id",
        "type",
        "payload",
        "timestamp",
        "actor",
        "prev_hash",
        "hash",
    }
)

_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PREV_HASH_RE = re.compile(r"^(?:genesis|sha256:[0-9a-f]{64})$")

_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_key",
        "apikey",
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "private_key",
        "client_secret",
        "session",
        "session_id",
        "sessionid",
        "credential",
        "credentials",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_private_key",
    "_cookie",
    "_authorization",
    "_credential",
    "_credentials",
    "_session",
    "_session_id",
    "_sessionid",
    "_client_secret",
)

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class GraphError(Exception):
    """Base class for asset graph failures."""


class GraphValidationError(GraphError, ValueError):
    """Raised when graph input, event payload, or model data is invalid."""


class GraphSecretError(GraphValidationError):
    """Raised when graph data contains a secret-like field or value."""


class GraphIntegrityError(GraphError):
    """Raised when a graph event log, hash chain, or snapshot is corrupt."""

    def __init__(self, message: Any = "graph integrity failure"):
        text = str(message)
        if "Integrity-Error" not in text:
            text = f"Integrity-Error: {text}" if text else "Integrity-Error"
        super().__init__(text)


IntegrityError = GraphIntegrityError


class GraphReadOnlyError(GraphError):
    """Raised when a mutation is attempted on a read-only graph or log."""


class GraphWriteError(GraphError):
    """Raised when durable graph persistence fails."""


class GraphNotFoundError(GraphError):
    """Raised when a requested graph fact is missing or inactive."""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def format_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return (
        value.astimezone(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def parse_timestamp(value: Any, name: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise GraphValidationError(f"{name} must be an ISO-8601 timestamp")
    if len(value) > MAX_TIMESTAMP_LENGTH:
        raise GraphValidationError(f"{name} must be an ISO-8601 timestamp")
    return _parse_timestamp_cached(value, name)


@lru_cache(maxsize=4096)
def _parse_timestamp_cached(value: str, name: str) -> datetime:
    text = value.strip()
    if not text or len(text) > MAX_TIMESTAMP_LENGTH:
        raise GraphValidationError(f"{name} must be an ISO-8601 timestamp")
    if _CONTROL_CHAR_RE.search(text) is not None:
        raise GraphValidationError(f"{name} must not contain control characters")
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise GraphValidationError(
            f"{name} must be an ISO-8601 timestamp"
        ) from exc
    if parsed.tzinfo is None:
        raise GraphValidationError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def require_text(
    value: Any,
    name: str,
    *,
    max_length: int = 256,
    allow_empty: bool = False,
) -> str:
    if type(value) is not str and not isinstance(value, str):
        raise GraphValidationError(f"{name} must be a string")
    if not value:
        if allow_empty:
            return value
        raise GraphValidationError(f"{name} must be non-empty")
    if value.isalnum():
        if len(value) > max_length:
            raise GraphValidationError(f"{name} is too long")
        return value
    if value[0].isspace() or value[-1].isspace():
        stripped = value.strip()
        if not allow_empty and not stripped:
            raise GraphValidationError(f"{name} must be non-empty")
        if value != stripped:
            raise GraphValidationError(f"{name} must not have surrounding whitespace")
    if len(value) > max_length:
        raise GraphValidationError(f"{name} is too long")
    if value.isascii():
        if not value.isprintable():
            raise GraphValidationError(
                f"{name} must not contain control characters"
            )
    elif _CONTROL_CHAR_RE.search(value) is not None:
        raise GraphValidationError(f"{name} must not contain control characters")
    return value


def validate_json_value(
    value: Any, *, max_items: Optional[int] = MAX_JSON_ITEMS
) -> None:
    counter = [0]
    _validate_json_value(value, depth=0, counter=counter, max_items=max_items)


def _validate_json_value(
    value: Any,
    *,
    depth: int,
    counter: List[int],
    max_items: Optional[int] = MAX_JSON_ITEMS,
) -> None:
    if depth > MAX_JSON_DEPTH:
        raise GraphValidationError("JSON value exceeds maximum nesting depth")
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return
    if kind is float:
        if not math.isfinite(value):
            raise GraphValidationError("JSON numbers must be finite")
        return
    if kind is str:
        if len(value) > MAX_JSON_STRING:
            raise GraphValidationError("JSON string is too long")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise GraphValidationError("JSON string is not valid UTF-8") from exc
        return
    if kind is list:
        counter[0] += 1
        if max_items is not None and counter[0] > max_items:
            raise GraphValidationError("JSON value has too many items")
        for item in value:
            _validate_json_value(
                item, depth=depth + 1, counter=counter, max_items=max_items
            )
        return
    if kind is dict:
        counter[0] += 1
        if max_items is not None and counter[0] > max_items:
            raise GraphValidationError("JSON value has too many items")
        for key, item in value.items():
            if type(key) is not str:
                raise GraphValidationError("JSON object keys must be strings")
            if len(key) > MAX_JSON_STRING:
                raise GraphValidationError("JSON object key is too long")
            try:
                key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise GraphValidationError(
                    "JSON object key is not valid UTF-8"
                ) from exc
            _validate_json_value(
                item, depth=depth + 1, counter=counter, max_items=max_items
            )
        return
    raise GraphValidationError("value is not JSON-serializable")


def canonical_json(
    payload: Any, *, max_items: Optional[int] = MAX_JSON_ITEMS
) -> bytes:
    validate_json_value(payload, max_items=max_items)
    try:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise GraphValidationError("value cannot be encoded as canonical JSON") from exc
    return encoded


def compute_event_hash(event: Mapping[str, Any]) -> str:
    if not isinstance(event, Mapping):
        raise GraphValidationError("event must be an object")
    body = {key: value for key, value in event.items() if key != "hash"}
    digest = hashlib.sha256(canonical_json(body)).hexdigest()
    return f"sha256:{digest}"


def compute_checksum(
    payload: Any, *, max_items: Optional[int] = MAX_JSON_ITEMS
) -> str:
    digest = hashlib.sha256(
        canonical_json(payload, max_items=max_items)
    ).hexdigest()
    return f"sha256:{digest}"


def freeze_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): freeze_json(item) for key, item in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json(item) for item in value)
    return value


def thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): thaw_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw_json(item) for item in value]
    return value


def _normalize_key_name(value: str) -> str:
    return value.strip().lower().replace("-", "_")


def _is_sensitive_key(value: str) -> bool:
    key = _normalize_key_name(value)
    if key in _SENSITIVE_EXACT_KEYS:
        return True
    return key.endswith(_SENSITIVE_KEY_SUFFIXES)


def _check_text_secret(
    value: str,
    description: str,
    lookup: Any = None,
    *,
    default_only: bool = False,
) -> None:
    if lookup is not None:
        patterns = lookup(value)
    else:
        patterns = find_secret_patterns(
            value, _configured_checked=default_only
        )
    if patterns:
        names = ", ".join(sorted(set(patterns)))
        raise GraphSecretError(
            f"secret-like pattern rejected in {description}: {names}"
        )


def _scan_secrets(
    value: Any,
    *,
    depth: int = 0,
    lookup: Any = None,
    validated_keys: Optional[Set[str]] = None,
    default_only: bool = False,
) -> None:
    if depth > MAX_JSON_DEPTH:
        raise GraphValidationError("graph data exceeds maximum nesting depth")
    check_text = _check_text_secret
    kind = type(value)
    if kind is str:
        if value:
            check_text(
                value, "text value", lookup, default_only=default_only
            )
        return
    if kind is dict:
        mapping: Any = value
    elif kind is set or kind is frozenset:
        for item in value:
            if type(item) is str:
                if item:
                    check_text(
                        item,
                        "text value",
                        default_only=default_only,
                    )
            else:
                _scan_secrets(
                    item,
                    depth=depth + 1,
                    lookup=lookup,
                    validated_keys=validated_keys,
                    default_only=default_only,
                )
        return
    elif kind is list or kind is tuple:
        for item in value:
            _scan_secrets(
                item,
                depth=depth + 1,
                lookup=lookup,
                validated_keys=validated_keys,
                default_only=default_only,
            )
        return
    elif kind is int or kind is float or kind is bool or value is None:
        return
    elif isinstance(value, MappingABC):
        mapping = value
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _scan_secrets(
                item,
                depth=depth + 1,
                lookup=lookup,
                validated_keys=validated_keys,
                default_only=default_only,
            )
        return
    else:
        return
    keys = validated_keys
    for key, item in mapping.items():
        if type(key) is not str:
            raise GraphValidationError("object keys must be strings")
        if keys is None or key not in keys:
            if key:
                check_text(
                    key, "object key", lookup, default_only=default_only
                )
            if _is_sensitive_key(key):
                raise GraphSecretError("sensitive field name rejected")
            if keys is not None:
                keys.add(key)
        _scan_secrets(
            item,
            depth=depth + 1,
            lookup=lookup,
            validated_keys=validated_keys,
            default_only=default_only,
        )


def ensure_no_secrets(value: Any) -> None:
    default_only = not _configured_patterns_present()

    @lru_cache(maxsize=8192)
    def lookup(text: str) -> Tuple[str, ...]:
        return tuple(
            find_secret_patterns(text, _configured_checked=default_only)
        )

    _scan_secrets(
        value,
        lookup=lookup,
        validated_keys=set(),
        default_only=default_only,
    )


def clear_validation_caches() -> None:
    _parse_timestamp_cached.cache_clear()


def validate_event_envelope(
    event: Mapping[str, Any],
    *,
    expected_mission_id: str = "",
    verify_hash: bool = True,
) -> Dict[str, Any]:
    if not isinstance(event, Mapping):
        raise GraphValidationError("event must be a JSON object")
    data = dict(event)
    missing = _REQUIRED_EVENT_FIELDS - set(data)
    if missing:
        raise GraphValidationError(
            f"event missing fields: {', '.join(sorted(missing))}"
        )
    extra = set(data) - _REQUIRED_EVENT_FIELDS
    if extra:
        raise GraphValidationError(
            f"event has unknown fields: {', '.join(sorted(extra))}"
        )
    if data.get("schema_version") != GRAPH_EVENT_SCHEMA_VERSION:
        raise GraphValidationError("unsupported graph event schema version")
    require_text(data.get("event_id"), "event_id", max_length=MAX_EVENT_ID_LENGTH)
    graph_version = data.get("graph_version")
    if isinstance(graph_version, bool) or not isinstance(graph_version, int):
        raise GraphValidationError("graph_version must be an integer")
    if graph_version < 0:
        raise GraphValidationError("graph_version must be >= 0")
    mission_id = require_text(
        data.get("mission_id"),
        "mission_id",
        max_length=MAX_MISSION_ID_LENGTH,
    )
    if expected_mission_id and mission_id != expected_mission_id:
        raise GraphValidationError("event belongs to another mission")
    event_type = data.get("type")
    if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
        raise GraphValidationError("event type is invalid")
    payload = data.get("payload")
    if type(payload) is not dict:
        raise GraphValidationError("event payload must be an object")
    validate_json_value(payload)
    if len(canonical_json(payload)) > MAX_PAYLOAD_BYTES:
        raise GraphValidationError("event payload is too large")
    parse_timestamp(data.get("timestamp"), "timestamp")
    require_text(data.get("actor"), "actor", max_length=MAX_ACTOR_LENGTH)
    prev_hash = data.get("prev_hash")
    if not isinstance(prev_hash, str) or not _PREV_HASH_RE.fullmatch(prev_hash):
        raise GraphValidationError("prev_hash must be genesis or a SHA-256 hash")
    event_hash = data.get("hash")
    if not isinstance(event_hash, str) or not _HASH_RE.fullmatch(event_hash):
        raise GraphValidationError("hash must be a SHA-256 hash")
    ensure_no_secrets(data)
    if len(canonical_json(data)) > MAX_EVENT_BYTES:
        raise GraphValidationError("event is too large")
    if verify_hash:
        expected = compute_event_hash(data)
        if not hmac.compare_digest(event_hash, expected):
            raise GraphIntegrityError("event hash mismatch")
    return data


@dataclass(frozen=True)
class GraphEvent:
    schema_version: str
    event_id: str
    graph_version: int
    mission_id: str
    type: str
    payload: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    timestamp: str = ""
    actor: str = ""
    prev_hash: str = ""
    hash: str = ""

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, Any],
        *,
        expected_mission_id: str = "",
        verify_hash: bool = True,
    ) -> "GraphEvent":
        data = validate_event_envelope(
            raw,
            expected_mission_id=expected_mission_id,
            verify_hash=verify_hash,
        )
        return cls(
            schema_version=str(data["schema_version"]),
            event_id=str(data["event_id"]),
            graph_version=int(data["graph_version"]),
            mission_id=str(data["mission_id"]),
            type=str(data["type"]),
            payload=freeze_json(data["payload"]),
            timestamp=str(data["timestamp"]),
            actor=str(data["actor"]),
            prev_hash=str(data["prev_hash"]),
            hash=str(data["hash"]),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "graph_version": int(self.graph_version),
            "mission_id": self.mission_id,
            "type": self.type,
            "payload": thaw_json(self.payload),
            "timestamp": self.timestamp,
            "actor": self.actor,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }


def _thread_lock(path: Path) -> threading.RLock:
    key = str(path.resolve(strict=False))
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _integrity_detail(exc: BaseException) -> str:
    text = str(exc)
    prefix = "Integrity-Error: "
    while text.startswith(prefix):
        text = text[len(prefix):]
    return text


@dataclass
class _LoadedLog:
    events: List[Dict[str, Any]]
    event_ids: Set[str]
    last_hash: str
    last_graph_version: int
    valid_length: int
    needs_newline: bool
    truncated_tail: bool
    bytes_removed: int = 0


class GraphEventLog:
    """Single-writer, hash-chained JSONL log for graph events."""

    def __init__(
        self,
        path: Any,
        *,
        mission_id: str,
        actor: str = "graph",
        schema_version: str = GRAPH_EVENT_SCHEMA_VERSION,
    ):
        self.path = Path(path)
        self.mission_id = require_text(
            mission_id, "mission_id", max_length=MAX_MISSION_ID_LENGTH
        )
        self.actor = require_text(actor, "actor", max_length=MAX_ACTOR_LENGTH)
        if schema_version != GRAPH_EVENT_SCHEMA_VERSION:
            raise GraphValidationError("unsupported graph event schema version")
        self.schema_version = schema_version
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._thread_lock = _thread_lock(self.path)
        self._events: List[Dict[str, Any]] = []
        self._event_ids: Set[str] = set()
        self._last_hash = GENESIS_PREV_HASH
        self._last_graph_version = 0
        self._valid_length = 0
        self._needs_newline = False
        self.truncated_tail = False
        self._integrity_error: Optional[GraphIntegrityError] = None

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._thread_lock:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    def _ensure_permissions(self) -> None:
        if self.path.exists():
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _validate_record(
        self,
        raw: Any,
        index: int,
        *,
        previous_hash: str,
        previous_version: int,
    ) -> Dict[str, Any]:
        try:
            event = validate_event_envelope(
                raw,
                expected_mission_id=self.mission_id,
                verify_hash=True,
            )
        except GraphIntegrityError as exc:
            raise GraphIntegrityError(
                f"event log record {index}: {_integrity_detail(exc)}"
            ) from exc
        except GraphValidationError as exc:
            raise GraphIntegrityError(
                f"event log record {index}: {exc}"
            ) from exc
        if event["prev_hash"] != previous_hash:
            raise GraphIntegrityError(
                f"event log record {index} breaks the hash chain"
            )
        if int(event["graph_version"]) != previous_version + 1:
            raise GraphIntegrityError(
                f"event log record {index} breaks graph version continuity"
            )
        return event

    def _load_unlocked(self, *, repair_tail: bool = False) -> _LoadedLog:
        self._events = []
        self._event_ids = set()
        self._last_hash = GENESIS_PREV_HASH
        self._last_graph_version = 0
        self._valid_length = 0
        self._needs_newline = False
        self.truncated_tail = False
        if not self.path.exists():
            return _LoadedLog(
                events=[],
                event_ids=set(),
                last_hash=GENESIS_PREV_HASH,
                last_graph_version=0,
                valid_length=0,
                needs_newline=False,
                truncated_tail=False,
            )
        self._ensure_permissions()
        try:
            data = self.path.read_bytes()
        except OSError as exc:
            raise GraphIntegrityError("event log is unreadable") from exc
        if not data:
            return _LoadedLog(
                events=[],
                event_ids=set(),
                last_hash=GENESIS_PREV_HASH,
                last_graph_version=0,
                valid_length=0,
                needs_newline=False,
                truncated_tail=False,
            )
        ends_newline = data.endswith(b"\n")
        raw_lines = data.split(b"\n")
        if ends_newline:
            raw_lines.pop()
        events: List[Dict[str, Any]] = []
        event_ids: Set[str] = set()
        previous_hash = GENESIS_PREV_HASH
        previous_version = 0
        offset = 0
        line_start = 0
        truncated_tail = False
        needs_newline = False
        for index, raw_line in enumerate(raw_lines, start=1):
            is_last = index == len(raw_lines)
            has_newline = not (is_last and not ends_newline)
            if raw_line == b"":
                if has_newline:
                    offset += 1
                continue
            line_start = offset
            try:
                if b"\x00" in raw_line:
                    raise GraphValidationError("event log record contains NUL")
                try:
                    text = raw_line.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise GraphValidationError(
                        "event log record is not valid UTF-8"
                    ) from exc
                try:
                    decoded = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise GraphValidationError(
                        "event log record is not valid JSON"
                    ) from exc
                event = self._validate_record(
                    decoded,
                    index,
                    previous_hash=previous_hash,
                    previous_version=previous_version,
                )
                event_id = str(event["event_id"])
                if event_id in event_ids:
                    raise GraphIntegrityError(
                        f"event log record {index} repeats an event id"
                    )
            except (GraphValidationError, GraphIntegrityError) as exc:
                if is_last and not has_newline:
                    truncated_tail = True
                    break
                detail = _integrity_detail(exc)
                if isinstance(exc, GraphValidationError):
                    raise GraphIntegrityError(
                        f"event log record {index}: {detail}"
                    ) from exc
                raise GraphIntegrityError(str(exc)) from exc
            events.append(event)
            event_ids.add(event_id)
            previous_hash = str(event["hash"])
            previous_version = int(event["graph_version"])
            offset += len(raw_line) + (1 if has_newline else 0)
            if not has_newline:
                needs_newline = True
        valid_length = line_start if truncated_tail else offset
        if len(data) < valid_length:
            valid_length = len(data)
        loaded = _LoadedLog(
            events=events,
            event_ids=event_ids,
            last_hash=previous_hash,
            last_graph_version=previous_version,
            valid_length=valid_length,
            needs_newline=needs_newline,
            truncated_tail=truncated_tail,
            bytes_removed=(len(data) - valid_length) if truncated_tail else 0,
        )
        self._events = events
        self._event_ids = event_ids
        self._last_hash = previous_hash
        self._last_graph_version = previous_version
        self._valid_length = valid_length
        self._needs_newline = needs_newline
        self.truncated_tail = truncated_tail
        if truncated_tail and repair_tail:
            self._truncate_unlocked(valid_length)
            self.truncated_tail = False
        return loaded

    def _truncate_unlocked(self, length: int) -> None:
        try:
            fd = os.open(self.path, os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.ftruncate(fd, length)
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_directory(self.path.parent)
        except OSError as exc:
            raise GraphWriteError(
                f"failed to repair graph event log tail: {exc}"
            ) from exc

    def _load_locked(self, *, repair_tail: bool = False) -> _LoadedLog:
        if self._integrity_error is not None:
            raise GraphIntegrityError(str(self._integrity_error))
        try:
            return self._load_unlocked(repair_tail=repair_tail)
        except GraphIntegrityError as exc:
            self._integrity_error = exc
            raise

    def _truncated_read_only_error(self) -> GraphReadOnlyError:
        return GraphReadOnlyError(
            "Integrity-Error: event log has a truncated tail; "
            "explicit repair is required"
        )

    def replay(self) -> List[Dict[str, Any]]:
        with self._locked():
            self._load_locked()
        return copy.deepcopy(self._events)

    def verify(self) -> int:
        return len(self.replay())

    @property
    def events(self) -> List[Dict[str, Any]]:
        return self.replay()

    @property
    def last_hash(self) -> str:
        self.replay()
        return self._last_hash

    @property
    def last_graph_version(self) -> int:
        self.replay()
        return self._last_graph_version

    @property
    def read_only(self) -> bool:
        return self.truncated_tail or self._integrity_error is not None

    def build_event(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        graph_version: int,
        *,
        actor: Optional[str] = None,
        event_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
            raise GraphValidationError("event type is invalid")
        if isinstance(graph_version, bool) or not isinstance(graph_version, int):
            raise GraphValidationError("graph_version must be an integer")
        selected_actor = self.actor if actor is None else actor
        require_text(selected_actor, "actor", max_length=MAX_ACTOR_LENGTH)
        selected_id = uuid.uuid4().hex if event_id is None else event_id
        require_text(selected_id, "event_id", max_length=MAX_EVENT_ID_LENGTH)
        selected_timestamp = utc_now() if timestamp is None else timestamp
        parse_timestamp(selected_timestamp, "timestamp")
        event_payload = thaw_json(payload)
        if type(event_payload) is not dict:
            raise GraphValidationError("event payload must be an object")
        with self._locked():
            loaded = self._load_locked()
            if loaded.truncated_tail:
                raise self._truncated_read_only_error()
            if graph_version != loaded.last_graph_version + 1:
                raise GraphValidationError(
                    "graph_version must be the next contiguous version"
                )
            event: Dict[str, Any] = {
                "schema_version": self.schema_version,
                "event_id": selected_id,
                "graph_version": graph_version,
                "mission_id": self.mission_id,
                "type": event_type,
                "payload": event_payload,
                "timestamp": selected_timestamp,
                "actor": selected_actor,
                "prev_hash": loaded.last_hash,
            }
            event["hash"] = compute_event_hash(event)
            return validate_event_envelope(
                event,
                expected_mission_id=self.mission_id,
                verify_hash=True,
            )

    def append_event(self, event: Union[Mapping[str, Any], GraphEvent]) -> Dict[str, Any]:
        raw = event.to_dict() if isinstance(event, GraphEvent) else event
        if not isinstance(raw, Mapping):
            raise GraphValidationError("event must be an object")
        with self._locked():
            loaded = self._load_locked()
            if loaded.truncated_tail:
                raise self._truncated_read_only_error()
            try:
                validated = validate_event_envelope(
                    raw,
                    expected_mission_id=self.mission_id,
                    verify_hash=True,
                )
            except GraphIntegrityError as exc:
                raise GraphIntegrityError(
                    f"event rejected: {_integrity_detail(exc)}"
                ) from exc
            event_id = str(validated["event_id"])
            if event_id in loaded.event_ids:
                raise GraphIntegrityError("event id is already present")
            if validated["prev_hash"] != loaded.last_hash:
                raise GraphIntegrityError("event would break the hash chain")
            if int(validated["graph_version"]) != loaded.last_graph_version + 1:
                raise GraphIntegrityError(
                    "event would break graph version continuity"
                )
            line = canonical_json(validated) + b"\n"
            if loaded.needs_newline:
                line = b"\n" + line
            created = not self.path.exists()
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            try:
                fd = os.open(self.path, flags, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    written = 0
                    while written < len(line):
                        count = os.write(fd, line[written:])
                        if count <= 0:
                            raise OSError("short graph event log write")
                        written += count
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if created:
                    _fsync_directory(self.path.parent)
            except OSError as exc:
                raise GraphWriteError(
                    f"failed to append graph event log: {exc}"
                ) from exc
            self._events.append(validated)
            self._event_ids.add(event_id)
            self._last_hash = str(validated["hash"])
            self._last_graph_version = int(validated["graph_version"])
            try:
                self._valid_length = self.path.stat().st_size
            except OSError:
                self._valid_length += len(line)
            self._needs_newline = False
            self.truncated_tail = False
            return copy.deepcopy(validated)

    def repair_truncated_tail(self) -> int:
        with self._locked():
            loaded = self._load_locked()
            if not loaded.truncated_tail:
                return 0
            self._truncate_unlocked(loaded.valid_length)
            repaired = loaded.bytes_removed
            self._load_unlocked()
            self.truncated_tail = False
            return repaired
