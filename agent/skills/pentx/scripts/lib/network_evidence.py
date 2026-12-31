#!/usr/bin/env python3
"""Durable, hash-chained network decision evidence for ADR-0020 (E2b)."""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from scope_resolver import canonical_host, canonical_root


SCHEMA_VERSION = 1
EVIDENCE_FILENAME = "network-evidence.jsonl"
GENESIS_HASH = "0" * 64
DECISION_EVENT = "decision"
OUTCOME_EVENT = "outcome"
DECISION_ALLOW = "allow"
DECISION_DENY = "deny"
TERMINAL_OUTCOMES = ("completed", "denied", "failed", "interrupted")
PROTOCOLS = ("http", "https", "tcp")
DEFAULT_MAX_RECORDS = 100000
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
MAX_DETAIL_ITEMS = 64
MAX_TEXT_LENGTH = 512

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/@+-]{1,256}$")
_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_SENSITIVE_HEADER_PARTS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "api-key",
    "apikey",
    "credential",
    "session",
    "auth",
)
_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class NetworkEvidenceError(ValueError):
    """Base error for network evidence failures."""


class NetworkEvidenceIntegrityError(NetworkEvidenceError):
    """Raised when evidence ordering, hashes, schema, or linkage are invalid."""


class NetworkEvidenceWriteError(NetworkEvidenceError):
    """Raised when evidence cannot be durably appended or is over capacity."""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_hash(record: Mapping[str, Any]) -> str:
    body = {
        key: value
        for key, value in record.items()
        if key not in ("hash", "content_hash")
    }
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _thread_lock(path: Path) -> threading.RLock:
    key = str(path.resolve(strict=False))
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


def _ensure_private_directory(path: Path) -> None:
    missing: List[Path] = []
    current = Path(path)
    while not current.exists():
        missing.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass


def _fsync_directory(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _format_time(value: Any) -> str:
    if value is None:
        return utc_now()
    if isinstance(value, datetime):
        parsed = value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return (
            parsed.astimezone(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
    text = str(value).strip()
    if not text:
        return utc_now()
    return text


def _safe_text(
    value: Any,
    *,
    name: str,
    max_length: int = MAX_TEXT_LENGTH,
    required: bool = False,
) -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value.strip()
    else:
        text = str(value).strip()
    if len(text) > max_length:
        raise NetworkEvidenceError(f"{name} is too long")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise NetworkEvidenceError(f"{name} contains control characters")
    if required and not text:
        raise NetworkEvidenceError(f"{name} is required")
    return text


def _safe_actor(value: Any) -> Dict[str, str]:
    if isinstance(value, Mapping):
        actor_id = _safe_text(
            value.get("actor_id", value.get("id", "")),
            name="actor_id",
            required=True,
        )
        kind = _safe_text(
            value.get("kind", "service"),
            name="actor.kind",
            required=True,
        )
    elif hasattr(value, "actor_id") and hasattr(value, "kind"):
        kind = _safe_text(value.kind, name="actor.kind", required=True)
        actor_id = _safe_text(value.actor_id, name="actor_id", required=True)
    else:
        text = _safe_text(value, name="actor", required=True)
        if ":" in text:
            kind, actor_id = text.split(":", 1)
        else:
            kind, actor_id = "service", text
    if kind not in ("operator", "agent", "service", "system"):
        raise NetworkEvidenceError(f"unsupported actor kind {kind!r}")
    return {"actor_id": actor_id, "kind": kind}


def _safe_hash(value: Any, *, name: str, required: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise NetworkEvidenceError(f"{name} is required")
        return ""
    if _HASH_RE.fullmatch(text) or _SHA256_PREFIXED_RE.fullmatch(text):
        return text
    raise NetworkEvidenceError(f"{name} must be a SHA-256 digest")


def _policy_hash_value(value: Any, *, name: str = "policy_hash") -> str:
    text = str(value or "").strip()
    if not text:
        raise NetworkEvidenceError(f"{name} is required")
    if _HASH_RE.fullmatch(text):
        return text
    if _SHA256_PREFIXED_RE.fullmatch(text):
        return text
    raise NetworkEvidenceError(f"{name} must be a SHA-256 digest")


def _safe_port(value: Any) -> int:
    if isinstance(value, bool):
        raise NetworkEvidenceError("port must be an integer")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise NetworkEvidenceError("port must be an integer") from exc
    if port < 1 or port > 65535:
        raise NetworkEvidenceError("port must be between 1 and 65535")
    return port


def _safe_ip(value: Any, *, required: bool) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise NetworkEvidenceError("pinned_ip is required")
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise NetworkEvidenceError("pinned_ip must be an IP address") from exc
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.compressed


def redact_header_names(headers: Any) -> Tuple[List[str], List[str]]:
    """Return bounded header names and sensitive names, never values."""

    names: List[str] = []
    sensitive: List[str] = []
    if isinstance(headers, Mapping):
        raw_names = list(headers.keys())
    else:
        raw_names = list(headers or [])
    for raw_name in raw_names:
        if len(names) >= MAX_DETAIL_ITEMS:
            break
        try:
            name = _safe_text(raw_name, name="header name", max_length=128)
        except NetworkEvidenceError:
            continue
        if not name or name in names:
            continue
        names.append(name)
        lowered = name.lower()
        if any(part in lowered for part in _SENSITIVE_HEADER_PARTS):
            sensitive.append(name)
    names.sort()
    sensitive.sort()
    return names, sensitive


def _normalize_headers_info(record: Mapping[str, Any], prefix: str) -> None:
    names = record.get(f"{prefix}_header_names", [])
    sensitive = record.get(f"{prefix}_redacted_headers", [])
    for field, values in (
        (f"{prefix}_header_names", names),
        (f"{prefix}_redacted_headers", sensitive),
    ):
        if not isinstance(values, list) or len(values) > MAX_DETAIL_ITEMS:
            raise NetworkEvidenceIntegrityError(f"{field} is invalid")
        for item in values:
            if not isinstance(item, str) or not item or len(item) > 128:
                raise NetworkEvidenceIntegrityError(f"{field} is invalid")


_REQUIRED_DECISION_FIELDS = frozenset(
    {
        "schema_version",
        "proxy_version",
        "event_type",
        "record_id",
        "sequence",
        "attempt_id",
        "timestamp",
        "mission_id",
        "branch_id",
        "actor",
        "request_id",
        "action_id",
        "scope_version",
        "scope_version_hash",
        "scope_policy_hash",
        "policy_hash",
        "canonical_host",
        "port",
        "protocol",
        "pinned_ip",
        "decision",
        "reason_code",
        "reason",
        "rate_limit_outcome",
        "budget_outcome",
        "budget_reservation_id",
        "prev_hash",
        "hash",
        "content_hash",
    }
)
_REQUIRED_OUTCOME_FIELDS = frozenset(
    {
        "schema_version",
        "proxy_version",
        "event_type",
        "record_id",
        "sequence",
        "attempt_id",
        "timestamp",
        "mission_id",
        "branch_id",
        "actor",
        "request_id",
        "action_id",
        "scope_version",
        "scope_version_hash",
        "scope_policy_hash",
        "policy_hash",
        "canonical_host",
        "port",
        "protocol",
        "pinned_ip",
        "decision",
        "reason_code",
        "reason",
        "outcome",
        "status_code",
        "bytes_sent",
        "bytes_received",
        "duration_ms",
        "prev_hash",
        "hash",
        "content_hash",
    }
)


def _validate_common(record: Mapping[str, Any], line_number: int) -> None:
    if not isinstance(record, Mapping):
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} is not a JSON object"
        )
    event_type = record.get("event_type")
    if event_type == DECISION_EVENT:
        required = _REQUIRED_DECISION_FIELDS
    elif event_type == OUTCOME_EVENT:
        required = _REQUIRED_OUTCOME_FIELDS
    else:
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} has invalid event type"
        )
    missing = required - set(record)
    if missing:
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} missing fields: "
            f"{', '.join(sorted(missing))}"
        )
    if record.get("schema_version") != SCHEMA_VERSION:
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} has unsupported schema version"
        )
    sequence = record.get("sequence")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} has invalid sequence"
        )
    if sequence != line_number:
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} breaks sequence continuity"
        )
    for field in (
        "proxy_version",
        "attempt_id",
        "timestamp",
        "mission_id",
        "branch_id",
        "request_id",
        "action_id",
        "reason_code",
        "reason",
        "record_id",
    ):
        value = record.get(field)
        if not isinstance(value, str):
            raise NetworkEvidenceIntegrityError(
                f"evidence record {line_number} has invalid {field}"
            )
    for field in ("proxy_version", "attempt_id", "request_id", "action_id"):
        if not _TOKEN_RE.fullmatch(str(record.get(field, ""))):
            raise NetworkEvidenceIntegrityError(
                f"evidence record {line_number} has invalid {field}"
            )
    if not _TIME_RE.fullmatch(str(record.get("timestamp", ""))):
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} has invalid timestamp"
        )
    try:
        _safe_actor(record.get("actor"))
        _safe_port(record.get("port"))
        canonical = _safe_text(
            record.get("canonical_host"),
            name="canonical_host",
            required=True,
        )
        if canonical_host(canonical) != canonical:
            raise NetworkEvidenceError("canonical_host is not canonical")
        protocol = str(record.get("protocol", ""))
        if protocol not in PROTOCOLS:
            raise NetworkEvidenceError("protocol is invalid")
        decision = str(record.get("decision", ""))
        if decision not in (DECISION_ALLOW, DECISION_DENY):
            raise NetworkEvidenceError("decision is invalid")
        version = record.get("scope_version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise NetworkEvidenceError("scope_version is invalid")
        _safe_hash(
            record.get("scope_version_hash"),
            name="scope_version_hash",
            required=True,
        )
        _policy_hash_value(record.get("scope_policy_hash"), name="scope_policy_hash")
        _policy_hash_value(record.get("policy_hash"), name="policy_hash")
        pinned = _safe_ip(
            record.get("pinned_ip"),
            required=decision == DECISION_ALLOW,
        )
        if decision == DECISION_ALLOW and not pinned:
            raise NetworkEvidenceError("allowed decision has no pinned_ip")
    except NetworkEvidenceError as exc:
        raise NetworkEvidenceIntegrityError(
            f"evidence record {line_number} is invalid: {exc}"
        ) from exc
    _normalize_headers_info(record, "request")
    _normalize_headers_info(record, "response")


def _validate_decision(record: Mapping[str, Any], line_number: int) -> None:
    _validate_common(record, line_number)
    for field in ("rate_limit_outcome", "budget_outcome", "budget_reservation_id"):
        if not isinstance(record.get(field), str):
            raise NetworkEvidenceIntegrityError(
                f"evidence record {line_number} has invalid {field}"
            )
    outcome = record.get("outcome")
    if record.get("decision") == DECISION_DENY:
        if outcome != "denied":
            raise NetworkEvidenceIntegrityError(
                f"denied evidence record {line_number} must have denied outcome"
            )
    elif outcome is not None:
        raise NetworkEvidenceIntegrityError(
            f"allow decision record {line_number} must not contain an outcome"
        )


def _validate_outcome(record: Mapping[str, Any], line_number: int) -> None:
    _validate_common(record, line_number)
    if record.get("decision") != DECISION_ALLOW:
        raise NetworkEvidenceIntegrityError(
            f"outcome evidence record {line_number} must reference an allow decision"
        )
    if record.get("outcome") not in TERMINAL_OUTCOMES:
        raise NetworkEvidenceIntegrityError(
            f"outcome evidence record {line_number} has invalid outcome"
        )
    status_code = record.get("status_code")
    if status_code is not None and (
        isinstance(status_code, bool)
        or not isinstance(status_code, int)
        or status_code < 0
        or status_code > 999
    ):
        raise NetworkEvidenceIntegrityError(
            f"outcome evidence record {line_number} has invalid status_code"
        )
    for field in ("bytes_sent", "bytes_received"):
        value = record.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise NetworkEvidenceIntegrityError(
                f"outcome evidence record {line_number} has invalid {field}"
            )
    duration = record.get("duration_ms")
    if isinstance(duration, bool) or not isinstance(duration, (int, float)):
        raise NetworkEvidenceIntegrityError(
            f"outcome evidence record {line_number} has invalid duration_ms"
        )
    if float(duration) < 0 or float(duration) != float(duration):
        raise NetworkEvidenceIntegrityError(
            f"outcome evidence record {line_number} has invalid duration_ms"
        )


def _parse_lines(text: str, *, path: Path) -> List[Dict[str, Any]]:
    if not text:
        return []
    if not text.endswith("\n"):
        raise NetworkEvidenceIntegrityError(
            f"{path.name} has an incomplete trailing record"
        )
    records: List[Dict[str, Any]] = []
    previous_hash = GENESIS_HASH
    seen_attempts: Dict[str, Dict[str, Any]] = {}
    outcomes: set = set()
    for number, raw_line in enumerate(text.splitlines(), 1):
        if not raw_line.strip():
            raise NetworkEvidenceIntegrityError(
                f"evidence record {number} is blank"
            )
        try:
            parsed = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise NetworkEvidenceIntegrityError(
                f"evidence record {number} is not valid JSON"
            ) from exc
        if not isinstance(parsed, dict):
            raise NetworkEvidenceIntegrityError(
                f"evidence record {number} is not a JSON object"
            )
        if parsed.get("prev_hash") != previous_hash:
            raise NetworkEvidenceIntegrityError(
                f"evidence record {number} breaks the hash chain"
            )
        expected_hash = compute_hash(parsed)
        if parsed.get("hash") != expected_hash:
            raise NetworkEvidenceIntegrityError(
                f"evidence record {number} hash mismatch"
            )
        if parsed.get("content_hash") != expected_hash:
            raise NetworkEvidenceIntegrityError(
                f"evidence record {number} content hash mismatch"
            )
        if parsed.get("event_type") == DECISION_EVENT:
            _validate_decision(parsed, number)
            attempt_id = str(parsed.get("attempt_id"))
            if attempt_id in seen_attempts:
                raise NetworkEvidenceIntegrityError(
                    f"evidence record {number} duplicates attempt_id"
                )
            seen_attempts[attempt_id] = dict(parsed)
        else:
            _validate_outcome(parsed, number)
            attempt_id = str(parsed.get("attempt_id"))
            decision_record = seen_attempts.get(attempt_id)
            if decision_record is None:
                raise NetworkEvidenceIntegrityError(
                    f"outcome evidence record {number} has no prior decision"
                )
            if decision_record.get("decision") != DECISION_ALLOW:
                raise NetworkEvidenceIntegrityError(
                    f"outcome evidence record {number} follows a denied decision"
                )
            if attempt_id in outcomes:
                raise NetworkEvidenceIntegrityError(
                    f"outcome evidence record {number} duplicates outcome"
                )
            for field in (
                "mission_id",
                "branch_id",
                "actor",
                "request_id",
                "action_id",
                "scope_version",
                "scope_version_hash",
                "scope_policy_hash",
                "policy_hash",
                "canonical_host",
                "port",
                "protocol",
                "pinned_ip",
            ):
                if parsed.get(field) != decision_record.get(field):
                    raise NetworkEvidenceIntegrityError(
                        f"outcome evidence record {number} changes {field}"
                    )
            outcomes.add(attempt_id)
        records.append(parsed)
        previous_hash = expected_hash
    return records


def _read_text_strict(path: Path) -> str:
    if path.is_symlink():
        raise NetworkEvidenceIntegrityError(
            f"evidence path must not be a symlink: {path}"
        )
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""
    except UnicodeDecodeError as exc:
        raise NetworkEvidenceIntegrityError(
            f"evidence file is not UTF-8: {path}"
        ) from exc
    except OSError as exc:
        raise NetworkEvidenceIntegrityError(
            f"cannot read evidence file: {exc}"
        ) from exc


def _pending_attempts(
    records: Sequence[Mapping[str, Any]],
) -> List[Mapping[str, Any]]:
    pending: Dict[str, Mapping[str, Any]] = {}
    for record in records:
        attempt_id = str(record.get("attempt_id", ""))
        if record.get("event_type") == DECISION_EVENT and record.get("decision") == DECISION_ALLOW:
            pending[attempt_id] = record
        elif record.get("event_type") == OUTCOME_EVENT:
            pending.pop(attempt_id, None)
    return list(pending.values())


def _decision_input_summary(record: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "attempt_id": str(record.get("attempt_id", "")),
        "timestamp": str(record.get("timestamp", "")),
        "mission_id": str(record.get("mission_id", "")),
        "branch_id": str(record.get("branch_id", "")),
        "request_id": str(record.get("request_id", "")),
        "action_id": str(record.get("action_id", "")),
        "canonical_host": str(record.get("canonical_host", "")),
        "port": int(record.get("port", 0) or 0),
        "protocol": str(record.get("protocol", "")),
        "pinned_ip": str(record.get("pinned_ip", "")),
        "decision": str(record.get("decision", "")),
        "reason_code": str(record.get("reason_code", "")),
        "scope_version": int(record.get("scope_version", 0) or 0),
        "scope_version_hash": str(record.get("scope_version_hash", "")),
        "scope_policy_hash": str(record.get("scope_policy_hash", "")),
        "policy_hash": str(record.get("policy_hash", "")),
        "rate_limit_outcome": str(record.get("rate_limit_outcome", "")),
        "budget_outcome": str(record.get("budget_outcome", "")),
    }


def _scope_matches_version(
    record: Mapping[str, Any],
    version: Any,
) -> Optional[str]:
    if int(getattr(version, "version", 0) or 0) != int(
        record.get("scope_version", 0) or 0
    ):
        return "scope_version mismatch"
    if str(getattr(version, "content_hash", "") or "") != str(
        record.get("scope_version_hash", "") or ""
    ):
        return "scope_version_hash mismatch"
    if str(getattr(version, "mission_id", "") or "") != str(
        record.get("mission_id", "") or ""
    ):
        return "scope mission mismatch"
    if str(getattr(version, "branch_id", "") or "") != str(
        record.get("branch_id", "") or ""
    ):
        return "scope branch mismatch"
    if str(getattr(version, "policy_hash", "") or "") != str(
        record.get("scope_policy_hash", "") or ""
    ):
        return "scope policy hash mismatch"
    return None


def _offline_scope_decision_check(
    record: Mapping[str, Any],
    version: Any,
) -> Optional[str]:
    if record.get("decision") != DECISION_ALLOW:
        return None
    try:
        roots = [dict(item) for item in version.roots]
        exclusions = list(version.excluded or ())
        mandate = {
            "mandate_id": str(version.mandate_id),
            "mission_id": str(version.mission_id),
            "policy_version": str(version.policy_version),
            "policy_hash": str(version.policy_hash),
            "scope_roots": roots,
            "scope_exclusions": exclusions,
        }
        from scope_resolver import ScopeResolver

        resolver = ScopeResolver.from_mandate(
            mandate,
            pinned_ips=[str(record.get("pinned_ip", ""))],
            allow_unresolved=False,
        )
        decision = resolver.resolve(
            str(record.get("canonical_host", "")),
            mandate=mandate,
            active=True,
        )
        if not decision.allowed:
            return decision.reason_code or "offline scope denial"
        protocol = str(record.get("protocol", ""))
        if protocol not in (version.protocols or ()):
            return f"protocol {protocol} not in active scope version"
        if int(record.get("port", 0) or 0) not in (version.ports or ()):
            return "port not in active scope version"
        return None
    except Exception as exc:
        return f"offline scope verification failed: {exc}"


def replay_network_evidence(
    path: Any,
    *,
    expected_mission_id: Optional[str] = None,
    expected_branch_id: Optional[str] = None,
    scope_store: Optional[Any] = None,
    decision_verifier: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    export_path: Optional[Any] = None,
    strict: bool = False,
) -> Dict[str, Any]:
    """Verify and replay network evidence without network, tools, or mutation."""

    target = Path(path)
    errors: List[str] = []
    records: List[Dict[str, Any]] = []
    try:
        if not target.exists():
            raise NetworkEvidenceIntegrityError(
                f"network evidence is missing: {target}"
            )
        text = _read_text_strict(target)
        records = _parse_lines(text, path=target)
    except NetworkEvidenceIntegrityError as exc:
        errors.append(str(exc))
    except Exception as exc:
        errors.append(f"replay failed: {type(exc).__name__}: {exc}")

    attempts: List[Dict[str, Any]] = []
    decisions: Dict[str, Dict[str, Any]] = {}
    outcomes: Dict[str, Dict[str, Any]] = {}
    if not errors:
        for record in records:
            event_type = record.get("event_type")
            attempt_id = str(record.get("attempt_id", ""))
            if event_type == DECISION_EVENT:
                decisions[attempt_id] = record
            elif event_type == OUTCOME_EVENT:
                outcomes[attempt_id] = record
        for attempt_id, decision in decisions.items():
            if decision.get("decision") == DECISION_DENY:
                attempts.append(
                    {
                        **_decision_input_summary(decision),
                        "outcome": "denied",
                        "status_code": None,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "duration_ms": 0.0,
                    }
                )
                continue
            outcome = outcomes.get(attempt_id)
            if outcome is None:
                outcome_payload = {
                    "outcome": "interrupted",
                    "status_code": None,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "duration_ms": 0.0,
                    "incomplete": True,
                }
            else:
                outcome_payload = {
                    "outcome": outcome.get("outcome"),
                    "status_code": outcome.get("status_code"),
                    "bytes_sent": int(outcome.get("bytes_sent", 0) or 0),
                    "bytes_received": int(outcome.get("bytes_received", 0) or 0),
                    "duration_ms": float(outcome.get("duration_ms", 0.0) or 0.0),
                    "incomplete": False,
                }
            attempts.append({**_decision_input_summary(decision), **outcome_payload})

    if expected_mission_id:
        for record in records:
            if record.get("mission_id") != str(expected_mission_id):
                errors.append("evidence mission_id does not match expected mission")
                break
    if expected_branch_id:
        for record in records:
            if record.get("branch_id") != str(expected_branch_id):
                errors.append("evidence branch_id does not match expected branch")
                break

    if scope_store is not None and not errors:
        for record in records:
            version_value = int(record.get("scope_version", 0) or 0)
            try:
                version = scope_store.get_version(version_value)
            except Exception as exc:
                errors.append(
                    f"scope version {version_value} cannot be loaded: {exc}"
                )
                break
            mismatch = _scope_matches_version(record, version)
            if mismatch:
                errors.append(mismatch)
                break
            if record.get("event_type") == DECISION_EVENT:
                offline_error = _offline_scope_decision_check(record, version)
                if offline_error:
                    errors.append(offline_error)
                    break

    if decision_verifier is not None and not errors:
        for attempt in attempts:
            decision_record = decisions.get(str(attempt.get("attempt_id", "")))
            if decision_record is None:
                continue
            try:
                check = decision_verifier(decision_record)
            except Exception as exc:
                errors.append(f"decision verifier failed: {type(exc).__name__}: {exc}")
                break
            if check is False:
                errors.append("decision verifier rejected recorded decision")
                break
            if isinstance(check, str) and check:
                errors.append(check)
                break

    report = {
        "valid": not errors,
        "read_only": True,
        "path": str(target),
        "schema_version": SCHEMA_VERSION,
        "records": len(records),
        "attempts": attempts,
        "pending_attempts": [
            _decision_input_summary(item) for item in _pending_attempts(records)
        ]
        if not errors
        else [],
        "errors": errors,
    }
    if export_path is not None:
        export = Path(export_path)
        export.parent.mkdir(parents=True, exist_ok=True)
        export.write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
            + "\n",
            encoding="utf-8",
        )
    if strict and errors:
        raise NetworkEvidenceIntegrityError("; ".join(errors))
    return report


def verify_network_evidence(path: Any, **kwargs: Any) -> Dict[str, Any]:
    kwargs.setdefault("strict", True)
    return replay_network_evidence(path, **kwargs)


def network_evidence_snapshot_readonly(
    path: Any,
    *,
    limit: int = 20,
    expected_mission_id: Optional[str] = None,
) -> Dict[str, Any]:
    report = replay_network_evidence(
        path,
        expected_mission_id=expected_mission_id,
        strict=False,
    )
    recent = report["attempts"][-max(0, int(limit)):]
    return {
        "status": "ok" if report["valid"] else "error",
        "total": len(report["attempts"]),
        "records": report["records"],
        "recent": [
            {
                "attempt_id": item.get("attempt_id", ""),
                "timestamp": item.get("timestamp", ""),
                "action_id": item.get("action_id", ""),
                "target": (
                    f"{item.get('protocol', '')}://{item.get('canonical_host', '')}:"
                    f"{item.get('port', '')}"
                ),
                "decision": item.get("decision", ""),
                "reason_code": item.get("reason_code", ""),
                "outcome": item.get("outcome", ""),
                "bytes_sent": int(item.get("bytes_sent", 0) or 0),
                "bytes_received": int(item.get("bytes_received", 0) or 0),
                "duration_ms": float(item.get("duration_ms", 0.0) or 0.0),
            }
            for item in recent
        ],
        "errors": list(report["errors"]),
    }


class NetworkEvidenceLog:
    """Durable pre-forward decision and outcome evidence log."""

    def __init__(
        self,
        path: Any,
        *,
        mission_id: str = "",
        branch_id: str = "",
        clock: Optional[Callable[[], Any]] = None,
        max_records: int = DEFAULT_MAX_RECORDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        recover: bool = True,
    ):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.mission_id = str(mission_id or "")
        self.branch_id = str(branch_id or "")
        self.clock = clock or utc_now
        self.max_records = max(1, int(max_records))
        self.max_bytes = max(1024, int(max_bytes))
        self._thread_lock = _thread_lock(self.path)
        self._failed = False
        self._failure_reason = ""
        self._expected_file = False
        self._cache_loaded = False
        self._cache_signature: Optional[Tuple[int, int, int, int, int]] = None
        self._cache_count = 0
        self._cache_last_hash = GENESIS_HASH
        self._cache_size = 0
        self._cache_decisions: Dict[str, Dict[str, Any]] = {}
        self._cache_outcomes: set = set()
        if self.path.exists() and self.path.is_symlink():
            raise NetworkEvidenceIntegrityError(
                f"evidence path must not be a symlink: {self.path}"
            )
        with self._locked():
            records, _, size = self._load_locked(require_file=False)
            self._expected_file = bool(records) or size > 0
        if recover:
            self.recover_incomplete()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        _ensure_private_directory(self.path.parent)
        with self._thread_lock:
            flags = os.O_CREAT | os.O_RDWR
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(self.lock_path, flags, 0o600)
            except OSError as exc:
                raise NetworkEvidenceIntegrityError(
                    f"cannot open network evidence lock: {self.lock_path}"
                ) from exc
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    @staticmethod
    def _signature(stat_result: os.stat_result) -> Tuple[int, int, int, int, int]:
        return (
            int(stat_result.st_dev),
            int(stat_result.st_ino),
            int(stat_result.st_size),
            int(stat_result.st_mtime_ns),
            int(stat_result.st_ctime_ns),
        )

    def _reset_cache(self) -> None:
        self._cache_loaded = False
        self._cache_signature = None
        self._cache_count = 0
        self._cache_last_hash = GENESIS_HASH
        self._cache_size = 0
        self._cache_decisions = {}
        self._cache_outcomes = set()

    def _load_full_locked(
        self,
        *,
        require_file: bool = False,
    ) -> Tuple[List[Dict[str, Any]], str, int]:
        if self.path.is_symlink():
            raise NetworkEvidenceIntegrityError(
                f"evidence path must not be a symlink: {self.path}"
            )
        if not self.path.exists():
            self._reset_cache()
            if require_file:
                raise NetworkEvidenceIntegrityError(
                    f"network evidence is missing: {self.path}"
                )
            return [], GENESIS_HASH, 0
        size = self.path.stat().st_size
        if size > self.max_bytes:
            raise NetworkEvidenceWriteError(
                "network evidence capacity exceeded (max_bytes)"
            )
        text = _read_text_strict(self.path)
        records = _parse_lines(text, path=self.path)
        if len(records) > self.max_records:
            raise NetworkEvidenceWriteError(
                "network evidence capacity exceeded (max_records)"
            )
        if self.mission_id:
            for record in records:
                if record.get("mission_id") != self.mission_id:
                    raise NetworkEvidenceIntegrityError(
                        "evidence belongs to another mission"
                    )
        if self.branch_id:
            for record in records:
                if record.get("branch_id") != self.branch_id:
                    raise NetworkEvidenceIntegrityError(
                        "evidence belongs to another branch"
                    )
        last_hash = str(records[-1]["hash"]) if records else GENESIS_HASH
        decisions: Dict[str, Dict[str, Any]] = {}
        outcomes: set = set()
        for record in records:
            attempt_id = str(record.get("attempt_id", ""))
            if record.get("event_type") == DECISION_EVENT:
                decisions[attempt_id] = record
            elif record.get("event_type") == OUTCOME_EVENT:
                outcomes.add(attempt_id)
        self._cache_loaded = True
        self._cache_signature = self._signature(self.path.stat())
        self._cache_count = len(records)
        self._cache_last_hash = last_hash
        self._cache_size = size
        self._cache_decisions = decisions
        self._cache_outcomes = outcomes
        return records, last_hash, size

    def _load_locked(
        self,
        *,
        require_file: bool = False,
    ) -> Tuple[List[Dict[str, Any]], str, int]:
        return self._load_full_locked(require_file=require_file)

    def _load_state_locked(
        self,
        *,
        require_file: bool = False,
    ) -> Tuple[int, str, int]:
        if self.path.is_symlink():
            raise NetworkEvidenceIntegrityError(
                f"evidence path must not be a symlink: {self.path}"
            )
        if not self.path.exists():
            if require_file:
                raise NetworkEvidenceIntegrityError(
                    f"network evidence is missing: {self.path}"
                )
            self._reset_cache()
            return 0, GENESIS_HASH, 0
        stat_result = self.path.stat()
        if int(stat_result.st_size) > self.max_bytes:
            raise NetworkEvidenceWriteError(
                "network evidence capacity exceeded (max_bytes)"
            )
        signature = self._signature(stat_result)
        if self._cache_loaded and signature == self._cache_signature:
            if self._cache_count > self.max_records:
                raise NetworkEvidenceWriteError(
                    "network evidence capacity exceeded (max_records)"
                )
            return self._cache_count, self._cache_last_hash, self._cache_size
        records, last_hash, size = self._load_full_locked(
            require_file=require_file
        )
        return len(records), last_hash, size

    def _timestamp(self) -> str:
        value = self.clock() if callable(self.clock) else self.clock
        return _format_time(value)

    def _compose(
        self,
        payload: Mapping[str, Any],
        *,
        record_count: int,
        last_hash: str,
    ) -> Dict[str, Any]:
        if self._failed:
            raise NetworkEvidenceWriteError(
                self._failure_reason or "network evidence log is unhealthy"
            )
        sequence = int(record_count) + 1
        if sequence > self.max_records:
            raise NetworkEvidenceWriteError(
                "network evidence capacity exceeded (max_records)"
            )
        record = {
            "schema_version": SCHEMA_VERSION,
            "sequence": sequence,
            "record_id": f"net_{sequence:08d}_{uuid.uuid4().hex[:16]}",
            "prev_hash": last_hash,
            **dict(payload),
        }
        digest = compute_hash(record)
        record["hash"] = digest
        record["content_hash"] = digest
        if record.get("event_type") == DECISION_EVENT:
            _validate_decision(record, sequence)
        else:
            _validate_outcome(record, sequence)
        return record

    def _append_locked(self, record: Dict[str, Any]) -> Dict[str, Any]:
        encoded = canonical_json(record).decode("utf-8") + "\n"
        before_stat = self.path.stat() if self.path.exists() else None
        if self._cache_loaded and self._cache_signature is not None:
            if before_stat is None or self._signature(before_stat) != self._cache_signature:
                self._failed = True
                self._failure_reason = "network evidence changed before append"
                self._reset_cache()
                raise NetworkEvidenceIntegrityError(self._failure_reason)
        current_size = int(before_stat.st_size) if before_stat is not None else 0
        encoded_size = len(encoded.encode("utf-8"))
        if current_size + encoded_size > self.max_bytes:
            raise NetworkEvidenceWriteError(
                "network evidence capacity exceeded (max_bytes)"
            )
        created = False
        try:
            _ensure_private_directory(self.path.parent)
            flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            created = not self.path.exists()
            fd = os.open(self.path, flags, 0o600)
            try:
                os.fchmod(fd, 0o600)
                payload = encoded.encode("utf-8")
                view = memoryview(payload)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("short write appending network evidence")
                    view = view[written:]
                sync = getattr(os, "fdatasync", os.fsync)
                sync(fd)
            finally:
                os.close(fd)
            if created:
                _fsync_directory(self.path.parent)
        except OSError as exc:
            self._failed = True
            self._failure_reason = (
                f"network evidence append failed: {type(exc).__name__}"
            )
            raise NetworkEvidenceWriteError(self._failure_reason) from exc
        stat_result = self.path.stat()
        if int(stat_result.st_size) != current_size + encoded_size:
            self._failed = True
            self._failure_reason = "network evidence changed during append"
            self._reset_cache()
            raise NetworkEvidenceIntegrityError(self._failure_reason)
        self._expected_file = True
        self._reset_cache()
        return record

    def _append_payload(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        with self._locked():
            try:
                record_count, last_hash, _ = self._load_state_locked(
                    require_file=self._expected_file
                )
                record = self._compose(
                    payload,
                    record_count=record_count,
                    last_hash=last_hash,
                )
                return self._append_locked(record)
            except NetworkEvidenceWriteError:
                self._failed = True
                raise
            except NetworkEvidenceIntegrityError as exc:
                self._failed = True
                self._failure_reason = str(exc)
                raise
            except NetworkEvidenceError as exc:
                self._failed = True
                self._failure_reason = str(exc)
                raise NetworkEvidenceWriteError(str(exc)) from exc

    def _validate_correlation(
        self,
        payload: Mapping[str, Any],
    ) -> Dict[str, Any]:
        mission_id = str(payload.get("mission_id") or self.mission_id)
        branch_id = str(payload.get("branch_id") or self.branch_id)
        if not mission_id or not branch_id:
            raise NetworkEvidenceError(
                "mission_id and branch_id correlation are required"
            )
        if self.mission_id and mission_id != self.mission_id:
            raise NetworkEvidenceError("mission_id does not match evidence log")
        if self.branch_id and branch_id != self.branch_id:
            raise NetworkEvidenceError("branch_id does not match evidence log")
        actor = _safe_actor(payload.get("actor") or "mission-controller")
        request_id = _safe_text(
            payload.get("request_id") or f"netreq_{uuid.uuid4().hex}",
            name="request_id",
            required=True,
        )
        action_id = _safe_text(
            payload.get("action_id"),
            name="action_id",
            required=True,
        )
        if not _TOKEN_RE.fullmatch(request_id):
            raise NetworkEvidenceError("request_id is invalid")
        if not _TOKEN_RE.fullmatch(action_id):
            raise NetworkEvidenceError("action_id is invalid")
        canonical = canonical_host(payload.get("canonical_host"))
        if not canonical or canonical != str(payload.get("canonical_host", "")):
            raise NetworkEvidenceError("canonical_host must be canonical")
        port = _safe_port(payload.get("port"))
        protocol = str(payload.get("protocol", "")).strip().lower()
        if protocol not in PROTOCOLS:
            raise NetworkEvidenceError(f"unsupported protocol {protocol!r}")
        decision = str(payload.get("decision", "")).strip().lower()
        if decision not in (DECISION_ALLOW, DECISION_DENY):
            raise NetworkEvidenceError("decision must be allow or deny")
        pinned_ip = _safe_ip(
            payload.get("pinned_ip"),
            required=decision == DECISION_ALLOW,
        )
        version = payload.get("scope_version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise NetworkEvidenceError("scope_version is invalid")
        scope_hash = _safe_hash(
            payload.get("scope_version_hash"),
            name="scope_version_hash",
            required=True,
        )
        scope_policy_hash = _policy_hash_value(
            payload.get("scope_policy_hash"),
            name="scope_policy_hash",
        )
        policy_hash = _policy_hash_value(
            payload.get("policy_hash"),
            name="policy_hash",
        )
        proxy_version = _safe_text(
            payload.get("proxy_version") or "pentx-proxy/1",
            name="proxy_version",
            required=True,
        )
        attempt_id = _safe_text(
            payload.get("attempt_id") or f"netatt_{uuid.uuid4().hex}",
            name="attempt_id",
            required=True,
        )
        if not _TOKEN_RE.fullmatch(proxy_version) or not _TOKEN_RE.fullmatch(attempt_id):
            raise NetworkEvidenceError("proxy_version or attempt_id is invalid")
        request_names, request_sensitive = redact_header_names(
            payload.get("request_header_names") or ()
        )
        response_names, response_sensitive = redact_header_names(
            payload.get("response_header_names") or ()
        )
        result: Dict[str, Any] = {
            "proxy_version": proxy_version,
            "event_type": DECISION_EVENT,
            "attempt_id": attempt_id,
            "timestamp": self._timestamp(),
            "mission_id": mission_id,
            "branch_id": branch_id,
            "actor": actor,
            "request_id": request_id,
            "action_id": action_id,
            "scope_version": int(version),
            "scope_version_hash": scope_hash,
            "scope_policy_hash": scope_policy_hash,
            "policy_hash": policy_hash,
            "canonical_host": canonical,
            "port": port,
            "protocol": protocol,
            "pinned_ip": pinned_ip,
            "decision": decision,
            "reason_code": _safe_text(
                payload.get("reason_code") or "unknown",
                name="reason_code",
                max_length=128,
                required=True,
            ),
            "reason": _safe_text(
                payload.get("reason") or "",
                name="reason",
                max_length=MAX_TEXT_LENGTH,
            ),
            "rate_limit_outcome": _safe_text(
                payload.get("rate_limit_outcome") or "not_evaluated",
                name="rate_limit_outcome",
                max_length=128,
                required=True,
            ),
            "budget_outcome": _safe_text(
                payload.get("budget_outcome") or "not_evaluated",
                name="budget_outcome",
                max_length=128,
                required=True,
            ),
            "budget_reservation_id": _safe_text(
                payload.get("budget_reservation_id") or "",
                name="budget_reservation_id",
                max_length=256,
            ),
            "request_header_names": request_names,
            "request_redacted_headers": request_sensitive,
            "response_header_names": response_names,
            "response_redacted_headers": response_sensitive,
            "redaction_marker": "[REDACTED]" if (request_sensitive or response_sensitive) else "",
        }
        if decision == DECISION_DENY:
            result.update(
                {
                    "outcome": "denied",
                    "status_code": None,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "duration_ms": 0.0,
                }
            )
        return result

    def append_decision(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        normalized = self._validate_correlation(payload)
        return self._append_payload(normalized)

    record_decision = append_decision

    def append_outcome(
        self,
        attempt_id: str,
        *,
        outcome: str,
        status_code: Optional[int] = None,
        bytes_sent: int = 0,
        bytes_received: int = 0,
        duration_ms: float = 0.0,
        reason_code: str = "forwarded",
        reason: str = "",
        response_header_names: Optional[Any] = None,
    ) -> Dict[str, Any]:
        if outcome not in TERMINAL_OUTCOMES:
            raise NetworkEvidenceError(f"unsupported outcome {outcome!r}")
        try:
            response_names, response_sensitive = redact_header_names(
                response_header_names or ()
            )
            with self._locked():
                record_count, last_hash, _ = self._load_state_locked(
                    require_file=True
                )
                decision = self._cache_decisions.get(str(attempt_id))
                if decision is None:
                    raise NetworkEvidenceError(
                        f"no decision record for attempt {attempt_id!r}"
                    )
                if decision.get("decision") != DECISION_ALLOW:
                    raise NetworkEvidenceError(
                        "outcomes can only follow allow decisions"
                    )
                if str(attempt_id) in self._cache_outcomes:
                    raise NetworkEvidenceError(
                        f"outcome already recorded for attempt {attempt_id!r}"
                    )
                payload = {
                    "proxy_version": decision.get("proxy_version"),
                    "event_type": OUTCOME_EVENT,
                    "attempt_id": str(attempt_id),
                    "timestamp": self._timestamp(),
                    "mission_id": decision.get("mission_id"),
                    "branch_id": decision.get("branch_id"),
                    "actor": decision.get("actor"),
                    "request_id": decision.get("request_id"),
                    "action_id": decision.get("action_id"),
                    "scope_version": decision.get("scope_version"),
                    "scope_version_hash": decision.get("scope_version_hash"),
                    "scope_policy_hash": decision.get("scope_policy_hash"),
                    "policy_hash": decision.get("policy_hash"),
                    "canonical_host": decision.get("canonical_host"),
                    "port": decision.get("port"),
                    "protocol": decision.get("protocol"),
                    "pinned_ip": decision.get("pinned_ip"),
                    "decision": DECISION_ALLOW,
                    "reason_code": _safe_text(
                        reason_code or "forwarded",
                        name="reason_code",
                        max_length=128,
                        required=True,
                    ),
                    "reason": _safe_text(
                        reason or "",
                        name="reason",
                        max_length=MAX_TEXT_LENGTH,
                    ),
                    "outcome": str(outcome),
                    "status_code": status_code,
                    "bytes_sent": max(0, int(bytes_sent)),
                    "bytes_received": max(0, int(bytes_received)),
                    "duration_ms": max(0.0, round(float(duration_ms), 3)),
                    "response_header_names": response_names,
                    "response_redacted_headers": response_sensitive,
                    "redaction_marker": (
                        "[REDACTED]" if response_sensitive else ""
                    ),
                }
                record = self._compose(
                    payload,
                    record_count=record_count,
                    last_hash=last_hash,
                )
                return self._append_locked(record)
        except NetworkEvidenceWriteError:
            self._failed = True
            raise
        except NetworkEvidenceIntegrityError:
            self._failed = True
            raise
        except NetworkEvidenceError as exc:
            self._failed = True
            self._failure_reason = str(exc)
            raise NetworkEvidenceWriteError(str(exc)) from exc
        except OSError as exc:
            self._failed = True
            self._failure_reason = (
                f"network evidence append failed: {type(exc).__name__}"
            )
            raise NetworkEvidenceWriteError(self._failure_reason) from exc

    record_outcome = append_outcome

    def recover_incomplete(self) -> int:
        with self._locked():
            records, last_hash, _ = self._load_locked(
                require_file=self._expected_file
            )
            pending = _pending_attempts(records)
            if not pending:
                return 0
            appended = 0
            current_count = len(records)
            current_hash = last_hash
            for decision in pending:
                decision_time = str(decision.get("timestamp", ""))
                payload: Dict[str, Any] = {
                    "proxy_version": decision.get("proxy_version"),
                    "event_type": OUTCOME_EVENT,
                    "attempt_id": decision.get("attempt_id"),
                    "timestamp": self._timestamp(),
                    "mission_id": decision.get("mission_id"),
                    "branch_id": decision.get("branch_id"),
                    "actor": decision.get("actor"),
                    "request_id": decision.get("request_id"),
                    "action_id": decision.get("action_id"),
                    "scope_version": decision.get("scope_version"),
                    "scope_version_hash": decision.get("scope_version_hash"),
                    "scope_policy_hash": decision.get("scope_policy_hash"),
                    "policy_hash": decision.get("policy_hash"),
                    "canonical_host": decision.get("canonical_host"),
                    "port": decision.get("port"),
                    "protocol": decision.get("protocol"),
                    "pinned_ip": decision.get("pinned_ip"),
                    "decision": DECISION_ALLOW,
                    "reason_code": "interrupted_recovery",
                    "reason": (
                        "incomplete attempt recovered after process restart"
                        if decision_time
                        else "incomplete attempt recovered"
                    ),
                    "outcome": "interrupted",
                    "status_code": None,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "duration_ms": 0.0,
                    "response_header_names": [],
                    "response_redacted_headers": [],
                    "redaction_marker": "",
                }
                record = self._compose(
                    payload,
                    record_count=current_count,
                    last_hash=current_hash,
                )
                self._append_locked(record)
                current_count += 1
                current_hash = str(record["hash"])
                appended += 1
            if appended:
                self._expected_file = True
            return appended

    def verify(self) -> List[str]:
        try:
            with self._locked():
                self._load_locked(require_file=self._expected_file)
            return []
        except Exception as exc:
            return [str(exc)]

    verify_chain = verify
    assert_integrity = verify

    def health(self) -> Dict[str, Any]:
        errors = self.verify()
        healthy = not errors and not self._failed
        return {
            "status": "ok" if healthy else "error",
            "healthy": healthy,
            "path": str(self.path),
            "failed": self._failed,
            "failure_reason": self._failure_reason,
            "errors": errors,
        }

    @property
    def failed(self) -> bool:
        return self._failed

    def read_only_snapshot(self, *, limit: int = 20) -> Dict[str, Any]:
        return network_evidence_snapshot_readonly(
            self.path,
            limit=limit,
            expected_mission_id=self.mission_id or None,
        )


__all__ = [
    "DECISION_ALLOW",
    "DECISION_DENY",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_RECORDS",
    "EVIDENCE_FILENAME",
    "GENESIS_HASH",
    "NetworkEvidenceError",
    "NetworkEvidenceIntegrityError",
    "NetworkEvidenceLog",
    "NetworkEvidenceWriteError",
    "OUTCOME_EVENT",
    "SCHEMA_VERSION",
    "canonical_json",
    "compute_hash",
    "network_evidence_snapshot_readonly",
    "redact_header_names",
    "replay_network_evidence",
    "verify_network_evidence",
]
