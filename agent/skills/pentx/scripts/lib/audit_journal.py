#!/usr/bin/env python3
"""Append-only, hash-chained evidence audit journal."""

from __future__ import annotations

import copy
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

import findings_schema


SCHEMA_VERSION = 1
AUDIT_FILENAME = "evidence_audit.jsonl"
EVIDENCE_AUDIT_FILENAME = AUDIT_FILENAME
JOURNAL_FILENAME = AUDIT_FILENAME
GENESIS_HASH = "0" * 64

_EVENT_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_RESULT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_ARTIFACT_ID_MAX_LEN = 2048
_DETAILS_MAX_DEPTH = 5
_DETAILS_MAX_ITEMS = 64
_DETAILS_MAX_STRING = 512
_FORBIDDEN_DETAIL_KEYS = frozenset(
    {
        "artifact_content",
        "authorization",
        "body",
        "content",
        "cookie",
        "cookies",
        "header",
        "headers",
        "password",
        "passwd",
        "payload",
        "poc",
        "poc_request",
        "poc_response",
        "raw",
        "raw_content",
        "raw_output",
        "request",
        "response",
        "secret",
        "stderr",
        "stdout",
        "token",
    }
)
_RECORD_FIELDS = frozenset(
    {
        "schema_version",
        "seq",
        "event_type",
        "timestamp",
        "artifact_id",
        "artifact_hash",
        "artifact_sha256",
        "engagement_mode",
        "result",
        "details",
        "prev_hash",
        "hash",
    }
)
_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class AuditJournalError(ValueError):
    """Base class for evidence audit journal failures."""


class IntegrityError(AuditJournalError):
    """Raised when the audit journal chain or schema is invalid."""


class JournalWriteError(AuditJournalError):
    """Raised when an audit event cannot be durably appended."""


AuditIntegrityError = IntegrityError
AuditJournalIntegrityError = IntegrityError
EvidenceAuditIntegrityError = IntegrityError
EvidenceAuditError = AuditJournalError
AuditWriteError = JournalWriteError
AuditJournalWriteError = JournalWriteError
EvidenceAuditWriteError = JournalWriteError


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_hash(record: Mapping[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "hash"}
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


def _check_safe_text(
    value: Any,
    *,
    field: str,
    max_length: int,
    allow_empty: bool = True,
) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise AuditJournalError(f"{field} must be a string")
    if len(value) > max_length:
        raise AuditJournalError(f"{field} is too long")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise AuditJournalError(f"{field} contains control characters")
    if not allow_empty and not value:
        raise AuditJournalError(f"{field} is required")
    if value and findings_schema.find_secret_patterns(value):
        raise AuditJournalError(f"{field} must not contain secrets")
    return value


def _normalize_hash(value: Any, *, field: str) -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        raise AuditJournalError(f"{field} must be a string")
    candidate = value.strip().lower()
    if candidate.startswith("sha256:"):
        candidate = candidate[len("sha256:"):]
    if not _HASH_RE.fullmatch(candidate):
        raise AuditJournalError(f"{field} must be a SHA-256 hex digest")
    return candidate


def _validate_json_details(
    value: Any,
    *,
    depth: int = 0,
) -> Any:
    if depth > _DETAILS_MAX_DEPTH:
        raise AuditJournalError("audit details are nested too deeply")
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise AuditJournalError("audit details contain a non-finite number")
        return value
    if isinstance(value, str):
        return _check_safe_text(
            value,
            field="details value",
            max_length=_DETAILS_MAX_STRING,
        )
    if isinstance(value, (list, tuple)):
        if len(value) > _DETAILS_MAX_ITEMS:
            raise AuditJournalError("audit details list is too large")
        return [
            _validate_json_details(item, depth=depth + 1) for item in value
        ]
    if isinstance(value, Mapping):
        if len(value) > _DETAILS_MAX_ITEMS:
            raise AuditJournalError("audit details object is too large")
        cleaned: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise AuditJournalError("audit detail keys must be strings")
            safe_key = _check_safe_text(
                key,
                field="details key",
                max_length=128,
                allow_empty=False,
            )
            if safe_key.casefold() in _FORBIDDEN_DETAIL_KEYS:
                raise AuditJournalError(
                    "audit details must not contain raw or secret fields"
                )
            cleaned[safe_key] = _validate_json_details(
                item, depth=depth + 1
            )
        return cleaned
    raise AuditJournalError("audit details contain an unsupported value")


def _normalize_record_inputs(
    *,
    event_type: Any,
    artifact_id: Any,
    artifact_hash: Any,
    artifact_sha256: Any,
    engagement_mode: Any,
    result: Any,
    timestamp: Any,
    details: Any,
) -> Dict[str, Any]:
    normalized_event = _check_safe_text(
        event_type,
        field="event_type",
        max_length=128,
        allow_empty=False,
    )
    if _EVENT_TYPE_RE.fullmatch(normalized_event) is None:
        raise AuditJournalError("event_type contains invalid characters")
    normalized_artifact_id = _check_safe_text(
        "" if artifact_id is None else artifact_id,
        field="artifact_id",
        max_length=_ARTIFACT_ID_MAX_LEN,
    )
    normalized_hash = _normalize_hash(artifact_hash, field="artifact_hash")
    secondary_hash = _normalize_hash(
        artifact_sha256, field="artifact_sha256"
    )
    if normalized_hash and secondary_hash and normalized_hash != secondary_hash:
        raise AuditJournalError("artifact_hash and artifact_sha256 disagree")
    normalized_hash = normalized_hash or secondary_hash
    try:
        normalized_mode = findings_schema.normalize_engagement_mode(
            engagement_mode
        )
    except findings_schema.EngagementModeError as exc:
        raise AuditJournalError(str(exc)) from exc
    normalized_result = "ok" if result in (None, "") else _check_safe_text(
        result,
        field="result",
        max_length=128,
        allow_empty=False,
    )
    if _RESULT_RE.fullmatch(normalized_result) is None:
        raise AuditJournalError("result contains invalid characters")
    if timestamp in (None, ""):
        normalized_timestamp = utc_now()
    else:
        normalized_timestamp = _check_safe_text(
            timestamp,
            field="timestamp",
            max_length=64,
            allow_empty=False,
        )
        if not findings_schema._is_utc_timestamp(normalized_timestamp):
            raise AuditJournalError("timestamp must be an ISO-8601 UTC time")
    details_value = {} if details is None else details
    if not isinstance(details_value, Mapping):
        raise AuditJournalError("details must be an object")
    normalized_details = _validate_json_details(dict(details_value))
    return {
        "event_type": normalized_event,
        "artifact_id": normalized_artifact_id,
        "artifact_hash": normalized_hash,
        "artifact_sha256": (
            f"sha256:{normalized_hash}" if normalized_hash else ""
        ),
        "engagement_mode": normalized_mode,
        "result": normalized_result,
        "timestamp": normalized_timestamp,
        "details": normalized_details,
    }


def _validate_record(
    record: Any,
    *,
    line_number: int,
    expected_seq: int,
    expected_prev_hash: str,
    raw_line: bytes,
) -> Dict[str, Any]:
    def fail(reason: str) -> IntegrityError:
        return IntegrityError(
            f"audit journal record {line_number} {reason}"
        )

    if type(record) is not dict:
        raise fail("is not a JSON object")
    if set(record) != _RECORD_FIELDS:
        missing = sorted(_RECORD_FIELDS - set(record))
        extra = sorted(set(record) - _RECORD_FIELDS)
        detail = []
        if missing:
            detail.append("missing: " + ", ".join(missing))
        if extra:
            detail.append("unexpected: " + ", ".join(extra))
        raise fail("has invalid fields (" + "; ".join(detail) + ")")
    if type(record.get("schema_version")) is not int or record.get(
        "schema_version"
    ) != SCHEMA_VERSION:
        raise fail("has an unsupported schema version")
    if type(record.get("seq")) is not int or record.get("seq") != expected_seq:
        raise fail("breaks the sequence")
    try:
        normalized = _normalize_record_inputs(
            event_type=record.get("event_type"),
            artifact_id=record.get("artifact_id"),
            artifact_hash=record.get("artifact_hash"),
            artifact_sha256=record.get("artifact_sha256"),
            engagement_mode=record.get("engagement_mode"),
            result=record.get("result"),
            timestamp=record.get("timestamp"),
            details=record.get("details"),
        )
    except AuditJournalError as exc:
        raise fail(f"is invalid: {exc}") from exc
    for field in (
        "event_type",
        "artifact_id",
        "artifact_hash",
        "artifact_sha256",
        "engagement_mode",
        "result",
        "timestamp",
        "details",
    ):
        if record.get(field) != normalized[field]:
            raise fail(f"has a non-canonical {field}")
    prev_hash = record.get("prev_hash")
    if not isinstance(prev_hash, str) or prev_hash != expected_prev_hash:
        raise fail("breaks the hash chain")
    record_hash = record.get("hash")
    if not isinstance(record_hash, str) or not _HASH_RE.fullmatch(record_hash):
        raise fail("has an invalid hash")
    try:
        canonical = canonical_json(record)
        expected_hash = compute_hash(record)
    except (TypeError, ValueError, OverflowError) as exc:
        raise fail("is not canonical JSON") from exc
    if canonical != raw_line:
        raise fail("is not canonical JSON")
    if not hmac.compare_digest(record_hash, expected_hash):
        raise fail("hash mismatch")
    return record


class EvidenceAuditJournal:
    """Durable append-only hash chain for evidence lifecycle events."""

    def __init__(self, path: Any):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._thread_lock = _thread_lock(self.path)

    def _ensure_path_safe(self) -> None:
        if self.path.is_symlink():
            raise IntegrityError("audit journal must not be a symlink")
        if self.path.exists() and not self.path.is_file():
            raise IntegrityError("audit journal is not a regular file")

    @contextmanager
    def _locked(self, *, exclusive: bool) -> Iterator[None]:
        if exclusive:
            _ensure_private_directory(self.path.parent)
        with self._thread_lock:
            if not exclusive and not self.lock_path.exists():
                yield
                return
            flags = os.O_RDWR if exclusive else os.O_RDONLY
            if exclusive:
                flags |= os.O_CREAT
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(self.lock_path, flags, 0o600)
            except OSError as exc:
                raise AuditJournalError(
                    "audit journal lock cannot be opened"
                ) from exc
            try:
                if exclusive:
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX)
                    except OSError as exc:
                        raise JournalWriteError(
                            "audit journal lock cannot be acquired"
                        ) from exc
                else:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_SH)
                    except OSError as exc:
                        raise AuditJournalError(
                            "audit journal lock cannot be acquired"
                        ) from exc
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)

    def _load_unlocked(self) -> Tuple[List[Dict[str, Any]], str, int]:
        self._ensure_path_safe()
        if not self.path.exists():
            return [], GENESIS_HASH, 0
        try:
            data = self.path.read_bytes()
        except OSError as exc:
            raise AuditJournalError("audit journal is unreadable") from exc
        if not data:
            return [], GENESIS_HASH, 0
        if not data.endswith(b"\n"):
            raise IntegrityError("audit journal has a truncated final record")
        if b"\x00" in data:
            raise IntegrityError("audit journal contains binary data")
        raw_lines = data.split(b"\n")
        raw_lines.pop()
        records: List[Dict[str, Any]] = []
        previous_hash = GENESIS_HASH
        for index, raw_line in enumerate(raw_lines, start=1):
            if raw_line == b"":
                raise IntegrityError(
                    f"audit journal record {index} is empty"
                )
            try:
                text = raw_line.decode("utf-8")
                decoded = json.loads(text)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise IntegrityError(
                    f"audit journal record {index} is not valid JSON"
                ) from exc
            record = _validate_record(
                decoded,
                line_number=index,
                expected_seq=index,
                expected_prev_hash=previous_hash,
                raw_line=raw_line,
            )
            records.append(record)
            previous_hash = record["hash"]
        return records, previous_hash, len(records)

    def _append_unlocked(self, line: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        existed = self.path.exists()
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise JournalWriteError(
                "audit journal cannot be opened for append"
            ) from exc
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            view = memoryview(line)
            written = 0
            while written < len(line):
                chunk = os.write(fd, view[written:])
                if chunk <= 0:
                    raise JournalWriteError(
                        "audit journal write made no progress"
                    )
                written += chunk
            os.fsync(fd)
        except AuditJournalError:
            raise
        except OSError as exc:
            raise JournalWriteError(
                "audit journal cannot be written durably"
            ) from exc
        finally:
            os.close(fd)
        if not existed:
            _fsync_directory(self.path.parent)

    def append_event(
        self,
        event_type: Optional[str] = None,
        *,
        artifact_id: Any = "",
        artifact_hash: Any = None,
        artifact_sha256: Any = None,
        engagement_mode: Any = None,
        result: Any = "ok",
        timestamp: Any = None,
        details: Optional[Mapping[str, Any]] = None,
        operation: Optional[str] = None,
        event: Optional[str] = None,
        outcome: Optional[str] = None,
        mode: Any = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if event_type is None:
            event_type = operation if operation is not None else event
        elif operation is not None and operation != event_type:
            raise AuditJournalError(
                "event_type and operation must agree"
            )
        elif event is not None and event != event_type:
            raise AuditJournalError("event_type and event must agree")
        if outcome is not None:
            if result not in (None, "", "ok") and result != outcome:
                raise AuditJournalError("result and outcome must agree")
            result = outcome
        if mode is not None:
            if engagement_mode is not None:
                raise AuditJournalError(
                    "engagement_mode and mode cannot both be set"
                )
            engagement_mode = mode
        if metadata is not None:
            if details is not None:
                raise AuditJournalError(
                    "details and metadata cannot both be set"
                )
            details = metadata
        normalized = _normalize_record_inputs(
            event_type=event_type,
            artifact_id=artifact_id,
            artifact_hash=artifact_hash,
            artifact_sha256=artifact_sha256,
            engagement_mode=engagement_mode,
            result=result,
            timestamp=timestamp,
            details=details,
        )
        with self._locked(exclusive=True):
            records, last_hash, last_seq = self._load_unlocked()
            record: Dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "seq": last_seq + 1,
                "event_type": normalized["event_type"],
                "timestamp": normalized["timestamp"],
                "artifact_id": normalized["artifact_id"],
                "artifact_hash": normalized["artifact_hash"],
                "artifact_sha256": normalized["artifact_sha256"],
                "engagement_mode": normalized["engagement_mode"],
                "result": normalized["result"],
                "details": normalized["details"],
                "prev_hash": last_hash,
            }
            record["hash"] = compute_hash(record)
            line = canonical_json(record) + b"\n"
            self._append_unlocked(line)
            return copy.deepcopy(record)

    def append(self, event_type: Optional[str] = None, **kwargs: Any) -> Dict[str, Any]:
        return self.append_event(event_type, **kwargs)

    def read_events(self) -> List[Dict[str, Any]]:
        with self._locked(exclusive=False):
            records, _last_hash, _last_seq = self._load_unlocked()
            return copy.deepcopy(records)

    def read(self) -> List[Dict[str, Any]]:
        return self.read_events()

    def verify_chain(self) -> bool:
        self.read_events()
        return True

    def verify(self) -> bool:
        return self.verify_chain()


AuditJournal = EvidenceAuditJournal
EvidenceJournal = EvidenceAuditJournal
EvidenceAuditJournalError = AuditJournalError


def append_event(
    path: Any,
    event_type: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    if isinstance(path, EvidenceAuditJournal):
        return path.append_event(event_type, **kwargs)
    return EvidenceAuditJournal(path).append_event(event_type, **kwargs)


def read_events(path: Any) -> List[Dict[str, Any]]:
    if isinstance(path, EvidenceAuditJournal):
        return path.read_events()
    return EvidenceAuditJournal(path).read_events()


def verify_chain(path: Any) -> bool:
    if isinstance(path, EvidenceAuditJournal):
        return path.verify_chain()
    return EvidenceAuditJournal(path).verify_chain()
