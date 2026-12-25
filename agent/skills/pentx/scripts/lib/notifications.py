#!/usr/bin/env python3
"""Durable, deduplicated, hash-chained safety notifications for pentx missions."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

import findings_schema


SCHEMA_VERSION = 1
NOTIFICATIONS_FILENAME = "notifications.jsonl"
ACKS_FILENAME = "notification-acks.json"
GENESIS_HASH = "0" * 64
MAX_MESSAGE_LENGTH = 512
MAX_DETAILS_BYTES = 8192
EVENT_TYPES = frozenset(
    {
        "suspension",
        "integrity",
        "compensation_failure",
        "budget_exhausted",
        "mode_changed",
    }
)
SEVERITIES = frozenset({"info", "warning", "critical"})

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class NotificationError(ValueError):
    """Base class for durable notification failures."""


class NotificationIntegrityError(NotificationError):
    """Raised when the notification ledger or ack state is corrupted."""


class NotificationWriteError(NotificationError):
    """Raised when a notification cannot be durably written."""


class NotificationConflict(NotificationError):
    """Raised when a deduplication key is reused with different content."""


class NotificationNotFound(NotificationError):
    """Raised when an acknowledgement targets an unknown notification."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=str,
    ).encode("utf-8")


def _timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        observed = value
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=timezone.utc)
        return observed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if value is None:
        return utc_now()
    return str(value)


def notification_id_for(mission_id: str, dedupe_key: str) -> str:
    material = f"{str(mission_id or '')}|{str(dedupe_key or '')}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_event_hash(event: Mapping[str, Any]) -> str:
    body = {key: value for key, value in event.items() if key != "hash"}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _clean_message(value: Any) -> str:
    text = findings_schema.redact_text(str(value or "")).replace("\r", " ").replace("\n", " ")
    text = " ".join(text.split())
    if len(text) > MAX_MESSAGE_LENGTH:
        text = text[: MAX_MESSAGE_LENGTH - 1] + "…"
    return text


def _clean_details(value: Any) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise NotificationWriteError("notification details must be a mapping")
    try:
        redacted = findings_schema.redact_data(dict(value))
        encoded = json.dumps(
            redacted,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
            default=str,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise NotificationWriteError(f"notification details are invalid: {exc}") from exc
    if len(encoded) > MAX_DETAILS_BYTES:
        raise NotificationWriteError("notification details exceed the size limit")
    if not isinstance(redacted, dict):
        raise NotificationWriteError("notification details must remain an object")
    return redacted


def default_notification_path(mission_dir: Any) -> Path:
    return Path(mission_dir) / NOTIFICATIONS_FILENAME


def default_ack_path(notification_path: Any) -> Path:
    return Path(notification_path).with_name(ACKS_FILENAME)


def _required_fields() -> frozenset:
    return frozenset(
        {
            "schema_version",
            "notification_id",
            "event_type",
            "severity",
            "message",
            "created_at",
            "mission_id",
            "branch_id",
            "action_id",
            "reason_code",
            "dedupe_key",
            "details",
            "prev_hash",
            "hash",
        }
    )


class NotificationStore:
    """Append-only notification outbox with a separate atomic acknowledgement map."""

    def __init__(
        self,
        path: Any,
        *,
        mission_id: str = "",
        clock: Optional[Callable[[], Any]] = None,
        ack_path: Optional[Any] = None,
    ):
        self.path = Path(path)
        self.ack_path = (
            Path(ack_path) if ack_path is not None else default_ack_path(self.path)
        )
        self.mission_id = str(mission_id or "")
        self.clock = clock or utc_now
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._thread_lock = _thread_lock(self.path)
        self.truncated_tail = False

    @classmethod
    def for_mission_dir(
        cls,
        mission_dir: Any,
        *,
        mission_id: str = "",
        clock: Optional[Callable[[], Any]] = None,
    ) -> "NotificationStore":
        return cls(
            default_notification_path(mission_dir),
            mission_id=mission_id,
            clock=clock,
        )

    def _locked(self):
        return _FileLock(self.lock_path, self._thread_lock)

    def _ensure_permissions(self) -> None:
        if self.path.exists():
            os.chmod(self.path, 0o600)

    def _validate_event(self, event: Any, line_number: int) -> None:
        if not isinstance(event, dict):
            raise NotificationIntegrityError(
                f"notification record {line_number} is not a JSON object"
            )
        missing = _required_fields() - set(event)
        if missing:
            raise NotificationIntegrityError(
                f"notification record {line_number} missing fields: "
                f"{', '.join(sorted(missing))}"
            )
        if int(event.get("schema_version", 0) or 0) != SCHEMA_VERSION:
            raise NotificationIntegrityError(
                f"notification record {line_number} has unsupported schema version"
            )
        if str(event.get("event_type", "")) not in EVENT_TYPES:
            raise NotificationIntegrityError(
                f"notification record {line_number} has invalid event type"
            )
        if str(event.get("severity", "")) not in SEVERITIES:
            raise NotificationIntegrityError(
                f"notification record {line_number} has invalid severity"
            )
        if not str(event.get("message", "")).strip():
            raise NotificationIntegrityError(
                f"notification record {line_number} has no message"
            )
        if not str(event.get("created_at", "")).strip():
            raise NotificationIntegrityError(
                f"notification record {line_number} has no timestamp"
            )
        if not str(event.get("dedupe_key", "")).strip():
            raise NotificationIntegrityError(
                f"notification record {line_number} has no dedupe key"
            )
        if not isinstance(event.get("details"), dict):
            raise NotificationIntegrityError(
                f"notification record {line_number} details must be an object"
            )
        if self.mission_id and str(event.get("mission_id", "")) != self.mission_id:
            raise NotificationIntegrityError(
                f"notification record {line_number} belongs to another mission"
            )
        expected_id = notification_id_for(
            str(event.get("mission_id", "")),
            str(event.get("dedupe_key", "")),
        )
        if str(event.get("notification_id", "")) != expected_id:
            raise NotificationIntegrityError(
                f"notification record {line_number} has an invalid notification id"
            )
        if str(event.get("hash", "")) != compute_event_hash(event):
            raise NotificationIntegrityError(
                f"notification record {line_number} hash mismatch"
            )
        try:
            canonical_json(event)
        except (TypeError, ValueError) as exc:
            raise NotificationIntegrityError(
                f"notification record {line_number} is not canonical JSON: {exc}"
            ) from exc

    def _load_unlocked(
        self,
        *,
        repair_tail: bool,
        readonly: bool,
    ) -> List[Dict[str, Any]]:
        self.truncated_tail = False
        if not self.path.exists():
            return []
        if not readonly:
            self._ensure_permissions()
        data = self.path.read_bytes()
        if not data:
            return []
        raw_lines = data.split(b"\n")
        if raw_lines and raw_lines[-1] == b"":
            raw_lines.pop()
        has_final_newline = data.endswith(b"\n")
        events: List[Dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_keys: set[str] = set()
        prev_hash = GENESIS_HASH
        valid_size = 0
        for index, raw_line in enumerate(raw_lines, start=1):
            is_last = index == len(raw_lines)
            line_has_newline = not (is_last and not has_final_newline)
            if raw_line == b"":
                if line_has_newline:
                    valid_size += 1
                continue
            try:
                event = json.loads(raw_line.decode("utf-8"))
                self._validate_event(event, index)
                if str(event.get("prev_hash", "")) != prev_hash:
                    raise NotificationIntegrityError(
                        f"notification record {index} breaks the hash chain"
                    )
            except (UnicodeDecodeError, json.JSONDecodeError, NotificationIntegrityError) as exc:
                if is_last and not has_final_newline and repair_tail:
                    self.truncated_tail = True
                    break
                if isinstance(exc, NotificationIntegrityError):
                    raise
                raise NotificationIntegrityError(
                    f"notification record {index} is invalid: {exc}"
                ) from exc
            event_id = str(event["notification_id"])
            dedupe_key = str(event["dedupe_key"])
            if event_id in seen_ids or dedupe_key in seen_keys:
                if is_last and not has_final_newline and repair_tail:
                    self.truncated_tail = True
                    break
                raise NotificationIntegrityError(
                    f"notification record {index} duplicates an existing event"
                )
            seen_ids.add(event_id)
            seen_keys.add(dedupe_key)
            events.append(event)
            prev_hash = str(event["hash"])
            if line_has_newline:
                valid_size += len(raw_line) + 1
            else:
                valid_size = len(data)
        if self.truncated_tail and repair_tail and not readonly:
            with self.path.open("r+b") as handle:
                handle.truncate(valid_size)
                handle.flush()
                os.fsync(handle.fileno())
        return events

    def verify(self) -> int:
        with self._locked():
            return len(self._load_unlocked(repair_tail=False, readonly=True))

    def events(self) -> List[Dict[str, Any]]:
        with self._locked():
            return [
                dict(event)
                for event in self._load_unlocked(repair_tail=False, readonly=True)
            ]

    def _ack_state_unlocked(self, *, readonly: bool) -> Dict[str, Any]:
        empty = {"schema_version": SCHEMA_VERSION, "mission_id": self.mission_id, "acked": {}}
        if not self.ack_path.exists():
            return empty
        try:
            raw = json.loads(self.ack_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise NotificationIntegrityError(
                f"notification acknowledgement state is invalid: {exc}"
            ) from exc
        if not isinstance(raw, dict):
            raise NotificationIntegrityError(
                "notification acknowledgement state must be an object"
            )
        if int(raw.get("schema_version", 0) or 0) != SCHEMA_VERSION:
            raise NotificationIntegrityError(
                "notification acknowledgement state has unsupported schema version"
            )
        acked = raw.get("acked")
        if not isinstance(acked, dict):
            raise NotificationIntegrityError(
                "notification acknowledgement state has no ack map"
            )
        stored_mission = str(raw.get("mission_id", ""))
        if self.mission_id and stored_mission and stored_mission != self.mission_id:
            raise NotificationIntegrityError(
                "notification acknowledgement state belongs to another mission"
            )
        for key, value in acked.items():
            if not isinstance(value, dict):
                raise NotificationIntegrityError(
                    "notification acknowledgement entry must be an object"
                )
            if not str(value.get("acked_at", "")).strip():
                raise NotificationIntegrityError(
                    "notification acknowledgement entry has no timestamp"
                )
            if not str(value.get("actor", "")).strip():
                raise NotificationIntegrityError(
                    "notification acknowledgement entry has no actor"
                )
        return {
            "schema_version": SCHEMA_VERSION,
            "mission_id": self.mission_id or stored_mission,
            "acked": {
                str(key): dict(value)
                for key, value in acked.items()
            },
        }

    def _write_ack_state_unlocked(self, payload: Mapping[str, Any]) -> None:
        self.ack_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.ack_path.with_name(f".{self.ack_path.name}.{uuid.uuid4().hex}.tmp")
        data = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.ack_path)
            os.chmod(self.ack_path, 0o600)
            _fsync_directory(self.ack_path.parent)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

    def _rows_unlocked(
        self,
        events: List[Dict[str, Any]],
        ack_state: Mapping[str, Any],
        *,
        unacked_only: bool = False,
    ) -> List[Dict[str, Any]]:
        acked_map = ack_state.get("acked") if isinstance(ack_state.get("acked"), Mapping) else {}
        rows: List[Dict[str, Any]] = []
        for event in events:
            notification_id = str(event.get("notification_id", ""))
            ack = acked_map.get(notification_id) if isinstance(acked_map, Mapping) else None
            if unacked_only and ack is not None:
                continue
            row = dict(event)
            row["acked"] = ack is not None
            row["acked_at"] = str(ack.get("acked_at", "")) if isinstance(ack, Mapping) else ""
            row["acked_by"] = str(ack.get("actor", "")) if isinstance(ack, Mapping) else ""
            rows.append(row)
        return rows

    def list_events(self, *, unacked_only: bool = False) -> List[Dict[str, Any]]:
        with self._locked():
            events = self._load_unlocked(repair_tail=False, readonly=True)
            ack_state = self._ack_state_unlocked(readonly=True)
            return self._rows_unlocked(events, ack_state, unacked_only=unacked_only)

    def list_readonly(self, *, unacked_only: bool = False) -> List[Dict[str, Any]]:
        events = self._load_unlocked(repair_tail=False, readonly=True)
        ack_state = self._ack_state_unlocked(readonly=True)
        return self._rows_unlocked(events, ack_state, unacked_only=unacked_only)

    def append(
        self,
        *,
        event_type: str,
        dedupe_key: str,
        message: str,
        severity: str = "warning",
        mission_id: Optional[str] = None,
        branch_id: str = "main",
        action_id: str = "",
        reason_code: str = "",
        details: Optional[Mapping[str, Any]] = None,
        created_at: Optional[Any] = None,
    ) -> Dict[str, Any]:
        kind = str(event_type or "").strip().lower()
        if kind not in EVENT_TYPES:
            raise NotificationWriteError(f"unsupported notification event type: {event_type}")
        level = str(severity or "warning").strip().lower()
        if level not in SEVERITIES:
            raise NotificationWriteError(f"unsupported notification severity: {severity}")
        key = str(dedupe_key or "").strip()
        if not key:
            raise NotificationWriteError("notification dedupe key is required")
        resolved_mission = str(mission_id if mission_id is not None else self.mission_id)
        if self.mission_id and resolved_mission and resolved_mission != self.mission_id:
            raise NotificationWriteError("notification mission id mismatch")
        clean_message = _clean_message(message)
        if not clean_message:
            raise NotificationWriteError("notification message is required")
        clean_details = _clean_details(details)
        created = _timestamp(created_at if created_at is not None else self.clock())
        with self._locked():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            events = self._load_unlocked(repair_tail=True, readonly=False)
            notification_id = notification_id_for(resolved_mission, key)
            for existing in events:
                if str(existing.get("dedupe_key", "")) != key:
                    continue
                if (
                    str(existing.get("event_type", "")) == kind
                    and str(existing.get("severity", "")) == level
                    and str(existing.get("message", "")) == clean_message
                    and str(existing.get("branch_id", "")) == str(branch_id or "")
                    and str(existing.get("action_id", "")) == str(action_id or "")
                    and str(existing.get("reason_code", "")) == str(reason_code or "")
                    and existing.get("details") == clean_details
                    and str(existing.get("mission_id", "")) == resolved_mission
                ):
                    return dict(existing)
                raise NotificationConflict(
                    f"notification dedupe key {key!r} was reused with different content"
                )
            payload: Dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "notification_id": notification_id,
                "event_type": kind,
                "severity": level,
                "message": clean_message,
                "created_at": created,
                "mission_id": resolved_mission,
                "branch_id": str(branch_id or ""),
                "action_id": str(action_id or ""),
                "reason_code": str(reason_code or ""),
                "dedupe_key": key,
                "details": clean_details,
                "prev_hash": str(events[-1]["hash"]) if events else GENESIS_HASH,
            }
            payload["hash"] = compute_event_hash(payload)
            canonical = canonical_json(payload).decode("utf-8")
            if findings_schema.contains_secret(canonical):
                raise NotificationWriteError(
                    "notification still contains secret material after redaction"
                )
            is_new = not self.path.exists()
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    with os.fdopen(fd, "a", encoding="utf-8") as handle:
                        handle.write(canonical + "\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(self.path, 0o600)
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
            except OSError as exc:
                raise NotificationWriteError(
                    f"cannot append notification: {exc}"
                ) from exc
            if is_new or self.truncated_tail:
                _fsync_directory(self.path.parent)
            return dict(payload)

    def ack(self, notification_ids: Iterable[str], *, actor: str) -> Dict[str, Any]:
        actor_name = str(actor or "").strip()
        if not actor_name:
            raise NotificationWriteError("notification acknowledgement actor is required")
        requested = [str(item or "").strip() for item in notification_ids]
        requested = [item for item in requested if item]
        if not requested:
            raise NotificationWriteError("no notification id supplied")
        with self._locked():
            events = self._load_unlocked(repair_tail=False, readonly=True)
            known = {str(event.get("notification_id", "")) for event in events}
            unknown = [item for item in requested if item not in known]
            if unknown:
                raise NotificationNotFound(
                    f"unknown notification id: {unknown[0]}"
                )
            ack_state = self._ack_state_unlocked(readonly=True)
            acked_map = dict(ack_state.get("acked") or {})
            now = _timestamp(self.clock())
            newly_acked: List[str] = []
            for notification_id in requested:
                if notification_id in acked_map:
                    continue
                acked_map[notification_id] = {
                    "acked_at": now,
                    "actor": actor_name,
                }
                newly_acked.append(notification_id)
            updated = {
                "schema_version": SCHEMA_VERSION,
                "mission_id": self.mission_id or str(ack_state.get("mission_id", "")),
                "acked": acked_map,
            }
            self._write_ack_state_unlocked(updated)
            rows = self._rows_unlocked(events, updated)
            return {
                "acked": newly_acked,
                "count": len(newly_acked),
                "notifications": rows,
            }

    def ack_all(self, *, actor: str) -> Dict[str, Any]:
        actor_name = str(actor or "").strip()
        if not actor_name:
            raise NotificationWriteError("notification acknowledgement actor is required")
        with self._locked():
            events = self._load_unlocked(repair_tail=False, readonly=True)
            notification_ids = [
                str(event.get("notification_id", "")) for event in events
            ]
        if not notification_ids:
            return {"acked": [], "count": 0, "notifications": []}
        return self.ack(notification_ids, actor=actor_name)


class _FileLock:
    def __init__(self, path: Path, thread_lock: threading.RLock):
        self.path = path
        self.thread_lock = thread_lock
        self.handle: Optional[Any] = None

    def __enter__(self) -> "_FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.thread_lock.acquire()
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except Exception:
                os.close(fd)
                raise
            self.handle = os.fdopen(fd, "a+")
        except Exception:
            self.thread_lock.release()
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        handle = self.handle
        self.handle = None
        try:
            if handle is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                finally:
                    handle.close()
        finally:
            self.thread_lock.release()


def emit_notification(
    mission_dir: Any,
    *,
    mission_id: str,
    event_type: str,
    dedupe_key: str,
    message: str,
    severity: str = "warning",
    branch_id: str = "main",
    action_id: str = "",
    reason_code: str = "",
    details: Optional[Mapping[str, Any]] = None,
    clock: Optional[Callable[[], Any]] = None,
) -> Dict[str, Any]:
    store = NotificationStore.for_mission_dir(
        mission_dir,
        mission_id=mission_id,
        clock=clock,
    )
    return store.append(
        event_type=event_type,
        dedupe_key=dedupe_key,
        message=message,
        severity=severity,
        mission_id=mission_id,
        branch_id=branch_id,
        action_id=action_id,
        reason_code=reason_code,
        details=details,
    )


def inspect_notifications_readonly(
    path: Any,
    *,
    mission_id: str = "",
    ack_path: Optional[Any] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    store = NotificationStore(path, mission_id=mission_id, ack_path=ack_path)
    errors: List[str] = []
    events: List[Dict[str, Any]] = []
    ack_state: Mapping[str, Any] = {"acked": {}}
    try:
        events = store._load_unlocked(repair_tail=False, readonly=True)
    except Exception as exc:
        errors.append(str(exc))
    try:
        ack_state = store._ack_state_unlocked(readonly=True)
    except Exception as exc:
        errors.append(str(exc))
    if errors:
        return [], errors
    return store._rows_unlocked(events, ack_state), errors
