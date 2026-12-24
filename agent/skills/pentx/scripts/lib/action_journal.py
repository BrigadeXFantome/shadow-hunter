#!/usr/bin/env python3
"""Append-only hash-chained action journal for pentx missions."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set
from urllib.parse import urlsplit, urlunsplit


SCHEMA_VERSION = 1
JOURNAL_FILENAME = "actions.jsonl"
GENESIS_HASH = "0" * 64
DECISION_EVENT = "decision"
SETTLEMENT_EVENT = "settlement"
COMPENSATION_EVENT = "compensation"

EXECUTED = "Executed"
SIMULATED = "Simulated"
DENIED = "Denied"
SUSPENDED = "Suspended"
COMPENSATED = "Compensated"
COMPENSATION_FAILED = "Compensation-Failed"
INTEGRITY_ERROR = "Integrity-Error"
FAILED = "Failed"

SETTLEMENT_STATUSES = frozenset(
    {
        EXECUTED,
        SIMULATED,
        DENIED,
        SUSPENDED,
        COMPENSATED,
        COMPENSATION_FAILED,
        INTEGRITY_ERROR,
        FAILED,
    }
)
DECISION_STATUSES = frozenset({"pending", "denied", "suspended"})
COMPENSATION_PHASES = frozenset({"before", "after"})
COMPENSATION_BEFORE_STATUSES = frozenset({"pending"})
COMPENSATION_AFTER_STATUSES = frozenset(
    {COMPENSATED, COMPENSATION_FAILED, SIMULATED, "Not-Restorable"}
)
COMPENSATION_EVENT_STATUSES = (
    COMPENSATION_BEFORE_STATUSES | COMPENSATION_AFTER_STATUSES
)


def _compensation_status_allowed(phase: str, status: str) -> bool:
    if phase == "before":
        return status in COMPENSATION_BEFORE_STATUSES
    if phase == "after":
        return status in COMPENSATION_AFTER_STATUSES
    return False

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class JournalError(Exception):
    """Base class for action journal failures."""


class IntegrityError(JournalError):
    """Raised when the journal hash chain or schema is invalid."""


class JournalWriteError(JournalError):
    """Raised when an event cannot be durably appended."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(payload: Dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def sanitize_target(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        parts = urlsplit(text)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    if "?" in text:
        return text.split("?", 1)[0]
    return text


def compute_hash(payload: Dict[str, Any]) -> str:
    body = {key: value for key, value in payload.items() if key != "hash"}
    return hashlib.sha256(canonical_json(body)).hexdigest()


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


class ActionJournal:
    """Durable, single-writer, hash-chained decision/settlement log."""

    def __init__(
        self,
        path: Any,
        *,
        mission_id: str,
        branch_id: str = "main",
        actor: str = "mission-controller",
    ):
        self.path = Path(path)
        self.mission_id = str(mission_id or "")
        self.branch_id = str(branch_id or "main")
        self.actor = str(actor or "mission-controller")
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._thread_lock = _thread_lock(self.path)
        self._events: List[Dict[str, Any]] = []
        self._event_ids: Set[str] = set()
        self._settled_ids: Set[str] = set()
        self._pending_ids: Set[str] = set()
        self._compensation_started: Set[str] = set()
        self._compensation_finished: Set[str] = set()
        self._last_hash = GENESIS_HASH
        self._valid_size = 0
        self._needs_newline = False
        self.truncated_tail = False
        self._integrity_error: Optional[IntegrityError] = None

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
            os.chmod(self.path, 0o600)

    def _required_fields(self) -> Set[str]:
        return {
            "schema_version",
            "event_id",
            "event_type",
            "mission_id",
            "branch_id",
            "action_id",
            "decision",
            "tier",
            "target",
            "status",
            "timestamp",
            "actor",
            "prev_hash",
            "hash",
        }

    def _validate_event(self, event: Any, line_number: int) -> None:
        if not isinstance(event, dict):
            raise IntegrityError(
                f"journal record {line_number} is not a JSON object"
            )
        missing = self._required_fields() - set(event)
        if missing:
            raise IntegrityError(
                f"journal record {line_number} missing fields: "
                f"{', '.join(sorted(missing))}"
            )
        if int(event.get("schema_version", 0) or 0) != SCHEMA_VERSION:
            raise IntegrityError(
                f"journal record {line_number} has unsupported schema version"
            )
        event_type = str(event.get("event_type", ""))
        if event_type not in (
            DECISION_EVENT,
            SETTLEMENT_EVENT,
            COMPENSATION_EVENT,
        ):
            raise IntegrityError(
                f"journal record {line_number} has invalid event type"
            )
        if self.mission_id and str(event.get("mission_id", "")) != self.mission_id:
            raise IntegrityError(
                f"journal record {line_number} belongs to another mission"
            )
        if event_type == DECISION_EVENT:
            if str(event.get("status", "")) not in DECISION_STATUSES:
                raise IntegrityError(
                    f"journal record {line_number} has invalid decision status"
                )
        elif event_type == SETTLEMENT_EVENT:
            if str(event.get("status", "")) not in SETTLEMENT_STATUSES:
                raise IntegrityError(
                    f"journal record {line_number} has invalid settlement status"
                )
            decision_event_id = str(event.get("decision_event_id", ""))
            if not decision_event_id:
                raise IntegrityError(
                    f"journal record {line_number} has no decision reference"
                )
        else:
            compensation_phase = str(event.get("phase", ""))
            compensation_status = str(event.get("status", ""))
            if compensation_phase not in COMPENSATION_PHASES:
                raise IntegrityError(
                    f"journal record {line_number} has invalid compensation phase"
                )
            if not _compensation_status_allowed(
                compensation_phase, compensation_status
            ):
                raise IntegrityError(
                    f"journal record {line_number} has invalid compensation status"
                )
            if not str(event.get("compensation_id", "")):
                raise IntegrityError(
                    f"journal record {line_number} has no compensation id"
                )
            if not str(event.get("compensation_plan_hash", "")):
                raise IntegrityError(
                    f"journal record {line_number} has no compensation plan hash"
                )
            if "simulation" in event and not isinstance(event["simulation"], bool):
                raise IntegrityError(
                    f"journal record {line_number} has invalid simulation flag"
                )
        expected_hash = compute_hash(event)
        if str(event.get("hash", "")) != expected_hash:
            raise IntegrityError(
                f"journal record {line_number} hash mismatch"
            )
        timestamp = str(event.get("timestamp", ""))
        if not timestamp:
            raise IntegrityError(
                f"journal record {line_number} has no timestamp"
            )

    def _load_unlocked(
        self,
        *,
        truncate_tail: bool,
        enforce_permissions: bool = True,
    ) -> List[Dict[str, Any]]:
        self._events = []
        self._event_ids = set()
        self._settled_ids = set()
        self._pending_ids = set()
        self._compensation_started = set()
        self._compensation_finished = set()
        self._last_hash = GENESIS_HASH
        self._valid_size = 0
        self._needs_newline = False
        self.truncated_tail = False
        if not self.path.exists():
            return []
        if enforce_permissions:
            self._ensure_permissions()
        data = self.path.read_bytes()
        if not data:
            return []
        raw_lines = data.split(b"\n")
        if raw_lines and raw_lines[-1] == b"":
            raw_lines.pop()
        has_final_newline = data.endswith(b"\n")
        offset = 0
        prev_hash = GENESIS_HASH
        for index, raw_line in enumerate(raw_lines, start=1):
            is_last = index == len(raw_lines)
            line_has_newline = not (is_last and not has_final_newline)
            if raw_line == b"":
                if line_has_newline:
                    offset += 1
                continue
            try:
                event = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                if is_last and not has_final_newline:
                    self.truncated_tail = True
                    break
                raise IntegrityError(
                    f"journal record {index} is not valid JSON: {exc}"
                ) from exc
            try:
                self._validate_event(event, index)
                if str(event.get("prev_hash", "")) != prev_hash:
                    raise IntegrityError(
                        f"journal record {index} breaks the hash chain"
                    )
            except IntegrityError:
                if is_last and not has_final_newline:
                    self.truncated_tail = True
                    break
                raise
            event_id = str(event.get("event_id", ""))
            if not event_id:
                raise IntegrityError(
                    f"journal record {index} has no event id"
                )
            if event_id in self._event_ids:
                raise IntegrityError(
                    f"journal record {index} repeats an event id"
                )
            event_type = str(event.get("event_type", ""))
            if event_type == SETTLEMENT_EVENT:
                decision_event_id = str(event.get("decision_event_id", ""))
                if decision_event_id not in self._event_ids:
                    raise IntegrityError(
                        f"journal record {index} references unknown decision"
                    )
                if decision_event_id in self._settled_ids:
                    raise IntegrityError(
                        f"journal record {index} settles a decision twice"
                    )
                self._settled_ids.add(decision_event_id)
                self._pending_ids.discard(decision_event_id)
            elif event_type == COMPENSATION_EVENT:
                compensation_id = str(event.get("compensation_id", ""))
                phase = str(event.get("phase", ""))
                if phase == "before":
                    if compensation_id in self._compensation_started:
                        raise IntegrityError(
                            f"journal record {index} starts compensation twice"
                        )
                    self._compensation_started.add(compensation_id)
                else:
                    if compensation_id not in self._compensation_started:
                        raise IntegrityError(
                            f"journal record {index} finishes unknown compensation"
                        )
                    if compensation_id in self._compensation_finished:
                        raise IntegrityError(
                            f"journal record {index} finishes compensation twice"
                        )
                    self._compensation_finished.add(compensation_id)
            elif str(event.get("status", "")) == "pending":
                self._pending_ids.add(event_id)
            self._event_ids.add(event_id)
            self._events.append(event)
            prev_hash = str(event["hash"])
            if line_has_newline:
                offset += len(raw_line) + 1
            else:
                offset = len(data)
                self._needs_newline = True
        self._last_hash = prev_hash
        self._valid_size = offset
        if self.truncated_tail and truncate_tail:
            with self.path.open("r+b") as handle:
                handle.truncate(self._valid_size)
                handle.flush()
                os.fsync(handle.fileno())
        return self._events

    def _load(self, *, truncate_tail: bool) -> List[Dict[str, Any]]:
        try:
            with self._locked():
                return self._load_unlocked(truncate_tail=truncate_tail)
        except IntegrityError as exc:
            self._integrity_error = exc
            raise

    def replay(self) -> List[Dict[str, Any]]:
        """Return all complete events in order, validating the hash chain."""
        return [dict(event) for event in self._load(truncate_tail=False)]

    def replay_readonly(self) -> List[Dict[str, Any]]:
        """Validate and return complete events without locks or writes."""
        events = self._load_unlocked(
            truncate_tail=False,
            enforce_permissions=False,
        )
        return [dict(event) for event in events]

    def verify(self) -> int:
        """Validate the journal and return the number of complete events."""
        return len(self.replay())

    @property
    def events(self) -> List[Dict[str, Any]]:
        self.replay()
        return [dict(event) for event in self._events]

    @property
    def pending_decisions(self) -> List[Dict[str, Any]]:
        self.replay()
        return [
            dict(event)
            for event in self._events
            if event.get("event_id") in self._pending_ids
        ]

    @property
    def settled_decision_ids(self) -> Set[str]:
        self.replay()
        return set(self._settled_ids)

    def _new_event(
        self,
        *,
        event_type: str,
        action_id: str,
        decision: str,
        tier: str,
        target: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "event_id": uuid.uuid4().hex,
            "event_type": event_type,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "action_id": str(action_id),
            "decision": str(decision),
            "tier": str(tier),
            "target": sanitize_target(target),
            "status": str(status),
            "timestamp": utc_now(),
            "actor": self.actor,
            "details": dict(details or {}),
        }

    def record_decision(
        self,
        *,
        action_id: str,
        decision: str,
        tier: str,
        target: str,
        status: str = "pending",
        action_fingerprint: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if status not in DECISION_STATUSES:
            raise ValueError(f"invalid decision status: {status}")
        payload = self._new_event(
            event_type=DECISION_EVENT,
            action_id=action_id,
            decision=decision,
            tier=tier,
            target=target,
            status=status,
            details=details,
        )
        payload["action_fingerprint"] = str(action_fingerprint)
        return self._append(payload)

    def record_settlement(
        self,
        *,
        decision_event_id: str,
        action_id: str,
        decision: str,
        tier: str,
        target: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if status not in SETTLEMENT_STATUSES:
            raise ValueError(f"invalid settlement status: {status}")
        payload = self._new_event(
            event_type=SETTLEMENT_EVENT,
            action_id=action_id,
            decision=decision,
            tier=tier,
            target=target,
            status=status,
            details=details,
        )
        payload["decision_event_id"] = str(decision_event_id)
        return self._append(payload)

    def record_compensation(
        self,
        *,
        compensation_id: str,
        action_id: str,
        phase: str,
        target: str,
        status: str = "pending",
        tier: str = "N/A",
        decision: str = "compensate",
        compensation_plan_hash: str = "",
        simulation: bool = False,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if phase not in COMPENSATION_PHASES:
            raise ValueError(f"invalid compensation phase: {phase}")
        if status not in COMPENSATION_EVENT_STATUSES:
            raise ValueError(f"invalid compensation status: {status}")
        if not _compensation_status_allowed(phase, status):
            raise ValueError(
                f"invalid compensation status {status!r} for phase {phase!r}"
            )
        raw_comp_id = str(compensation_id or "")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_comp_id):
            raise ValueError("compensation_id is invalid")
        comp_id = raw_comp_id.strip()
        if not comp_id:
            raise ValueError("compensation_id must be non-empty")
        if len(comp_id) > 128:
            raise ValueError("compensation_id is invalid")
        raw_plan_hash = str(compensation_plan_hash or "")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_plan_hash):
            raise ValueError("compensation_plan_hash is invalid")
        plan_hash = raw_plan_hash.strip()
        if not plan_hash:
            raise ValueError("compensation_plan_hash must be non-empty")
        if len(plan_hash) > 256:
            raise ValueError("compensation_plan_hash is invalid")
        payload = self._new_event(
            event_type=COMPENSATION_EVENT,
            action_id=action_id,
            decision=decision,
            tier=tier,
            target=target,
            status=status,
            details=details,
        )
        payload["compensation_id"] = comp_id
        payload["phase"] = phase
        payload["compensation_plan_hash"] = plan_hash
        payload["simulation"] = bool(simulation)
        return self._append(payload)

    def _append(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self._integrity_error is not None:
            raise self._integrity_error
        payload = dict(payload)
        payload.pop("hash", None)
        payload.pop("prev_hash", None)
        with self._locked():
            try:
                self._load_unlocked(truncate_tail=True)
            except IntegrityError as exc:
                self._integrity_error = exc
                raise
            if payload.get("event_type") == SETTLEMENT_EVENT:
                decision_event_id = str(payload.get("decision_event_id", ""))
                if decision_event_id not in self._event_ids:
                    raise JournalWriteError(
                        f"unknown decision event: {decision_event_id}"
                    )
                if decision_event_id in self._settled_ids:
                    raise JournalWriteError(
                        f"decision already settled: {decision_event_id}"
                    )
            if payload.get("event_type") == COMPENSATION_EVENT:
                comp_id = str(payload.get("compensation_id", ""))
                phase = str(payload.get("phase", ""))
                if phase == "before" and comp_id in self._compensation_started:
                    raise JournalWriteError(
                        f"compensation already started: {comp_id}"
                    )
                if phase == "after":
                    if comp_id not in self._compensation_started:
                        raise JournalWriteError(
                            f"unknown compensation: {comp_id}"
                        )
                    if comp_id in self._compensation_finished:
                        raise JournalWriteError(
                            f"compensation already finished: {comp_id}"
                        )
            payload["prev_hash"] = self._last_hash
            payload["hash"] = compute_hash(payload)
            prefix = b"\n" if self._needs_newline else b""
            line = prefix + canonical_json(payload) + b"\n"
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
                            raise OSError("short journal write")
                        written += count
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if created:
                    _fsync_directory(self.path.parent)
            except OSError as exc:
                raise JournalWriteError(
                    f"failed to append action journal: {exc}"
                ) from exc
            event = dict(payload)
            self._events.append(event)
            self._event_ids.add(str(event["event_id"]))
            if event.get("event_type") == SETTLEMENT_EVENT:
                decision_event_id = str(event["decision_event_id"])
                self._settled_ids.add(decision_event_id)
                self._pending_ids.discard(decision_event_id)
            elif event.get("event_type") == COMPENSATION_EVENT:
                comp_id = str(event.get("compensation_id", ""))
                if event.get("phase") == "before":
                    self._compensation_started.add(comp_id)
                else:
                    self._compensation_finished.add(comp_id)
            elif str(event.get("status", "")) == "pending":
                self._pending_ids.add(str(event["event_id"]))
            self._last_hash = str(event["hash"])
            self._valid_size = self.path.stat().st_size
            self._needs_newline = False
            self.truncated_tail = False
            return dict(event)
