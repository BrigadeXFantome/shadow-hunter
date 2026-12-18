#!/usr/bin/env python3
"""Atomic, journaled risk budget reservations for pentx missions and branches."""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Set, Tuple

from execution_policy import ImpactClass, impact_for_action


SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
JOURNAL_FILENAME = "risk-budget.jsonl"
DEFAULT_TTL_SECONDS = 300.0

RESERVED = "reserved"
SETTLED = "settled"
RELEASED = "released"
EXPIRED = "expired"
INVALIDATED = "invalidated"

RESERVATION_EVENT = "reservation"
SETTLEMENT_EVENT = "settlement"
RELEASE_EVENT = "release"
EXPIRATION_EVENT = "expiration"
CONFIGURE_EVENT = "configure"
RECONFIGURE_EVENT = "reconfigure"
RESET_EVENT = "reset"
DETECTION_EVENT = "detection"

_EVENT_TYPES = frozenset(
    {
        RESERVATION_EVENT,
        SETTLEMENT_EVENT,
        RELEASE_EVENT,
        EXPIRATION_EVENT,
        CONFIGURE_EVENT,
        RECONFIGURE_EVENT,
        RESET_EVENT,
        DETECTION_EVENT,
    }
)

_REQUIRED_EVENT_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "event_type",
        "mission_id",
        "branch_id",
        "timestamp",
        "actor",
        "policy_version",
        "epoch",
        "prev_hash",
        "hash",
        "details",
    }
)

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class BudgetError(Exception):
    """Base class for risk budget failures."""

    reason_code = "budget_error"


class BudgetExceeded(BudgetError):
    """Raised when a reservation or settlement would exceed a budget limit."""

    reason_code = "budget_exceeded"

    def __init__(
        self,
        message: str,
        *,
        reason: str = "budget_exceeded",
        requested: Any = None,
        limit: Any = None,
        reserved: Any = None,
    ):
        super().__init__(message)
        self.reason = reason
        self.requested = requested
        self.limit = limit
        self.reserved = reserved


class BudgetReservationError(BudgetError):
    """Raised when a reservation is unknown, expired, or in a bad state."""

    reason_code = "budget_reservation_invalid"


class ReservationNotFound(BudgetReservationError):
    pass


class ReservationExpired(BudgetReservationError):
    pass


class ReservationStateError(BudgetReservationError):
    pass


class BudgetIntegrityError(BudgetError):
    """Raised when the budget ledger is corrupt or fails validation."""

    reason_code = "budget_integrity_error"

    def __init__(self, message: str):
        text = str(message)
        if "Integrity-Error" not in text:
            text = f"Integrity-Error: {text}"
        super().__init__(text)


class BudgetConfigError(BudgetError):
    """Raised when budget configuration values are malformed."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_time(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_time(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise BudgetConfigError(f"invalid budget timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def compute_hash(payload: Mapping[str, Any]) -> str:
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


def _require_int(value: Any, name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BudgetConfigError(f"{name} must be an integer")
    if value < minimum:
        raise BudgetConfigError(f"{name} must be >= {minimum}")
    return int(value)


def _require_non_negative_number(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise BudgetConfigError(f"{name} must be a number")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise BudgetConfigError(f"{name} must be a number") from exc
    if not math.isfinite(number) or number < 0.0:
        raise BudgetConfigError(f"{name} must be a non-negative finite number")
    return number


def _require_score(value: Any, name: str = "detection_score") -> float:
    if isinstance(value, bool):
        raise BudgetConfigError(f"{name} must be between 0 and 1")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise BudgetConfigError(f"{name} must be between 0 and 1") from exc
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise BudgetConfigError(f"{name} must be between 0 and 1")
    return number


@dataclass(frozen=True)
class BudgetLimits:
    requests: int = 100
    concurrency: int = 1
    detection_score_max: float = 1.0
    destructive_potential: float = 1.0
    expires_at: str = ""

    def __post_init__(self) -> None:
        _require_int(self.requests, "requests", minimum=0)
        _require_int(self.concurrency, "concurrency", minimum=1)
        _require_score(self.detection_score_max, "detection_score_max")
        _require_non_negative_number(
            self.destructive_potential, "destructive_potential"
        )
        if self.expires_at:
            _parse_time(self.expires_at)

    @classmethod
    def from_mandate(cls, mandate: Any) -> "BudgetLimits":
        if isinstance(mandate, Mapping):
            if "budget" in mandate:
                budget = mandate.get("budget")
                expires_at = mandate.get("expires_at", "")
            else:
                budget = mandate
                expires_at = ""
        else:
            budget = getattr(mandate, "budget", {}) or {}
            expires_at = getattr(mandate, "expires_at", "") or ""
        if not isinstance(budget, Mapping):
            raise BudgetConfigError("mandate budget must be an object")
        destructive = budget.get(
            "destructive_potential",
            budget.get("destructive_potential_max", 1.0),
        )
        return cls(
            requests=budget.get("requests", 0),
            concurrency=budget.get("concurrency", 1),
            detection_score_max=budget.get("detection_score_max", 1.0),
            destructive_potential=destructive,
            expires_at=str(expires_at or ""),
        )

    @classmethod
    def from_value(cls, value: Any) -> "BudgetLimits":
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            return cls(
                requests=value.get("requests", 100),
                concurrency=value.get("concurrency", 1),
                detection_score_max=value.get("detection_score_max", 1.0),
                destructive_potential=value.get(
                    "destructive_potential",
                    value.get("destructive_potential_max", 1.0),
                ),
                expires_at=str(value.get("expires_at", "") or ""),
            )
        raise BudgetConfigError("limits must be a BudgetLimits or mapping")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requests": int(self.requests),
            "concurrency": int(self.concurrency),
            "detection_score_max": float(self.detection_score_max),
            "destructive_potential": float(self.destructive_potential),
            "expires_at": str(self.expires_at or ""),
        }


@dataclass(frozen=True)
class BudgetEstimate:
    requests: int = 1
    concurrency: int = 1
    destructive_potential: float = 0.0
    detection_score: Optional[float] = None

    def __post_init__(self) -> None:
        _require_int(self.requests, "requests", minimum=0)
        _require_int(self.concurrency, "concurrency", minimum=1)
        _require_non_negative_number(
            self.destructive_potential, "destructive_potential"
        )
        if self.detection_score is not None:
            _require_score(self.detection_score, "detection_score")

    @classmethod
    def from_value(cls, value: Any = None, **overrides: Any) -> "BudgetEstimate":
        data: Dict[str, Any]
        if isinstance(value, cls):
            data = value.to_dict()
        elif isinstance(value, Mapping):
            data = {
                "requests": value.get("requests"),
                "concurrency": value.get("concurrency"),
                "destructive_potential": value.get(
                    "destructive_potential",
                    value.get("destructive"),
                ),
                "detection_score": value.get("detection_score"),
            }
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            data = {
                "requests": value,
                "concurrency": None,
                "destructive_potential": None,
                "detection_score": None,
            }
        elif value is None:
            data = {
                "requests": None,
                "concurrency": None,
                "destructive_potential": None,
                "detection_score": None,
            }
        else:
            raise BudgetConfigError("budget estimate is invalid")
        for key, item in overrides.items():
            if item is not None:
                data[key] = item
        return cls(
            requests=1 if data.get("requests") is None else data["requests"],
            concurrency=1 if data.get("concurrency") is None else data["concurrency"],
            destructive_potential=(
                0.0
                if data.get("destructive_potential") is None
                else data["destructive_potential"]
            ),
            detection_score=data.get("detection_score"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requests": int(self.requests),
            "concurrency": int(self.concurrency),
            "destructive_potential": float(self.destructive_potential),
            "detection_score": (
                None
                if self.detection_score is None
                else float(self.detection_score)
            ),
        }


@dataclass
class BudgetReservation:
    reservation_id: str
    mission_id: str
    branch_id: str
    requests: int
    concurrency: int
    destructive_potential: float
    reserved_at: str
    expires_at: str
    policy_version: str
    epoch: int
    state: str = RESERVED
    action: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    settled_at: str = ""
    actual_requests: Optional[int] = None
    actual_destructive_potential: Optional[float] = None

    @property
    def active(self) -> bool:
        return self.state == RESERVED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "reservation_id": self.reservation_id,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "requests": int(self.requests),
            "concurrency": int(self.concurrency),
            "destructive_potential": float(self.destructive_potential),
            "reserved_at": self.reserved_at,
            "expires_at": self.expires_at,
            "policy_version": self.policy_version,
            "epoch": int(self.epoch),
            "state": self.state,
            "action": self.action,
            "metadata": dict(self.metadata),
            "settled_at": self.settled_at,
            "actual_requests": self.actual_requests,
            "actual_destructive_potential": self.actual_destructive_potential,
        }

    def clone(self) -> "BudgetReservation":
        return BudgetReservation(
            reservation_id=self.reservation_id,
            mission_id=self.mission_id,
            branch_id=self.branch_id,
            requests=self.requests,
            concurrency=self.concurrency,
            destructive_potential=self.destructive_potential,
            reserved_at=self.reserved_at,
            expires_at=self.expires_at,
            policy_version=self.policy_version,
            epoch=self.epoch,
            state=self.state,
            action=self.action,
            metadata=dict(self.metadata),
            settled_at=self.settled_at,
            actual_requests=self.actual_requests,
            actual_destructive_potential=self.actual_destructive_potential,
        )


@dataclass
class _BudgetConfig:
    limits: BudgetLimits
    policy_version: str
    mandate_id: str
    mandate_nonce: str
    epoch: int

    def details(self, *, reset: Optional[bool] = None, reason: str = "") -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "limits": self.limits.to_dict(),
            "policy_version": self.policy_version,
            "mandate_id": self.mandate_id,
            "mandate_nonce": self.mandate_nonce,
            "epoch": int(self.epoch),
        }
        if reset is not None:
            payload["reset"] = bool(reset)
            payload["reason"] = str(reason or "")
        return payload


@dataclass
class _BudgetState:
    config: Optional[_BudgetConfig] = None
    all_reservations: Dict[str, BudgetReservation] = field(default_factory=dict)
    active: Dict[str, BudgetReservation] = field(default_factory=dict)
    settled_requests: int = 0
    settled_destructive: float = 0.0
    detection_score: float = 0.0
    epoch: int = 0
    last_hash: str = GENESIS_HASH
    event_ids: Set[str] = field(default_factory=set)
    event_count: int = 0


@dataclass
class _LoadedLedger:
    events: List[Dict[str, Any]]
    valid_length: int = 0
    has_final_newline: bool = True
    truncated_tail: bool = False


_REQUEST_ESTIMATES: Dict[str, int] = {
    "PASSIVE": 1,
    "SCAN": 5,
    "PROBE": 3,
    "VALIDATE": 2,
    "EXPLOIT_SQLI": 5,
    "EXPLOIT_XSS": 3,
    "EXPLOIT_SSRF": 5,
    "EXPLOIT_LFI": 5,
    "EXPLOIT_RCE": 5,
    "EXPLOIT_OTHER": 5,
    "CRED_BRUTE": 20,
    "SESSION_HIJACK": 3,
    "LATERAL": 5,
    "CRED_HARVEST": 10,
    "CONFIG_CHANGE": 2,
    "DATA_ACCESS": 10,
    "PERSISTENCE": 3,
    "TAKEOVER": 5,
    "DOS": 20,
    "DATA_DESTRUCTION": 10,
    "SUPPLY_CHAIN": 10,
}

_DESTRUCTIVE_BY_IMPACT: Dict[ImpactClass, float] = {
    ImpactClass.REVERSIBLE: 0.0,
    ImpactClass.DEGRADING: 0.1,
    ImpactClass.IRREVERSIBLE: 0.5,
    ImpactClass.CATASTROPHIC: 1.0,
}


def estimate_action_budget(action: Any, goal: Any = "RECON") -> BudgetEstimate:
    del goal
    name = str(action or "").strip().upper()
    requests = int(_REQUEST_ESTIMATES.get(name, 1))
    destructive = float(_DESTRUCTIVE_BY_IMPACT[impact_for_action(name)])
    return BudgetEstimate(
        requests=requests,
        concurrency=1,
        destructive_potential=destructive,
    )


def estimate_budget_for_verdict(verdict: Any) -> BudgetEstimate:
    action = str(getattr(verdict, "action", "") or "").strip().upper()
    requests = int(_REQUEST_ESTIMATES.get(action, 1))
    impact = impact_for_action(action)
    destructive = float(_DESTRUCTIVE_BY_IMPACT[impact])
    return BudgetEstimate(
        requests=requests,
        concurrency=1,
        destructive_potential=destructive,
    )


class RiskBudget:
    """Branch-scoped atomic budget backed by an append-only hash-chained ledger."""

    def __init__(
        self,
        *,
        mission_id: str = "",
        branch_id: str = "main",
        limits: Any = None,
        path: Any = None,
        ledger_path: Any = None,
        policy_version: Optional[str] = None,
        epoch: int = 0,
        clock: Optional[Any] = None,
        ttl_seconds: Any = DEFAULT_TTL_SECONDS,
        actor: str = "risk-budget",
        mandate_id: Optional[str] = None,
        mandate_nonce: Optional[str] = None,
    ):
        selected_path = path if path is not None else ledger_path
        self.path: Optional[Path] = (
            Path(selected_path) if selected_path is not None else None
        )
        self.lock_path: Optional[Path] = (
            self.path.with_name(self.path.name + ".lock")
            if self.path is not None
            else None
        )
        self.mission_id = str(mission_id or "")
        self.branch_id = str(branch_id or "main")
        self.actor = str(actor or "risk-budget")
        provided_policy = policy_version is not None
        self.policy_version = str(policy_version or "1.0") if provided_policy else "1.0"
        self._mandate_id = str(mandate_id or "")
        self._mandate_nonce = str(mandate_nonce or "")
        self._epoch = _require_int(epoch, "epoch", minimum=0)
        self.clock = clock or utc_now
        ttl = _require_non_negative_number(ttl_seconds, "ttl_seconds")
        if ttl <= 0:
            raise BudgetConfigError("ttl_seconds must be positive")
        self.default_ttl_seconds = ttl
        provided_limits = limits is not None
        self.limits = (
            BudgetLimits.from_value(limits) if provided_limits else BudgetLimits()
        )
        self._thread_lock = (
            _thread_lock(self.path) if self.path is not None else threading.RLock()
        )
        self._memory_events: List[Dict[str, Any]] = []
        self._integrity_error: Optional[BudgetIntegrityError] = None
        try:
            self._initialize_ledger(
                provided_limits=provided_limits,
                provided_policy=provided_policy,
                provided_mandate_id=mandate_id is not None,
                provided_mandate_nonce=mandate_nonce is not None,
            )
        except BudgetIntegrityError as exc:
            self._integrity_error = exc
            raise

    @property
    def epoch(self) -> int:
        return int(self._epoch)

    @property
    def mandate_id(self) -> str:
        return self._mandate_id

    @property
    def mandate_nonce(self) -> str:
        return self._mandate_nonce

    @property
    def reservations(self) -> List[BudgetReservation]:
        with self._lock():
            loaded = self._load_all_events_locked()
            state = self._replay(loaded.events)
            now = self._now()
            return [
                item.clone()
                for item in state.active.values()
                if item.state == RESERVED and not self._reservation_expired(item, now)
            ]

    @property
    def events(self) -> List[Dict[str, Any]]:
        with self._lock():
            loaded = self._load_catching_integrity_locked()
            self._replay_catching_integrity(loaded.events)
            return [dict(event) for event in loaded.events]

    def _now(self) -> datetime:
        value = self.clock()
        if isinstance(value, str):
            parsed = _parse_time(value)
            if parsed is None:
                raise BudgetConfigError("clock must return a datetime")
            return parsed
        if isinstance(value, datetime):
            if value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc)
        raise BudgetConfigError("clock must return a datetime")

    @contextmanager
    def _lock(self) -> Iterator[None]:
        if self.path is None:
            with self._thread_lock:
                yield
            return
        assert self.lock_path is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._thread_lock:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            locked = False
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
                yield
            finally:
                try:
                    if locked:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    @contextmanager
    def _transaction(self) -> Iterator[Tuple[_BudgetState, List[Dict[str, Any]]]]:
        if self._integrity_error is not None:
            raise BudgetIntegrityError(str(self._integrity_error))
        with self._lock():
            try:
                loaded = self._load_events_locked()
                state = self._replay(loaded.events)
            except BudgetIntegrityError as exc:
                self._integrity_error = exc
                raise
            new_events: List[Dict[str, Any]] = []
            error: Optional[BaseException] = None
            try:
                yield state, new_events
            except BudgetIntegrityError as exc:
                self._integrity_error = exc
                error = exc
                raise
            except BaseException as exc:
                error = exc
                raise
            finally:
                if new_events and not isinstance(error, BudgetIntegrityError):
                    self._append_events_locked(loaded, new_events)

    def _validate_event(
        self, event: Any, index: int, expected_prev_hash: str
    ) -> None:
        if not isinstance(event, dict):
            raise BudgetIntegrityError(
                f"budget record {index} is not a JSON object"
            )
        missing = _REQUIRED_EVENT_FIELDS - set(event)
        if missing:
            raise BudgetIntegrityError(
                f"budget record {index} missing fields: "
                f"{', '.join(sorted(missing))}"
            )
        schema_version = event.get("schema_version")
        if (
            isinstance(schema_version, bool)
            or not isinstance(schema_version, int)
            or schema_version != SCHEMA_VERSION
        ):
            raise BudgetIntegrityError(
                f"budget record {index} has unsupported schema version"
            )
        event_type = event.get("event_type")
        if not isinstance(event_type, str) or event_type not in _EVENT_TYPES:
            raise BudgetIntegrityError(
                f"budget record {index} has invalid event type"
            )
        mission_id = event.get("mission_id")
        if not isinstance(mission_id, str):
            raise BudgetIntegrityError(
                f"budget record {index} has invalid mission id"
            )
        if self.mission_id and mission_id != self.mission_id:
            raise BudgetIntegrityError(
                f"budget record {index} belongs to another mission"
            )
        branch_id = event.get("branch_id")
        if not isinstance(branch_id, str) or not branch_id:
            raise BudgetIntegrityError(
                f"budget record {index} has invalid branch id"
            )
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise BudgetIntegrityError(f"budget record {index} has no event id")
        actor = event.get("actor")
        if not isinstance(actor, str) or not actor:
            raise BudgetIntegrityError(f"budget record {index} has no actor")
        policy_version = event.get("policy_version")
        if not isinstance(policy_version, str) or not policy_version:
            raise BudgetIntegrityError(
                f"budget record {index} has no policy version"
            )
        epoch = event.get("epoch")
        if (
            isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or epoch < 0
        ):
            raise BudgetIntegrityError(
                f"budget record {index} has invalid epoch"
            )
        if event.get("prev_hash") != expected_prev_hash:
            raise BudgetIntegrityError(
                f"budget record {index} breaks the hash chain"
            )
        details = event.get("details")
        if not isinstance(details, dict):
            raise BudgetIntegrityError(
                f"budget record {index} details must be an object"
            )
        timestamp = event.get("timestamp")
        if not isinstance(timestamp, str) or not timestamp:
            raise BudgetIntegrityError(
                f"budget record {index} has no timestamp"
            )
        try:
            parsed_time = _parse_time(timestamp)
        except BudgetConfigError as exc:
            raise BudgetIntegrityError(
                f"budget record {index} has invalid timestamp: {exc}"
            ) from exc
        if parsed_time is None:
            raise BudgetIntegrityError(
                f"budget record {index} has no timestamp"
            )
        if event.get("hash") != compute_hash(event):
            raise BudgetIntegrityError(f"budget record {index} hash mismatch")

    def _load_events_locked(self) -> _LoadedLedger:
        if self.path is None:
            events: List[Dict[str, Any]] = []
            prev_hash = GENESIS_HASH
            for index, raw in enumerate(self._memory_events, start=1):
                event = dict(raw)
                self._validate_event(event, index, prev_hash)
                events.append(event)
                prev_hash = str(event["hash"])
            return _LoadedLedger(events=events)
        if not self.path.exists():
            raise BudgetIntegrityError("budget ledger is missing")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        try:
            data = self.path.read_bytes()
        except OSError as exc:
            raise BudgetIntegrityError(
                f"budget ledger is unreadable: {exc}"
            ) from exc
        if not data:
            raise BudgetIntegrityError("budget ledger is empty")
        ends_newline = data.endswith(b"\n")
        raw_lines = data.split(b"\n")
        if ends_newline:
            raw_lines.pop()
        events = []
        prev_hash = GENESIS_HASH
        offset = 0
        truncated_tail = False
        for index, raw_line in enumerate(raw_lines, start=1):
            is_last = index == len(raw_lines)
            line_has_newline = not (is_last and not ends_newline)
            if raw_line == b"":
                raise BudgetIntegrityError(
                    f"budget record {index} is empty"
                )
            try:
                event = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                if is_last and not ends_newline:
                    truncated_tail = True
                    break
                raise BudgetIntegrityError(
                    f"budget record {index} is not valid JSON: {exc}"
                ) from exc
            self._validate_event(event, index, prev_hash)
            events.append(event)
            prev_hash = str(event["hash"])
            offset += len(raw_line) + (1 if line_has_newline else 0)
        if not events:
            raise BudgetIntegrityError(
                "budget ledger contains no valid records"
            )
        has_final_newline = offset > 0 and data[offset - 1 : offset] == b"\n"
        return _LoadedLedger(
            events=events,
            valid_length=offset,
            has_final_newline=has_final_newline,
            truncated_tail=truncated_tail,
        )

    def _load_all_events_locked(self) -> _LoadedLedger:
        try:
            return self._load_events_locked()
        except BudgetIntegrityError as exc:
            self._integrity_error = exc
            raise

    def _load_catching_integrity_locked(self) -> _LoadedLedger:
        try:
            return self._load_events_locked()
        except BudgetIntegrityError as exc:
            self._integrity_error = exc
            raise

    def _replay(self, events: List[Dict[str, Any]]) -> _BudgetState:
        state = _BudgetState()
        for index, event in enumerate(events, start=1):
            event_id = str(event["event_id"])
            if event_id in state.event_ids:
                raise BudgetIntegrityError(
                    f"budget record {index} repeats event id: {event_id}"
                )
            state.event_ids.add(event_id)
            state.last_hash = str(event["hash"])
            state.event_count += 1
            if str(event["branch_id"]) != self.branch_id:
                continue
            try:
                self._apply_event(state, event, index)
            except BudgetConfigError as exc:
                raise BudgetIntegrityError(
                    f"budget record {index} is invalid: {exc}"
                ) from exc
        return state

    def _replay_catching_integrity(
        self, events: List[Dict[str, Any]]
    ) -> _BudgetState:
        try:
            return self._replay(events)
        except BudgetIntegrityError as exc:
            self._integrity_error = exc
            raise

    def _apply_event(
        self, state: _BudgetState, event: Mapping[str, Any], index: int
    ) -> None:
        event_type = str(event["event_type"])
        details = event["details"]
        assert isinstance(details, dict)
        if event_type == CONFIGURE_EVENT:
            if state.config is not None:
                raise BudgetIntegrityError(
                    f"budget record {index} repeats branch configuration"
                )
            policy = str(
                details.get("policy_version", event["policy_version"]) or ""
            )
            if not policy:
                raise BudgetConfigError("configure policy_version is empty")
            if policy != str(event["policy_version"]):
                raise BudgetIntegrityError(
                    f"budget record {index} policy version mismatch"
                )
            config = _BudgetConfig(
                limits=BudgetLimits.from_value(details.get("limits")),
                policy_version=policy,
                mandate_id=str(details.get("mandate_id", "") or ""),
                mandate_nonce=str(details.get("mandate_nonce", "") or ""),
                epoch=int(event["epoch"]),
            )
            state.config = config
            state.epoch = config.epoch
            state.all_reservations.clear()
            state.active.clear()
            state.settled_requests = 0
            state.settled_destructive = 0.0
            state.detection_score = 0.0
            return
        if state.config is None:
            raise BudgetIntegrityError(
                f"budget record {index} appears before branch configuration"
            )
        if event_type == RECONFIGURE_EVENT:
            limits = BudgetLimits.from_value(details.get("limits"))
            policy = str(
                details.get("policy_version", event["policy_version"]) or ""
            )
            if not policy:
                raise BudgetConfigError("reconfigure policy_version is empty")
            if policy != str(event["policy_version"]):
                raise BudgetIntegrityError(
                    f"budget record {index} policy version mismatch"
                )
            new_epoch = int(event["epoch"])
            if new_epoch <= state.epoch:
                raise BudgetIntegrityError(
                    f"budget record {index} reuses an old epoch"
                )
            reset = details.get("reset", True)
            if not isinstance(reset, bool):
                raise BudgetConfigError("reconfigure reset must be a boolean")
            config = _BudgetConfig(
                limits=limits,
                policy_version=policy,
                mandate_id=str(
                    details.get("mandate_id", state.config.mandate_id) or ""
                ),
                mandate_nonce=str(
                    details.get("mandate_nonce", state.config.mandate_nonce) or ""
                ),
                epoch=new_epoch,
            )
            state.config = config
            state.epoch = new_epoch
            if reset:
                self._invalidate_active(state)
            return
        if str(event["policy_version"]) != state.config.policy_version:
            raise BudgetIntegrityError(
                f"budget record {index} policy version does not match configuration"
            )
        if int(event["epoch"]) != state.epoch:
            raise BudgetIntegrityError(
                f"budget record {index} epoch does not match current budget epoch"
            )
        if event_type == DETECTION_EVENT:
            state.detection_score = _require_score(
                details.get("detection_score")
            )
            return
        if event_type == RESET_EVENT:
            self._invalidate_active(state)
            return
        reservation_id = str(details.get("reservation_id", "") or "")
        if not reservation_id:
            raise BudgetIntegrityError(
                f"budget record {index} has no reservation id"
            )
        if event_type == RESERVATION_EVENT:
            self._apply_reservation_event(
                state, details, event, index, reservation_id
            )
            return
        reservation = state.all_reservations.get(reservation_id)
        if reservation is None:
            raise BudgetIntegrityError(
                f"budget record {index} references unknown reservation: "
                f"{reservation_id}"
            )
        if (
            reservation_id not in state.active
            or reservation.state != RESERVED
        ):
            raise BudgetIntegrityError(
                f"budget record {index} references inactive reservation: "
                f"{reservation_id}"
            )
        if event_type == SETTLEMENT_EVENT:
            self._apply_settlement_event(
                state, reservation, details, event, index
            )
            return
        if event_type == RELEASE_EVENT:
            reservation.state = RELEASED
            state.active.pop(reservation_id, None)
            return
        if event_type == EXPIRATION_EVENT:
            reservation.state = EXPIRED
            state.active.pop(reservation_id, None)
            return
        raise BudgetIntegrityError(
            f"budget record {index} has unsupported event type"
        )

    def _apply_reservation_event(
        self,
        state: _BudgetState,
        details: Mapping[str, Any],
        event: Mapping[str, Any],
        index: int,
        reservation_id: str,
    ) -> None:
        if reservation_id in state.all_reservations:
            raise BudgetIntegrityError(
                f"budget record {index} repeats reservation id: {reservation_id}"
            )
        assert state.config is not None
        requests = _require_int(details.get("requests"), "requests", minimum=0)
        concurrency = _require_int(
            details.get("concurrency", 1), "concurrency", minimum=1
        )
        destructive = _require_non_negative_number(
            details.get("destructive_potential", 0.0),
            "destructive_potential",
        )
        reserved_at = _parse_time(
            details.get("reserved_at", event.get("timestamp"))
        )
        expires_at = _parse_time(details.get("expires_at"))
        if reserved_at is None or expires_at is None:
            raise BudgetConfigError("reservation timestamps are required")
        if expires_at <= reserved_at:
            raise BudgetConfigError(
                "reservation expiry must follow reserved_at"
            )
        detail_policy = details.get("policy_version")
        if detail_policy is not None and str(detail_policy) != state.config.policy_version:
            raise BudgetConfigError(
                "reservation policy version does not match configuration"
            )
        requested_score = details.get("detection_score")
        recovery_probe = details.get("detection_recovery", False)
        if not isinstance(recovery_probe, bool):
            raise BudgetConfigError("detection_recovery must be a boolean")
        projected_score = state.detection_score
        if requested_score is not None:
            projected_score = max(
                projected_score,
                _require_score(requested_score, "detection_score"),
            )
        limits = state.config.limits
        expires_limit = _parse_time(limits.expires_at)
        if expires_limit is not None and reserved_at >= expires_limit:
            raise BudgetConfigError("reservation occurs after budget expiry")
        active = list(state.active.values())
        reserved_requests = sum(item.requests for item in active)
        reserved_concurrency = sum(item.concurrency for item in active)
        reserved_destructive = sum(item.destructive_potential for item in active)
        if state.settled_requests + reserved_requests + requests > limits.requests:
            raise BudgetIntegrityError(
                f"budget record {index} exceeds request budget"
            )
        if reserved_concurrency + concurrency > limits.concurrency:
            raise BudgetIntegrityError(
                f"budget record {index} exceeds concurrency budget"
            )
        if (
            state.settled_destructive
            + reserved_destructive
            + destructive
            > limits.destructive_potential + 1e-9
        ):
            raise BudgetIntegrityError(
                f"budget record {index} exceeds destructive budget"
            )
        if (
            not recovery_probe
            and projected_score > limits.detection_score_max + 1e-9
        ):
            raise BudgetIntegrityError(
                f"budget record {index} exceeds detection score budget"
            )
        metadata = details.get("metadata", {})
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, Mapping):
            raise BudgetConfigError("reservation metadata must be an object")
        reservation = BudgetReservation(
            reservation_id=reservation_id,
            mission_id=str(event["mission_id"]),
            branch_id=str(event["branch_id"]),
            requests=requests,
            concurrency=concurrency,
            destructive_potential=destructive,
            reserved_at=_format_time(reserved_at),
            expires_at=_format_time(expires_at),
            policy_version=state.config.policy_version,
            epoch=state.epoch,
            state=RESERVED,
            action=str(details.get("action", "") or ""),
            metadata=dict(metadata),
        )
        state.all_reservations[reservation_id] = reservation
        state.active[reservation_id] = reservation

    def _apply_settlement_event(
        self,
        state: _BudgetState,
        reservation: BudgetReservation,
        details: Mapping[str, Any],
        event: Mapping[str, Any],
        index: int,
    ) -> None:
        assert state.config is not None
        actual_requests = _require_int(
            details.get("actual_requests"), "actual_requests", minimum=0
        )
        actual_destructive = _require_non_negative_number(
            details.get("actual_destructive_potential"),
            "actual_destructive_potential",
        )
        if actual_requests > reservation.requests:
            raise BudgetIntegrityError(
                f"budget record {index} settles above reserved requests"
            )
        if actual_destructive > reservation.destructive_potential + 1e-9:
            raise BudgetIntegrityError(
                f"budget record {index} settles above reserved destructive potential"
            )
        score_raw = details.get("detection_score")
        score = (
            None
            if score_raw is None
            else _require_score(score_raw, "detection_score")
        )
        limits = state.config.limits
        other_requests = sum(
            item.requests
            for key, item in state.active.items()
            if key != reservation.reservation_id and item.state == RESERVED
        )
        other_destructive = sum(
            item.destructive_potential
            for key, item in state.active.items()
            if key != reservation.reservation_id and item.state == RESERVED
        )
        if (
            state.settled_requests + other_requests + actual_requests
            > limits.requests
        ):
            raise BudgetIntegrityError(
                f"budget record {index} settlement exceeds request budget"
            )
        if (
            state.settled_destructive + other_destructive + actual_destructive
            > limits.destructive_potential + 1e-9
        ):
            raise BudgetIntegrityError(
                f"budget record {index} settlement exceeds destructive budget"
            )
        reservation.state = SETTLED
        reservation.settled_at = str(event["timestamp"])
        reservation.actual_requests = actual_requests
        reservation.actual_destructive_potential = actual_destructive
        state.settled_requests += actual_requests
        state.settled_destructive += actual_destructive
        if score is not None:
            state.detection_score = score
        state.active.pop(reservation.reservation_id, None)

    @staticmethod
    def _invalidate_active(state: _BudgetState) -> None:
        for reservation in state.active.values():
            reservation.state = INVALIDATED
        state.active.clear()
        state.settled_requests = 0
        state.settled_destructive = 0.0
        state.detection_score = 0.0

    def _append_event(
        self,
        state: _BudgetState,
        new_events: List[Dict[str, Any]],
        event_type: str,
        details: Mapping[str, Any],
        *,
        timestamp: datetime,
        epoch: Optional[int] = None,
        policy_version: Optional[str] = None,
    ) -> Dict[str, Any]:
        if epoch is None:
            epoch = state.epoch
        if policy_version is None:
            if state.config is not None:
                policy_version = state.config.policy_version
            else:
                policy_version = self.policy_version
        payload: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "event_id": uuid.uuid4().hex,
            "event_type": event_type,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "timestamp": _format_time(timestamp),
            "actor": self.actor,
            "policy_version": str(policy_version),
            "epoch": int(epoch),
            "prev_hash": state.last_hash,
            "details": dict(details),
        }
        payload["hash"] = compute_hash(payload)
        new_events.append(payload)
        state.last_hash = str(payload["hash"])
        state.event_ids.add(str(payload["event_id"]))
        state.event_count += 1
        return payload

    def _append_events_locked(
        self, loaded: _LoadedLedger, new_events: List[Dict[str, Any]]
    ) -> None:
        if not new_events:
            return
        if self.path is None:
            self._memory_events.extend(new_events)
            return
        payload = b"".join(
            canonical_json(event) + b"\n" for event in new_events
        )
        prefix = b""
        if loaded.truncated_tail:
            prefix = b"" if loaded.has_final_newline else b"\n"
        elif not loaded.has_final_newline:
            prefix = b"\n"
        try:
            fd = os.open(self.path, os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
                if loaded.truncated_tail:
                    os.ftruncate(fd, loaded.valid_length)
                    os.lseek(fd, loaded.valid_length, os.SEEK_SET)
                elif not loaded.has_final_newline:
                    os.lseek(fd, loaded.valid_length, os.SEEK_SET)
                else:
                    os.lseek(fd, 0, os.SEEK_END)
                data = prefix + payload
                written = 0
                while written < len(data):
                    count = os.write(fd, data[written:])
                    if count <= 0:
                        raise OSError("short budget ledger write")
                    written += count
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise BudgetError(
                f"failed to append risk budget ledger: {exc}"
            ) from exc
        self._memory_events.extend(new_events)

    def _write_fresh_locked(self, events: List[Dict[str, Any]]) -> None:
        assert self.path is not None
        payload = b"".join(
            canonical_json(event) + b"\n" for event in events
        )
        try:
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            try:
                os.fchmod(fd, 0o600)
                written = 0
                while written < len(payload):
                    count = os.write(fd, payload[written:])
                    if count <= 0:
                        raise OSError("short budget ledger write")
                    written += count
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_directory(self.path.parent)
        except OSError as exc:
            raise BudgetError(
                f"failed to create risk budget ledger: {exc}"
            ) from exc

    def _initialize_ledger(
        self,
        *,
        provided_limits: bool,
        provided_policy: bool,
        provided_mandate_id: bool,
        provided_mandate_nonce: bool,
    ) -> None:
        if self.path is None:
            now = self._now()
            config = _BudgetConfig(
                limits=self.limits,
                policy_version=self.policy_version,
                mandate_id=self._mandate_id,
                mandate_nonce=self._mandate_nonce,
                epoch=self._epoch,
            )
            state = _BudgetState()
            events: List[Dict[str, Any]] = []
            self._append_event(
                state,
                events,
                CONFIGURE_EVENT,
                config.details(),
                timestamp=now,
                epoch=config.epoch,
                policy_version=config.policy_version,
            )
            self._memory_events = events
            return
        assert self.lock_path is not None
        lock_preexisted = self.lock_path.exists()
        with self._lock():
            if not self.path.exists():
                if lock_preexisted:
                    raise BudgetIntegrityError(
                        "budget ledger is missing after initialization"
                    )
                now = self._now()
                config = _BudgetConfig(
                    limits=self.limits,
                    policy_version=self.policy_version,
                    mandate_id=self._mandate_id,
                    mandate_nonce=self._mandate_nonce,
                    epoch=self._epoch,
                )
                state = _BudgetState()
                events = []
                self._append_event(
                    state,
                    events,
                    CONFIGURE_EVENT,
                    config.details(),
                    timestamp=now,
                    epoch=config.epoch,
                    policy_version=config.policy_version,
                )
                self._write_fresh_locked(events)
                return
            loaded = self._load_events_locked()
            state = self._replay(loaded.events)
            now = self._now()
            if state.config is None:
                config = _BudgetConfig(
                    limits=self.limits,
                    policy_version=self.policy_version,
                    mandate_id=self._mandate_id,
                    mandate_nonce=self._mandate_nonce,
                    epoch=self._epoch,
                )
                new_events: List[Dict[str, Any]] = []
                self._append_event(
                    state,
                    new_events,
                    CONFIGURE_EVENT,
                    config.details(),
                    timestamp=now,
                    epoch=config.epoch,
                    policy_version=config.policy_version,
                )
                self._append_events_locked(loaded, new_events)
                self._set_config_fields(config)
                return
            existing = state.config
            desired_limits = self.limits if provided_limits else existing.limits
            desired_policy = (
                self.policy_version
                if provided_policy
                else existing.policy_version
            )
            desired_mandate_id = (
                self._mandate_id
                if provided_mandate_id
                else existing.mandate_id
            )
            desired_mandate_nonce = (
                self._mandate_nonce
                if provided_mandate_nonce
                else existing.mandate_nonce
            )
            mismatch = (
                desired_limits.to_dict() != existing.limits.to_dict()
                or desired_policy != existing.policy_version
                or desired_mandate_id != existing.mandate_id
                or desired_mandate_nonce != existing.mandate_nonce
            )
            if not mismatch:
                self._set_config_fields(existing)
                return
            config = _BudgetConfig(
                limits=desired_limits,
                policy_version=desired_policy,
                mandate_id=desired_mandate_id,
                mandate_nonce=desired_mandate_nonce,
                epoch=existing.epoch + 1,
            )
            new_events = []
            self._append_event(
                state,
                new_events,
                RECONFIGURE_EVENT,
                config.details(reset=True, reason="config_changed"),
                timestamp=now,
                epoch=config.epoch,
                policy_version=config.policy_version,
            )
            self._append_events_locked(loaded, new_events)
            self._set_config_fields(config)

    def _set_config_fields(self, config: _BudgetConfig) -> None:
        self.limits = config.limits
        self.policy_version = config.policy_version
        self._mandate_id = config.mandate_id
        self._mandate_nonce = config.mandate_nonce
        self._epoch = config.epoch

    def _coerce_estimate(
        self,
        estimate: Any = None,
        *,
        requests: Optional[Any] = None,
        concurrency: Optional[Any] = None,
        destructive_potential: Optional[Any] = None,
        detection_score: Optional[Any] = None,
    ) -> BudgetEstimate:
        return BudgetEstimate.from_value(
            estimate,
            requests=requests,
            concurrency=concurrency,
            destructive_potential=destructive_potential,
            detection_score=detection_score,
        )

    @staticmethod
    def _reservation_expired(reservation: BudgetReservation, now: datetime) -> bool:
        expires = _parse_time(reservation.expires_at)
        return expires is not None and now >= expires

    def _expire_active(
        self,
        state: _BudgetState,
        new_events: List[Dict[str, Any]],
        now: datetime,
    ) -> List[BudgetReservation]:
        expired: List[BudgetReservation] = []
        for reservation_id, reservation in list(state.active.items()):
            if reservation.state != RESERVED:
                continue
            if not self._reservation_expired(reservation, now):
                continue
            self._append_event(
                state,
                new_events,
                EXPIRATION_EVENT,
                {
                    "reservation_id": reservation_id,
                    "reason": "ttl_expired",
                },
                timestamp=now,
                epoch=state.epoch,
            )
            reservation.state = EXPIRED
            state.active.pop(reservation_id, None)
            expired.append(reservation.clone())
        return expired

    def _check_limits(
        self,
        state: _BudgetState,
        estimate: BudgetEstimate,
        now: datetime,
        *,
        active: Optional[Mapping[str, BudgetReservation]] = None,
        allow_detection_recovery: bool = False,
    ) -> None:
        if not isinstance(allow_detection_recovery, bool):
            raise BudgetConfigError("allow_detection_recovery must be a boolean")
        if state.config is None:
            raise BudgetIntegrityError("budget branch is not configured")
        limits = state.config.limits
        expires = _parse_time(limits.expires_at)
        if expires is not None and now >= expires:
            raise BudgetExceeded(
                "budget expired",
                reason="expired",
                limit=limits.expires_at,
            )
        active_items = (
            list(active.values()) if active is not None else list(state.active.values())
        )
        reserved_requests = sum(item.requests for item in active_items)
        reserved_concurrency = sum(item.concurrency for item in active_items)
        reserved_destructive = sum(
            item.destructive_potential for item in active_items
        )
        if state.settled_requests + reserved_requests + estimate.requests > limits.requests:
            raise BudgetExceeded(
                "request budget exceeded: "
                f"{state.settled_requests}+{reserved_requests}+"
                f"{estimate.requests} > {limits.requests}",
                reason="requests",
                requested=estimate.requests,
                reserved=reserved_requests,
                limit=limits.requests,
            )
        if reserved_concurrency + estimate.concurrency > limits.concurrency:
            raise BudgetExceeded(
                "concurrency budget exceeded: "
                f"{reserved_concurrency}+{estimate.concurrency} > "
                f"{limits.concurrency}",
                reason="concurrency",
                requested=estimate.concurrency,
                reserved=reserved_concurrency,
                limit=limits.concurrency,
            )
        if (
            state.settled_destructive
            + reserved_destructive
            + estimate.destructive_potential
            > limits.destructive_potential + 1e-9
        ):
            raise BudgetExceeded(
                "destructive potential budget exceeded: "
                f"{state.settled_destructive:.3f}+{reserved_destructive:.3f}+"
                f"{estimate.destructive_potential:.3f} > "
                f"{limits.destructive_potential:.3f}",
                reason="destructive_potential",
                requested=estimate.destructive_potential,
                reserved=reserved_destructive,
                limit=limits.destructive_potential,
            )
        score = float(state.detection_score)
        if estimate.detection_score is not None:
            score = max(score, float(estimate.detection_score))
        if (
            not allow_detection_recovery
            and score > limits.detection_score_max + 1e-9
        ):
            raise BudgetExceeded(
                "detection score budget exceeded: "
                f"{score:.3f} > {limits.detection_score_max:.3f}",
                reason="detection_score",
                requested=score,
                limit=limits.detection_score_max,
            )

    def _active_unexpired(
        self, state: _BudgetState, now: datetime
    ) -> Dict[str, BudgetReservation]:
        active: Dict[str, BudgetReservation] = {}
        for reservation_id, reservation in state.active.items():
            if reservation.state != RESERVED:
                continue
            if self._reservation_expired(reservation, now):
                continue
            active[reservation_id] = reservation
        return active

    def check(
        self,
        estimate: Any = None,
        *,
        requests: Optional[Any] = None,
        concurrency: Optional[Any] = None,
        destructive_potential: Optional[Any] = None,
        detection_score: Optional[Any] = None,
        allow_detection_recovery: bool = False,
    ) -> None:
        normalized = self._coerce_estimate(
            estimate,
            requests=requests,
            concurrency=concurrency,
            destructive_potential=destructive_potential,
            detection_score=detection_score,
        )
        if self._integrity_error is not None:
            raise BudgetIntegrityError(str(self._integrity_error))
        with self._lock():
            loaded = self._load_all_events_locked()
            state = self._replay_catching_integrity(loaded.events)
            now = self._now()
            active = self._active_unexpired(state, now)
            self._check_limits(
                state,
                normalized,
                now,
                active=active,
                allow_detection_recovery=allow_detection_recovery,
            )

    def can_reserve(self, estimate: Any = None, **kwargs: Any) -> bool:
        try:
            self.check(estimate, **kwargs)
            return True
        except BudgetExceeded:
            return False

    def reserve(
        self,
        estimate: Any = None,
        concurrency: Optional[Any] = None,
        destructive_potential: Optional[Any] = None,
        *,
        requests: Optional[Any] = None,
        detection_score: Optional[Any] = None,
        ttl_seconds: Optional[Any] = None,
        reservation_id: Optional[str] = None,
        action: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
        allow_detection_recovery: bool = False,
    ) -> BudgetReservation:
        if not isinstance(allow_detection_recovery, bool):
            raise BudgetConfigError("allow_detection_recovery must be a boolean")
        normalized = self._coerce_estimate(
            estimate,
            requests=requests,
            concurrency=concurrency,
            destructive_potential=destructive_potential,
            detection_score=detection_score,
        )
        rid_given: Optional[str] = None
        if reservation_id is not None:
            rid_given = str(reservation_id)
            if not rid_given:
                raise BudgetReservationError(
                    "reservation id must not be empty"
                )
        ttl = (
            self.default_ttl_seconds
            if ttl_seconds is None
            else _require_non_negative_number(ttl_seconds, "ttl_seconds")
        )
        if ttl <= 0:
            raise BudgetConfigError("ttl_seconds must be positive")
        if metadata is not None and not isinstance(metadata, Mapping):
            raise BudgetConfigError("reservation metadata must be an object")
        with self._transaction() as (state, new_events):
            if state.config is None:
                raise BudgetIntegrityError("budget branch is not configured")
            now = self._now()
            self._expire_active(state, new_events, now)
            if rid_given is not None:
                existing = state.all_reservations.get(rid_given)
                if existing is not None:
                    if (
                        existing.requests != normalized.requests
                        or existing.concurrency != normalized.concurrency
                        or abs(
                            existing.destructive_potential
                            - normalized.destructive_potential
                        )
                        > 1e-9
                    ):
                        raise BudgetReservationError(
                            f"reservation id conflict: {rid_given}"
                        )
                    return existing.clone()
            self._check_limits(
                state,
                normalized,
                now,
                allow_detection_recovery=allow_detection_recovery,
            )
            rid = rid_given or uuid.uuid4().hex
            expires_at = now + timedelta(seconds=ttl)
            reservation = BudgetReservation(
                reservation_id=rid,
                mission_id=self.mission_id,
                branch_id=self.branch_id,
                requests=normalized.requests,
                concurrency=normalized.concurrency,
                destructive_potential=normalized.destructive_potential,
                reserved_at=_format_time(now),
                expires_at=_format_time(expires_at),
                policy_version=state.config.policy_version,
                epoch=state.epoch,
                state=RESERVED,
                action=str(action or ""),
                metadata=dict(metadata or {}),
            )
            details: Dict[str, Any] = {
                "reservation_id": rid,
                "requests": normalized.requests,
                "concurrency": normalized.concurrency,
                "destructive_potential": normalized.destructive_potential,
                "reserved_at": reservation.reserved_at,
                "expires_at": reservation.expires_at,
                "policy_version": state.config.policy_version,
                "epoch": state.epoch,
                "action": reservation.action,
                "metadata": reservation.metadata,
            }
            if normalized.detection_score is not None:
                details["detection_score"] = float(normalized.detection_score)
            if allow_detection_recovery:
                details["detection_recovery"] = True
            self._append_event(
                state,
                new_events,
                RESERVATION_EVENT,
                details,
                timestamp=now,
                epoch=state.epoch,
            )
            state.all_reservations[rid] = reservation
            state.active[rid] = reservation
            return reservation.clone()

    def _lookup_reservation(
        self, state: _BudgetState, reservation_id: str
    ) -> BudgetReservation:
        rid = str(reservation_id or "")
        reservation = state.all_reservations.get(rid)
        if reservation is None:
            raise ReservationNotFound(f"unknown budget reservation: {rid}")
        return reservation

    def validate_reservation(self, reservation_id: str) -> BudgetReservation:
        if self._integrity_error is not None:
            raise BudgetIntegrityError(str(self._integrity_error))
        with self._lock():
            loaded = self._load_all_events_locked()
            state = self._replay_catching_integrity(loaded.events)
            now = self._now()
            reservation = self._lookup_reservation(state, reservation_id)
            if reservation.state == EXPIRED or (
                reservation.state == RESERVED
                and self._reservation_expired(reservation, now)
            ):
                raise ReservationExpired(
                    f"budget reservation expired: {reservation.reservation_id}"
                )
            if reservation.state != RESERVED:
                raise ReservationStateError(
                    f"budget reservation is {reservation.state}: "
                    f"{reservation.reservation_id}"
                )
            return reservation.clone()

    def get_reservation(
        self, reservation_id: str
    ) -> Optional[BudgetReservation]:
        if self._integrity_error is not None:
            raise BudgetIntegrityError(str(self._integrity_error))
        with self._lock():
            loaded = self._load_all_events_locked()
            state = self._replay_catching_integrity(loaded.events)
            now = self._now()
            reservation = state.all_reservations.get(str(reservation_id or ""))
            if reservation is None:
                return None
            clone = reservation.clone()
            if clone.state == RESERVED and self._reservation_expired(clone, now):
                clone.state = EXPIRED
            return clone

    def release(
        self,
        reservation_id: str,
        *,
        reason: str = "released",
    ) -> BudgetReservation:
        rid = str(reservation_id or "")
        with self._transaction() as (state, new_events):
            now = self._now()
            self._expire_active(state, new_events, now)
            reservation = self._lookup_reservation(state, rid)
            if reservation.state != RESERVED:
                return reservation.clone()
            self._append_event(
                state,
                new_events,
                RELEASE_EVENT,
                {
                    "reservation_id": rid,
                    "reason": str(reason or "released"),
                },
                timestamp=now,
                epoch=state.epoch,
            )
            reservation.state = RELEASED
            state.active.pop(rid, None)
            return reservation.clone()

    def _settlement_values(
        self,
        reservation: BudgetReservation,
        actual: Any,
        requests: Optional[Any],
        destructive_potential: Optional[Any],
        detection_score: Optional[Any],
    ) -> Tuple[int, float, Optional[float]]:
        actual_requests: Any = reservation.requests
        actual_destructive: Any = reservation.destructive_potential
        score: Any = detection_score
        if isinstance(actual, BudgetEstimate):
            actual_requests = actual.requests
            actual_destructive = actual.destructive_potential
            if score is None and actual.detection_score is not None:
                score = actual.detection_score
        elif isinstance(actual, Mapping):
            if actual.get("requests") is not None:
                actual_requests = actual.get("requests")
            if actual.get("destructive_potential") is not None:
                actual_destructive = actual.get("destructive_potential")
            elif actual.get("destructive") is not None:
                actual_destructive = actual.get("destructive")
            if score is None and actual.get("detection_score") is not None:
                score = actual.get("detection_score")
        elif actual is not None:
            actual_requests = actual
        if requests is not None:
            actual_requests = requests
        if destructive_potential is not None:
            actual_destructive = destructive_potential
        validated_requests = _require_int(
            actual_requests, "requests", minimum=0
        )
        validated_destructive = _require_non_negative_number(
            actual_destructive, "destructive_potential"
        )
        validated_score = (
            None if score is None else _require_score(score, "detection_score")
        )
        return validated_requests, validated_destructive, validated_score

    def _validate_settlement_against_reservation(
        self,
        reservation: BudgetReservation,
        actual_requests: int,
        actual_destructive: float,
    ) -> None:
        if actual_requests > reservation.requests:
            raise BudgetExceeded(
                "settlement exceeds reserved requests: "
                f"{actual_requests} > {reservation.requests}",
                reason="settlement_exceeds_reservation",
                requested=actual_requests,
                reserved=reservation.requests,
            )
        if actual_destructive > reservation.destructive_potential + 1e-9:
            raise BudgetExceeded(
                "settlement exceeds reserved destructive potential: "
                f"{actual_destructive:.3f} > "
                f"{reservation.destructive_potential:.3f}",
                reason="settlement_exceeds_reservation",
                requested=actual_destructive,
                reserved=reservation.destructive_potential,
            )

    def _validate_settlement_limits(
        self,
        state: _BudgetState,
        reservation_id: str,
        actual_requests: int,
        actual_destructive: float,
    ) -> None:
        if state.config is None:
            raise BudgetIntegrityError("budget branch is not configured")
        limits = state.config.limits
        other_active = [
            item
            for key, item in state.active.items()
            if key != reservation_id and item.state == RESERVED
        ]
        if (
            state.settled_requests
            + sum(item.requests for item in other_active)
            + actual_requests
            > limits.requests
        ):
            raise BudgetExceeded(
                "settlement would exceed request budget",
                reason="requests_settlement",
                requested=actual_requests,
                limit=limits.requests,
            )
        if (
            state.settled_destructive
            + sum(item.destructive_potential for item in other_active)
            + actual_destructive
            > limits.destructive_potential + 1e-9
        ):
            raise BudgetExceeded(
                "settlement would exceed destructive potential budget",
                reason="destructive_settlement",
                requested=actual_destructive,
                limit=limits.destructive_potential,
            )

    def settle(
        self,
        reservation_id: str,
        actual: Any = None,
        *,
        requests: Optional[Any] = None,
        destructive_potential: Optional[Any] = None,
        concurrency: Optional[Any] = None,
        detection_score: Optional[Any] = None,
    ) -> BudgetReservation:
        del concurrency
        rid = str(reservation_id or "")
        with self._transaction() as (state, new_events):
            now = self._now()
            self._expire_active(state, new_events, now)
            reservation = self._lookup_reservation(state, rid)
            if reservation.state == SETTLED:
                return reservation.clone()
            if reservation.state == EXPIRED:
                raise ReservationExpired(f"budget reservation expired: {rid}")
            if reservation.state != RESERVED:
                raise ReservationStateError(
                    f"budget reservation is {reservation.state}: {rid}"
                )
            actual_requests, actual_destructive, score = self._settlement_values(
                reservation,
                actual,
                requests,
                destructive_potential,
                detection_score,
            )
            self._validate_settlement_against_reservation(
                reservation, actual_requests, actual_destructive
            )
            self._validate_settlement_limits(
                state, rid, actual_requests, actual_destructive
            )
            details: Dict[str, Any] = {
                "reservation_id": rid,
                "actual_requests": actual_requests,
                "actual_destructive_potential": actual_destructive,
                "reserved_requests": reservation.requests,
                "reserved_destructive_potential": (
                    reservation.destructive_potential
                ),
            }
            if score is not None:
                details["detection_score"] = float(score)
            event = self._append_event(
                state,
                new_events,
                SETTLEMENT_EVENT,
                details,
                timestamp=now,
                epoch=state.epoch,
            )
            reservation.state = SETTLED
            reservation.settled_at = str(event["timestamp"])
            reservation.actual_requests = actual_requests
            reservation.actual_destructive_potential = actual_destructive
            state.settled_requests += actual_requests
            state.settled_destructive += actual_destructive
            if score is not None:
                state.detection_score = score
            state.active.pop(rid, None)
            return reservation.clone()

    def consume(
        self,
        estimate: Any = None,
        *,
        requests: Optional[Any] = None,
        concurrency: Optional[Any] = None,
        destructive_potential: Optional[Any] = None,
        detection_score: Optional[Any] = None,
        actual: Any = None,
        reservation_id: Optional[str] = None,
        action: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
        ttl_seconds: Optional[Any] = None,
        allow_detection_recovery: bool = False,
    ) -> BudgetReservation:
        if not isinstance(allow_detection_recovery, bool):
            raise BudgetConfigError("allow_detection_recovery must be a boolean")
        normalized = self._coerce_estimate(
            estimate,
            requests=requests,
            concurrency=concurrency,
            destructive_potential=destructive_potential,
            detection_score=detection_score,
        )
        rid_given: Optional[str] = None
        if reservation_id is not None:
            rid_given = str(reservation_id)
            if not rid_given:
                raise BudgetReservationError(
                    "reservation id must not be empty"
                )
        ttl = (
            self.default_ttl_seconds
            if ttl_seconds is None
            else _require_non_negative_number(ttl_seconds, "ttl_seconds")
        )
        if ttl <= 0:
            raise BudgetConfigError("ttl_seconds must be positive")
        if metadata is not None and not isinstance(metadata, Mapping):
            raise BudgetConfigError("reservation metadata must be an object")
        with self._transaction() as (state, new_events):
            if state.config is None:
                raise BudgetIntegrityError("budget branch is not configured")
            now = self._now()
            self._expire_active(state, new_events, now)
            existing: Optional[BudgetReservation] = None
            if rid_given is not None:
                existing = state.all_reservations.get(rid_given)
                if existing is not None:
                    if (
                        existing.requests != normalized.requests
                        or existing.concurrency != normalized.concurrency
                        or abs(
                            existing.destructive_potential
                            - normalized.destructive_potential
                        )
                        > 1e-9
                    ):
                        raise BudgetReservationError(
                            f"reservation id conflict: {rid_given}"
                        )
                    if existing.state == SETTLED:
                        return existing.clone()
                    if existing.state == EXPIRED:
                        raise ReservationExpired(
                            f"budget reservation expired: {rid_given}"
                        )
                    if existing.state != RESERVED:
                        raise ReservationStateError(
                            f"budget reservation is {existing.state}: "
                            f"{rid_given}"
                        )
            new_reservation = False
            if existing is None:
                self._check_limits(
                    state,
                    normalized,
                    now,
                    allow_detection_recovery=allow_detection_recovery,
                )
                rid = rid_given or uuid.uuid4().hex
                expires_at = now + timedelta(seconds=ttl)
                reservation = BudgetReservation(
                    reservation_id=rid,
                    mission_id=self.mission_id,
                    branch_id=self.branch_id,
                    requests=normalized.requests,
                    concurrency=normalized.concurrency,
                    destructive_potential=normalized.destructive_potential,
                    reserved_at=_format_time(now),
                    expires_at=_format_time(expires_at),
                    policy_version=state.config.policy_version,
                    epoch=state.epoch,
                    state=RESERVED,
                    action=str(action or ""),
                    metadata=dict(metadata or {}),
                )
                new_reservation = True
            else:
                reservation = existing
                rid = existing.reservation_id
            actual_requests, actual_destructive, score = self._settlement_values(
                reservation,
                actual,
                None,
                None,
                None,
            )
            self._validate_settlement_against_reservation(
                reservation, actual_requests, actual_destructive
            )
            self._validate_settlement_limits(
                state, rid, actual_requests, actual_destructive
            )
            if new_reservation:
                reservation_details: Dict[str, Any] = {
                    "reservation_id": rid,
                    "requests": normalized.requests,
                    "concurrency": normalized.concurrency,
                    "destructive_potential": normalized.destructive_potential,
                    "reserved_at": reservation.reserved_at,
                    "expires_at": reservation.expires_at,
                    "policy_version": state.config.policy_version,
                    "epoch": state.epoch,
                    "action": reservation.action,
                    "metadata": reservation.metadata,
                }
                if normalized.detection_score is not None:
                    reservation_details["detection_score"] = float(
                        normalized.detection_score
                    )
                if allow_detection_recovery:
                    reservation_details["detection_recovery"] = True
                self._append_event(
                    state,
                    new_events,
                    RESERVATION_EVENT,
                    reservation_details,
                    timestamp=now,
                    epoch=state.epoch,
                )
                state.all_reservations[rid] = reservation
                state.active[rid] = reservation
            settlement_details: Dict[str, Any] = {
                "reservation_id": rid,
                "actual_requests": actual_requests,
                "actual_destructive_potential": actual_destructive,
                "reserved_requests": reservation.requests,
                "reserved_destructive_potential": (
                    reservation.destructive_potential
                ),
            }
            if score is not None:
                settlement_details["detection_score"] = float(score)
            event = self._append_event(
                state,
                new_events,
                SETTLEMENT_EVENT,
                settlement_details,
                timestamp=now,
                epoch=state.epoch,
            )
            reservation.state = SETTLED
            reservation.settled_at = str(event["timestamp"])
            reservation.actual_requests = actual_requests
            reservation.actual_destructive_potential = actual_destructive
            state.settled_requests += actual_requests
            state.settled_destructive += actual_destructive
            if score is not None:
                state.detection_score = score
            state.active.pop(rid, None)
            return reservation.clone()

    def update_detection_score(
        self, score: Any, *, reason: str = ""
    ) -> Dict[str, Any]:
        value = _require_score(score)
        with self._transaction() as (state, new_events):
            if state.config is None:
                raise BudgetIntegrityError("budget branch is not configured")
            now = self._now()
            self._append_event(
                state,
                new_events,
                DETECTION_EVENT,
                {
                    "detection_score": float(value),
                    "reason": str(reason or ""),
                },
                timestamp=now,
                epoch=state.epoch,
            )
            state.detection_score = value
            return self._status_from_state(state, now)

    def expire_stale(self) -> List[BudgetReservation]:
        with self._transaction() as (state, new_events):
            now = self._now()
            return self._expire_active(state, new_events, now)

    def reset(self, *, reason: str = "manual_reset") -> Dict[str, Any]:
        with self._transaction() as (state, new_events):
            if state.config is None:
                raise BudgetIntegrityError("budget branch is not configured")
            now = self._now()
            self._append_event(
                state,
                new_events,
                RESET_EVENT,
                {"reason": str(reason or "manual_reset")},
                timestamp=now,
                epoch=state.epoch,
            )
            self._invalidate_active(state)
            return self._status_from_state(state, now)

    def reconfigure(
        self,
        limits: Optional[Any] = None,
        *,
        policy_version: Optional[str] = None,
        epoch: Optional[int] = None,
        mandate_id: Optional[str] = None,
        mandate_nonce: Optional[str] = None,
        reset: bool = True,
        reason: str = "reconfigured",
    ) -> Dict[str, Any]:
        new_limits = (
            self.limits if limits is None else BudgetLimits.from_value(limits)
        )
        new_policy = (
            self.policy_version
            if policy_version is None
            else str(policy_version or "unknown")
        )
        if not isinstance(reset, bool):
            raise BudgetConfigError("reset must be a boolean")
        with self._transaction() as (state, new_events):
            if state.config is None:
                raise BudgetIntegrityError("budget branch is not configured")
            existing = state.config
            new_mandate_id = (
                existing.mandate_id
                if mandate_id is None
                else str(mandate_id or "")
            )
            new_mandate_nonce = (
                existing.mandate_nonce
                if mandate_nonce is None
                else str(mandate_nonce or "")
            )
            now = self._now()
            identical = (
                new_limits.to_dict() == existing.limits.to_dict()
                and new_policy == existing.policy_version
                and new_mandate_id == existing.mandate_id
                and new_mandate_nonce == existing.mandate_nonce
            )
            if identical and not reset:
                return self._status_from_state(state, now)
            new_epoch = (
                existing.epoch + 1
                if epoch is None
                else _require_int(epoch, "epoch", minimum=0)
            )
            if new_epoch <= existing.epoch:
                raise BudgetConfigError(
                    "epoch must be greater than the current budget epoch"
                )
            self._expire_active(state, new_events, now)
            config = _BudgetConfig(
                limits=new_limits,
                policy_version=new_policy,
                mandate_id=new_mandate_id,
                mandate_nonce=new_mandate_nonce,
                epoch=new_epoch,
            )
            self._append_event(
                state,
                new_events,
                RECONFIGURE_EVENT,
                config.details(reset=reset, reason=reason),
                timestamp=now,
                epoch=config.epoch,
                policy_version=config.policy_version,
            )
            state.config = config
            state.epoch = config.epoch
            if reset:
                self._invalidate_active(state)
            status = self._status_from_state(state, now)
            self._set_config_fields(config)
            return status

    def status(self) -> Dict[str, Any]:
        if self._integrity_error is not None:
            return self._integrity_status(self._integrity_error)
        try:
            with self._lock():
                loaded = self._load_events_locked()
                state = self._replay(loaded.events)
                return self._status_from_state(state, self._now())
        except BudgetIntegrityError as exc:
            self._integrity_error = exc
            return self._integrity_status(exc)

    def snapshot(self) -> Dict[str, Any]:
        return self.status()

    def get_status(self) -> Dict[str, Any]:
        return self.status()

    def _integrity_status(self, exc: Exception) -> Dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "policy_version": self.policy_version,
            "epoch": int(self._epoch),
            "state": "integrity_error",
            "integrity_error": str(exc),
            "limits": self.limits.to_dict(),
            "requests_limit": 0,
            "requests_reserved": 0,
            "requests_settled": 0,
            "requests_used": 0,
            "requests_remaining": 0,
            "requests_committed": 0,
            "concurrency_limit": 0,
            "concurrency_reserved": 0,
            "concurrency_available": 0,
            "destructive_limit": 0.0,
            "destructive_reserved": 0.0,
            "destructive_settled": 0.0,
            "destructive_remaining": 0.0,
            "detection_score": 1.0,
            "detection_score_max": 0.0,
            "reserved": {
                "requests": 0,
                "concurrency": 0,
                "destructive_potential": 0.0,
            },
            "settled": {"requests": 0, "destructive_potential": 0.0},
            "active_reservations": 0,
            "reservation_count": 0,
            "mandate_id": self._mandate_id,
        }

    def _status_from_state(
        self, state: _BudgetState, now: datetime
    ) -> Dict[str, Any]:
        if state.config is None:
            raise BudgetIntegrityError("budget branch is not configured")
        limits = state.config.limits
        active = [
            item
            for item in state.active.values()
            if item.state == RESERVED and not self._reservation_expired(item, now)
        ]
        reserved_requests = sum(item.requests for item in active)
        reserved_concurrency = sum(item.concurrency for item in active)
        reserved_destructive = sum(item.destructive_potential for item in active)
        settled_requests = int(state.settled_requests)
        settled_destructive = float(state.settled_destructive)
        committed_requests = settled_requests + reserved_requests
        committed_destructive = settled_destructive + reserved_destructive
        score = float(state.detection_score)
        return {
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "policy_version": state.config.policy_version,
            "epoch": int(state.epoch),
            "state": "ok",
            "integrity_error": "",
            "limits": limits.to_dict(),
            "requests_limit": int(limits.requests),
            "requests_reserved": int(reserved_requests),
            "requests_settled": int(settled_requests),
            "requests_used": int(settled_requests),
            "requests_committed": int(committed_requests),
            "requests_remaining": max(
                0, int(limits.requests) - int(committed_requests)
            ),
            "concurrency_limit": int(limits.concurrency),
            "concurrency_reserved": int(reserved_concurrency),
            "concurrency_available": max(
                0, int(limits.concurrency) - int(reserved_concurrency)
            ),
            "destructive_limit": float(limits.destructive_potential),
            "destructive_reserved": round(float(reserved_destructive), 6),
            "destructive_settled": round(float(settled_destructive), 6),
            "destructive_remaining": round(
                max(0.0, float(limits.destructive_potential) - committed_destructive),
                6,
            ),
            "detection_score": round(score, 6),
            "detection_score_max": float(limits.detection_score_max),
            "reserved": {
                "requests": int(reserved_requests),
                "concurrency": int(reserved_concurrency),
                "destructive_potential": round(float(reserved_destructive), 6),
            },
            "settled": {
                "requests": int(settled_requests),
                "destructive_potential": round(float(settled_destructive), 6),
            },
            "active_reservations": len(active),
            "reservation_count": len(state.all_reservations),
            "mandate_id": state.config.mandate_id,
        }

    def verify(self) -> int:
        if self._integrity_error is not None:
            raise BudgetIntegrityError(str(self._integrity_error))
        with self._lock():
            loaded = self._load_all_events_locked()
            state = self._replay_catching_integrity(loaded.events)
            return state.event_count
