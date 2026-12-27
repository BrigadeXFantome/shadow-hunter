#!/usr/bin/env python3
"""Single source of truth for pentx autonomy modes and confirmed transitions."""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

import findings_schema
import notifications as notification_store


SCHEMA_VERSION = 1
MODE_LEDGER_FILENAME = "mode-transitions.jsonl"
MODE_PROPOSALS_DIRNAME = "mode-proposals"
CANONICAL_MODES = ("co_pilot", "auto_pilot")
DEFAULT_MODE = "co_pilot"
MODE_LABELS = {"co_pilot": "Co-Pilot", "auto_pilot": "Auto-Pilot"}
MODE_ALIASES = {
    "assisted": "co_pilot",
    "adaptive": "co_pilot",
    "co_pilot": "co_pilot",
    "copilot": "co_pilot",
    "co-pilot": "co_pilot",
    "full": "auto_pilot",
    "auto_pilot": "auto_pilot",
    "autopilot": "auto_pilot",
    "auto-pilot": "auto_pilot",
}
LEGACY_MODE_ALIASES = frozenset({"assisted", "adaptive", "full"})
GENESIS_HASH = "0" * 64
DEFAULT_PROPOSAL_TTL_SECONDS = 300.0
MAX_PROPOSAL_TTL_SECONDS = 3600.0
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_AGENT_ACTORS = frozenset(
    {
        "agent",
        "assistant",
        "auto",
        "automation",
        "bot",
        "claude",
        "gpt",
        "llm",
        "model",
        "opencode",
        "pentx",
        "system",
    }
)

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class ModeError(ValueError):
    """Base class for fail-closed autonomy mode errors."""


class ModeIntegrityError(ModeError):
    """Raised when the mode ledger or a proposal is corrupted."""


class ModeProposalInvalid(ModeError):
    """Raised when a mode proposal cannot be analyzed or committed."""


class ModeUnauthorized(ModeError):
    """Raised when the caller or mandate cannot authorize a mode change."""


class ModeCommitRejected(ModeProposalInvalid):
    """Raised when a confirmation cannot be committed atomically."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_datetime(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)):
            return None
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def coerce_now(value: Any = None) -> datetime:
    if value is None:
        return utc_now()
    if callable(value):
        return coerce_now(value())
    parsed = parse_datetime(value)
    if parsed is None:
        raise ModeError(f"invalid clock value: {value}")
    return parsed


def normalize_mode(value: Any, *, allow_legacy: bool = True) -> Optional[str]:
    text = str(value or "").strip().lower()
    if not text:
        return None
    if not allow_legacy and text not in CANONICAL_MODES:
        return None
    if not allow_legacy:
        return text
    return MODE_ALIASES.get(text)


def mode_label(value: Any) -> str:
    normalized = normalize_mode(value, allow_legacy=False) or DEFAULT_MODE
    return MODE_LABELS.get(normalized, "Co-Pilot")


def is_legacy_mode_alias(value: Any) -> bool:
    return str(value or "").strip().lower() in LEGACY_MODE_ALIASES


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=str,
    ).encode("utf-8")


def sha256_hex(content: Any) -> str:
    if isinstance(content, Mapping):
        raw = canonical_json(content)
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raw = bytes(content)
    return hashlib.sha256(raw).hexdigest()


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


def _thread_lock(path: Path) -> threading.RLock:
    key = str(path.resolve(strict=False))
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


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


def resolve_mission_dir(path: Any) -> Path:
    candidate = Path(path).expanduser()
    if candidate.name == "state.json":
        return candidate.parent
    if (candidate / "mission" / "state.json").exists():
        return candidate / "mission"
    if candidate.is_dir() and (candidate / "mission").is_dir() and not (
        candidate / "state.json"
    ).exists():
        return candidate / "mission"
    return candidate


def ledger_path_for_mission(mission_dir: Any) -> Path:
    return resolve_mission_dir(mission_dir) / MODE_LEDGER_FILENAME


def assert_operator_actor(actor: Any, *, role: str = "actor") -> str:
    text = str(actor or "").strip()
    if not text:
        raise ModeUnauthorized(f"{role} is required for a mode transition")
    lowered = text.casefold()
    tokens = set(re.split(r"[^a-z0-9]+", lowered))
    if lowered in _AGENT_ACTORS or tokens & _AGENT_ACTORS:
        raise ModeUnauthorized(
            "agent-originated mode transitions are forbidden; "
            "an operator must prepare, analyze and confirm the switch"
        )
    return text


def request_mode(value: Any) -> Dict[str, Any]:
    """Resolve a boundary input without ever letting a legacy alias enable auto."""

    raw = str(value or "").strip().lower()
    normalized = normalize_mode(raw, allow_legacy=True)
    if normalized is None:
        raise ModeProposalInvalid(
            f"unknown autonomy mode {value!r}; expected co_pilot or auto_pilot"
        )
    legacy = is_legacy_mode_alias(raw)
    warning = ""
    if legacy and normalized == "auto_pilot":
        normalized = "co_pilot"
        warning = (
            f"legacy autonomy alias {raw!r} cannot activate Auto-Pilot; "
            "Co-Pilot retained until an explicit confirmed switch"
        )
    elif legacy:
        warning = (
            f"legacy autonomy alias {raw!r} normalized to {normalized}"
        )
    return {
        "input": raw,
        "mode": normalized,
        "legacy": legacy,
        "warning": warning,
    }


def mandate_autonomy_mode(mandate: Any) -> str:
    if mandate is None:
        return DEFAULT_MODE
    autonomy: Any
    if isinstance(mandate, Mapping):
        autonomy = mandate.get("autonomy")
    else:
        autonomy = getattr(mandate, "autonomy", None)
    if not isinstance(autonomy, Mapping):
        return DEFAULT_MODE
    value = autonomy.get("mode", DEFAULT_MODE)
    normalized = normalize_mode(value, allow_legacy=False)
    return normalized or DEFAULT_MODE


def mandate_allows_auto_pilot(mandate: Any) -> bool:
    return mandate_autonomy_mode(mandate) == "auto_pilot"


def _state_digest(raw: Mapping[str, Any]) -> str:
    circuit = raw.get("circuit_breaker")
    circuit_state = ""
    if isinstance(circuit, Mapping):
        circuit_state = str(circuit.get("state", "") or "")
    payload = {
        "mission_id": str(raw.get("mission_id", "") or ""),
        "target": str(raw.get("target", "") or ""),
        "goal": str(raw.get("goal", "") or ""),
        "mandate_id": str(raw.get("mandate_id", "") or ""),
        "branch_id": str(raw.get("branch_id", "") or "main"),
        "status": str(raw.get("status", "") or ""),
        "branch_state": str(raw.get("branch_state", "") or ""),
        "safe_mode": bool(raw.get("safe_mode", False)),
        "circuit_state": circuit_state,
        "suspension": raw.get("suspension") if isinstance(raw.get("suspension"), Mapping) else None,
    }
    return sha256_hex(payload)


def _state_security_reasons(raw: Mapping[str, Any]) -> List[str]:
    reasons: List[str] = []
    status = str(raw.get("status", "") or "").strip().lower()
    if status in {
        "suspended",
        "halted",
        "budget_exhausted",
        "error",
        "awaiting_mandate",
        "mandate_invalid",
    }:
        reasons.append(f"mission status is {status}")
    branch_state = str(raw.get("branch_state", "") or "").strip().lower()
    if branch_state and branch_state not in {"active", "closed", "ok"}:
        reasons.append(f"branch state is {branch_state}")
    circuit = raw.get("circuit_breaker")
    if isinstance(circuit, Mapping):
        cstate = str(circuit.get("state", "") or "").strip().lower()
        if cstate and cstate not in {"closed", "ok"}:
            reasons.append(f"circuit breaker state is {cstate}")
        if circuit.get("integrity_error"):
            reasons.append("circuit breaker integrity error")
    suspension = raw.get("suspension")
    if isinstance(suspension, Mapping) and suspension:
        reasons.append("branch suspension is active")
    if bool(raw.get("safe_mode", False)):
        reasons.append("safe_mode is active")
    return reasons


class ModeStore:
    """Append-only hash-chained mode transition ledger."""

    def __init__(
        self,
        path: Any,
        *,
        mission_id: str = "",
        clock: Optional[Callable[[], Any]] = None,
    ):
        candidate = Path(path)
        if candidate.suffix == ".jsonl":
            self.path = candidate
        elif candidate.name == "mission" or (candidate / "state.json").exists():
            self.path = candidate / MODE_LEDGER_FILENAME
        else:
            self.path = candidate / MODE_LEDGER_FILENAME
        self.mission_dir = self.path.parent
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
    ) -> "ModeStore":
        return cls(
            resolve_mission_dir(mission_dir),
            mission_id=mission_id,
            clock=clock,
        )

    def _locked(self) -> _FileLock:
        return _FileLock(self.lock_path, self._thread_lock)

    def _validate_event(self, event: Any, line_number: int) -> None:
        if not isinstance(event, dict):
            raise ModeIntegrityError(
                f"mode ledger record {line_number} is not a JSON object"
            )
        required = {
            "schema_version",
            "event_type",
            "sequence",
            "mission_id",
            "from_mode",
            "to_mode",
            "actor",
            "reason",
            "created_at",
            "prev_hash",
            "hash",
        }
        missing = required - set(event)
        if missing:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} missing fields: "
                f"{', '.join(sorted(missing))}"
            )
        if event.get("schema_version") != SCHEMA_VERSION:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has unsupported schema version"
            )
        kind = str(event.get("event_type", ""))
        if kind not in {"mode_transition", "safety_downgrade"}:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has invalid event type"
            )
        if normalize_mode(event.get("from_mode"), allow_legacy=False) is None:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has invalid from_mode"
            )
        to_mode = normalize_mode(event.get("to_mode"), allow_legacy=False)
        if to_mode is None:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has invalid to_mode"
            )
        sequence = event.get("sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has invalid sequence"
            )
        if self.mission_id and str(event.get("mission_id", "")) != self.mission_id:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} belongs to another mission"
            )
        if not str(event.get("actor", "")).strip():
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has no actor"
            )
        if not str(event.get("reason", "")).strip() and kind == "safety_downgrade":
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has no downgrade reason"
            )
        if not str(event.get("created_at", "")).strip():
            raise ModeIntegrityError(
                f"mode ledger record {line_number} has no timestamp"
            )
        if kind == "mode_transition":
            proposal_hash = str(event.get("proposal_hash", ""))
            if not HASH_RE.match(proposal_hash):
                raise ModeIntegrityError(
                    f"mode ledger record {line_number} has invalid proposal hash"
                )
            if to_mode == "auto_pilot" and not bool(
                event.get("mandate_allows_auto_pilot", False)
            ):
                raise ModeIntegrityError(
                    f"mode ledger record {line_number} activates Auto-Pilot "
                    "without mandate authorization"
                )
        else:
            if event.get("from_mode") != "auto_pilot" or to_mode != "co_pilot":
                raise ModeIntegrityError(
                    f"mode ledger record {line_number} is not an Auto-Pilot downgrade"
                )
            if not str(event.get("reason_code", "")).strip():
                raise ModeIntegrityError(
                    f"mode ledger record {line_number} has no downgrade code"
                )
        if str(event.get("hash", "")) != sha256_hex(
            {key: value for key, value in event.items() if key != "hash"}
        ):
            raise ModeIntegrityError(
                f"mode ledger record {line_number} hash mismatch"
            )
        try:
            canonical_json(event)
        except (TypeError, ValueError) as exc:
            raise ModeIntegrityError(
                f"mode ledger record {line_number} is not canonical JSON: {exc}"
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
            os.chmod(self.path, 0o600)
        data = self.path.read_bytes()
        if not data:
            return []
        raw_lines = data.split(b"\n")
        if raw_lines and raw_lines[-1] == b"":
            raw_lines.pop()
        has_final_newline = data.endswith(b"\n")
        events: List[Dict[str, Any]] = []
        seen_proposals: set[str] = set()
        prev_hash = GENESIS_HASH
        previous_mode = DEFAULT_MODE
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
                if int(event.get("sequence", 0)) != len(events) + 1:
                    raise ModeIntegrityError(
                        f"mode ledger record {index} has an unexpected sequence"
                    )
                if str(event.get("prev_hash", "")) != prev_hash:
                    raise ModeIntegrityError(
                        f"mode ledger record {index} breaks the hash chain"
                    )
                if str(event.get("from_mode", "")) != previous_mode:
                    raise ModeIntegrityError(
                        f"mode ledger record {index} does not continue the active mode"
                    )
                proposal_hash = str(event.get("proposal_hash", "") or "")
                if proposal_hash:
                    if proposal_hash in seen_proposals:
                        raise ModeIntegrityError(
                            f"mode ledger record {index} replays a proposal"
                        )
                    seen_proposals.add(proposal_hash)
            except (UnicodeDecodeError, json.JSONDecodeError, ModeIntegrityError) as exc:
                if is_last and not has_final_newline and repair_tail:
                    self.truncated_tail = True
                    break
                if isinstance(exc, ModeIntegrityError):
                    raise
                raise ModeIntegrityError(
                    f"mode ledger record {index} is invalid: {exc}"
                ) from exc
            events.append(event)
            prev_hash = str(event["hash"])
            previous_mode = str(event["to_mode"])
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

    def events(self) -> List[Dict[str, Any]]:
        with self._locked():
            return [dict(event) for event in self._load_unlocked(repair_tail=False, readonly=True)]

    def events_readonly(self) -> List[Dict[str, Any]]:
        return [
            dict(event)
            for event in self._load_unlocked(repair_tail=False, readonly=True)
        ]

    def _append_unlocked(
        self,
        events: List[Dict[str, Any]],
        fields: Mapping[str, Any],
    ) -> Dict[str, Any]:
        current = str(events[-1]["to_mode"]) if events else DEFAULT_MODE
        payload: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "sequence": len(events) + 1,
            "mission_id": str(fields.get("mission_id", self.mission_id) or ""),
            "from_mode": current,
            "to_mode": str(fields["to_mode"]),
            "actor": str(fields.get("actor", "") or ""),
            "reason": str(fields.get("reason", "") or ""),
            "created_at": format_datetime(
                coerce_now(fields.get("created_at", self.clock()))
            ),
            "prev_hash": str(events[-1]["hash"]) if events else GENESIS_HASH,
        }
        for key, value in fields.items():
            if key in {
                "mission_id",
                "to_mode",
                "actor",
                "reason",
                "created_at",
            }:
                continue
            payload[key] = value
        payload["hash"] = sha256_hex(payload)
        self._validate_event(payload, len(events) + 1)
        canonical = canonical_json(payload).decode("utf-8")
        if findings_schema.contains_secret(canonical):
            raise ModeIntegrityError("mode ledger record contains secret material")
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
            raise ModeIntegrityError(f"cannot append mode ledger: {exc}") from exc
        if is_new or self.truncated_tail:
            _fsync_directory(self.path.parent)
        return dict(payload)

    def record_safety_downgrade(
        self,
        reason_code: Any,
        reason: str = "",
        *,
        action: str = "",
        now: Optional[Any] = None,
    ) -> Optional[Dict[str, Any]]:
        code = str(reason_code or "").strip() or "security_downgrade"
        text = str(reason or code)
        with self._locked():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            events = self._load_unlocked(repair_tail=True, readonly=False)
            current = str(events[-1].get("to_mode", DEFAULT_MODE)) if events else DEFAULT_MODE
            if current != "auto_pilot":
                return None
            event = self._append_unlocked(
                events,
                {
                    "event_type": "safety_downgrade",
                    "reason_code": code,
                    "actor": "safety",
                    "to_mode": DEFAULT_MODE,
                    "reason": text,
                    "action": str(action or ""),
                    "created_at": now if now is not None else self.clock(),
                },
            )
            mission_id = str(event.get("mission_id", "") or self.mission_id)
            notification_id = notification_store.notification_id_for(
                mission_id, f"mode:{event['hash']}:downgrade"
            )
        event = dict(event)
        event["notification_id"] = notification_id
        try:
            notification_store.emit_notification(
                self.mission_dir,
                mission_id=mission_id,
                event_type="mode_changed",
                severity="warning",
                dedupe_key=f"mode:{event['hash']}:downgrade",
                message=(
                    f"Auto-Pilot downgraded to Co-Pilot ({code}): {text}"
                ),
                branch_id="main",
                action_id=str(action or ""),
                reason_code=code,
                details={
                    "from_mode": "auto_pilot",
                    "to_mode": "co_pilot",
                    "event_hash": str(event.get("hash", "")),
                    "sequence": int(event.get("sequence", 0) or 0),
                    "origin": "safety",
                },
                clock=self.clock,
            )
        except Exception:
            pass
        return event

    def _emit_mode_changed(self, event: Mapping[str, Any], *, dedupe_key: str) -> None:
        mission_id = str(event.get("mission_id", "") or self.mission_id)
        to_mode = str(event.get("to_mode", DEFAULT_MODE))
        notification_store.emit_notification(
            self.mission_dir,
            mission_id=mission_id,
            event_type="mode_changed",
            severity="info" if to_mode == "co_pilot" else "warning",
            dedupe_key=dedupe_key,
            message=(
                f"Autonomy mode switched {event.get('from_mode', '')} -> "
                f"{to_mode} by {event.get('actor', '')}"
            ),
            branch_id="main",
            action_id="mode",
            reason_code="mode_switch",
            details={
                "from_mode": str(event.get("from_mode", "")),
                "to_mode": to_mode,
                "event_hash": str(event.get("hash", "")),
                "sequence": int(event.get("sequence", 0) or 0),
                "proposal_hash": str(event.get("proposal_hash", "")),
                "actor": str(event.get("actor", "")),
            },
            clock=self.clock,
        )

    def snapshot_readonly(self) -> Dict[str, Any]:
        events = self.events_readonly()
        if not events:
            return {
                "value": DEFAULT_MODE,
                "label": MODE_LABELS[DEFAULT_MODE],
                "recorded": False,
                "source": "default",
                "sequence": 0,
                "event_hash": "",
                "note": "default; no confirmed mode transition",
            }
        last = events[-1]
        mode = str(last.get("to_mode", DEFAULT_MODE))
        return {
            "value": mode,
            "label": mode_label(mode),
            "recorded": True,
            "source": "mode-ledger",
            "sequence": int(last.get("sequence", 0) or 0),
            "event_hash": str(last.get("hash", "")),
            "event_type": str(last.get("event_type", "")),
            "actor": str(last.get("actor", "")),
            "mandate_id": str(last.get("mandate_id", "") or ""),
            "mandate_nonce": str(last.get("mandate_nonce", "") or ""),
            "proposal_hash": str(last.get("proposal_hash", "") or ""),
            "mandate_allows_auto_pilot": bool(
                last.get("mandate_allows_auto_pilot", False)
            ),
            "note": "confirmed transition from the mode ledger",
        }


def resolve_effective_mode(
    snapshot: Mapping[str, Any],
    *,
    mandate_allows_auto: Optional[bool] = None,
    state_mandate_id: str = "",
    security_clear: bool = True,
    security_reason: str = "",
) -> Dict[str, Any]:
    value = str(snapshot.get("value", DEFAULT_MODE) or DEFAULT_MODE)
    if value not in CANONICAL_MODES:
        value = DEFAULT_MODE
    result = dict(snapshot)
    result["value"] = value
    result["label"] = mode_label(value)
    result["downgraded"] = False
    result["warning"] = str(snapshot.get("warning", "") or "")
    if value != "auto_pilot":
        return result
    warning = ""
    if snapshot.get("source") != "mode-ledger":
        warning = "Auto-Pilot is not active without a confirmed operator switch"
    elif mandate_allows_auto is False:
        warning = "Auto-Pilot requires a signed mandate whose autonomy.mode is auto_pilot"
    elif (
        state_mandate_id
        and str(snapshot.get("mandate_id", "") or "")
        and state_mandate_id != str(snapshot.get("mandate_id", "") or "")
    ):
        warning = "Auto-Pilot switch is bound to a different mandate"
    elif not security_clear:
        warning = (
            "Auto-Pilot downgraded to Co-Pilot: "
            + (security_reason or "safety suspension or integrity failure")
        )
    if not warning:
        return result
    result["value"] = DEFAULT_MODE
    result["label"] = MODE_LABELS[DEFAULT_MODE]
    result["downgraded"] = True
    result["warning"] = warning
    result["note"] = warning
    return result


class ModeController:
    """Operator workflow: prepare -> read-only analyze -> hash-confirmed commit."""

    def __init__(
        self,
        mission_dir: Any,
        *,
        mandate: Optional[Any] = None,
        mandate_path: Optional[Any] = None,
        mandate_key_path: Optional[Any] = None,
        policy_hash: Optional[str] = None,
        clock: Optional[Callable[[], Any]] = None,
        ttl_seconds: float = DEFAULT_PROPOSAL_TTL_SECONDS,
    ):
        self.mission_dir = resolve_mission_dir(mission_dir)
        self.mandate = mandate
        self.mandate_path = Path(mandate_path).expanduser() if mandate_path else None
        self.mandate_key_path = (
            Path(mandate_key_path).expanduser() if mandate_key_path else None
        )
        self.policy_hash = policy_hash
        self.clock = clock or utc_now
        self.ttl_seconds = float(ttl_seconds)
        self.state_path = self.mission_dir / "state.json"
        self.mission_id = self._peek_mission_id()
        self.store = ModeStore.for_mission_dir(
            self.mission_dir,
            mission_id=self.mission_id,
            clock=self.clock,
        )
        self.proposals_dir = self.mission_dir / MODE_PROPOSALS_DIRNAME

    def _peek_mission_id(self) -> str:
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return ""
        if not isinstance(raw, dict):
            return ""
        return str(raw.get("mission_id", "") or "").strip()

    def now(self) -> datetime:
        return coerce_now(self.clock())

    def _load_state(self) -> Dict[str, Any]:
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ModeProposalInvalid(
                f"mission state not found: {self.state_path}"
            ) from exc
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ModeIntegrityError(
                f"mission state is unreadable: {exc}"
            ) from exc
        if not isinstance(raw, dict):
            raise ModeIntegrityError("mission state must be a JSON object")
        mission_id = str(raw.get("mission_id", "") or "").strip()
        if not mission_id:
            raise ModeIntegrityError("mission state has no mission_id")
        return raw

    def _load_mandate(
        self,
    ) -> Tuple[Optional[Any], Optional[str], Optional[str]]:
        if self.mandate is not None:
            mandate_obj = self.mandate
            if isinstance(mandate_obj, Mapping):
                try:
                    from mandate import verify_mandate

                    raw = dict(mandate_obj)
                    if not raw.get("policy_hash") and self.policy_hash:
                        raw["policy_hash"] = self.policy_hash
                    mandate_obj = verify_mandate(
                        raw,
                        key_path=self.mandate_key_path,
                        now=self.now(),
                        policy_hash=str(raw.get("policy_hash") or self.policy_hash or "") or None,
                    )
                except Exception as exc:
                    return None, None, str(exc)
            return mandate_obj, None, None
        path = self.mandate_path
        if path is None:
            try:
                from mandate import resolve_mandate_path

                path = resolve_mandate_path(None)
            except Exception as exc:
                return None, None, str(exc)
        try:
            from mandate import MandateError, load_mandate, verify_mandate

            raw = load_mandate(path)
            policy_hash = self.policy_hash
            if not policy_hash:
                from risk_gate import compute_policy_hash

                policy_hash = compute_policy_hash()
            verified = verify_mandate(
                raw,
                key_path=self.mandate_key_path,
                now=self.now(),
                policy_hash=policy_hash,
            )
            return verified, str(path), None
        except Exception as exc:
            return None, str(path), str(exc)

    def _proposal_path(self, proposal_hash: str) -> Path:
        return self.proposals_dir / f"{proposal_hash}.json"

    def _write_proposal(
        self, proposal_hash: str, proposal: Mapping[str, Any]
    ) -> Path:
        target = self._proposal_path(proposal_hash)
        if target.exists():
            return target
        self.proposals_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.proposals_dir, 0o700)
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "proposal_hash": proposal_hash,
            "proposal": dict(proposal),
        }
        data = canonical_json(envelope).decode("utf-8") + "\n"
        tmp = self.proposals_dir / f".{proposal_hash}.{uuid.uuid4().hex}.tmp"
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
            os.replace(tmp, target)
            os.chmod(target, 0o600)
            _fsync_directory(self.proposals_dir)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return target

    def _load_proposal_readonly(
        self, proposal_hash: str
    ) -> Tuple[Optional[Dict[str, Any]], List[str]]:
        reasons: List[str] = []
        normalized = str(proposal_hash or "").strip()
        if not HASH_RE.match(normalized):
            return None, ["proposal hash must be 64 lowercase hex characters"]
        path = self._proposal_path(normalized)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None, [f"proposal not found: {normalized}"]
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return None, [f"proposal is unreadable or corrupted: {exc}"]
        if not isinstance(raw, dict):
            return None, ["proposal envelope must be an object"]
        proposal = raw.get("proposal")
        if not isinstance(proposal, dict):
            return None, ["proposal envelope has no proposal object"]
        computed = sha256_hex(proposal)
        if computed != normalized or raw.get("proposal_hash") != normalized:
            return None, ["proposal content does not match its hash"]
        if proposal.get("schema_version") != SCHEMA_VERSION:
            return None, ["proposal schema version is unsupported"]
        required = {
            "schema_version",
            "mission_id",
            "target",
            "goal",
            "branch_id",
            "from_mode",
            "requested_mode",
            "requested_input",
            "actor",
            "reason",
            "mandate_id",
            "mandate_nonce",
            "policy_hash",
            "mandate_allows_auto_pilot",
            "nonce",
            "created_at",
            "expires_at",
            "state_digest",
            "state_status",
            "state_branch_state",
            "safety_clear",
        }
        missing = required - set(proposal)
        if missing:
            reasons.append(
                "proposal is missing fields: " + ", ".join(sorted(missing))
            )
        if reasons:
            return None, reasons
        if normalize_mode(proposal.get("requested_mode"), allow_legacy=False) is None:
            reasons.append("proposal requested_mode is invalid")
        if normalize_mode(proposal.get("from_mode"), allow_legacy=False) is None:
            reasons.append("proposal from_mode is invalid")
        if proposal.get("requested_mode") == "auto_pilot" and not bool(
            proposal.get("mandate_allows_auto_pilot", False)
        ):
            reasons.append("proposal activates Auto-Pilot without mandate authorization")
        return proposal, reasons

    def _current_mode_unlocked(self, events: List[Dict[str, Any]]) -> str:
        return str(events[-1].get("to_mode", DEFAULT_MODE)) if events else DEFAULT_MODE

    def _validate_proposal_against_current(
        self,
        proposal: Mapping[str, Any],
        *,
        events: Optional[List[Dict[str, Any]]] = None,
        state: Optional[Mapping[str, Any]] = None,
        mandate_obj: Optional[Any] = None,
        mandate_error: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> List[str]:
        reasons: List[str] = []
        observed = now or self.now()
        current_events = (
            events
            if events is not None
            else self.store.events_readonly()
        )
        proposal_hash = sha256_hex(proposal)
        if any(
            str(event.get("proposal_hash", "") or "") == proposal_hash
            for event in current_events
        ):
            reasons.append("proposal has already been consumed")
        expires_at = parse_datetime(proposal.get("expires_at"))
        if expires_at is None:
            reasons.append("proposal expiry is invalid")
        elif observed >= expires_at:
            reasons.append("proposal has expired")
        created_at = parse_datetime(proposal.get("created_at"))
        if created_at is None:
            reasons.append("proposal creation time is invalid")
        elif observed < created_at - timedelta(seconds=60):
            reasons.append("proposal creation time is in the future")
        raw_state = state if state is not None else self._load_state()
        mission_id = str(raw_state.get("mission_id", "") or "")
        if str(proposal.get("mission_id", "")) != mission_id:
            reasons.append("proposal belongs to another mission")
        if _state_digest(raw_state) != str(proposal.get("state_digest", "")):
            reasons.append("mission state changed since proposal preparation")
        current_mode = self._current_mode_unlocked(current_events)
        if current_mode != str(proposal.get("from_mode", "")):
            reasons.append(
                f"current mode {current_mode} no longer matches proposal source mode"
            )
        to_mode = str(proposal.get("requested_mode", ""))
        if current_mode == to_mode:
            reasons.append(f"mission is already in {to_mode}")
        security_reasons = _state_security_reasons(raw_state)
        if to_mode == "auto_pilot" and security_reasons:
            reasons.extend(security_reasons)
        if to_mode == "auto_pilot":
            if mandate_obj is None:
                reasons.append(
                    "signed mandate verification failed: "
                    + (mandate_error or "mandate unavailable")
                )
            else:
                verified_mission = str(
                    getattr(mandate_obj, "mission_id", "")
                    or (
                        mandate_obj.get("mission_id", "")
                        if isinstance(mandate_obj, Mapping)
                        else ""
                    )
                )
                if verified_mission and verified_mission != mission_id:
                    reasons.append("signed mandate belongs to another mission")
                if not mandate_allows_auto_pilot(mandate_obj):
                    reasons.append(
                        "signed mandate does not authorize Auto-Pilot (autonomy.mode)"
                    )
                mandate_id = str(
                    getattr(mandate_obj, "mandate_id", "")
                    or (
                        mandate_obj.get("mandate_id", "")
                        if isinstance(mandate_obj, Mapping)
                        else ""
                    )
                )
                nonce = str(
                    getattr(mandate_obj, "nonce", "")
                    or (
                        mandate_obj.get("nonce", "")
                        if isinstance(mandate_obj, Mapping)
                        else ""
                    )
                )
                policy_hash = str(
                    getattr(mandate_obj, "policy_hash", "")
                    or (
                        mandate_obj.get("policy_hash", "")
                        if isinstance(mandate_obj, Mapping)
                        else ""
                    )
                )
                if str(proposal.get("mandate_id", "")) != mandate_id:
                    reasons.append("signed mandate id changed since preparation")
                if str(proposal.get("mandate_nonce", "")) != nonce:
                    reasons.append("signed mandate nonce changed since preparation")
                if str(proposal.get("policy_hash", "")) != policy_hash:
                    reasons.append("signed mandate policy hash changed since preparation")
                state_mandate = str(raw_state.get("mandate_id", "") or "")
                if state_mandate and state_mandate != mandate_id:
                    reasons.append("signed mandate does not match mission state")
        return reasons

    def prepare(
        self,
        mode: Any,
        *,
        actor: str = "operator",
        reason: str = "",
        ttl_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        actor_name = assert_operator_actor(actor)
        requested = request_mode(mode)
        ttl = self.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0 or ttl > MAX_PROPOSAL_TTL_SECONDS:
            raise ModeProposalInvalid(
                f"proposal TTL must be between 0 and {MAX_PROPOSAL_TTL_SECONDS}s"
            )
        raw_state = self._load_state()
        mission_id = str(raw_state.get("mission_id", "") or "")
        self.mission_id = mission_id
        self.store.mission_id = mission_id
        mandate_obj, mandate_file, mandate_error = self._load_mandate()
        if requested["mode"] == "auto_pilot":
            if mandate_obj is None:
                raise ModeUnauthorized(
                    "Auto-Pilot requires a verified signed mandate: "
                    + (mandate_error or "mandate unavailable")
                )
            verified_mission = str(
                getattr(mandate_obj, "mission_id", "")
                or (
                    mandate_obj.get("mission_id", "")
                    if isinstance(mandate_obj, Mapping)
                    else ""
                )
            )
            if verified_mission and verified_mission != mission_id:
                raise ModeUnauthorized(
                    "signed mandate belongs to another mission"
                )
            if not mandate_allows_auto_pilot(mandate_obj):
                raise ModeUnauthorized(
                    "signed mandate autonomy.mode must be auto_pilot"
                )
            security_reasons = _state_security_reasons(raw_state)
            if security_reasons:
                raise ModeUnauthorized(
                    "Auto-Pilot cannot be prepared while unsafe: "
                    + "; ".join(security_reasons)
                )
            state_mandate = str(raw_state.get("mandate_id", "") or "")
            mandate_id_value = str(
                getattr(mandate_obj, "mandate_id", "")
                or (
                    mandate_obj.get("mandate_id", "")
                    if isinstance(mandate_obj, Mapping)
                    else ""
                )
            )
            if state_mandate and state_mandate != mandate_id_value:
                raise ModeUnauthorized(
                    "signed mandate does not match mission state"
                )
        events = self.store.events_readonly()
        current_mode = self._current_mode_unlocked(events)
        if current_mode == requested["mode"]:
            raise ModeProposalInvalid(
                f"mission is already in {requested['mode']}; no transition required"
            )
        now = self.now()
        expires = now + timedelta(seconds=ttl)
        mandate_id = ""
        mandate_nonce = ""
        policy_hash = ""
        allows_auto = False
        if mandate_obj is not None:
            if isinstance(mandate_obj, Mapping):
                mandate_id = str(
                    mandate_obj.get("mandate_id", "")
                    or raw_state.get("mandate_id", "")
                )
                mandate_nonce = str(mandate_obj.get("nonce", "") or "")
                policy_hash = str(mandate_obj.get("policy_hash", "") or "")
            else:
                mandate_id = str(
                    getattr(mandate_obj, "mandate_id", "")
                    or raw_state.get("mandate_id", "")
                )
                mandate_nonce = str(getattr(mandate_obj, "nonce", "") or "")
                policy_hash = str(getattr(mandate_obj, "policy_hash", "") or "")
            allows_auto = mandate_allows_auto_pilot(mandate_obj)
        else:
            mandate_id = str(raw_state.get("mandate_id", "") or "")
        security_reasons = _state_security_reasons(raw_state)
        proposal: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "mission_id": mission_id,
            "target": str(raw_state.get("target", "") or ""),
            "goal": str(raw_state.get("goal", "") or ""),
            "branch_id": str(raw_state.get("branch_id", "") or "main"),
            "from_mode": current_mode,
            "requested_mode": requested["mode"],
            "requested_input": requested["input"],
            "legacy_alias": bool(requested["legacy"]),
            "warning": str(requested["warning"]),
            "actor": actor_name,
            "reason": findings_schema.redact_text(str(reason or "")),
            "mandate_id": mandate_id,
            "mandate_nonce": mandate_nonce,
            "policy_hash": policy_hash,
            "mandate_allows_auto_pilot": allows_auto,
            "mandate_verified": mandate_obj is not None,
            "mandate_error": findings_schema.redact_text(str(mandate_error or "")),
            "mandate_file": str(mandate_file or ""),
            "nonce": uuid.uuid4().hex,
            "created_at": format_datetime(now),
            "expires_at": format_datetime(expires),
            "state_digest": _state_digest(raw_state),
            "state_status": str(raw_state.get("status", "") or ""),
            "state_branch_state": str(raw_state.get("branch_state", "") or ""),
            "safety_clear": not security_reasons,
            "safety_reasons": security_reasons,
        }
        proposal_hash = sha256_hex(proposal)
        path = self._write_proposal(proposal_hash, proposal)
        return {
            "status": "prepared",
            "proposal_hash": proposal_hash,
            "proposal_path": str(path),
            "mode": requested["mode"],
            "requested_mode": requested["mode"],
            "requested_input": requested["input"],
            "legacy_alias": bool(requested["legacy"]),
            "warning": str(requested["warning"]),
            "from_mode": current_mode,
            "current_mode": current_mode,
            "mission_id": mission_id,
            "mandate_id": mandate_id,
            "mandate_allows_auto_pilot": allows_auto,
            "expires_at": format_datetime(expires),
            "actor": actor_name,
            "analyze_command": (
                f"pentx mode analyze {proposal_hash} "
                f"--mission-dir {self.mission_dir}"
            ),
            "commit_command": (
                f"pentx mode commit {proposal_hash} --confirm {proposal_hash} "
                f"--mission-dir {self.mission_dir}"
            ),
        }

    def analyze(self, proposal_hash: str) -> Dict[str, Any]:
        proposal, errors = self._load_proposal_readonly(proposal_hash)
        reasons = list(errors)
        warnings: List[str] = []
        state: Optional[Dict[str, Any]] = None
        mandate_obj: Optional[Any] = None
        mandate_error: Optional[str] = None
        snapshot: Dict[str, Any] = {
            "value": DEFAULT_MODE,
            "label": MODE_LABELS[DEFAULT_MODE],
            "recorded": False,
            "source": "default",
        }
        if proposal is not None:
            try:
                state = self._load_state()
                mission_id = str(state.get("mission_id", "") or "")
                self.mission_id = mission_id
                self.store.mission_id = mission_id
            except ModeError as exc:
                reasons.append(str(exc))
            try:
                mandate_obj, _, mandate_error = self._load_mandate()
            except Exception as exc:
                mandate_error = str(exc)
            try:
                events = self.store.events_readonly()
                snapshot = self.store.snapshot_readonly()
            except ModeError as exc:
                reasons.append(f"mode ledger integrity error: {exc}")
                events = []
            if state is not None:
                reasons.extend(
                    self._validate_proposal_against_current(
                        proposal,
                        events=events,
                        state=state,
                        mandate_obj=mandate_obj,
                        mandate_error=mandate_error,
                    )
                )
            if proposal.get("warning"):
                warnings.append(str(proposal["warning"]))
        reasons = list(dict.fromkeys(str(item) for item in reasons if item))
        normalized = str(proposal_hash or "").strip()
        result: Dict[str, Any] = {
            "valid": bool(proposal is not None and not reasons),
            "can_commit": bool(proposal is not None and not reasons),
            "proposal_hash": normalized,
            "status": "valid" if proposal is not None and not reasons else "invalid",
            "requested_mode": (
                str(proposal.get("requested_mode", ""))
                if proposal is not None
                else ""
            ),
            "from_mode": str(proposal.get("from_mode", "")) if proposal is not None else "",
            "current_mode": snapshot.get("value", DEFAULT_MODE),
            "mandate_allowed": bool(
                proposal.get("mandate_allows_auto_pilot", False)
            )
            if proposal is not None
            else False,
            "expires_at": str(proposal.get("expires_at", ""))
            if proposal is not None
            else "",
            "reasons": reasons,
            "warnings": warnings,
            "read_only": True,
        }
        return result

    def commit(
        self,
        proposal_hash: str,
        *,
        confirm: str,
        actor: str = "operator",
        reason: str = "",
    ) -> Dict[str, Any]:
        actor_name = assert_operator_actor(actor)
        normalized = str(proposal_hash or "").strip()
        confirmed = str(confirm or "").strip()
        if not HASH_RE.match(normalized):
            raise ModeCommitRejected(
                "proposal hash must be 64 lowercase hex characters"
            )
        if not confirmed or confirmed != normalized:
            raise ModeCommitRejected(
                "confirmation hash does not match the proposal hash"
            )
        with self.store._locked():
            self.store.path.parent.mkdir(parents=True, exist_ok=True)
            events = self.store._load_unlocked(repair_tail=True, readonly=False)
            proposal, errors = self._load_proposal_readonly(normalized)
            reasons = list(errors)
            if proposal is None:
                raise ModeCommitRejected("; ".join(reasons) or "proposal invalid")
            state = self._load_state()
            mission_id = str(state.get("mission_id", "") or "")
            self.mission_id = mission_id
            self.store.mission_id = mission_id
            mandate_obj, _, mandate_error = self._load_mandate()
            reasons.extend(
                self._validate_proposal_against_current(
                    proposal,
                    events=events,
                    state=state,
                    mandate_obj=mandate_obj,
                    mandate_error=mandate_error,
                )
            )
            reasons = list(dict.fromkeys(str(item) for item in reasons if item))
            if reasons:
                raise ModeCommitRejected("; ".join(reasons))
            event = self.store._append_unlocked(
                events,
                {
                    "event_type": "mode_transition",
                    "mission_id": mission_id,
                    "proposal_hash": normalized,
                    "requested_by": str(proposal.get("actor", "") or ""),
                    "confirmed_by": actor_name,
                    "actor": actor_name,
                    "to_mode": str(proposal.get("requested_mode", "")),
                    "reason": str(
                        reason or proposal.get("reason", "") or "operator_switch"
                    ),
                    "mandate_id": str(proposal.get("mandate_id", "") or ""),
                    "mandate_nonce": str(proposal.get("mandate_nonce", "") or ""),
                    "policy_hash": str(proposal.get("policy_hash", "") or ""),
                    "mandate_allows_auto_pilot": bool(
                        proposal.get("mandate_allows_auto_pilot", False)
                    ),
                    "created_at": self.now(),
                },
            )
            notification_id = notification_store.notification_id_for(
                str(event.get("mission_id", "") or ""),
                f"mode:{event['hash']}:commit",
            )
        try:
            self.store._emit_mode_changed(
                event, dedupe_key=f"mode:{event['hash']}:commit"
            )
        except Exception:
            pass
        to_mode = str(event.get("to_mode", DEFAULT_MODE))
        return {
            "status": "committed",
            "proposal_hash": normalized,
            "from_mode": str(event.get("from_mode", DEFAULT_MODE)),
            "to_mode": to_mode,
            "mode": to_mode,
            "label": mode_label(to_mode),
            "event_hash": str(event.get("hash", "")),
            "transition_hash": str(event.get("hash", "")),
            "sequence": int(event.get("sequence", 0) or 0),
            "ledger_path": str(self.store.path),
            "proposal_path": str(self._proposal_path(normalized)),
            "notification_id": notification_id,
            "actor": actor_name,
            "confirmed": True,
        }


def find_expired_unconsumed_proposals(
    mission_dir: Any,
    *,
    now: Optional[Any] = None,
    mission_id: str = "",
) -> List[Dict[str, Any]]:
    """Return expired, unconsumed proposal envelopes without mutating state."""
    resolved = resolve_mission_dir(mission_dir)
    proposals_dir = resolved / MODE_PROPOSALS_DIRNAME
    if not proposals_dir.exists():
        return []
    if proposals_dir.is_symlink() or not proposals_dir.is_dir():
        raise ModeIntegrityError("mode proposals path is not a directory")
    if not mission_id:
        state_path = resolved / "state.json"
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            state = {}
        if isinstance(state, dict):
            mission_id = str(state.get("mission_id", "") or "")
    events = ModeStore.for_mission_dir(
        resolved, mission_id=mission_id
    ).events_readonly()
    consumed = {
        str(event.get("proposal_hash", "") or "")
        for event in events
        if str(event.get("proposal_hash", "") or "")
    }
    now_dt = coerce_now(now)
    expired: List[Dict[str, Any]] = []
    try:
        entries = sorted(proposals_dir.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise ModeIntegrityError("mode proposals directory is unreadable") from exc
    for entry in entries:
        if entry.name.startswith(".") or entry.suffix != ".json":
            continue
        if entry.is_symlink() or not entry.is_file():
            raise ModeIntegrityError(
                f"mode proposal path is not a regular file: {entry.name}"
            )
        proposal_hash = entry.stem
        if not HASH_RE.fullmatch(proposal_hash):
            raise ModeIntegrityError(
                f"mode proposal filename is invalid: {entry.name}"
            )
        try:
            raw = json.loads(entry.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ModeIntegrityError(
                f"mode proposal is unreadable or corrupted: {entry.name}"
            ) from exc
        if not isinstance(raw, dict) or not isinstance(raw.get("proposal"), dict):
            raise ModeIntegrityError(
                f"mode proposal envelope is invalid: {entry.name}"
            )
        proposal = raw["proposal"]
        if (
            raw.get("proposal_hash") != proposal_hash
            or sha256_hex(proposal) != proposal_hash
        ):
            raise ModeIntegrityError(
                f"mode proposal content does not match its hash: {entry.name}"
            )
        expires_at = parse_datetime(proposal.get("expires_at"))
        if expires_at is None:
            raise ModeIntegrityError(
                f"mode proposal expiry is invalid: {entry.name}"
            )
        if proposal_hash in consumed:
            continue
        if now_dt < expires_at:
            continue
        expired.append(
            {
                "proposal_hash": proposal_hash,
                "filename": entry.name,
                "expires_at": str(proposal.get("expires_at", "")),
                "mission_id": str(proposal.get("mission_id", "") or ""),
            }
        )
    return expired


def inspect_mode_readonly(
    mission_dir: Any,
    *,
    mission_id: str = "",
) -> Tuple[Dict[str, Any], List[str], List[Dict[str, Any]]]:
    store = ModeStore.for_mission_dir(mission_dir, mission_id=mission_id)
    errors: List[str] = []
    try:
        events = store.events_readonly()
        snapshot = store.snapshot_readonly()
    except Exception as exc:
        errors.append(str(exc))
        return (
            {
                "value": DEFAULT_MODE,
                "label": MODE_LABELS[DEFAULT_MODE],
                "recorded": False,
                "source": "default",
                "sequence": 0,
                "note": "mode ledger invalid; Co-Pilot retained",
                "warning": str(exc),
                "downgraded": False,
            },
            errors,
            [],
        )
    return snapshot, errors, events


def resolve_effective_for_observation(
    snapshot: Mapping[str, Any],
    *,
    state: Mapping[str, Any],
) -> Dict[str, Any]:
    raw_circuit = state.get("circuit_breaker")
    circuit_state = ""
    if isinstance(raw_circuit, Mapping):
        circuit_state = str(raw_circuit.get("state", "") or "").lower()
    integrity_error = bool(
        isinstance(raw_circuit, Mapping) and raw_circuit.get("integrity_error")
    )
    status = str(state.get("status", "") or "").lower()
    branch_state = str(state.get("branch_state", "") or "").lower()
    suspended = (
        status in {"suspended", "halted", "budget_exhausted", "error", "integrity_error"}
        or branch_state in {"suspended", "stopped", "halted", "integrity_error"}
        or circuit_state in {"suspended", "stopped", "integrity_error"}
        or (isinstance(state.get("suspension"), Mapping) and bool(state.get("suspension")))
    )
    security_clear = not (suspended or integrity_error)
    mandate_allowed: Optional[bool] = None
    if snapshot.get("source") == "mode-ledger":
        recorded_allowed = bool(snapshot.get("mandate_allows_auto_pilot", False))
        mandate_allowed = recorded_allowed
    return resolve_effective_mode(
        snapshot,
        mandate_allows_auto=mandate_allowed,
        state_mandate_id=str(state.get("mandate_id", "") or ""),
        security_clear=security_clear,
        security_reason=(
            "branch suspension or integrity failure"
            if not security_clear
            else ""
        ),
    )
