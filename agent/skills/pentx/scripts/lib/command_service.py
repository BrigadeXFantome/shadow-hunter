#!/usr/bin/env python3
"""Closed command registry and fail-closed command execution pipeline.

Commands are validated, bound to a durable single-writer branch lease,
authorized by explicit actor kind, deduplicated by request id, and recorded in
hash-chained audit WALs before and after handler execution.  Observation of
command and lease state is read-only and never creates locks or files.
"""

from __future__ import annotations

import copy
import fcntl
import hmac
import json
import os
import re
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from graph_events import (
    GraphValidationError,
    canonical_json,
    compute_checksum,
    compute_event_hash,
    ensure_no_secrets,
    format_timestamp,
    parse_timestamp,
    require_text,
    validate_json_value,
)
from runtime_contracts import (
    ACTOR_KINDS,
    ActorRef,
    BranchLease,
    ExecutionContext,
    RuntimeContractError,
)


SCHEMA_VERSION = 1
COMMAND_AUDIT_FILENAME = "commands.jsonl"
LEASE_LEDGER_FILENAME = "leases.jsonl"
GENESIS_HASH = "genesis"
DEFAULT_LEASE_TTL_SECONDS = 300
MAX_LEASE_TTL_SECONDS = 24 * 60 * 60
MAX_EPOCH = 1_000_000_000_000
MAX_TOKEN_LENGTH = 128
MAX_COMMAND_NAME_LENGTH = 128
MAX_FIELD_NAME_LENGTH = 64
MAX_FIELD_VALUE_LENGTH = 4096
MAX_COMMAND_PAYLOAD_BYTES = 64 * 1024
MAX_COMMAND_RESULT_BYTES = 64 * 1024
MAX_AUDIT_EVENT_BYTES = 96 * 1024
MAX_LEASE_EVENT_BYTES = 32 * 1024
MAX_PROJECTION_RECORDS = 20

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]*$")
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class CommandServiceError(Exception):
    """Base class for fail-closed command service errors."""

    code = "command_service_error"

    def __init__(self, message: str = "", *, code: Optional[str] = None):
        super().__init__(message or self.code)
        if code is not None:
            self.code = _safe_error_code(code)


class CommandRegistryError(CommandServiceError):
    code = "command_registry_invalid"


class UnknownCommandError(CommandServiceError):
    code = "unknown_command"


class CommandValidationError(CommandServiceError):
    code = "command_validation_failed"


class CommandLeaseError(CommandServiceError):
    code = "command_lease_invalid"


class LeaseConflictError(CommandLeaseError):
    code = "lease_conflict"


class LeaseIntegrityError(CommandLeaseError):
    code = "lease_integrity_error"


class LeaseStorageError(CommandLeaseError):
    code = "lease_storage_failed"


class CommandAuthorizationError(CommandServiceError):
    code = "command_unauthorized"


class CommandIdempotencyError(CommandServiceError):
    code = "command_idempotency_conflict"


class CommandExecutionError(CommandServiceError):
    code = "handler_error"

    def __init__(
        self,
        message: str = "",
        *,
        code: Optional[str] = None,
        audit_event_id: str = "",
    ):
        super().__init__(message, code=code)
        self.audit_event_id = str(audit_event_id or "")


class CommandResultError(CommandExecutionError):
    code = "invalid_result"


class CommandIntegrityError(CommandServiceError):
    code = "command_integrity_error"


class CommandAuditError(CommandServiceError):
    code = "command_audit_failed"


class _StorageError(Exception):
    """Internal lock or durable write failure."""


def _safe_error_code(value: Any) -> str:
    if type(value) is str and _ERROR_CODE_RE.fullmatch(value) is not None:
        return value
    return "command_service_error"


def _require_token(
    value: Any,
    name: str,
    *,
    max_length: int = MAX_TOKEN_LENGTH,
) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > max_length
        or _IDENTIFIER_RE.fullmatch(value) is None
    ):
        raise ValueError(f"{name} must be a canonical identifier")
    return value


def _optional_token(
    value: Any,
    name: str,
    *,
    max_length: int = MAX_TOKEN_LENGTH,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be a string")
    if value == "":
        return ""
    return _require_token(value, name, max_length=max_length)


def _canonical_timestamp(value: Any, name: str = "timestamp") -> Tuple[str, datetime]:
    try:
        parsed = parse_timestamp(value, name)
    except GraphValidationError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp with timezone") from exc
    return format_timestamp(parsed), parsed


def _coerce_now(value: Any) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise CommandServiceError("time must include a timezone")
        return value.astimezone(timezone.utc)
    if type(value) is str:
        try:
            return parse_timestamp(value, "time")
        except GraphValidationError as exc:
            raise CommandServiceError("time must be an ISO-8601 timestamp") from exc
    raise CommandServiceError("time must be a datetime or ISO-8601 timestamp")


def _scan_registry_name(value: str, name: str) -> None:
    try:
        ensure_no_secrets({value: "x"})
    except GraphValidationError as exc:
        raise CommandRegistryError(f"{name} is not allowed") from exc


def _thread_lock(path: Path) -> threading.RLock:
    key = str(Path(path).resolve(strict=False))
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


@contextmanager
def _storage_file_lock(path: Path) -> Iterator[None]:
    lock_path = Path(str(path) + ".lock")
    if lock_path.is_symlink():
        raise _StorageError("storage lock path is a symlink")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise _StorageError("cannot prepare storage directory") from exc
    with _thread_lock(lock_path):
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise _StorageError("cannot open storage lock") from exc
        try:
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError as exc:
                raise _StorageError("cannot acquire storage lock") from exc
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)


def _append_line(
    path: Path,
    line: bytes,
    *,
    error_cls: type,
    label: str,
) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        created = not path.exists()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            written = 0
            while written < len(line):
                count = os.write(fd, line[written:])
                if count <= 0:
                    raise OSError("short storage write")
                written += count
            os.fsync(fd)
        finally:
            os.close(fd)
        if created:
            _fsync_directory(path.parent)
    except OSError as exc:
        raise error_cls(f"{label} cannot be written") from exc


def _read_jsonl_records(
    path: Path,
    *,
    error_cls: type,
    label: str,
) -> Optional[List[Dict[str, Any]]]:
    if path.is_symlink():
        raise error_cls(f"{label} must not be a symlink")
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise error_cls(f"{label} is unreadable") from exc
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        raise error_cls(f"{label} has an incomplete trailing record")
    records: List[Dict[str, Any]] = []
    for index, raw_line in enumerate(raw.split(b"\n")[:-1], start=1):
        if raw_line == b"":
            continue
        if b"\x00" in raw_line:
            raise error_cls(f"{label} record {index} contains NUL")
        try:
            decoded = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise error_cls(f"{label} record {index} is not valid JSON") from exc
        if type(decoded) is not dict:
            raise error_cls(f"{label} record {index} is not a JSON object")
        records.append(decoded)
    return records


@dataclass(frozen=True)
class CommandField:
    """Closed text payload field for one declared command."""

    name: str
    required: bool = True
    allow_empty: bool = False
    max_length: int = 256

    def __post_init__(self) -> None:
        try:
            name = _require_token(
                self.name, "field name", max_length=MAX_FIELD_NAME_LENGTH
            )
        except ValueError as exc:
            raise CommandRegistryError(str(exc)) from exc
        _scan_registry_name(name, "field name")
        if type(self.required) is not bool:
            raise CommandRegistryError("field required must be a boolean")
        if type(self.allow_empty) is not bool:
            raise CommandRegistryError("field allow_empty must be a boolean")
        if (
            type(self.max_length) is not int
            or isinstance(self.max_length, bool)
            or self.max_length < 1
            or self.max_length > MAX_FIELD_VALUE_LENGTH
        ):
            raise CommandRegistryError("field max_length is invalid")
        object.__setattr__(self, "name", name)


@dataclass(frozen=True)
class CommandSpec:
    """Explicitly registered command handler and closed payload schema."""

    name: str
    handler: Callable[[ExecutionContext, Mapping[str, Any]], Any]
    fields: Tuple[CommandField, ...] = ()
    allowed_actor_kinds: Tuple[str, ...] = ("operator",)
    requires_lease: bool = True

    def __post_init__(self) -> None:
        try:
            name = _require_token(
                self.name, "command name", max_length=MAX_COMMAND_NAME_LENGTH
            )
        except ValueError as exc:
            raise CommandRegistryError(str(exc)) from exc
        _scan_registry_name(name, "command name")
        if not callable(self.handler):
            raise CommandRegistryError("command handler must be callable")
        if type(self.requires_lease) is not bool:
            raise CommandRegistryError("requires_lease must be a boolean")

        raw_fields = self.fields
        if isinstance(raw_fields, (str, bytes)):
            raise CommandRegistryError("command fields must be a sequence")
        try:
            field_items = tuple(raw_fields)
        except TypeError as exc:
            raise CommandRegistryError("command fields must be a sequence") from exc
        by_name: Dict[str, CommandField] = {}
        for field in field_items:
            if not isinstance(field, CommandField):
                raise CommandRegistryError("command fields must be CommandField values")
            if field.name in by_name:
                raise CommandRegistryError("command fields contain duplicate names")
            by_name[field.name] = field
        normalized_fields = tuple(by_name[key] for key in sorted(by_name))

        raw_kinds = self.allowed_actor_kinds
        if isinstance(raw_kinds, (str, bytes)):
            raise CommandRegistryError("allowed_actor_kinds must be a sequence")
        try:
            kind_items = tuple(raw_kinds)
        except TypeError as exc:
            raise CommandRegistryError(
                "allowed_actor_kinds must be a sequence"
            ) from exc
        if not kind_items:
            raise CommandRegistryError("allowed_actor_kinds must not be empty")
        kinds: Set[str] = set()
        for kind in kind_items:
            if type(kind) is not str or kind not in ACTOR_KINDS:
                raise CommandRegistryError("allowed_actor_kinds contains an invalid kind")
            if kind in kinds:
                raise CommandRegistryError("allowed_actor_kinds contains duplicates")
            kinds.add(kind)
        normalized_kinds = tuple(sorted(kinds))

        object.__setattr__(self, "name", name)
        object.__setattr__(self, "fields", normalized_fields)
        object.__setattr__(self, "allowed_actor_kinds", normalized_kinds)


class CommandRegistry:
    """Immutable closed set of declared commands; no dynamic registration."""

    def __init__(self, commands: Iterable[CommandSpec] = ()):
        if commands is None or isinstance(commands, (str, bytes)):
            raise CommandRegistryError("commands must be an iterable of CommandSpec")
        try:
            iterator = iter(commands)
        except TypeError as exc:
            raise CommandRegistryError(
                "commands must be an iterable of CommandSpec"
            ) from exc
        by_name: Dict[str, CommandSpec] = {}
        for spec in iterator:
            if not isinstance(spec, CommandSpec):
                raise CommandRegistryError("registry entries must be CommandSpec values")
            if spec.name in by_name:
                raise CommandRegistryError("duplicate command name in registry")
            by_name[spec.name] = spec
        self._by_name = MappingProxyType(by_name)
        self._names = tuple(sorted(by_name))

    def resolve(self, name: Any) -> CommandSpec:
        spec = self.get(name)
        if spec is None:
            raise UnknownCommandError("unknown command")
        return spec

    def get(self, name: Any) -> Optional[CommandSpec]:
        if type(name) is not str:
            return None
        return self._by_name.get(name)

    def names(self) -> Tuple[str, ...]:
        return self._names

    def specs(self) -> Tuple[CommandSpec, ...]:
        return tuple(self._by_name[name] for name in self._names)

    def __contains__(self, name: object) -> bool:
        return type(name) is str and name in self._by_name

    def __len__(self) -> int:
        return len(self._names)


def _normalize_payload(
    spec: CommandSpec,
    payload: Any,
) -> Dict[str, str]:
    if not isinstance(payload, Mapping):
        raise CommandValidationError("payload must be an object")
    for key in payload:
        if type(key) is not str:
            raise CommandValidationError("payload keys must be strings")
    fields = {field.name: field for field in spec.fields}
    if set(payload) - set(fields):
        raise CommandValidationError("payload contains unknown fields")
    missing = sorted(
        name
        for name, field in fields.items()
        if field.required and name not in payload
    )
    if missing:
        raise CommandValidationError(
            f"payload is missing fields: {', '.join(missing)}"
        )
    normalized: Dict[str, str] = {}
    for name in sorted(fields):
        if name not in payload:
            continue
        field = fields[name]
        try:
            parsed = require_text(
                payload[name],
                f"payload field {name}",
                max_length=field.max_length,
                allow_empty=field.allow_empty,
            )
            ensure_no_secrets({name: parsed})
        except GraphValidationError as exc:
            raise CommandValidationError(
                f"payload field {name} is invalid or unsafe"
            ) from exc
        normalized[name] = parsed
    try:
        validate_json_value(normalized)
        encoded = canonical_json(normalized)
    except GraphValidationError as exc:
        raise CommandValidationError("payload is not valid JSON") from exc
    if len(encoded) > MAX_COMMAND_PAYLOAD_BYTES:
        raise CommandValidationError("payload is too large")
    return normalized


def _request_fingerprint(
    command: str,
    context: ExecutionContext,
    payload: Mapping[str, Any],
) -> str:
    try:
        return compute_checksum(
            {
                "command": command,
                "context": context.to_dict(),
                "payload": dict(payload),
            }
        )
    except GraphValidationError as exc:
        raise CommandValidationError("command request is not valid JSON") from exc


def _normalize_result(result: Any) -> Tuple[Any, str]:
    try:
        validate_json_value(result)
        ensure_no_secrets(result)
        encoded = canonical_json(result)
    except GraphValidationError as exc:
        raise CommandResultError("command result must be safe JSON") from exc
    if len(encoded) > MAX_COMMAND_RESULT_BYTES:
        raise CommandResultError("command result is too large")
    try:
        cloned = json.loads(encoded.decode("utf-8"))
        digest = compute_checksum(result)
    except (ValueError, GraphValidationError) as exc:
        raise CommandResultError("command result must be safe JSON") from exc
    return cloned, digest


def _check_actor_mapping(
    value: Any,
    *,
    error_cls: type,
    label: str,
    index: int,
) -> ActorRef:
    if not isinstance(value, Mapping):
        raise error_cls(f"{label} record {index} has an invalid actor")
    try:
        return ActorRef.from_dict(value)
    except RuntimeContractError as exc:
        raise error_cls(f"{label} record {index} has an invalid actor") from exc


def _check_lease_ref(
    value: Any,
    *,
    mission_id: str,
    branch_id: str,
    error_cls: type,
    label: str,
    index: int,
) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    if type(value) is not dict or set(value) != {
        "lease_id",
        "epoch",
        "fencing",
    }:
        raise error_cls(f"{label} record {index} has an invalid lease reference")
    try:
        lease_id = _require_token(value["lease_id"], "lease_id")
    except ValueError as exc:
        raise error_cls(f"{label} record {index} has an invalid lease reference") from exc
    epoch = value["epoch"]
    if (
        type(epoch) is not int
        or isinstance(epoch, bool)
        or epoch < 1
        or epoch > MAX_EPOCH
    ):
        raise error_cls(f"{label} record {index} has an invalid lease epoch")
    fencing = f"{mission_id}:{branch_id}:{epoch}"
    if value["fencing"] != fencing:
        raise error_cls(f"{label} record {index} has an invalid fencing token")
    return {
        "lease_id": lease_id,
        "epoch": epoch,
        "fencing": fencing,
    }


def _check_event_envelope(
    event: Dict[str, Any],
    *,
    expected_fields: frozenset,
    event_type: str,
    expected_mission_id: str,
    previous_hash: str,
    seen_event_ids: Set[str],
    error_cls: type,
    label: str,
    index: int,
    max_bytes: int,
) -> Tuple[str, str, str, str]:
    if type(event) is not dict or set(event) != expected_fields:
        raise error_cls(f"{label} record {index} has invalid fields")
    if (
        type(event.get("schema_version")) is not int
        or event.get("schema_version") != SCHEMA_VERSION
    ):
        raise error_cls(f"{label} record {index} has an unsupported schema version")
    if event.get("event_type") != event_type:
        raise error_cls(f"{label} record {index} has an invalid event type")
    try:
        event_id = _require_token(event.get("event_id"), "event_id")
        mission_id = _require_token(event.get("mission_id"), "mission_id")
        branch_id = _require_token(event.get("branch_id"), "branch_id")
    except ValueError as exc:
        raise error_cls(f"{label} record {index} has invalid identifiers") from exc
    if expected_mission_id and mission_id != expected_mission_id:
        raise error_cls(f"{label} record {index} belongs to another mission")
    if event_id in seen_event_ids:
        raise error_cls(f"{label} record {index} repeats an event id")
    if event.get("prev_hash") != previous_hash:
        raise error_cls(f"{label} record {index} breaks the hash chain")
    try:
        timestamp, _parsed = _canonical_timestamp(event.get("timestamp"), "timestamp")
    except ValueError as exc:
        raise error_cls(f"{label} record {index} has an invalid timestamp") from exc
    if event.get("timestamp") != timestamp:
        raise error_cls(f"{label} record {index} has a non-canonical timestamp")
    hash_value = event.get("hash")
    if type(hash_value) is not str or _HASH_RE.fullmatch(hash_value) is None:
        raise error_cls(f"{label} record {index} has an invalid hash")
    try:
        validate_json_value(event)
        ensure_no_secrets(event)
        encoded = canonical_json(event)
        expected_hash = compute_event_hash(event)
    except GraphValidationError as exc:
        raise error_cls(f"{label} record {index} is invalid or unsafe") from exc
    if len(encoded) > max_bytes:
        raise error_cls(f"{label} record {index} is too large")
    if not hmac.compare_digest(hash_value, expected_hash):
        raise error_cls(f"{label} record {index} hash mismatch")
    return event_id, mission_id, branch_id, timestamp


_AUDIT_STARTED_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "event_type",
        "mission_id",
        "branch_id",
        "request_id",
        "command",
        "request_fingerprint",
        "actor",
        "session_ref",
        "mandate_id",
        "lease",
        "timestamp",
        "prev_hash",
        "hash",
    }
)
_AUDIT_COMPLETED_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "event_type",
        "mission_id",
        "branch_id",
        "request_id",
        "started_event_id",
        "status",
        "result",
        "result_digest",
        "timestamp",
        "prev_hash",
        "hash",
    }
)
_AUDIT_FAILED_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "event_type",
        "mission_id",
        "branch_id",
        "request_id",
        "started_event_id",
        "status",
        "error_code",
        "timestamp",
        "prev_hash",
        "hash",
    }
)


def _validate_audit_events(
    records: Sequence[Dict[str, Any]],
    *,
    mission_id: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    requests: Dict[str, Dict[str, Any]] = {}
    seen_event_ids: Set[str] = set()
    previous_hash = GENESIS_HASH
    validated: List[Dict[str, Any]] = []
    label = "command audit log"
    for index, raw in enumerate(records, start=1):
        if type(raw) is not dict:
            raise CommandIntegrityError(f"{label} record {index} is not an object")
        event_type = raw.get("event_type")
        if event_type == "command_started":
            fields = _AUDIT_STARTED_FIELDS
        elif event_type == "command_completed":
            fields = _AUDIT_COMPLETED_FIELDS
        elif event_type == "command_failed":
            fields = _AUDIT_FAILED_FIELDS
        else:
            raise CommandIntegrityError(f"{label} record {index} has an invalid event")
        _event_id, event_mission, branch_id, _timestamp = _check_event_envelope(
            raw,
            expected_fields=fields,
            event_type=str(event_type),
            expected_mission_id=mission_id,
            previous_hash=previous_hash,
            seen_event_ids=seen_event_ids,
            error_cls=CommandIntegrityError,
            label=label,
            index=index,
            max_bytes=MAX_AUDIT_EVENT_BYTES,
        )
        try:
            request_id = _require_token(raw.get("request_id"), "request_id")
        except ValueError as exc:
            raise CommandIntegrityError(
                f"{label} record {index} has an invalid request id"
            ) from exc
        if event_type == "command_started":
            try:
                _require_token(
                    raw.get("command"),
                    "command",
                    max_length=MAX_COMMAND_NAME_LENGTH,
                )
                fingerprint = raw.get("request_fingerprint")
                if (
                    type(fingerprint) is not str
                    or _HASH_RE.fullmatch(fingerprint) is None
                ):
                    raise ValueError("invalid fingerprint")
                _check_actor_mapping(
                    raw.get("actor"),
                    error_cls=CommandIntegrityError,
                    label=label,
                    index=index,
                )
                _optional_token(raw.get("session_ref"), "session_ref")
                _optional_token(raw.get("mandate_id"), "mandate_id")
                _check_lease_ref(
                    raw.get("lease"),
                    mission_id=event_mission,
                    branch_id=branch_id,
                    error_cls=CommandIntegrityError,
                    label=label,
                    index=index,
                )
            except ValueError as exc:
                raise CommandIntegrityError(
                    f"{label} record {index} has invalid started fields"
                ) from exc
            if request_id in requests:
                raise CommandIntegrityError(
                    f"{label} record {index} repeats a request id"
                )
            requests[request_id] = {"start": raw, "terminal": None}
        else:
            state = requests.get(request_id)
            if state is None or state["terminal"] is not None:
                raise CommandIntegrityError(
                    f"{label} record {index} has no pending command start"
                )
            start = state["start"]
            try:
                started_event_id = _require_token(
                    raw.get("started_event_id"), "started_event_id"
                )
            except ValueError as exc:
                raise CommandIntegrityError(
                    f"{label} record {index} has an invalid start reference"
                ) from exc
            if started_event_id != start["event_id"]:
                raise CommandIntegrityError(
                    f"{label} record {index} references the wrong command start"
                )
            if branch_id != start["branch_id"]:
                raise CommandIntegrityError(
                    f"{label} record {index} changes the command branch"
                )
            expected_status = (
                "succeeded" if event_type == "command_completed" else "failed"
            )
            if raw.get("status") != expected_status:
                raise CommandIntegrityError(
                    f"{label} record {index} has an invalid status"
                )
            if event_type == "command_completed":
                result = raw.get("result")
                try:
                    validate_json_value(result)
                    ensure_no_secrets(result)
                    encoded_result = canonical_json(result)
                    expected_digest = compute_checksum(result)
                except GraphValidationError as exc:
                    raise CommandIntegrityError(
                        f"{label} record {index} has an invalid result"
                    ) from exc
                if len(encoded_result) > MAX_COMMAND_RESULT_BYTES:
                    raise CommandIntegrityError(
                        f"{label} record {index} result is too large"
                    )
                digest = raw.get("result_digest")
                if (
                    type(digest) is not str
                    or _HASH_RE.fullmatch(digest) is None
                    or not hmac.compare_digest(digest, expected_digest)
                ):
                    raise CommandIntegrityError(
                        f"{label} record {index} has an invalid result digest"
                    )
            else:
                error_code = raw.get("error_code")
                if (
                    type(error_code) is not str
                    or _ERROR_CODE_RE.fullmatch(error_code) is None
                ):
                    raise CommandIntegrityError(
                        f"{label} record {index} has an invalid error code"
                    )
            state["terminal"] = raw
        seen_event_ids.add(_event_id)
        previous_hash = raw["hash"]
        validated.append(dict(raw))
    return validated, requests


def _resolve_existing_request(
    requests: Mapping[str, Dict[str, Any]],
    request_id: str,
    fingerprint: str,
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    state = requests.get(request_id)
    if state is None:
        return None
    start = state["start"]
    terminal = state["terminal"]
    if start.get("request_fingerprint") != fingerprint:
        raise CommandIdempotencyError(
            "request id was already used with a different request",
            code="idempotency_conflict",
        )
    if terminal is None:
        raise CommandIdempotencyError(
            "command request is already in progress",
            code="command_in_progress",
        )
    if terminal.get("event_type") == "command_failed":
        raise CommandIdempotencyError(
            "command request failed previously; use a new request_id",
            code="command_previously_failed",
        )
    return start, terminal


def _load_audit_state_readonly(
    path: Path,
    mission_id: str,
) -> Optional[Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]]:
    records = _read_jsonl_records(
        path,
        error_cls=CommandIntegrityError,
        label="command audit log",
    )
    if records is None:
        return None
    return _validate_audit_events(records, mission_id=mission_id)


class CommandAuditLog:
    """Hash-chained append-only command audit with durable idempotence."""

    def __init__(self, path: Any, *, mission_id: str):
        try:
            self.mission_id = _require_token(mission_id, "mission_id")
        except ValueError as exc:
            raise CommandValidationError(str(exc)) from exc
        try:
            ensure_no_secrets(self.mission_id)
        except GraphValidationError as exc:
            raise CommandValidationError("mission_id is not allowed") from exc
        self.path = Path(path)

    def _load_for_update(
        self,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
        records = _read_jsonl_records(
            self.path,
            error_cls=CommandIntegrityError,
            label="command audit log",
        )
        if records is None:
            return [], {}
        return _validate_audit_events(records, mission_id=self.mission_id)

    def inspect_request(
        self,
        request_id: str,
        fingerprint: str,
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        loaded = _load_audit_state_readonly(self.path, self.mission_id)
        if loaded is None:
            return None
        _events, requests = loaded
        return _resolve_existing_request(requests, request_id, fingerprint)

    def _append_event(
        self,
        events: List[Dict[str, Any]],
        event: Dict[str, Any],
    ) -> Dict[str, Any]:
        event = dict(event)
        event["prev_hash"] = events[-1]["hash"] if events else GENESIS_HASH
        event["hash"] = compute_event_hash(event)
        _validate_audit_events([*events, event], mission_id=self.mission_id)
        _append_line(
            self.path,
            canonical_json(event) + b"\n",
            error_cls=CommandAuditError,
            label="command audit log",
        )
        return event

    def start_command(
        self,
        context: ExecutionContext,
        *,
        command: str,
        request_fingerprint: str,
        lease: Optional[BranchLease],
        now: datetime,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[Dict[str, Any], Dict[str, Any]]]]:
        try:
            with _storage_file_lock(self.path):
                events, requests = self._load_for_update()
                existing = _resolve_existing_request(
                    requests, context.request_id, request_fingerprint
                )
                if existing is not None:
                    return None, existing
                lease_ref = None
                if lease is not None:
                    lease_ref = {
                        "lease_id": lease.lease_id,
                        "epoch": lease.epoch,
                        "fencing": lease.fencing_token,
                    }
                event = {
                    "schema_version": SCHEMA_VERSION,
                    "event_id": f"cmd_{uuid.uuid4().hex}",
                    "event_type": "command_started",
                    "mission_id": self.mission_id,
                    "branch_id": context.branch_id,
                    "request_id": context.request_id,
                    "command": command,
                    "request_fingerprint": request_fingerprint,
                    "actor": context.actor.to_dict(),
                    "session_ref": context.session_ref,
                    "mandate_id": context.mandate_id,
                    "lease": lease_ref,
                    "timestamp": format_timestamp(now),
                }
                started = self._append_event(events, event)
                return started, None
        except _StorageError as exc:
            raise CommandAuditError("command audit log cannot be locked") from exc

    def _pending_start(
        self,
        started_event: Mapping[str, Any],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        events, requests = self._load_for_update()
        request_id = str(started_event.get("request_id", ""))
        state = requests.get(request_id)
        if (
            state is None
            or state["start"].get("event_id") != started_event.get("event_id")
            or state["terminal"] is not None
        ):
            raise CommandIntegrityError("command start record is not pending")
        return events, state["start"]

    def complete_command(
        self,
        started_event: Mapping[str, Any],
        *,
        result: Any,
        now: datetime,
    ) -> Dict[str, Any]:
        normalized_result, digest = _normalize_result(result)
        try:
            with _storage_file_lock(self.path):
                events, start = self._pending_start(started_event)
                event = {
                    "schema_version": SCHEMA_VERSION,
                    "event_id": f"cmd_{uuid.uuid4().hex}",
                    "event_type": "command_completed",
                    "mission_id": self.mission_id,
                    "branch_id": start["branch_id"],
                    "request_id": start["request_id"],
                    "started_event_id": start["event_id"],
                    "status": "succeeded",
                    "result": normalized_result,
                    "result_digest": digest,
                    "timestamp": format_timestamp(now),
                }
                return self._append_event(events, event)
        except _StorageError as exc:
            raise CommandAuditError("command audit log cannot be locked") from exc

    def fail_command(
        self,
        started_event: Mapping[str, Any],
        *,
        error_code: str,
        now: datetime,
    ) -> Dict[str, Any]:
        try:
            with _storage_file_lock(self.path):
                events, start = self._pending_start(started_event)
                event = {
                    "schema_version": SCHEMA_VERSION,
                    "event_id": f"cmd_{uuid.uuid4().hex}",
                    "event_type": "command_failed",
                    "mission_id": self.mission_id,
                    "branch_id": start["branch_id"],
                    "request_id": start["request_id"],
                    "started_event_id": start["event_id"],
                    "status": "failed",
                    "error_code": _safe_error_code(error_code),
                    "timestamp": format_timestamp(now),
                }
                return self._append_event(events, event)
        except _StorageError as exc:
            raise CommandAuditError("command audit log cannot be locked") from exc


_LEASE_ACQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "event_type",
        "mission_id",
        "branch_id",
        "lease_id",
        "holder",
        "epoch",
        "acquired_at",
        "expires_at",
        "timestamp",
        "prev_hash",
        "hash",
    }
)
_LEASE_RELEASED_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "event_type",
        "mission_id",
        "branch_id",
        "lease_id",
        "holder",
        "epoch",
        "released_at",
        "timestamp",
        "prev_hash",
        "hash",
    }
)


def _validate_lease_events(
    records: Sequence[Dict[str, Any]],
    *,
    mission_id: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, BranchLease], Dict[str, int]]:
    current: Dict[str, BranchLease] = {}
    epochs: Dict[str, int] = {}
    seen_event_ids: Set[str] = set()
    seen_lease_ids: Set[str] = set()
    previous_hash = GENESIS_HASH
    validated: List[Dict[str, Any]] = []
    label = "branch lease ledger"
    for index, raw in enumerate(records, start=1):
        if type(raw) is not dict:
            raise LeaseIntegrityError(f"{label} record {index} is not an object")
        event_type = raw.get("event_type")
        if event_type == "lease_acquired":
            fields = _LEASE_ACQUIRED_FIELDS
        elif event_type == "lease_released":
            fields = _LEASE_RELEASED_FIELDS
        else:
            raise LeaseIntegrityError(f"{label} record {index} has an invalid event")
        _event_id, event_mission, branch_id, _timestamp = _check_event_envelope(
            raw,
            expected_fields=fields,
            event_type=str(event_type),
            expected_mission_id=mission_id,
            previous_hash=previous_hash,
            seen_event_ids=seen_event_ids,
            error_cls=LeaseIntegrityError,
            label=label,
            index=index,
            max_bytes=MAX_LEASE_EVENT_BYTES,
        )
        try:
            lease_id = _require_token(raw.get("lease_id"), "lease_id")
        except ValueError as exc:
            raise LeaseIntegrityError(
                f"{label} record {index} has an invalid lease id"
            ) from exc
        holder = _check_actor_mapping(
            raw.get("holder"),
            error_cls=LeaseIntegrityError,
            label=label,
            index=index,
        )
        epoch = raw.get("epoch")
        if (
            type(epoch) is not int
            or isinstance(epoch, bool)
            or epoch < 1
            or epoch > MAX_EPOCH
        ):
            raise LeaseIntegrityError(f"{label} record {index} has an invalid epoch")
        if event_type == "lease_acquired":
            if lease_id in seen_lease_ids:
                raise LeaseIntegrityError(
                    f"{label} record {index} repeats a lease id"
                )
            try:
                acquired_at, acquired_dt = _canonical_timestamp(
                    raw.get("acquired_at"), "acquired_at"
                )
                expires_at, _expires_dt = _canonical_timestamp(
                    raw.get("expires_at"), "expires_at"
                )
            except ValueError as exc:
                raise LeaseIntegrityError(
                    f"{label} record {index} has invalid lease timestamps"
                ) from exc
            if (
                raw.get("acquired_at") != acquired_at
                or raw.get("expires_at") != expires_at
            ):
                raise LeaseIntegrityError(
                    f"{label} record {index} has non-canonical lease timestamps"
                )
            try:
                lease = BranchLease(
                    lease_id=lease_id,
                    mission_id=event_mission,
                    branch_id=branch_id,
                    holder=holder,
                    epoch=epoch,
                    acquired_at=acquired_at,
                    expires_at=expires_at,
                )
            except RuntimeContractError as exc:
                raise LeaseIntegrityError(
                    f"{label} record {index} has an invalid lease window"
                ) from exc
            previous = current.get(branch_id)
            if epoch != epochs.get(branch_id, 0) + 1:
                raise LeaseIntegrityError(
                    f"{label} record {index} breaks lease epoch continuity"
                )
            if previous is not None:
                if previous.released_at:
                    released_dt = parse_timestamp(previous.released_at, "released_at")
                    if acquired_dt < released_dt:
                        raise LeaseIntegrityError(
                            f"{label} record {index} overlaps a prior lease"
                        )
                else:
                    prev_expires = parse_timestamp(previous.expires_at, "expires_at")
                    if acquired_dt < prev_expires:
                        raise LeaseIntegrityError(
                            f"{label} record {index} overlaps a prior lease"
                        )
            current[branch_id] = lease
            epochs[branch_id] = epoch
            seen_lease_ids.add(lease_id)
        else:
            previous = current.get(branch_id)
            if previous is None:
                raise LeaseIntegrityError(
                    f"{label} record {index} releases an unknown lease"
                )
            if (
                previous.lease_id != lease_id
                or previous.epoch != epoch
                or previous.holder != holder
            ):
                raise LeaseIntegrityError(
                    f"{label} record {index} releases a different lease"
                )
            if previous.released_at:
                raise LeaseIntegrityError(
                    f"{label} record {index} releases a lease twice"
                )
            try:
                released_at, released_dt = _canonical_timestamp(
                    raw.get("released_at"), "released_at"
                )
            except ValueError as exc:
                raise LeaseIntegrityError(
                    f"{label} record {index} has an invalid release timestamp"
                ) from exc
            if raw.get("released_at") != released_at:
                raise LeaseIntegrityError(
                    f"{label} record {index} has a non-canonical release timestamp"
                )
            acquired_dt = parse_timestamp(previous.acquired_at, "acquired_at")
            if released_dt < acquired_dt:
                raise LeaseIntegrityError(
                    f"{label} record {index} releases before acquisition"
                )
            try:
                current[branch_id] = BranchLease(
                    lease_id=previous.lease_id,
                    mission_id=previous.mission_id,
                    branch_id=previous.branch_id,
                    holder=previous.holder,
                    epoch=previous.epoch,
                    acquired_at=previous.acquired_at,
                    expires_at=previous.expires_at,
                    released_at=released_at,
                )
            except RuntimeContractError as exc:
                raise LeaseIntegrityError(
                    f"{label} record {index} has an invalid release"
                ) from exc
        seen_event_ids.add(_event_id)
        previous_hash = raw["hash"]
        validated.append(dict(raw))
    return validated, current, epochs


def _load_lease_state_readonly(
    path: Path,
    mission_id: str,
) -> Optional[Tuple[List[Dict[str, Any]], Dict[str, BranchLease], Dict[str, int]]]:
    records = _read_jsonl_records(
        path,
        error_cls=LeaseIntegrityError,
        label="branch lease ledger",
    )
    if records is None:
        return None
    return _validate_lease_events(records, mission_id=mission_id)


class BranchLeaseLedger:
    """Durable append-only single-writer branch leases with fencing epochs."""

    def __init__(self, path: Any, *, mission_id: str):
        try:
            self.mission_id = _require_token(mission_id, "mission_id")
        except ValueError as exc:
            raise CommandValidationError(str(exc)) from exc
        try:
            ensure_no_secrets(self.mission_id)
        except GraphValidationError as exc:
            raise CommandValidationError("mission_id is not allowed") from exc
        self.path = Path(path)

    def _load_for_update(
        self,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, BranchLease], Dict[str, int]]:
        records = _read_jsonl_records(
            self.path,
            error_cls=LeaseIntegrityError,
            label="branch lease ledger",
        )
        if records is None:
            return [], {}, {}
        return _validate_lease_events(records, mission_id=self.mission_id)

    def _append_event(
        self,
        events: List[Dict[str, Any]],
        event: Dict[str, Any],
    ) -> Dict[str, Any]:
        event = dict(event)
        event["prev_hash"] = events[-1]["hash"] if events else GENESIS_HASH
        event["hash"] = compute_event_hash(event)
        _validate_lease_events([*events, event], mission_id=self.mission_id)
        _append_line(
            self.path,
            canonical_json(event) + b"\n",
            error_cls=LeaseStorageError,
            label="branch lease ledger",
        )
        return event

    def acquire(
        self,
        branch_id: Any,
        holder: Any,
        *,
        ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
        now: Any = None,
    ) -> BranchLease:
        try:
            branch = _require_token(branch_id, "branch_id")
        except ValueError as exc:
            raise CommandLeaseError(str(exc)) from exc
        if not isinstance(holder, ActorRef):
            raise CommandLeaseError("lease holder must be an ActorRef")
        if (
            type(ttl_seconds) is not int
            or isinstance(ttl_seconds, bool)
            or ttl_seconds < 1
            or ttl_seconds > MAX_LEASE_TTL_SECONDS
        ):
            raise CommandLeaseError("lease ttl is outside allowed bounds")
        try:
            current_time = _coerce_now(now)
        except CommandServiceError as exc:
            raise CommandLeaseError(str(exc)) from exc
        try:
            with _storage_file_lock(self.path):
                events, current, epochs = self._load_for_update()
                previous = current.get(branch)
                if previous is not None:
                    if previous.released_at:
                        released_dt = parse_timestamp(
                            previous.released_at, "released_at"
                        )
                        if current_time < released_dt:
                            raise LeaseConflictError(
                                "lease ledger is ahead of current time"
                            )
                    else:
                        acquired_dt = parse_timestamp(
                            previous.acquired_at, "acquired_at"
                        )
                        if current_time < acquired_dt:
                            raise LeaseConflictError(
                                "lease ledger is ahead of current time"
                            )
                        if previous.is_active_at(current_time):
                            raise LeaseConflictError(
                                "branch already has an active lease"
                            )
                epoch = epochs.get(branch, 0) + 1
                if epoch > MAX_EPOCH:
                    raise CommandLeaseError("lease epoch limit reached")
                acquired_at = format_timestamp(current_time)
                expires_at = format_timestamp(
                    current_time + timedelta(seconds=ttl_seconds)
                )
                try:
                    lease = BranchLease(
                        lease_id=f"lease_{uuid.uuid4().hex}",
                        mission_id=self.mission_id,
                        branch_id=branch,
                        holder=holder,
                        epoch=epoch,
                        acquired_at=acquired_at,
                        expires_at=expires_at,
                    )
                except RuntimeContractError as exc:
                    raise CommandLeaseError("lease cannot be created") from exc
                event = {
                    "schema_version": SCHEMA_VERSION,
                    "event_id": f"lease_evt_{uuid.uuid4().hex}",
                    "event_type": "lease_acquired",
                    "mission_id": self.mission_id,
                    "branch_id": branch,
                    "lease_id": lease.lease_id,
                    "holder": holder.to_dict(),
                    "epoch": epoch,
                    "acquired_at": acquired_at,
                    "expires_at": expires_at,
                    "timestamp": acquired_at,
                }
                self._append_event(events, event)
                return lease
        except _StorageError as exc:
            raise LeaseStorageError("branch lease ledger cannot be locked") from exc

    def release(
        self,
        lease: Any,
        actor: Any,
        *,
        now: Any = None,
    ) -> BranchLease:
        if not isinstance(lease, BranchLease):
            raise CommandLeaseError("lease must be a BranchLease")
        if not isinstance(actor, ActorRef):
            raise CommandLeaseError("release actor must be an ActorRef")
        try:
            current_time = _coerce_now(now)
        except CommandServiceError as exc:
            raise CommandLeaseError(str(exc)) from exc
        try:
            with _storage_file_lock(self.path):
                events, current, _epochs = self._load_for_update()
                previous = current.get(lease.branch_id)
                if previous is None or previous != lease:
                    raise LeaseConflictError(
                        "lease does not match the durable branch lease"
                    )
                if previous.released_at:
                    raise LeaseConflictError("lease is already released")
                if actor != previous.holder:
                    raise CommandLeaseError("only the lease holder may release it")
                acquired_dt = parse_timestamp(previous.acquired_at, "acquired_at")
                if current_time < acquired_dt:
                    raise CommandLeaseError("cannot release a lease before acquisition")
                released_at = format_timestamp(current_time)
                try:
                    released_lease = BranchLease(
                        lease_id=previous.lease_id,
                        mission_id=previous.mission_id,
                        branch_id=previous.branch_id,
                        holder=previous.holder,
                        epoch=previous.epoch,
                        acquired_at=previous.acquired_at,
                        expires_at=previous.expires_at,
                        released_at=released_at,
                    )
                except RuntimeContractError as exc:
                    raise CommandLeaseError("lease release is invalid") from exc
                event = {
                    "schema_version": SCHEMA_VERSION,
                    "event_id": f"lease_evt_{uuid.uuid4().hex}",
                    "event_type": "lease_released",
                    "mission_id": self.mission_id,
                    "branch_id": previous.branch_id,
                    "lease_id": previous.lease_id,
                    "holder": previous.holder.to_dict(),
                    "epoch": previous.epoch,
                    "released_at": released_at,
                    "timestamp": released_at,
                }
                self._append_event(events, event)
                return released_lease
        except _StorageError as exc:
            raise LeaseStorageError("branch lease ledger cannot be locked") from exc

    def validate_for_execution(
        self,
        lease: Any,
        *,
        actor: ActorRef,
        mission_id: str,
        branch_id: str,
        now: Any,
    ) -> BranchLease:
        if not isinstance(lease, BranchLease):
            raise CommandLeaseError("an active BranchLease is required")
        if not isinstance(actor, ActorRef):
            raise CommandLeaseError("lease actor must be an ActorRef")
        try:
            current_time = _coerce_now(now)
        except CommandServiceError as exc:
            raise CommandLeaseError(str(exc)) from exc
        try:
            with _storage_file_lock(self.path):
                _events, current, _epochs = self._load_for_update()
                durable = current.get(branch_id)
                if durable is None or durable != lease:
                    raise CommandLeaseError(
                        "branch lease does not match the durable lease record"
                    )
                try:
                    lease.assert_active(
                        current_time,
                        actor=actor,
                        mission_id=mission_id,
                        branch_id=branch_id,
                        epoch=lease.epoch,
                    )
                except RuntimeContractError as exc:
                    raise CommandLeaseError("branch lease is not active for this writer") from exc
                return lease
        except _StorageError as exc:
            raise LeaseStorageError("branch lease ledger cannot be locked") from exc


@dataclass(frozen=True)
class CommandResult:
    """Immutable summary of one successfully completed or replayed command."""

    request_id: str
    command: str
    mission_id: str
    branch_id: str
    actor: ActorRef
    result: Any
    result_digest: str
    lease_id: str
    lease_epoch: Optional[int]
    audit_event_id: str
    completion_event_id: str
    replayed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "command": self.command,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "actor": self.actor.to_dict(),
            "status": "succeeded",
            "result": copy.deepcopy(self.result),
            "result_digest": self.result_digest,
            "lease_id": self.lease_id,
            "lease_epoch": self.lease_epoch,
            "audit_event_id": self.audit_event_id,
            "completion_event_id": self.completion_event_id,
            "replayed": self.replayed,
        }


def _result_from_events(
    start_event: Mapping[str, Any],
    completion_event: Mapping[str, Any],
    *,
    replayed: bool,
) -> CommandResult:
    lease_ref = start_event.get("lease")
    if isinstance(lease_ref, Mapping):
        lease_id = str(lease_ref.get("lease_id", ""))
        lease_epoch: Optional[int] = int(lease_ref.get("epoch", 0) or 0)
    else:
        lease_id = ""
        lease_epoch = None
    return CommandResult(
        request_id=str(start_event["request_id"]),
        command=str(start_event["command"]),
        mission_id=str(start_event["mission_id"]),
        branch_id=str(start_event["branch_id"]),
        actor=ActorRef.from_dict(start_event["actor"]),
        result=copy.deepcopy(completion_event["result"]),
        result_digest=str(completion_event["result_digest"]),
        lease_id=lease_id,
        lease_epoch=lease_epoch,
        audit_event_id=str(start_event["event_id"]),
        completion_event_id=str(completion_event["event_id"]),
        replayed=replayed,
    )


class CommandService:
    """Fail-closed command executor bound to one mission directory."""

    def __init__(
        self,
        mission_dir: Any,
        *,
        mission_id: str,
        registry: CommandRegistry,
        clock: Optional[Callable[[], Any]] = None,
        default_lease_ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    ):
        if not isinstance(registry, CommandRegistry):
            raise CommandRegistryError("registry must be a CommandRegistry")
        try:
            validated_mission = _require_token(mission_id, "mission_id")
        except ValueError as exc:
            raise CommandValidationError(str(exc)) from exc
        try:
            ensure_no_secrets(validated_mission)
        except GraphValidationError as exc:
            raise CommandValidationError("mission_id is not allowed") from exc
        if clock is not None and not callable(clock):
            raise CommandValidationError("clock must be callable")
        if (
            type(default_lease_ttl_seconds) is not int
            or isinstance(default_lease_ttl_seconds, bool)
            or default_lease_ttl_seconds < 1
            or default_lease_ttl_seconds > MAX_LEASE_TTL_SECONDS
        ):
            raise CommandValidationError("default lease ttl is outside allowed bounds")
        self.mission_dir = Path(mission_dir).expanduser()
        self.mission_id = validated_mission
        self.registry = registry
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.default_lease_ttl_seconds = default_lease_ttl_seconds
        self.audit_log = CommandAuditLog(
            self.mission_dir / COMMAND_AUDIT_FILENAME,
            mission_id=self.mission_id,
        )
        self.lease_ledger = BranchLeaseLedger(
            self.mission_dir / LEASE_LEDGER_FILENAME,
            mission_id=self.mission_id,
        )

    def _resolve_now(self, value: Any) -> datetime:
        raw = self.clock() if value is None else value
        return _coerce_now(raw)

    def acquire_lease(
        self,
        branch_id: Any,
        holder: Any,
        *,
        ttl_seconds: Optional[int] = None,
        now: Any = None,
    ) -> BranchLease:
        resolved_now = self._resolve_now(now)
        ttl = (
            self.default_lease_ttl_seconds
            if ttl_seconds is None
            else ttl_seconds
        )
        return self.lease_ledger.acquire(
            branch_id,
            holder,
            ttl_seconds=ttl,
            now=resolved_now,
        )

    def release_lease(
        self,
        lease: Any,
        actor: Any,
        *,
        now: Any = None,
    ) -> BranchLease:
        return self.lease_ledger.release(
            lease,
            actor,
            now=self._resolve_now(now),
        )

    def execute(
        self,
        command: Any,
        payload: Any,
        context: Any,
        *,
        lease: Optional[BranchLease] = None,
        now: Any = None,
    ) -> CommandResult:
        spec = self.registry.resolve(command)
        if not isinstance(context, ExecutionContext):
            raise CommandValidationError("context must be an ExecutionContext")
        if context.mission_id != self.mission_id:
            raise CommandValidationError(
                "command context mission does not match the service mission"
            )
        normalized_payload = _normalize_payload(spec, payload)
        fingerprint = _request_fingerprint(spec.name, context, normalized_payload)
        current_time = self._resolve_now(now)

        if spec.requires_lease:
            if lease is None:
                raise CommandLeaseError("an active branch lease is required")
            if not isinstance(lease, BranchLease):
                raise CommandLeaseError("lease must be a BranchLease")
            if (
                lease.mission_id != self.mission_id
                or lease.branch_id != context.branch_id
                or lease.holder != context.actor
            ):
                raise CommandLeaseError("branch lease does not match command context")
            self.lease_ledger.validate_for_execution(
                lease,
                actor=context.actor,
                mission_id=self.mission_id,
                branch_id=context.branch_id,
                now=current_time,
            )

        if context.actor.kind not in spec.allowed_actor_kinds:
            raise CommandAuthorizationError("actor is not authorized for command")

        existing = self.audit_log.inspect_request(
            context.request_id, fingerprint
        )
        if existing is not None:
            start_event, completion_event = existing
            return _result_from_events(
                start_event, completion_event, replayed=True
            )

        started, replay = self.audit_log.start_command(
            context,
            command=spec.name,
            request_fingerprint=fingerprint,
            lease=lease if spec.requires_lease else None,
            now=current_time,
        )
        if replay is not None:
            start_event, completion_event = replay
            return _result_from_events(
                start_event, completion_event, replayed=True
            )
        if started is None:
            raise CommandAuditError("command audit did not return a start record")

        try:
            result = spec.handler(context, copy.deepcopy(normalized_payload))
        except Exception as exc:
            error_code = (
                exc.code if isinstance(exc, CommandServiceError) else "handler_error"
            )
            failed = self.audit_log.fail_command(
                started,
                error_code=_safe_error_code(error_code),
                now=current_time,
            )
            raise CommandExecutionError(
                "command handler failed",
                code=_safe_error_code(error_code),
                audit_event_id=str(failed.get("event_id", "")),
            ) from exc

        try:
            completed = self.audit_log.complete_command(
                started,
                result=result,
                now=current_time,
            )
        except CommandResultError as exc:
            failed = self.audit_log.fail_command(
                started,
                error_code="invalid_result",
                now=current_time,
            )
            raise CommandResultError(
                "command result is not safe JSON",
                audit_event_id=str(failed.get("event_id", "")),
            ) from exc
        return _result_from_events(started, completed, replayed=False)


def _projection_error(section: str, message: Any) -> Dict[str, str]:
    text = str(message or "").replace("\r", " ").replace("\n", " ").strip()
    if len(text) > 300:
        text = text[:299] + "…"
    return {"section": section, "severity": "error", "message": text}


def _empty_commands_projection(status: str) -> Dict[str, Any]:
    return {
        "status": status,
        "total": 0,
        "completed": 0,
        "failed": 0,
        "in_progress": 0,
        "recent": [],
    }


def _empty_leases_projection(status: str) -> Dict[str, Any]:
    return {"status": status, "active": [], "branches": []}


def _project_commands(
    path: Path,
    mission_id: str,
) -> Tuple[Dict[str, Any], Optional[Dict[str, str]]]:
    try:
        loaded = _load_audit_state_readonly(path, mission_id)
    except CommandServiceError as exc:
        return _empty_commands_projection("error"), _projection_error(
            "commands", f"command audit integrity error: {exc}"
        )
    if loaded is None:
        return _empty_commands_projection("missing"), None
    _events, requests = loaded
    records: List[Dict[str, Any]] = []
    completed = 0
    failed = 0
    in_progress = 0
    for request_id, state in requests.items():
        start = state["start"]
        terminal = state["terminal"]
        actor = ActorRef.from_dict(start["actor"])
        lease_ref = start.get("lease")
        row: Dict[str, Any] = {
            "request_id": request_id,
            "command": start["command"],
            "branch_id": start["branch_id"],
            "actor_id": actor.actor_id,
            "actor_kind": actor.kind,
            "status": "in_progress",
            "started_at": start["timestamp"],
            "finished_at": None,
            "error_code": None,
            "lease_id": (
                lease_ref["lease_id"] if isinstance(lease_ref, dict) else None
            ),
            "lease_epoch": (
                lease_ref["epoch"] if isinstance(lease_ref, dict) else None
            ),
            "result_digest": None,
        }
        if terminal is not None:
            row["finished_at"] = terminal["timestamp"]
            if terminal["event_type"] == "command_completed":
                row["status"] = "succeeded"
                row["result_digest"] = terminal["result_digest"]
                completed += 1
            else:
                row["status"] = "failed"
                row["error_code"] = terminal["error_code"]
                failed += 1
        else:
            in_progress += 1
        records.append(row)
    recent = records[-MAX_PROJECTION_RECORDS:]
    return {
        "status": "ok",
        "total": len(records),
        "completed": completed,
        "failed": failed,
        "in_progress": in_progress,
        "recent": recent,
    }, None


def _project_leases(
    path: Path,
    mission_id: str,
    now: datetime,
) -> Tuple[Dict[str, Any], Optional[Dict[str, str]]]:
    try:
        loaded = _load_lease_state_readonly(path, mission_id)
    except CommandServiceError as exc:
        return _empty_leases_projection("error"), _projection_error(
            "leases", f"branch lease integrity error: {exc}"
        )
    if loaded is None:
        return _empty_leases_projection("missing"), None
    _events, current, _epochs = loaded
    branches: List[Dict[str, Any]] = []
    active: List[Dict[str, Any]] = []
    for branch_id in sorted(current):
        lease = current[branch_id]
        acquired_dt = parse_timestamp(lease.acquired_at, "acquired_at")
        expires_dt = parse_timestamp(lease.expires_at, "expires_at")
        if lease.released_at:
            state = "released"
        elif now < acquired_dt:
            state = "pending"
        elif now >= expires_dt:
            state = "expired"
        else:
            state = "active"
        row = {
            "branch_id": lease.branch_id,
            "lease_id": lease.lease_id,
            "mission_id": lease.mission_id,
            "epoch": lease.epoch,
            "fencing": lease.fencing_token,
            "actor_id": lease.holder.actor_id,
            "actor_kind": lease.holder.kind,
            "state": state,
            "acquired_at": lease.acquired_at,
            "expires_at": lease.expires_at,
            "released_at": lease.released_at,
        }
        branches.append(row)
        if state == "active":
            active.append(row)
    return {"status": "ok", "active": active, "branches": branches}, None


def inspect_command_runtime_readonly(
    mission_dir: Any,
    *,
    mission_id: str = "",
    now: Any = None,
) -> Dict[str, Any]:
    """Return commands and leases projections without creating locks or files."""
    base = Path(mission_dir).expanduser()
    current_time = _coerce_now(now)
    commands, command_error = _project_commands(
        base / COMMAND_AUDIT_FILENAME, mission_id
    )
    leases, lease_error = _project_leases(
        base / LEASE_LEDGER_FILENAME, mission_id, current_time
    )
    errors = [item for item in (command_error, lease_error) if item is not None]
    return {"commands": commands, "leases": leases, "errors": errors}


__all__ = [
    "COMMAND_AUDIT_FILENAME",
    "DEFAULT_LEASE_TTL_SECONDS",
    "LEASE_LEDGER_FILENAME",
    "MAX_AUDIT_EVENT_BYTES",
    "MAX_COMMAND_PAYLOAD_BYTES",
    "MAX_COMMAND_RESULT_BYTES",
    "MAX_LEASE_EVENT_BYTES",
    "SCHEMA_VERSION",
    "BranchLeaseLedger",
    "CommandAuditError",
    "CommandAuditLog",
    "CommandAuthorizationError",
    "CommandExecutionError",
    "CommandField",
    "CommandIdempotencyError",
    "CommandIntegrityError",
    "CommandLeaseError",
    "CommandRegistry",
    "CommandRegistryError",
    "CommandResult",
    "CommandResultError",
    "CommandService",
    "CommandServiceError",
    "CommandSpec",
    "CommandValidationError",
    "LeaseConflictError",
    "LeaseIntegrityError",
    "LeaseStorageError",
    "UnknownCommandError",
    "inspect_command_runtime_readonly",
]
