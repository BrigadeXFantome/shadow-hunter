#!/usr/bin/env python3
"""Central storage retention configuration and audited retention ledger."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple


DEFAULT_CONFIG_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "storage_retention.json"
)
CONFIG_PATH_ENV = "PENTX_STORAGE_RETENTION_CONFIG"
ENV_PREFIX = "PENTX_STORAGE_RETENTION_"
RETENTION_LEDGER_FILENAME = "retention.jsonl"
RETENTION_LEDGER_SCHEMA_VERSION = "1.0"
RETENTION_LEDGER_GENESIS_HASH = "genesis"

MAX_RETENTION_BYTES = 1 << 40
MAX_RETENTION_ARCHIVES = 1024

FIELD_NAMES = (
    "ops_log_segment_bytes",
    "ops_log_keep_archives",
    "graph_compact_threshold_bytes",
    "auto_purge_audit",
    "auto_purge_graph_archives",
    "auto_purge_evidence",
)
BYTE_FIELDS = frozenset(
    {
        "ops_log_segment_bytes",
        "graph_compact_threshold_bytes",
    }
)
COUNT_FIELDS = frozenset({"ops_log_keep_archives"})
BOOL_FIELDS = frozenset(
    {
        "auto_purge_audit",
        "auto_purge_graph_archives",
        "auto_purge_evidence",
    }
)
SOURCE_LABELS = frozenset({"cli", "env", "config", "default"})

_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_BYTES_RE = re.compile(r"^(0|[1-9][0-9]*)(KiB|MiB|GiB)?$")
_SUFFIX_MULTIPLIERS = {
    "": 1,
    "KiB": 1024,
    "MiB": 1024 * 1024,
    "GiB": 1024 * 1024 * 1024,
}

_DEFAULT_VALUES: Dict[str, Any] = {
    "ops_log_segment_bytes": 8388608,
    "ops_log_keep_archives": 4,
    "graph_compact_threshold_bytes": 67108864,
    "auto_purge_audit": False,
    "auto_purge_graph_archives": False,
    "auto_purge_evidence": False,
}

_LEDGER_RECORD_FIELDS = frozenset(
    {
        "schema_version",
        "seq",
        "mission_id",
        "action",
        "timestamp",
        "actor",
        "details",
        "prev_hash",
        "hash",
    }
)
_LEDGER_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_LEDGER_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_LEDGER_THREAD_LOCKS_GUARD = threading.Lock()


class StorageRetentionError(Exception):
    """Base class for storage retention failures."""


class StorageRetentionConfigError(StorageRetentionError, ValueError):
    """Raised when retention configuration is invalid or unsafe."""


class RetentionAuditError(StorageRetentionError):
    """Raised when the retention audit ledger cannot be verified or written."""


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
        try:
            directory.mkdir(mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
        except OSError:
            pass


def _config_error(field_name: str, layer: str, reason: str) -> StorageRetentionConfigError:
    return StorageRetentionConfigError(
        f"{layer} layer field {field_name}: {reason}"
    )


def _validate_field_value(
    field_name: str,
    value: Any,
    *,
    layer: str,
) -> Any:
    if field_name in BOOL_FIELDS:
        if type(value) is not bool:
            raise _config_error(field_name, layer, "expected a boolean")
        if value:
            raise _config_error(field_name, layer, "true is forbidden in D2b")
        return value
    if type(value) is not int:
        raise _config_error(field_name, layer, "expected a strict integer")
    if field_name in BYTE_FIELDS:
        if field_name == "ops_log_segment_bytes" and value == 0:
            raise _config_error(field_name, layer, "must be greater than zero")
        if value < 0:
            raise _config_error(field_name, layer, "must be non-negative")
        if value > MAX_RETENTION_BYTES:
            raise _config_error(field_name, layer, "exceeds MAX_RETENTION_BYTES")
        return value
    if field_name in COUNT_FIELDS:
        if value < 0:
            raise _config_error(field_name, layer, "must be non-negative")
        if value > MAX_RETENTION_ARCHIVES:
            raise _config_error(field_name, layer, "exceeds MAX_RETENTION_ARCHIVES")
        return value
    raise _config_error(field_name, layer, "unknown field")


def parse_retention_bytes(value: Any) -> int:
    if not isinstance(value, str) or not value:
        raise ValueError("expected a byte value string")
    match = _BYTES_RE.fullmatch(value)
    if match is None:
        raise ValueError("expected canonical decimal bytes or KiB/MiB/GiB integer")
    number = int(match.group(1))
    suffix = match.group(2) or ""
    result = number * _SUFFIX_MULTIPLIERS[suffix]
    if result > MAX_RETENTION_BYTES:
        raise ValueError("exceeds MAX_RETENTION_BYTES")
    return result


def parse_retention_count(value: Any) -> int:
    if not isinstance(value, str) or not _DECIMAL_RE.fullmatch(value):
        raise ValueError("expected a canonical non-negative decimal integer")
    result = int(value)
    if result > MAX_RETENTION_ARCHIVES:
        raise ValueError("exceeds MAX_RETENTION_ARCHIVES")
    return result


def _parse_text_layer_value(
    field_name: str,
    value: Any,
    *,
    layer: str,
) -> Any:
    if not isinstance(value, str):
        raise _config_error(field_name, layer, "expected a string value")
    if value == "":
        raise _config_error(field_name, layer, "empty value is not allowed")
    if field_name in BOOL_FIELDS:
        if value == "true":
            parsed: Any = True
        elif value == "false":
            parsed = False
        else:
            raise _config_error(
                field_name, layer, "expected exact lowercase true or false"
            )
        return _validate_field_value(field_name, parsed, layer=layer)
    try:
        if field_name in BYTE_FIELDS:
            parsed = parse_retention_bytes(value)
        else:
            parsed = parse_retention_count(value)
    except ValueError as exc:
        raise _config_error(field_name, layer, str(exc)) from exc
    return _validate_field_value(field_name, parsed, layer=layer)


def _read_config_file(path: Path) -> Dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _config_error("config_path", "config", "file is missing or unreadable") from exc

    def _pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise _config_error("config_path", "config", "duplicate key")
            result[key] = value
        return result

    def _reject_constant(_value: str) -> Any:
        raise _config_error("config_path", "config", "non-finite number is not allowed")

    try:
        raw = json.loads(
            text,
            object_pairs_hook=_pairs_hook,
            parse_constant=_reject_constant,
        )
    except StorageRetentionConfigError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise _config_error("config_path", "config", "invalid JSON") from exc
    if type(raw) is not dict:
        raise _config_error("config_path", "config", "root must be a JSON object")
    parsed: Dict[str, Any] = {}
    for field_name, value in raw.items():
        if not isinstance(field_name, str) or field_name not in FIELD_NAMES:
            raise _config_error("config_path", "config", "unknown key")
        if field_name in BOOL_FIELDS:
            if type(value) is not bool:
                raise _config_error(field_name, "config", "expected a boolean")
            parsed[field_name] = _validate_field_value(
                field_name, value, layer="config"
            )
        else:
            if type(value) is not int:
                raise _config_error(field_name, "config", "expected a strict integer")
            parsed[field_name] = _validate_field_value(
                field_name, value, layer="config"
            )
    return parsed


def _resolve_config_file_path(
    config_path: Any,
    env: Mapping[str, str],
    default_path: Path,
) -> Tuple[Optional[Path], bool]:
    env_path: Optional[Path] = None
    if CONFIG_PATH_ENV in env:
        raw_env_path = env[CONFIG_PATH_ENV]
        if not isinstance(raw_env_path, str) or raw_env_path == "":
            raise _config_error(
                "config_path", "env", "explicit config path is empty"
            )
        env_path = Path(raw_env_path)
    if config_path is not None:
        if not isinstance(config_path, (str, os.PathLike)):
            raise _config_error(
                "config_path", "cli", "config path must be a path"
            )
        raw_cli_path = os.fspath(config_path)
        if not isinstance(raw_cli_path, str) or raw_cli_path == "":
            raise _config_error(
                "config_path", "cli", "explicit config path is empty"
            )
        return Path(raw_cli_path), True
    if env_path is not None:
        return env_path, True
    return default_path, False


@dataclass(frozen=True)
class StorageRetentionConfig:
    ops_log_segment_bytes: int = 8388608
    ops_log_keep_archives: int = 4
    graph_compact_threshold_bytes: int = 67108864
    auto_purge_audit: bool = False
    auto_purge_graph_archives: bool = False
    auto_purge_evidence: bool = False
    sources: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType(
            {name: "default" for name in FIELD_NAMES}
        ),
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        for field_name in FIELD_NAMES:
            value = getattr(self, field_name)
            _validate_field_value(field_name, value, layer="config")
        raw_sources = self.sources
        if not isinstance(raw_sources, Mapping):
            raise _config_error("sources", "config", "source mapping is invalid")
        normalized: Dict[str, str] = {}
        for field_name in FIELD_NAMES:
            label = raw_sources.get(field_name)
            if not isinstance(label, str) or label not in SOURCE_LABELS:
                raise _config_error(
                    field_name, "config", "source label is invalid"
                )
            normalized[field_name] = label
        extra_sources = set(raw_sources) - set(FIELD_NAMES)
        if extra_sources:
            raise _config_error("sources", "config", "unknown source field")
        object.__setattr__(self, "sources", MappingProxyType(normalized))

    def source_for(self, field_name: str) -> str:
        if field_name not in FIELD_NAMES:
            raise _config_error(field_name, "config", "unknown field")
        return self.sources[field_name]

    def values(self) -> Dict[str, Any]:
        return {field_name: getattr(self, field_name) for field_name in FIELD_NAMES}

    def source_map(self) -> Dict[str, str]:
        return dict(self.sources)

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for field_name in FIELD_NAMES:
            result[field_name] = {
                "value": getattr(self, field_name),
                "source": self.sources[field_name],
            }
        return result


DEFAULT_STORAGE_RETENTION_CONFIG = StorageRetentionConfig(
    ops_log_segment_bytes=_DEFAULT_VALUES["ops_log_segment_bytes"],
    ops_log_keep_archives=_DEFAULT_VALUES["ops_log_keep_archives"],
    graph_compact_threshold_bytes=_DEFAULT_VALUES[
        "graph_compact_threshold_bytes"
    ],
    auto_purge_audit=_DEFAULT_VALUES["auto_purge_audit"],
    auto_purge_graph_archives=_DEFAULT_VALUES["auto_purge_graph_archives"],
    auto_purge_evidence=_DEFAULT_VALUES["auto_purge_evidence"],
)


def resolve_storage_retention_config(
    cli_overrides: Optional[Mapping[str, Any]] = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
    config_path: Any = None,
    default_config_path: Any = DEFAULT_CONFIG_PATH,
) -> StorageRetentionConfig:
    env = os.environ if environ is None else environ
    if not isinstance(env, Mapping):
        raise _config_error("config_path", "env", "environment is invalid")
    if not isinstance(default_config_path, (str, os.PathLike)):
        raise _config_error("config_path", "config", "default path is invalid")
    default_path = Path(default_config_path)
    allowed_env_vars = {
        ENV_PREFIX + field_name.upper() for field_name in FIELD_NAMES
    }
    allowed_env_vars.add(CONFIG_PATH_ENV)
    for raw_key in env:
        if not isinstance(raw_key, str):
            raise _config_error("config_path", "env", "variable name is invalid")
        if raw_key.startswith(ENV_PREFIX) and raw_key not in allowed_env_vars:
            raise _config_error(
                "config_path", "env", "unknown retention environment variable"
            )
    effective_path, explicitly_configured = _resolve_config_file_path(
        config_path, env, default_path
    )
    config_values: Dict[str, Any] = {}
    if effective_path is not None:
        if explicitly_configured or effective_path.exists():
            config_values = _read_config_file(effective_path)
    env_values: Dict[str, Any] = {}
    for field_name in FIELD_NAMES:
        variable = ENV_PREFIX + field_name.upper()
        if variable in env:
            env_values[field_name] = _parse_text_layer_value(
                field_name, env[variable], layer="env"
            )
    cli_values: Dict[str, Any] = {}
    if cli_overrides is not None:
        if not isinstance(cli_overrides, Mapping):
            raise _config_error("cli", "cli", "overrides must be a mapping")
        for field_name, raw_value in cli_overrides.items():
            if not isinstance(field_name, str) or field_name not in FIELD_NAMES:
                raise _config_error("cli", "cli", "unknown field")
            if type(raw_value) is int:
                cli_values[field_name] = _validate_field_value(
                    field_name, raw_value, layer="cli"
                )
            else:
                cli_values[field_name] = _parse_text_layer_value(
                    field_name, raw_value, layer="cli"
                )
    values: Dict[str, Any] = dict(_DEFAULT_VALUES)
    sources: Dict[str, str] = {name: "default" for name in FIELD_NAMES}
    for layer_values, layer in (
        (config_values, "config"),
        (env_values, "env"),
        (cli_values, "cli"),
    ):
        for field_name, value in layer_values.items():
            values[field_name] = value
            sources[field_name] = layer
    return StorageRetentionConfig(
        ops_log_segment_bytes=values["ops_log_segment_bytes"],
        ops_log_keep_archives=values["ops_log_keep_archives"],
        graph_compact_threshold_bytes=values["graph_compact_threshold_bytes"],
        auto_purge_audit=values["auto_purge_audit"],
        auto_purge_graph_archives=values["auto_purge_graph_archives"],
        auto_purge_evidence=values["auto_purge_evidence"],
        sources=MappingProxyType(sources),
    )


def _format_binary_bytes(value: int) -> str:
    for unit, divisor in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if value > 0 and value % divisor == 0:
            return f"{value // divisor} {unit}"
    if value == 0:
        return "0 bytes"
    return f"{value} bytes"


def format_storage_retention_status(config: StorageRetentionConfig) -> str:
    if not isinstance(config, StorageRetentionConfig):
        raise _config_error("config", "config", "expected StorageRetentionConfig")
    labels = {
        "ops_log_segment_bytes": "ops_log_segment_bytes",
        "ops_log_keep_archives": "ops_log_keep_archives",
        "graph_compact_threshold_bytes": "graph_compact_threshold_bytes",
        "auto_purge_audit": "auto_purge_audit",
        "auto_purge_graph_archives": "auto_purge_graph_archives",
        "auto_purge_evidence": "auto_purge_evidence",
    }
    lines: List[str] = []
    for field_name in FIELD_NAMES:
        value = getattr(config, field_name)
        source = config.source_for(field_name)
        if field_name in BYTE_FIELDS:
            display = f"{value} ({_format_binary_bytes(value)})"
        elif isinstance(value, bool):
            display = "true" if value else "false"
        else:
            display = str(value)
        lines.append(
            f"{labels[field_name]:<32} {display:<20} [{source}]".rstrip()
        )
    return "\n".join(lines)


def _ledger_thread_lock(path: Path) -> threading.RLock:
    key = str(path.resolve(strict=False))
    with _LEDGER_THREAD_LOCKS_GUARD:
        lock = _LEDGER_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LEDGER_THREAD_LOCKS[key] = lock
        return lock


def _ledger_helpers() -> Tuple[Any, Any, Any, Any]:
    from graph_events import (
        canonical_json,
        ensure_no_secrets,
        utc_now,
        validate_json_value,
    )

    return canonical_json, ensure_no_secrets, utc_now, validate_json_value


def _ledger_record_hash(record: Mapping[str, Any]) -> str:
    canonical_json, _, _, _ = _ledger_helpers()
    without_hash = {
        key: value for key, value in record.items() if key != "hash"
    }
    encoded = canonical_json(without_hash)
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


class RetentionAuditLedger:
    """Append-only, hash-chained retention audit ledger."""

    def __init__(self, path: Any, *, mission_id: str = ""):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        if mission_id is None:
            mission_id = ""
        if not isinstance(mission_id, str):
            raise RetentionAuditError("retention ledger mission_id is invalid")
        self.mission_id = mission_id
        self._thread_lock = _ledger_thread_lock(self.path)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        _ensure_private_directory(self.path.parent)
        with self._thread_lock:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            except OSError as exc:
                raise RetentionAuditError(
                    "retention audit lock cannot be opened"
                ) from exc
            try:
                try:
                    os.fchmod(fd, 0o600)
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except OSError as exc:
                    raise RetentionAuditError(
                        "retention audit lock cannot be acquired"
                    ) from exc
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)

    def _load_unlocked(
        self, *, readonly: bool = False
    ) -> Tuple[List[Dict[str, Any]], str, int]:
        if not self.path.exists():
            return [], RETENTION_LEDGER_GENESIS_HASH, 0
        if not self.path.is_file():
            raise RetentionAuditError("retention audit ledger is not a file")
        if not readonly:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        try:
            data = self.path.read_bytes()
        except OSError as exc:
            raise RetentionAuditError(
                "retention audit ledger is unreadable"
            ) from exc
        if not data:
            return [], RETENTION_LEDGER_GENESIS_HASH, 0
        if not data.endswith(b"\n"):
            raise RetentionAuditError(
                "retention audit ledger has a truncated record"
            )
        canonical_json, ensure_no_secrets, _, validate_json_value = _ledger_helpers()
        raw_lines = data.split(b"\n")
        raw_lines.pop()
        records: List[Dict[str, Any]] = []
        previous_hash = RETENTION_LEDGER_GENESIS_HASH
        for index, raw_line in enumerate(raw_lines, start=1):
            if raw_line == b"" or b"\x00" in raw_line:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} is invalid"
                )
            try:
                text = raw_line.decode("utf-8")
                decoded = json.loads(text)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} is invalid"
                ) from exc
            if type(decoded) is not dict or set(decoded) != _LEDGER_RECORD_FIELDS:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid fields"
                )
            if decoded.get("schema_version") != RETENTION_LEDGER_SCHEMA_VERSION:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has unsupported schema"
                )
            seq = decoded.get("seq")
            if type(seq) is not int or seq != index:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} breaks sequence"
                )
            mission_id = decoded.get("mission_id")
            if not isinstance(mission_id, str):
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid mission"
                )
            if self.mission_id and mission_id != self.mission_id:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} belongs to another mission"
                )
            action = decoded.get("action")
            if not isinstance(action, str) or not action or len(action) > 128:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid action"
                )
            timestamp = decoded.get("timestamp")
            actor = decoded.get("actor")
            if not isinstance(timestamp, str) or not timestamp:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid timestamp"
                )
            if not isinstance(actor, str) or not actor or len(actor) > 128:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid actor"
                )
            details = decoded.get("details")
            if type(details) is not dict:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid details"
                )
            prev_hash = decoded.get("prev_hash")
            record_hash = decoded.get("hash")
            if prev_hash != previous_hash:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} breaks the hash chain"
                )
            if not isinstance(record_hash, str) or not _LEDGER_HASH_RE.fullmatch(
                record_hash
            ):
                raise RetentionAuditError(
                    f"retention audit ledger record {index} has invalid hash"
                )
            try:
                validate_json_value(details)
                ensure_no_secrets(decoded)
                expected_hash = _ledger_record_hash(decoded)
                if canonical_json(decoded) != raw_line:
                    raise RetentionAuditError(
                        f"retention audit ledger record {index} is not canonical"
                    )
            except RetentionAuditError:
                raise
            except Exception as exc:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} is invalid"
                ) from exc
            if expected_hash != record_hash:
                raise RetentionAuditError(
                    f"retention audit ledger record {index} hash mismatch"
                )
            records.append(decoded)
            previous_hash = record_hash
        return records, previous_hash, len(records)

    def _write_atomic_unlocked(self, data: bytes) -> None:
        parent = self.path.parent
        try:
            _ensure_private_directory(parent)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                dir=str(parent),
            )
            temp_path: Optional[Path] = Path(temp_name)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temp_name, 0o600)
                os.replace(temp_name, str(self.path))
                temp_path = None
                os.chmod(self.path, 0o600)
                dir_fd = os.open(
                    parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                )
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            finally:
                if temp_path is not None:
                    try:
                        temp_path.unlink()
                    except OSError:
                        pass
        except OSError as exc:
            raise RetentionAuditError(
                "retention audit ledger cannot be written durably"
            ) from exc

    def read(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        records, _, _ = self._load_unlocked(readonly=True)
        return records

    def verify(self) -> int:
        return len(self.read())

    def append(
        self,
        action: str,
        details: Optional[Mapping[str, Any]] = None,
        *,
        actor: str = "storage",
    ) -> Dict[str, Any]:
        if not isinstance(action, str) or not action or len(action) > 128:
            raise RetentionAuditError("retention audit action is invalid")
        if not isinstance(actor, str) or not actor or len(actor) > 128:
            raise RetentionAuditError("retention audit actor is invalid")
        canonical_json, ensure_no_secrets, utc_now, validate_json_value = (
            _ledger_helpers()
        )
        payload = {} if details is None else details
        if not isinstance(payload, Mapping):
            raise RetentionAuditError("retention audit details must be an object")
        details_plain = dict(payload)
        try:
            validate_json_value(details_plain)
            ensure_no_secrets(details_plain)
        except Exception as exc:
            raise RetentionAuditError(
                "retention audit details are invalid or contain secrets"
            ) from exc
        with self._locked():
            records, last_hash, last_seq = self._load_unlocked()
            record: Dict[str, Any] = {
                "schema_version": RETENTION_LEDGER_SCHEMA_VERSION,
                "seq": last_seq + 1,
                "mission_id": self.mission_id,
                "action": action,
                "timestamp": utc_now(),
                "actor": actor,
                "details": details_plain,
                "prev_hash": last_hash,
            }
            try:
                ensure_no_secrets(record)
            except Exception as exc:
                raise RetentionAuditError(
                    "retention audit record contains secrets"
                ) from exc
            record["hash"] = _ledger_record_hash(record)
            line = canonical_json(record) + b"\n"
            if records:
                try:
                    existing = self.path.read_bytes()
                except OSError as exc:
                    raise RetentionAuditError(
                        "retention audit ledger is unreadable"
                    ) from exc
                new_data = existing + line
            else:
                new_data = line
            self._write_atomic_unlocked(new_data)
            return json.loads(line.decode("utf-8"))


OPS_ROTATION_ACTION = "ops_rotation"
_OPS_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_OPS_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_OPS_THREAD_LOCKS_GUARD = threading.Lock()
_OPS_READY_DIRS: set[str] = set()


class OpsLogError(StorageRetentionError):
    """Base class for operational-log rotation and reader failures."""


class OpsLogIntegrityError(OpsLogError, ValueError):
    """Raised when an operational log or archive fails verification."""


class OpsLogWriteError(OpsLogError):
    """Raised when an operational log cannot be written durably."""


def default_ops_retention_path(path: Any) -> Path:
    candidate = Path(path)
    if candidate.name == "trace.jsonl" or candidate.parent.name == "mission":
        return candidate.parent / RETENTION_LEDGER_FILENAME
    return candidate.parent / "mission" / RETENTION_LEDGER_FILENAME


def ops_log_name(path: Any) -> str:
    return Path(path).stem


def ops_archive_filename(path: Any, sequence: int) -> str:
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise OpsLogError("ops archive sequence must be a positive integer")
    return f"{Path(path).stem}.segment-{sequence:06d}.jsonl"


def _ops_archive_regex(path: Path) -> re.Pattern[str]:
    return re.compile(
        rf"^{re.escape(path.stem)}\.segment-(\d{{6,}})\.jsonl$"
    )


def list_ops_archives(path: Any) -> List[Tuple[int, Path]]:
    candidate = Path(path)
    parent = candidate.parent
    if not parent.is_dir():
        return []
    pattern = _ops_archive_regex(candidate)
    archives: List[Tuple[int, Path]] = []
    seen: set[int] = set()
    try:
        entries = sorted(parent.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise OpsLogIntegrityError("ops archive directory is unreadable") from exc
    for entry in entries:
        match = pattern.fullmatch(entry.name)
        if match is None:
            continue
        sequence = int(match.group(1))
        if sequence < 1 or sequence in seen:
            raise OpsLogIntegrityError("ops archive numbering is invalid")
        if entry.is_symlink() or not entry.is_file():
            raise OpsLogIntegrityError("ops archive path is not a regular file")
        seen.add(sequence)
        archives.append((sequence, entry))
    archives.sort(key=lambda item: item[0])
    return archives


def _ops_thread_lock(path: Path) -> threading.RLock:
    key = str(path.resolve(strict=False))
    with _OPS_THREAD_LOCKS_GUARD:
        lock = _OPS_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _OPS_THREAD_LOCKS[key] = lock
        return lock


def _fsync_parent(path: Path) -> None:
    try:
        dir_fd = os.open(
            path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _atomic_write_private(target: Path, data: bytes) -> None:
    temp_path: Optional[Path] = None
    try:
        _ensure_private_directory(target.parent)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=str(target.parent),
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_name, 0o600)
            os.replace(temp_name, str(target))
            temp_path = None
            os.chmod(target, 0o600)
            _fsync_parent(target)
        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
    except OSError as exc:
        raise OpsLogWriteError("operational log cannot be written durably") from exc


def _split_complete_records(data: bytes) -> Tuple[bytes, bytes, int]:
    last_newline = data.rfind(b"\n")
    if last_newline < 0:
        return b"", data, 0
    complete = data[: last_newline + 1]
    partial = data[last_newline + 1 :]
    record_count = len(complete.split(b"\n")) - 1
    return complete, partial, record_count


def _ops_archive_metadata(
    records: List[Dict[str, Any]], log_name: str
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    sealed: Dict[str, Dict[str, Any]] = {}
    removed: Dict[str, Dict[str, Any]] = {}
    for record in records:
        if record.get("action") != OPS_ROTATION_ACTION:
            continue
        details = record.get("details")
        if type(details) is not dict:
            raise OpsLogIntegrityError("ops rotation audit record is invalid")
        if details.get("log") != log_name:
            continue
        archive = details.get("archive")
        checksum = details.get("archive_sha256")
        archive_bytes = details.get("archive_bytes")
        if (
            not isinstance(archive, str)
            or not archive
            or "/" in archive
            or "\\" in archive
            or not isinstance(checksum, str)
            or not _OPS_DIGEST_RE.fullmatch(checksum)
            or type(archive_bytes) is not int
            or archive_bytes < 0
        ):
            raise OpsLogIntegrityError("ops rotation audit record is invalid")
        if archive in sealed:
            raise OpsLogIntegrityError("ops archive is sealed more than once")
        sealed[archive] = dict(details)
        removed_rows = details.get("removed", [])
        if not isinstance(removed_rows, list):
            raise OpsLogIntegrityError("ops removal audit record is invalid")
        for row in removed_rows:
            if type(row) is not dict:
                raise OpsLogIntegrityError("ops removal audit record is invalid")
            name = row.get("archive")
            row_checksum = row.get("archive_sha256")
            if (
                not isinstance(name, str)
                or not name
                or "/" in name
                or "\\" in name
                or not isinstance(row_checksum, str)
                or not _OPS_DIGEST_RE.fullmatch(row_checksum)
            ):
                raise OpsLogIntegrityError("ops removal audit record is invalid")
            removed[name] = {
                "archive": name,
                "archive_sha256": row_checksum,
            }
    return sealed, removed


def _read_ops_ledger_records(
    retention_path: Path,
) -> List[Dict[str, Any]]:
    if not retention_path.exists():
        return []
    return RetentionAuditLedger(retention_path).read()


def _archive_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_ops_log_archives(
    path: Any,
    *,
    retention_path: Any = None,
    records: Optional[List[Dict[str, Any]]] = None,
) -> List[Tuple[int, Path]]:
    candidate = Path(path)
    log_name = ops_log_name(candidate)
    ledger_path = (
        Path(retention_path)
        if retention_path is not None
        else default_ops_retention_path(candidate)
    )
    try:
        ledger_records = (
            list(records)
            if records is not None
            else _read_ops_ledger_records(ledger_path)
        )
    except OpsLogIntegrityError:
        raise
    except RetentionAuditError as exc:
        raise OpsLogIntegrityError("retention audit ledger is invalid") from exc
    sealed, removed = _ops_archive_metadata(ledger_records, log_name)
    archives = list_ops_archives(candidate)
    archive_names = {archive.name for _, archive in archives}
    if archives and not sealed:
        raise OpsLogIntegrityError(
            "ops archives exist without a retention audit seal"
        )
    for name, metadata in sealed.items():
        if name in removed:
            if name in archive_names:
                raise OpsLogIntegrityError(
                    "ops archive marked removed is still present"
                )
            continue
        if name not in archive_names:
            raise OpsLogIntegrityError("retained ops archive is missing")
    for _, archive in archives:
        archive_metadata = sealed.get(archive.name)
        if archive_metadata is None:
            raise OpsLogIntegrityError(
                "ops archive has no retention audit seal"
            )
        try:
            data = archive.read_bytes()
        except OSError as exc:
            raise OpsLogIntegrityError("ops archive is unreadable") from exc
        if len(data) != int(archive_metadata["archive_bytes"]):
            raise OpsLogIntegrityError("ops archive size mismatch")
        digest = _archive_digest(data)
        if not hmac.compare_digest(
            digest, str(archive_metadata["archive_sha256"])
        ):
            raise OpsLogIntegrityError("ops archive checksum mismatch")
        removed_row = removed.get(archive.name)
        if removed_row is not None and not hmac.compare_digest(
            removed_row["archive_sha256"], digest
        ):
            raise OpsLogIntegrityError("ops removal checksum mismatch")
    return archives


def read_ops_log_segments(
    path: Any,
    *,
    retention_path: Any = None,
    verify: bool = True,
) -> List[Path]:
    candidate = Path(path)
    if verify:
        archives = verify_ops_log_archives(
            candidate, retention_path=retention_path
        )
    else:
        archives = list_ops_archives(candidate)
    segments = [archive for _, archive in archives]
    if candidate.exists():
        if candidate.is_symlink() or not candidate.is_file():
            raise OpsLogIntegrityError("operational log path is not a regular file")
        segments.append(candidate)
    return segments


def read_ops_log_lines(
    path: Any,
    *,
    retention_path: Any = None,
    verify: bool = True,
) -> List[Tuple[Path, int, str]]:
    rows: List[Tuple[Path, int, str]] = []
    for segment in read_ops_log_segments(
        path, retention_path=retention_path, verify=verify
    ):
        try:
            text = segment.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise OpsLogIntegrityError(
                f"operational log is unreadable: {segment.name}"
            ) from exc
        for line_number, line in enumerate(text.splitlines(), start=1):
            rows.append((segment, line_number, line))
    return rows


def _trace_header_line(data: bytes) -> Optional[bytes]:
    for line in data.split(b"\n"):
        if not line.strip():
            continue
        try:
            payload = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if (
            isinstance(payload, dict)
            and payload.get("event") == "header"
            and payload.get("version")
        ):
            return line + b"\n"
    return None


def _rotate_ops_log_unlocked(
    path: Path,
    *,
    config: StorageRetentionConfig,
    retention_path: Path,
    mission_id: str,
    log_name: str,
    actor: str,
) -> Dict[str, Any]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise OpsLogIntegrityError("operational log is unreadable") from exc
    complete, partial, record_count = _split_complete_records(data)
    if record_count == 0:
        return {
            "rotated": False,
            "reason": "no_complete_record",
            "active_bytes": len(data),
            "threshold_bytes": int(config.ops_log_segment_bytes),
        }
    try:
        ledger_records = _read_ops_ledger_records(retention_path)
    except RetentionAuditError as exc:
        raise OpsLogIntegrityError(
            "retention audit ledger is invalid"
        ) from exc
    existing_archives = verify_ops_log_archives(
        path, retention_path=retention_path, records=ledger_records
    )
    sealed, removed_metadata = _ops_archive_metadata(
        ledger_records, log_name
    )
    archive_pattern = _ops_archive_regex(path)
    sequences = {sequence for sequence, _ in existing_archives}
    for name in set(sealed) | set(removed_metadata):
        match = archive_pattern.fullmatch(name)
        if match is not None:
            sequences.add(int(match.group(1)))
    next_sequence = max(sequences) + 1 if sequences else 1
    archive_name = ops_archive_filename(path, next_sequence)
    archive_path = path.with_name(archive_name)
    if archive_path.exists():
        raise OpsLogIntegrityError("ops archive already exists")
    archive_digest = _archive_digest(complete)
    _atomic_write_private(archive_path, complete)

    all_archives = list(existing_archives) + [(next_sequence, archive_path)]
    keep = int(config.ops_log_keep_archives)
    remove_count = max(0, len(all_archives) - keep)
    to_remove = all_archives[:remove_count]
    retained_archives = all_archives[remove_count:]
    removed_rows: List[Dict[str, Any]] = []
    removed_header: Optional[bytes] = None
    retained_header = False
    for sequence, archive in all_archives:
        if sequence == next_sequence:
            archive_data = complete
        else:
            try:
                archive_data = archive.read_bytes()
            except OSError as exc:
                label = (
                    "before removal"
                    if (sequence, archive) in to_remove
                    else "while checking trace header"
                )
                raise OpsLogIntegrityError(
                    f"ops archive is unreadable {label}"
                ) from exc
        if log_name == "trace":
            header_line = _trace_header_line(archive_data)
            if header_line is not None:
                if (sequence, archive) in retained_archives:
                    retained_header = True
                else:
                    removed_header = header_line
        if (sequence, archive) in to_remove:
            checksum = (
                archive_digest
                if sequence == next_sequence
                else _archive_digest(archive_data)
            )
            removed_rows.append(
                {"archive": archive.name, "archive_sha256": checksum}
            )
    if retained_header:
        removed_header = None

    ledger = RetentionAuditLedger(retention_path, mission_id=mission_id)
    details = {
        "log": log_name,
        "active": path.name,
        "archive": archive_name,
        "archive_sha256": archive_digest,
        "archive_bytes": len(complete),
        "record_count": record_count,
        "keep_archives": keep,
        "segment_bytes": int(config.ops_log_segment_bytes),
        "removed": removed_rows,
    }
    try:
        audit_record = ledger.append(
            OPS_ROTATION_ACTION, details, actor=actor
        )
    except Exception:
        try:
            archive_path.unlink()
        except OSError:
            pass
        raise

    new_active = (removed_header or b"") + partial
    _atomic_write_private(path, new_active)
    for _, archive in to_remove:
        try:
            archive.unlink()
        except OSError as exc:
            raise OpsLogWriteError(
                "audited ops archive cannot be removed"
            ) from exc
    if to_remove:
        _fsync_parent(path)

    return {
        "rotated": True,
        "log": log_name,
        "archive": archive_name,
        "archive_sha256": archive_digest,
        "archive_bytes": len(complete),
        "record_count": record_count,
        "removed": [row["archive"] for row in removed_rows],
        "audit_seq": audit_record.get("seq"),
        "active_bytes": len(new_active),
        "threshold_bytes": int(config.ops_log_segment_bytes),
    }


def append_ops_log_line(
    path: Any,
    line: str,
    *,
    config: StorageRetentionConfig,
    retention_path: Any = None,
    mission_id: str = "",
    log_name: Optional[str] = None,
    actor: str = "ops",
) -> Dict[str, Any]:
    if not isinstance(config, StorageRetentionConfig):
        raise OpsLogWriteError("config must be a StorageRetentionConfig")
    if not isinstance(line, str) or not line.strip():
        raise OpsLogWriteError("operational log record is empty")
    if not line.endswith("\n"):
        line += "\n"
    if line.count("\n") != 1:
        raise OpsLogWriteError("operational log record must be one JSONL line")
    candidate = Path(path)
    ledger_path = (
        Path(retention_path)
        if retention_path is not None
        else default_ops_retention_path(candidate)
    )
    effective_name = log_name or ops_log_name(candidate)
    lock_path = candidate.with_name(candidate.name + ".lock")
    thread_lock = _ops_thread_lock(candidate)
    encoded = line.encode("utf-8")
    with thread_lock:
        directory_key = str(candidate.parent)
        if directory_key not in _OPS_READY_DIRS:
            _ensure_private_directory(candidate.parent)
            with _OPS_THREAD_LOCKS_GUARD:
                _OPS_READY_DIRS.add(directory_key)
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            with _OPS_THREAD_LOCKS_GUARD:
                _OPS_READY_DIRS.discard(directory_key)
            _ensure_private_directory(candidate.parent)
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            except OSError as retry_exc:
                raise OpsLogWriteError(
                    "operational log lock cannot be opened"
                ) from retry_exc
            with _OPS_THREAD_LOCKS_GUARD:
                _OPS_READY_DIRS.add(directory_key)
        try:
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError as exc:
                raise OpsLogWriteError(
                    "operational log lock cannot be acquired"
                ) from exc
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            flags = os.O_RDWR | os.O_APPEND | nofollow
            created = False
            try:
                try:
                    out_fd = os.open(candidate, flags, 0o600)
                except FileNotFoundError:
                    try:
                        out_fd = os.open(
                            candidate,
                            flags | os.O_CREAT | os.O_EXCL,
                            0o600,
                        )
                        created = True
                    except FileExistsError:
                        out_fd = os.open(candidate, flags, 0o600)
                try:
                    file_stat = os.fstat(out_fd)
                    if stat.S_IMODE(file_stat.st_mode) != 0o600:
                        os.fchmod(out_fd, 0o600)
                    size = file_stat.st_size
                    if not created and size > 0:
                        if os.pread(out_fd, 1, size - 1) != b"\n":
                            raise OpsLogWriteError(
                                "operational log has a truncated tail"
                            )
                    written = 0
                    while written < len(encoded):
                        count = os.write(out_fd, encoded[written:])
                        if count <= 0:
                            raise OSError("short operational log write")
                        written += count
                    active_bytes = size + len(encoded)
                finally:
                    os.close(out_fd)
                if created:
                    _fsync_parent(candidate)
            except OpsLogWriteError:
                raise
            except OSError as exc:
                raise OpsLogWriteError(
                    "operational log cannot be appended durably"
                ) from exc
            if active_bytes >= int(config.ops_log_segment_bytes):
                return _rotate_ops_log_unlocked(
                    candidate,
                    config=config,
                    retention_path=ledger_path,
                    mission_id=mission_id,
                    log_name=effective_name,
                    actor=actor,
                )
            return {
                "rotated": False,
                "active_bytes": active_bytes,
                "threshold_bytes": int(config.ops_log_segment_bytes),
            }
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)


def rotate_ops_log(
    path: Any,
    *,
    config: StorageRetentionConfig,
    retention_path: Any = None,
    mission_id: str = "",
    log_name: Optional[str] = None,
    actor: str = "ops",
) -> Dict[str, Any]:
    """Rotate an active ops log if it has reached the configured threshold."""
    if not isinstance(config, StorageRetentionConfig):
        raise OpsLogWriteError("config must be a StorageRetentionConfig")
    candidate = Path(path)
    if candidate.is_symlink():
        raise OpsLogWriteError("operational log path must not be a symlink")
    if not candidate.exists():
        return {
            "rotated": False,
            "reason": "missing",
            "active_bytes": 0,
            "threshold_bytes": int(config.ops_log_segment_bytes),
        }
    if not candidate.is_file():
        raise OpsLogWriteError("operational log path is not a regular file")
    try:
        active_bytes = candidate.stat().st_size
    except OSError as exc:
        raise OpsLogWriteError("operational log size is unavailable") from exc
    if active_bytes < int(config.ops_log_segment_bytes):
        return {
            "rotated": False,
            "reason": "below_threshold",
            "active_bytes": active_bytes,
            "threshold_bytes": int(config.ops_log_segment_bytes),
        }
    ledger_path = (
        Path(retention_path)
        if retention_path is not None
        else default_ops_retention_path(candidate)
    )
    effective_name = log_name or ops_log_name(candidate)
    lock_path = candidate.with_name(candidate.name + ".lock")
    with _ops_thread_lock(candidate):
        _ensure_private_directory(candidate.parent)
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as exc:
            raise OpsLogWriteError("operational log lock cannot be opened") from exc
        try:
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError as exc:
                raise OpsLogWriteError(
                    "operational log lock cannot be acquired"
                ) from exc
            return _rotate_ops_log_unlocked(
                candidate,
                config=config,
                retention_path=ledger_path,
                mission_id=mission_id,
                log_name=effective_name,
                actor=actor,
            )
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
