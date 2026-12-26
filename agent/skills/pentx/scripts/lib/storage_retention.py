#!/usr/bin/env python3
"""Central storage retention configuration and audited retention ledger."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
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

    def _load_unlocked(self) -> Tuple[List[Dict[str, Any]], str, int]:
        if not self.path.exists():
            return [], RETENTION_LEDGER_GENESIS_HASH, 0
        if not self.path.is_file():
            raise RetentionAuditError("retention audit ledger is not a file")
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
        records, _, _ = self._load_unlocked()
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
