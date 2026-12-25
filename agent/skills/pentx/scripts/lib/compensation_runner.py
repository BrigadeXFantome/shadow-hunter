#!/usr/bin/env python3
"""Bounded, fail-closed compensation runner with explicit execution modes."""

from __future__ import annotations

import dataclasses
import importlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Type, Union

PROTOCOL_ID = "pentx-compensation-runner/1"
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_STDERR_BYTES = 8 * 1024
MAX_TIMEOUT_SECONDS = 3600.0
MAX_JSON_DEPTH = 12
MAX_JSON_ITEMS = 4096
MAX_JSON_STRING = 128 * 1024
MAX_ADAPTER_IMPORT_PATHS = 8

OPERATIONS = frozenset({"capture", "restore", "verify"})
EXECUTION_MODE_SUBPROCESS = "subprocess-spawn"
EXECUTION_MODE_IN_PROCESS = "in-process-explicit"
SUPPORTED_MODES = frozenset({EXECUTION_MODE_SUBPROCESS, EXECUTION_MODE_IN_PROCESS})

DEFAULT_ADAPTER_ALLOWLIST = MappingProxyType(
    {"noop": "compensation:NoOpCompensationAdapter"}
)

_ADAPTER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_ADAPTER_REF_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$"
)
_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

_WORKER_ERROR_CODES = frozenset(
    {
        "invalid_request",
        "request_too_large",
        "adapter_not_allowed",
        "adapter_load_failed",
        "adapter_invalid",
        "adapter_error",
        "adapter_result_invalid",
        "response_too_large",
        "secret_detected",
        "secret_scanner_unavailable",
        "internal_error",
    }
)

_SAFE_ENV_NAMES = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PREFIX",
    "ANDROID_ROOT",
    "ANDROID_DATA",
    "TERMUX_VERSION",
)


class CompensationFailed(RuntimeError):
    """Base fail-closed error for compensation runner operations."""

    error_code = "compensation_failed"
    default_reason_code = "compensation_failed"

    def __init__(
        self,
        message: str = "",
        *,
        reason_code: Optional[str] = None,
        audit: Optional[Mapping[str, Any]] = None,
    ):
        super().__init__(str(message))
        self.reason_code = str(reason_code or self.default_reason_code)
        self.audit = dict(audit) if audit else {}

    def audit_record(self) -> Dict[str, Any]:
        return dict(self.audit)


class CompensationRunnerUnavailable(CompensationFailed):
    """Raised when the requested runner mode cannot run safely."""

    default_reason_code = "runner_unavailable"


class CompensationRunnerTimeout(CompensationFailed):
    """Raised when a runner operation exceeds its timeout."""

    default_reason_code = "timeout"


class CompensationRunnerCancelled(CompensationFailed):
    """Raised when a runner operation is cancelled."""

    default_reason_code = "cancelled"


class CompensationRunnerProtocolError(CompensationFailed):
    """Raised when worker protocol framing or payload validation fails."""

    default_reason_code = "protocol_error"


class _WorkerError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code if code in _WORKER_ERROR_CODES else "internal_error"


class _WorkerResponseFailure(Exception):
    def __init__(self, kind: str, reason_code: str, message: str):
        super().__init__(message)
        self.kind = kind
        self.reason_code = reason_code
        self.message = message


class _AttributeMapping(dict):
    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None


@dataclass(frozen=True)
class RunnerCapabilities:
    """Portable capability report for the compensation runner."""

    mode: str
    available: bool
    spawn_supported: bool
    bounded_json_protocol: bool
    platform: str
    termux_detected: bool
    python_version: str
    reason: str = ""
    requires_cgroups: bool = False
    requires_prctl: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "available": bool(self.available),
            "spawn_supported": bool(self.spawn_supported),
            "bounded_json_protocol": bool(self.bounded_json_protocol),
            "platform": self.platform,
            "termux_detected": bool(self.termux_detected),
            "python_version": self.python_version,
            "reason": self.reason,
            "requires_cgroups": bool(self.requires_cgroups),
            "requires_prctl": bool(self.requires_prctl),
        }


def _is_termux_env(env: Mapping[str, str]) -> bool:
    prefix = str(env.get("PREFIX", ""))
    home = str(env.get("HOME", ""))
    return bool(
        env.get("TERMUX_VERSION")
        or "com.termux" in prefix
        or "com.termux" in home
    )


def detect_runner_capabilities(
    *,
    env: Optional[Mapping[str, str]] = None,
    executable: Optional[str] = None,
    version_info: Optional[Tuple[int, ...]] = None,
    platform_name: Optional[str] = None,
) -> RunnerCapabilities:
    env_map = os.environ if env is None else env
    exe = sys.executable if executable is None else executable
    raw_version = (
        tuple(sys.version_info[:3]) if version_info is None else tuple(version_info)
    )
    version = tuple(int(part) for part in raw_version[:3])
    while len(version) < 3:
        version = version + (0,)
    platform_text = sys.platform if platform_name is None else str(platform_name)
    spool = isinstance(exe, str) and bool(exe)
    spawn_supported = bool(
        spool and os.path.isfile(exe) and os.access(exe, os.X_OK)
    )
    bounded_json_protocol = bool(
        isinstance(PROTOCOL_ID, str)
        and hasattr(json, "dumps")
        and hasattr(json, "loads")
        and MAX_REQUEST_BYTES > 0
        and MAX_RESPONSE_BYTES > 0
    )
    reasons: List[str] = []
    if version < (3, 11):
        reasons.append("python_version_unsupported")
    if not spawn_supported:
        reasons.append("python_executable_unavailable")
    if not bounded_json_protocol:
        reasons.append("bounded_json_protocol_unavailable")
    if not platform_text:
        reasons.append("platform_unsupported")
    available = bool(
        spawn_supported
        and bounded_json_protocol
        and version >= (3, 11)
        and platform_text
    )
    return RunnerCapabilities(
        mode=EXECUTION_MODE_SUBPROCESS,
        available=available,
        spawn_supported=spawn_supported,
        bounded_json_protocol=bounded_json_protocol,
        platform=platform_text,
        termux_detected=_is_termux_env(env_map),
        python_version=".".join(str(part) for part in version),
        reason=";".join(reasons),
    )


@dataclass(frozen=True)
class CompensationOperationResult:
    operation: str
    adapter: str
    payload: Any
    execution_mode: str
    explicit_opt_in: bool
    timeout_seconds: float
    elapsed_seconds: float
    protocol: str = PROTOCOL_ID
    fallback_used: bool = False
    terminated: bool = False
    killed: bool = False
    reaped: bool = True

    def audit_record(self) -> Dict[str, Any]:
        return {
            "operation": self.operation,
            "adapter": self.adapter,
            "execution_mode": self.execution_mode,
            "explicit_opt_in": bool(self.explicit_opt_in),
            "fallback_used": bool(self.fallback_used),
            "protocol": self.protocol,
            "timeout_seconds": float(self.timeout_seconds),
            "elapsed_seconds": float(self.elapsed_seconds),
            "terminated": bool(self.terminated),
            "killed": bool(self.killed),
            "reaped": bool(self.reaped),
            "status": "ok",
        }

    def journal_record(self) -> Dict[str, Any]:
        return self.audit_record()


def _audit_record(
    *,
    operation: str,
    adapter: str,
    execution_mode: str,
    explicit_opt_in: bool,
    timeout_seconds: float,
    elapsed_seconds: float,
    status: str,
    reason_code: str = "",
    fallback_used: bool = False,
    terminated: bool = False,
    killed: bool = False,
    reaped: bool = True,
    extra: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "operation": operation,
        "adapter": adapter,
        "execution_mode": execution_mode,
        "explicit_opt_in": bool(explicit_opt_in),
        "fallback_used": bool(fallback_used),
        "protocol": PROTOCOL_ID,
        "timeout_seconds": float(timeout_seconds),
        "elapsed_seconds": max(0.0, float(elapsed_seconds)),
        "terminated": bool(terminated),
        "killed": bool(killed),
        "reaped": bool(reaped),
        "status": status,
    }
    if reason_code:
        record["reason_code"] = str(reason_code)
    if extra:
        record.update(dict(extra))
    return record


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_json_value(
    value: Any,
    *,
    depth: int = 0,
    counter: Optional[List[int]] = None,
) -> None:
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_JSON_ITEMS:
        raise ValueError("JSON payload has too many items")
    if depth > MAX_JSON_DEPTH:
        raise ValueError("JSON payload is too deeply nested")
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return
    if kind is float:
        if not math.isfinite(value):
            raise ValueError("JSON payload contains a non-finite number")
        return
    if kind is str:
        if len(value) > MAX_JSON_STRING:
            raise ValueError("JSON string is too large")
        return
    if kind is list:
        if len(value) > MAX_JSON_ITEMS:
            raise ValueError("JSON array is too large")
        for item in value:
            _validate_json_value(item, depth=depth + 1, counter=counter)
        return
    if kind is dict:
        if len(value) > MAX_JSON_ITEMS:
            raise ValueError("JSON object is too large")
        for key, item in value.items():
            if type(key) is not str or len(key) > 256:
                raise ValueError("JSON object key is invalid")
            _validate_json_value(item, depth=depth + 1, counter=counter)
        return
    raise ValueError("value is not JSON-compatible")


def _coerce_json(
    value: Any,
    *,
    reason_code: str,
    depth: int = 0,
    counter: Optional[List[int]] = None,
) -> Any:
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_JSON_ITEMS:
        raise CompensationFailed(
            "compensation runner payload has too many items",
            reason_code=reason_code,
        )
    if depth > MAX_JSON_DEPTH:
        raise CompensationFailed(
            "compensation runner payload is too deeply nested",
            reason_code=reason_code,
        )
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = {
            field.name: getattr(value, field.name)
            for field in dataclasses.fields(value)
        }
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise CompensationFailed(
                "compensation runner payload contains a non-finite number",
                reason_code=reason_code,
            )
        return value
    if type(value) is str:
        if len(value) > MAX_JSON_STRING:
            raise CompensationFailed(
                "compensation runner string is too large",
                reason_code=reason_code,
            )
        return value
    if isinstance(value, Mapping):
        output: Dict[str, Any] = {}
        if len(value) > MAX_JSON_ITEMS:
            raise CompensationFailed(
                "compensation runner object is too large",
                reason_code=reason_code,
            )
        for key, item in value.items():
            if type(key) is not str or len(key) > 256:
                raise CompensationFailed(
                    "compensation runner object key is invalid",
                    reason_code=reason_code,
                )
            output[key] = _coerce_json(
                item,
                reason_code=reason_code,
                depth=depth + 1,
                counter=counter,
            )
        return output
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_JSON_ITEMS:
            raise CompensationFailed(
                "compensation runner array is too large",
                reason_code=reason_code,
            )
        return [
            _coerce_json(
                item,
                reason_code=reason_code,
                depth=depth + 1,
                counter=counter,
            )
            for item in value
        ]
    raise CompensationFailed(
        f"compensation runner value is not JSON-compatible: {type(value).__name__}",
        reason_code=reason_code,
    )


def _attribute_mapping(value: Any) -> Any:
    if isinstance(value, dict):
        return _AttributeMapping(
            {key: _attribute_mapping(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return [_attribute_mapping(item) for item in value]
    return value


def _ensure_no_secret_like(value: Any) -> None:
    try:
        from findings_schema import redact_data
    except Exception:
        raise CompensationFailed(
            "secret scanning is unavailable",
            reason_code="secret_scanner_unavailable",
        ) from None
    try:
        redacted = redact_data(value)
    except Exception:
        raise CompensationFailed(
            "secret scanning failed",
            reason_code="secret_scanner_unavailable",
        ) from None
    if redacted != value:
        raise CompensationFailed(
            "secret-like data rejected",
            reason_code="secret_detected",
        )


def _validate_adapter_allowlist(
    adapter_allowlist: Optional[Mapping[str, str]],
    default_adapter: Optional[str],
) -> Dict[str, str]:
    source: Any = (
        DEFAULT_ADAPTER_ALLOWLIST
        if adapter_allowlist is None
        else adapter_allowlist
    )
    if not isinstance(source, Mapping):
        raise CompensationFailed(
            "adapter allowlist must be a mapping",
            reason_code="invalid_config",
        )
    allowlist = dict(source)
    if not allowlist:
        raise CompensationFailed(
            "adapter allowlist must not be empty",
            reason_code="invalid_config",
        )
    for name, ref in allowlist.items():
        if not isinstance(name, str) or not _ADAPTER_NAME_RE.match(name):
            raise CompensationFailed(
                "adapter allowlist contains an invalid name",
                reason_code="invalid_config",
            )
        if not isinstance(ref, str) or not _ADAPTER_REF_RE.match(ref):
            raise CompensationFailed(
                "adapter allowlist contains an invalid reference",
                reason_code="invalid_config",
            )
    if default_adapter is not None:
        if not isinstance(default_adapter, str) or default_adapter not in allowlist:
            raise CompensationFailed(
                "default adapter must be present in the allowlist",
                reason_code="invalid_config",
            )
    return allowlist


def _normalize_import_paths(paths: Sequence[Union[str, Path]]) -> Tuple[str, ...]:
    if isinstance(paths, (str, bytes)) or not isinstance(paths, Sequence):
        raise CompensationFailed(
            "adapter import paths must be a sequence",
            reason_code="invalid_config",
        )
    if len(paths) > MAX_ADAPTER_IMPORT_PATHS:
        raise CompensationFailed(
            "too many adapter import paths",
            reason_code="invalid_config",
        )
    normalized: List[str] = []
    for raw in paths:
        try:
            path = Path(raw).expanduser().resolve()
        except (OSError, RuntimeError, TypeError, ValueError):
            raise CompensationFailed(
                "adapter import path is invalid",
                reason_code="invalid_config",
            ) from None
        if not path.is_absolute() or not path.is_dir():
            raise CompensationFailed(
                "adapter import path must be an existing directory",
                reason_code="invalid_config",
            )
        normalized.append(str(path))
    return tuple(normalized)


def _validate_float_option(
    value: Any,
    name: str,
    *,
    allow_zero: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CompensationFailed(
            f"{name} must be a number",
            reason_code="invalid_config",
        )
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or (number == 0.0 and not allow_zero):
        raise CompensationFailed(
            f"{name} must be a valid finite number",
            reason_code="invalid_config",
        )
    return number


def _validate_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise CompensationFailed(
            f"{name} must be a positive integer",
            reason_code="invalid_config",
        )
    return value


def _resolve_timeout(plan: Mapping[str, Any], timeout_seconds: Optional[float]) -> float:
    candidate: Any = timeout_seconds
    if candidate is None:
        candidate = plan.get("timeout_seconds")
    if isinstance(candidate, bool) or not isinstance(candidate, (int, float)):
        raise CompensationFailed(
            "timeout_seconds must be a positive finite number",
            reason_code="invalid_timeout",
        )
    timeout = float(candidate)
    if (
        not math.isfinite(timeout)
        or timeout <= 0.0
        or timeout > MAX_TIMEOUT_SECONDS
    ):
        raise CompensationFailed(
            "timeout_seconds must be a positive finite number",
            reason_code="invalid_timeout",
        )
    return timeout


def _validate_target(target: Any) -> str:
    if not isinstance(target, str):
        raise CompensationFailed(
            "target must be a string",
            reason_code="invalid_request",
        )
    text = target.strip()
    if (
        not text
        or len(text) > 2048
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in text)
    ):
        raise CompensationFailed(
            "target is invalid",
            reason_code="invalid_request",
        )
    return text


def _validate_expected_hash(value: Any) -> str:
    if not isinstance(value, str):
        raise CompensationFailed(
            "expected_state_hash must be a string",
            reason_code="invalid_request",
        )
    text = value.strip()
    if (
        not text
        or len(text) > 512
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in text)
    ):
        raise CompensationFailed(
            "expected_state_hash is invalid",
            reason_code="invalid_request",
        )
    return text


def _build_request(
    *,
    operation: str,
    adapter_name: str,
    adapter_ref: str,
    plan: Any,
    target: Any,
    snapshot: Any,
    expected_state_hash: Any,
    timeout_seconds: Optional[float],
) -> Tuple[Dict[str, Any], float]:
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise CompensationFailed(
            "unsupported compensation operation",
            reason_code="invalid_operation",
        )
    plan_value = _coerce_json(plan, reason_code="invalid_request")
    if not isinstance(plan_value, dict):
        raise CompensationFailed(
            "compensation plan must be a JSON object",
            reason_code="invalid_request",
        )
    target_text = _validate_target(target)
    snapshot_value: Any = None
    expected_text = ""
    if operation == "restore":
        if snapshot is None:
            raise CompensationFailed(
                "restore requires a snapshot",
                reason_code="invalid_request",
            )
        snapshot_value = _coerce_json(snapshot, reason_code="invalid_request")
        if not isinstance(snapshot_value, dict):
            raise CompensationFailed(
                "restore snapshot must be a JSON object",
                reason_code="invalid_request",
            )
        if expected_state_hash not in (None, ""):
            raise CompensationFailed(
                "restore does not accept expected_state_hash",
                reason_code="invalid_request",
            )
    elif operation == "verify":
        if snapshot is not None:
            raise CompensationFailed(
                "verify does not accept a snapshot",
                reason_code="invalid_request",
            )
        expected_text = _validate_expected_hash(expected_state_hash)
    else:
        if snapshot is not None:
            raise CompensationFailed(
                "capture does not accept a snapshot",
                reason_code="invalid_request",
            )
        if expected_state_hash not in (None, ""):
            raise CompensationFailed(
                "capture does not accept expected_state_hash",
                reason_code="invalid_request",
            )
    timeout = _resolve_timeout(plan_value, timeout_seconds)
    request = {
        "protocol": PROTOCOL_ID,
        "operation": operation,
        "adapter": adapter_name,
        "adapter_ref": adapter_ref,
        "plan": plan_value,
        "target": target_text,
        "snapshot": snapshot_value,
        "expected_state_hash": expected_text,
    }
    _ensure_no_secret_like(request)
    return request, timeout


def _request_wire_bytes(request: Mapping[str, Any]) -> bytes:
    try:
        text = json.dumps(
            request,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        return text.encode("utf-8") + b"\n"
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise CompensationFailed(
            "compensation request could not be serialized",
            reason_code="invalid_request",
        ) from None


def _parse_json_bytes(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
        value = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("invalid JSON") from None
    _validate_json_value(value)
    return value


class _BoundedPipeReader(threading.Thread):
    def __init__(self, stream: Any, limit: int, name: str):
        super().__init__(name=name, daemon=True)
        self._stream = stream
        self._limit = int(limit)
        self._lock = threading.Lock()
        self._buffer = bytearray()
        self.overflow = False
        self.read_error = False

    def run(self) -> None:
        read1 = getattr(self._stream, "read1", None)
        try:
            while True:
                with self._lock:
                    size = len(self._buffer)
                if size > self._limit:
                    self.overflow = True
                    break
                remaining = self._limit + 1 - size
                if remaining <= 0:
                    self.overflow = True
                    break
                if callable(read1):
                    chunk = read1(min(4096, remaining))
                else:
                    chunk = self._stream.read(1)
                if not chunk:
                    break
                with self._lock:
                    available = self._limit + 1 - len(self._buffer)
                    if available > 0:
                        self._buffer.extend(chunk[:available])
                    if len(self._buffer) > self._limit:
                        self.overflow = True
                        break
        except (OSError, ValueError):
            self.read_error = True
        finally:
            try:
                self._stream.close()
            except OSError:
                pass

    def data(self) -> bytes:
        with self._lock:
            return bytes(self._buffer)


def _sanitized_worker_env() -> Dict[str, str]:
    env = {
        name: os.environ[name]
        for name in _SAFE_ENV_NAMES
        if name in os.environ
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _worker_command(import_paths: Sequence[str]) -> List[str]:
    command = [sys.executable, "-I", str(Path(__file__).resolve())]
    for path in import_paths:
        command.extend(["--import-path", path])
    return command


def _load_adapter_ref(
    ref: str,
    import_paths: Sequence[str] = (),
) -> Any:
    if not isinstance(ref, str) or not _ADAPTER_REF_RE.match(ref):
        raise _WorkerError("adapter_not_allowed")
    module_name, attribute_name = ref.split(":", 1)
    inserted: List[str] = []
    try:
        for path in import_paths:
            if path not in sys.path:
                sys.path.insert(0, path)
                inserted.append(path)
        module = importlib.import_module(module_name)
        target = getattr(module, attribute_name)
        if not callable(target):
            raise _WorkerError("adapter_invalid")
        adapter = target()
    except _WorkerError:
        raise
    except Exception:
        raise _WorkerError("adapter_load_failed") from None
    finally:
        for path in inserted:
            try:
                sys.path.remove(path)
            except ValueError:
                pass
    if adapter is None:
        raise _WorkerError("adapter_invalid")
    return adapter


def _execute_adapter(
    *,
    operation: str,
    adapter: Any,
    request: Mapping[str, Any],
) -> Any:
    method = getattr(adapter, operation, None)
    if not callable(method):
        raise _WorkerError("adapter_invalid")
    plan = _attribute_mapping(request["plan"])
    target = request["target"]
    try:
        if operation == "capture":
            result = method(plan, target)
        elif operation == "restore":
            snapshot = _attribute_mapping(request["snapshot"])
            result = method(plan, snapshot, target)
        else:
            result = method(plan, target, request["expected_state_hash"])
    except _WorkerError:
        raise
    except Exception:
        raise _WorkerError("adapter_error") from None
    return _coerce_json(result, reason_code="adapter_result_invalid")


def _parse_worker_request(request: Any) -> Dict[str, Any]:
    if type(request) is not dict:
        raise _WorkerError("invalid_request")
    expected_keys = {
        "protocol",
        "operation",
        "adapter",
        "adapter_ref",
        "plan",
        "target",
        "snapshot",
        "expected_state_hash",
    }
    if set(request) != expected_keys:
        raise _WorkerError("invalid_request")
    if request["protocol"] != PROTOCOL_ID:
        raise _WorkerError("invalid_request")
    operation = request["operation"]
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise _WorkerError("invalid_request")
    adapter_name = request["adapter"]
    if not isinstance(adapter_name, str) or not _ADAPTER_NAME_RE.match(adapter_name):
        raise _WorkerError("invalid_request")
    adapter_ref = request["adapter_ref"]
    if not isinstance(adapter_ref, str) or not _ADAPTER_REF_RE.match(adapter_ref):
        raise _WorkerError("adapter_not_allowed")
    if not isinstance(request["plan"], dict):
        raise _WorkerError("invalid_request")
    target = request["target"]
    if (
        not isinstance(target, str)
        or not target
        or len(target) > 2048
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in target)
    ):
        raise _WorkerError("invalid_request")
    snapshot = request["snapshot"]
    expected_hash = request["expected_state_hash"]
    if operation == "restore":
        if not isinstance(snapshot, dict):
            raise _WorkerError("invalid_request")
        if expected_hash != "":
            raise _WorkerError("invalid_request")
    elif operation == "verify":
        if snapshot is not None:
            raise _WorkerError("invalid_request")
        if (
            not isinstance(expected_hash, str)
            or not expected_hash
            or len(expected_hash) > 512
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in expected_hash)
        ):
            raise _WorkerError("invalid_request")
    else:
        if snapshot is not None or expected_hash != "":
            raise _WorkerError("invalid_request")
    return request


def _parse_worker_args(argv: Sequence[str]) -> List[str]:
    paths: List[str] = []
    index = 0
    while index < len(argv):
        if argv[index] != "--import-path" or index + 1 >= len(argv):
            raise _WorkerError("invalid_request")
        raw = argv[index + 1]
        try:
            path = Path(raw).resolve()
        except (OSError, RuntimeError, ValueError):
            raise _WorkerError("invalid_request") from None
        if not path.is_absolute() or not path.is_dir():
            raise _WorkerError("invalid_request")
        paths.append(str(path))
        if len(paths) > MAX_ADAPTER_IMPORT_PATHS:
            raise _WorkerError("invalid_request")
        index += 2
    return paths


def _emit_worker_envelope(envelope: Mapping[str, Any]) -> int:
    try:
        raw = (
            json.dumps(
                envelope,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return _emit_worker_error("internal_error")
    if len(raw) > MAX_RESPONSE_BYTES:
        return _emit_worker_error("response_too_large")
    try:
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
    except OSError:
        return 1
    return 0


def _emit_worker_error(code: str) -> int:
    safe_code = code if code in _WORKER_ERROR_CODES else "internal_error"
    envelope = {
        "protocol": PROTOCOL_ID,
        "ok": False,
        "error_code": safe_code,
    }
    try:
        raw = (
            json.dumps(
                envelope,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return 1
    try:
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
    except OSError:
        return 1
    return 0


def _worker_main() -> int:
    lib_dir = Path(__file__).resolve().parent
    if str(lib_dir) not in sys.path:
        sys.path.insert(0, str(lib_dir))
    try:
        import_paths = _parse_worker_args(sys.argv[1:])
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise _WorkerError("request_too_large")
        try:
            request = _parse_json_bytes(raw)
        except ValueError:
            raise _WorkerError("invalid_request") from None
        _ensure_no_secret_like(request)
        parsed = _parse_worker_request(request)
        adapter = _load_adapter_ref(parsed["adapter_ref"], import_paths)
        result = _execute_adapter(
            operation=parsed["operation"],
            adapter=adapter,
            request=parsed,
        )
        envelope = {
            "protocol": PROTOCOL_ID,
            "ok": True,
            "result": result,
        }
        _ensure_no_secret_like(envelope)
        return _emit_worker_envelope(envelope)
    except _WorkerError as exc:
        return _emit_worker_error(exc.code)
    except CompensationFailed as exc:
        return _emit_worker_error(exc.reason_code)
    except BaseException:
        return _emit_worker_error("internal_error")


def _decode_worker_response(raw: bytes, returncode: int) -> Any:
    if not raw:
        if returncode != 0:
            raise _WorkerResponseFailure(
                "crash",
                "worker_crashed",
                "compensation worker exited without a response",
            )
        raise _WorkerResponseFailure(
            "protocol",
            "empty_response",
            "compensation worker returned no response",
        )
    if returncode != 0:
        raise _WorkerResponseFailure(
            "crash",
            "worker_crashed",
            "compensation worker exited with an error code",
        )
    try:
        decoded = _parse_json_bytes(raw)
    except ValueError:
        raise _WorkerResponseFailure(
            "protocol",
            "invalid_response",
            "compensation worker returned malformed JSON",
        ) from None
    try:
        _ensure_no_secret_like(decoded)
    except CompensationFailed as exc:
        raise _WorkerResponseFailure(
            "secret",
            exc.reason_code,
            "compensation worker response was rejected",
        ) from None
    if type(decoded) is not dict or decoded.get("protocol") != PROTOCOL_ID:
        raise _WorkerResponseFailure(
            "protocol",
            "invalid_response",
            "compensation worker response envelope is invalid",
        )
    ok = decoded.get("ok")
    if ok is True:
        if set(decoded) != {"protocol", "ok", "result"}:
            raise _WorkerResponseFailure(
                "protocol",
                "invalid_response",
                "compensation worker success envelope is invalid",
            )
        return decoded["result"]
    if ok is False:
        if set(decoded) != {"protocol", "ok", "error_code"}:
            raise _WorkerResponseFailure(
                "protocol",
                "invalid_response",
                "compensation worker error envelope is invalid",
            )
        code = decoded.get("error_code")
        if not isinstance(code, str) or code not in _WORKER_ERROR_CODES:
            code = "worker_error"
        raise _WorkerResponseFailure(
            "worker",
            code,
            f"compensation worker reported failure ({code})",
        )
    raise _WorkerResponseFailure(
        "protocol",
        "invalid_response",
        "compensation worker response envelope is invalid",
    )


class CompensationRunner(ABC):
    """Explicit contract for isolated compensation operations."""

    execution_mode = EXECUTION_MODE_SUBPROCESS

    @abstractmethod
    def capabilities(self) -> RunnerCapabilities:
        raise NotImplementedError

    @abstractmethod
    def run_operation(
        self,
        operation: str,
        plan: Any,
        *,
        target: Any,
        adapter: Optional[str] = None,
        snapshot: Any = None,
        expected_state_hash: Any = "",
        timeout_seconds: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationOperationResult:
        raise NotImplementedError

    def capture(
        self,
        plan: Any,
        target: Any,
        *,
        adapter: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationOperationResult:
        return self.run_operation(
            "capture",
            plan,
            target=target,
            adapter=adapter,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )

    def restore(
        self,
        plan: Any,
        snapshot: Any,
        target: Any,
        *,
        adapter: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationOperationResult:
        return self.run_operation(
            "restore",
            plan,
            target=target,
            adapter=adapter,
            snapshot=snapshot,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )

    def verify(
        self,
        plan: Any,
        target: Any,
        expected_state_hash: Any,
        *,
        adapter: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationOperationResult:
        return self.run_operation(
            "verify",
            plan,
            target=target,
            adapter=adapter,
            expected_state_hash=expected_state_hash,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )


class _BaseRunner(CompensationRunner):
    execution_mode = EXECUTION_MODE_SUBPROCESS

    def __init__(
        self,
        *,
        adapter_allowlist: Optional[Mapping[str, str]],
        default_adapter: Optional[str],
        adapter_import_paths: Sequence[Union[str, Path]],
        monotonic: Optional[Callable[[], float]] = None,
    ):
        self._allowlist = _validate_adapter_allowlist(adapter_allowlist, default_adapter)
        self._default_adapter = default_adapter
        self._import_paths = _normalize_import_paths(adapter_import_paths)
        self._monotonic = monotonic or time.monotonic

    def _resolve_adapter_name(self, adapter: Optional[str]) -> str:
        name = self._default_adapter if adapter is None else adapter
        if not isinstance(name, str) or name not in self._allowlist:
            raise CompensationFailed(
                "compensation adapter is not allowlisted",
                reason_code="adapter_not_allowed",
            )
        return name

    def _invalid_adapter_audit(
        self,
        operation: str,
        adapter: Any,
        *,
        mode: str,
        explicit_opt_in: bool,
        started: float,
    ) -> Dict[str, Any]:
        adapter_text = adapter if isinstance(adapter, str) and len(adapter) <= 64 else ""
        return _audit_record(
            operation=operation if isinstance(operation, str) and operation in OPERATIONS else "",
            adapter=adapter_text,
            execution_mode=mode,
            explicit_opt_in=explicit_opt_in,
            timeout_seconds=0.0,
            elapsed_seconds=self._monotonic() - started,
            status="failed",
            reason_code="adapter_not_allowed",
        )


class SubprocessSpawnRunner(_BaseRunner):
    """Default compensation runner: one spawned worker process per operation."""

    execution_mode = EXECUTION_MODE_SUBPROCESS

    def __init__(
        self,
        *,
        adapter_allowlist: Optional[Mapping[str, str]] = None,
        default_adapter: Optional[str] = "noop",
        adapter_import_paths: Sequence[Union[str, Path]] = (),
        capabilities: Optional[RunnerCapabilities] = None,
        max_request_bytes: int = MAX_REQUEST_BYTES,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        max_stderr_bytes: int = MAX_STDERR_BYTES,
        terminate_grace_seconds: float = 0.25,
        reap_timeout_seconds: float = 1.0,
        poll_interval_seconds: float = 0.02,
        reader_join_timeout_seconds: float = 0.5,
        monotonic: Optional[Callable[[], float]] = None,
    ):
        super().__init__(
            adapter_allowlist=adapter_allowlist,
            default_adapter=default_adapter,
            adapter_import_paths=adapter_import_paths,
            monotonic=monotonic,
        )
        self._capabilities_override = capabilities
        self._max_request_bytes = _validate_positive_int(
            max_request_bytes, "max_request_bytes"
        )
        self._max_response_bytes = _validate_positive_int(
            max_response_bytes, "max_response_bytes"
        )
        self._max_stderr_bytes = _validate_positive_int(
            max_stderr_bytes, "max_stderr_bytes"
        )
        self._terminate_grace_seconds = _validate_float_option(
            terminate_grace_seconds, "terminate_grace_seconds", allow_zero=True
        )
        self._reap_timeout_seconds = _validate_float_option(
            reap_timeout_seconds, "reap_timeout_seconds"
        )
        self._poll_interval_seconds = _validate_float_option(
            poll_interval_seconds, "poll_interval_seconds"
        )
        self._reader_join_timeout_seconds = _validate_float_option(
            reader_join_timeout_seconds,
            "reader_join_timeout_seconds",
            allow_zero=True,
        )

    def capabilities(self) -> RunnerCapabilities:
        if self._capabilities_override is not None:
            return self._capabilities_override
        return detect_runner_capabilities()

    def _require_capabilities(self) -> RunnerCapabilities:
        caps = self.capabilities()
        if (
            caps.mode != EXECUTION_MODE_SUBPROCESS
            or not caps.available
            or not caps.spawn_supported
            or not caps.bounded_json_protocol
        ):
            raise CompensationRunnerUnavailable(
                "subprocess compensation runner is unavailable",
                reason_code="runner_unavailable",
            )
        return caps

    def _wait_until_exit(
        self,
        proc: subprocess.Popen,
        timeout: float,
    ) -> bool:
        deadline = self._monotonic() + timeout
        while True:
            if proc.poll() is not None:
                return True
            remaining = deadline - self._monotonic()
            if remaining <= 0.0:
                return proc.poll() is not None
            time.sleep(min(self._poll_interval_seconds, remaining))

    def _stop_process(
        self,
        proc: subprocess.Popen,
    ) -> Tuple[bool, bool, bool]:
        terminated = False
        killed = False
        if proc.poll() is not None:
            return terminated, killed, True
        try:
            proc.terminate()
            terminated = True
        except OSError:
            pass
        if self._wait_until_exit(proc, self._terminate_grace_seconds):
            return terminated, killed, True
        try:
            proc.kill()
            killed = True
        except OSError:
            pass
        reaped = self._wait_until_exit(proc, self._reap_timeout_seconds)
        return terminated, killed, reaped

    def _join_readers(
        self,
        readers: Sequence[_BoundedPipeReader],
        timeout: float,
    ) -> None:
        deadline = self._monotonic() + timeout
        for reader in readers:
            remaining = deadline - self._monotonic()
            if remaining <= 0.0:
                reader.join(timeout=0.0)
            else:
                reader.join(timeout=remaining)

    def _run_subprocess(
        self,
        encoded_request: bytes,
        *,
        operation: str,
        adapter_name: str,
        timeout: float,
        cancel_event: Optional[threading.Event],
        started: float,
    ) -> Tuple[Any, bool, bool, bool]:
        stdout_reader: Optional[_BoundedPipeReader] = None
        stderr_reader: Optional[_BoundedPipeReader] = None
        proc: Optional[subprocess.Popen] = None
        reaped = False
        with tempfile.TemporaryFile() as stdin_file:
            stdin_file.write(encoded_request)
            stdin_file.flush()
            stdin_file.seek(0)
            try:
                proc = subprocess.Popen(
                    _worker_command(self._import_paths),
                    stdin=stdin_file,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    close_fds=True,
                    env=_sanitized_worker_env(),
                )
            except OSError:
                raise CompensationFailed(
                    "compensation worker could not be spawned",
                    reason_code="spawn_failed",
                    audit=_audit_record(
                        operation=operation,
                        adapter=adapter_name,
                        execution_mode=self.execution_mode,
                        explicit_opt_in=False,
                        timeout_seconds=timeout,
                        elapsed_seconds=self._monotonic() - started,
                        status="failed",
                        reason_code="spawn_failed",
                        reaped=True,
                    ),
                ) from None
            if proc.stdout is None or proc.stderr is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                raise CompensationFailed(
                    "compensation worker pipes are unavailable",
                    reason_code="spawn_failed",
                    audit=_audit_record(
                        operation=operation,
                        adapter=adapter_name,
                        execution_mode=self.execution_mode,
                        explicit_opt_in=False,
                        timeout_seconds=timeout,
                        elapsed_seconds=self._monotonic() - started,
                        status="failed",
                        reason_code="spawn_failed",
                        reaped=False,
                    ),
                )
            stdout_reader = _BoundedPipeReader(
                proc.stdout,
                self._max_response_bytes,
                f"pentx-compensation-stdout-{proc.pid}",
            )
            stderr_reader = _BoundedPipeReader(
                proc.stderr,
                self._max_stderr_bytes,
                f"pentx-compensation-stderr-{proc.pid}",
            )
            stdout_reader.start()
            stderr_reader.start()
            deadline = started + timeout
            try:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        terminated, killed, reaped = self._stop_process(proc)
                        self._join_readers(
                            (stdout_reader, stderr_reader),
                            self._reader_join_timeout_seconds,
                        )
                        raise CompensationRunnerCancelled(
                            "compensation operation was cancelled",
                            audit=_audit_record(
                                operation=operation,
                                adapter=adapter_name,
                                execution_mode=self.execution_mode,
                                explicit_opt_in=False,
                                timeout_seconds=timeout,
                                elapsed_seconds=self._monotonic() - started,
                                status="failed",
                                reason_code="cancelled",
                                terminated=terminated,
                                killed=killed,
                                reaped=reaped,
                            ),
                        )
                    if proc.poll() is not None:
                        reaped = True
                        break
                    if stdout_reader.overflow:
                        terminated, killed, reaped = self._stop_process(proc)
                        self._join_readers(
                            (stdout_reader, stderr_reader),
                            self._reader_join_timeout_seconds,
                        )
                        raise CompensationRunnerProtocolError(
                            "compensation worker response exceeded size limit",
                            reason_code="response_too_large",
                            audit=_audit_record(
                                operation=operation,
                                adapter=adapter_name,
                                execution_mode=self.execution_mode,
                                explicit_opt_in=False,
                                timeout_seconds=timeout,
                                elapsed_seconds=self._monotonic() - started,
                                status="failed",
                                reason_code="response_too_large",
                                terminated=terminated,
                                killed=killed,
                                reaped=reaped,
                            ),
                        )
                    remaining = deadline - self._monotonic()
                    if remaining <= 0.0:
                        terminated, killed, reaped = self._stop_process(proc)
                        self._join_readers(
                            (stdout_reader, stderr_reader),
                            self._reader_join_timeout_seconds,
                        )
                        raise CompensationRunnerTimeout(
                            "compensation operation timed out",
                            audit=_audit_record(
                                operation=operation,
                                adapter=adapter_name,
                                execution_mode=self.execution_mode,
                                explicit_opt_in=False,
                                timeout_seconds=timeout,
                                elapsed_seconds=self._monotonic() - started,
                                status="failed",
                                reason_code="timeout",
                                terminated=terminated,
                                killed=killed,
                                reaped=reaped,
                            ),
                        )
                    time.sleep(
                        min(self._poll_interval_seconds, max(0.001, remaining))
                    )
                self._join_readers(
                    (stdout_reader, stderr_reader),
                    self._reader_join_timeout_seconds,
                )
                if stdout_reader.is_alive():
                    raise CompensationRunnerProtocolError(
                        "compensation worker response was incomplete",
                        reason_code="response_incomplete",
                        audit=_audit_record(
                            operation=operation,
                            adapter=adapter_name,
                            execution_mode=self.execution_mode,
                            explicit_opt_in=False,
                            timeout_seconds=timeout,
                            elapsed_seconds=self._monotonic() - started,
                            status="failed",
                            reason_code="response_incomplete",
                            reaped=reaped,
                        ),
                    )
                if stdout_reader.overflow:
                    raise CompensationRunnerProtocolError(
                        "compensation worker response exceeded size limit",
                        reason_code="response_too_large",
                        audit=_audit_record(
                            operation=operation,
                            adapter=adapter_name,
                            execution_mode=self.execution_mode,
                            explicit_opt_in=False,
                            timeout_seconds=timeout,
                            elapsed_seconds=self._monotonic() - started,
                            status="failed",
                            reason_code="response_too_large",
                            reaped=reaped,
                        ),
                    )
                raw_response = stdout_reader.data()
                returncode = proc.returncode if proc.returncode is not None else 0
                try:
                    payload = _decode_worker_response(raw_response, returncode)
                except _WorkerResponseFailure as exc:
                    error_type: Type[CompensationFailed] = (
                        CompensationRunnerProtocolError
                        if exc.kind == "protocol"
                        else CompensationFailed
                    )
                    raise error_type(
                        exc.message,
                        reason_code=exc.reason_code,
                        audit=_audit_record(
                            operation=operation,
                            adapter=adapter_name,
                            execution_mode=self.execution_mode,
                            explicit_opt_in=False,
                            timeout_seconds=timeout,
                            elapsed_seconds=self._monotonic() - started,
                            status="failed",
                            reason_code=exc.reason_code,
                            reaped=reaped,
                        ),
                    ) from None
                return payload, False, False, reaped
            finally:
                if proc.poll() is None:
                    try:
                        self._stop_process(proc)
                    except Exception:
                        pass
                if proc.stdout is not None and (
                    stdout_reader is None or not stdout_reader.is_alive()
                ):
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                if proc.stderr is not None and (
                    stderr_reader is None or not stderr_reader.is_alive()
                ):
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass

    def run_operation(
        self,
        operation: str,
        plan: Any,
        *,
        target: Any,
        adapter: Optional[str] = None,
        snapshot: Any = None,
        expected_state_hash: Any = "",
        timeout_seconds: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationOperationResult:
        started = self._monotonic()
        adapter_text = adapter if isinstance(adapter, str) else ""
        try:
            adapter_name = self._resolve_adapter_name(adapter)
        except CompensationFailed as exc:
            raise CompensationFailed(
                str(exc),
                reason_code=exc.reason_code,
                audit=self._invalid_adapter_audit(
                    operation,
                    adapter,
                    mode=self.execution_mode,
                    explicit_opt_in=False,
                    started=started,
                ),
            ) from None
        adapter_text = adapter_name
        try:
            request, timeout = _build_request(
                operation=operation,
                adapter_name=adapter_name,
                adapter_ref=self._allowlist[adapter_name],
                plan=plan,
                target=target,
                snapshot=snapshot,
                expected_state_hash=expected_state_hash,
                timeout_seconds=timeout_seconds,
            )
        except CompensationFailed as exc:
            raise CompensationFailed(
                str(exc),
                reason_code=exc.reason_code,
                audit=_audit_record(
                    operation=operation if isinstance(operation, str) and operation in OPERATIONS else "",
                    adapter=adapter_text,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=False,
                    timeout_seconds=0.0,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code=exc.reason_code,
                ),
            ) from None
        try:
            self._require_capabilities()
        except CompensationRunnerUnavailable as exc:
            raise CompensationRunnerUnavailable(
                str(exc),
                reason_code=exc.reason_code,
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=False,
                    timeout_seconds=timeout,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code=exc.reason_code,
                ),
            ) from None
        if cancel_event is not None and cancel_event.is_set():
            raise CompensationRunnerCancelled(
                "compensation operation was cancelled",
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=False,
                    timeout_seconds=timeout,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code="cancelled",
                    terminated=False,
                    killed=False,
                    reaped=True,
                ),
            )
        encoded = _request_wire_bytes(request)
        if len(encoded) > self._max_request_bytes:
            raise CompensationFailed(
                "compensation request exceeded size limit",
                reason_code="request_too_large",
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=False,
                    timeout_seconds=timeout,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code="request_too_large",
                ),
            )
        payload, terminated, killed, reaped = self._run_subprocess(
            encoded,
            operation=operation,
            adapter_name=adapter_name,
            timeout=timeout,
            cancel_event=cancel_event,
            started=started,
        )
        elapsed = max(0.0, self._monotonic() - started)
        audit = _audit_record(
            operation=operation,
            adapter=adapter_name,
            execution_mode=self.execution_mode,
            explicit_opt_in=False,
            timeout_seconds=timeout,
            elapsed_seconds=elapsed,
            status="ok",
            terminated=terminated,
            killed=killed,
            reaped=reaped,
        )
        return CompensationOperationResult(
            operation=operation,
            adapter=adapter_name,
            payload=payload,
            execution_mode=self.execution_mode,
            explicit_opt_in=False,
            timeout_seconds=timeout,
            elapsed_seconds=elapsed,
            protocol=PROTOCOL_ID,
            fallback_used=False,
            terminated=terminated,
            killed=killed,
            reaped=reaped,
        )


class InProcessCompensationRunner(_BaseRunner):
    """Explicit opt-in diagnostic runner; never selected as a fallback."""

    execution_mode = EXECUTION_MODE_IN_PROCESS

    def __init__(
        self,
        *,
        adapter_allowlist: Optional[Mapping[str, str]] = None,
        default_adapter: Optional[str] = "noop",
        adapter_import_paths: Sequence[Union[str, Path]] = (),
        allow_in_process: bool = False,
        monotonic: Optional[Callable[[], float]] = None,
    ):
        if allow_in_process is not True:
            raise CompensationRunnerUnavailable(
                "in-process compensation runner requires explicit opt-in",
                reason_code="in_process_not_opted_in",
            )
        super().__init__(
            adapter_allowlist=adapter_allowlist,
            default_adapter=default_adapter,
            adapter_import_paths=adapter_import_paths,
            monotonic=monotonic,
        )
        self._explicit_opt_in = True

    def capabilities(self) -> RunnerCapabilities:
        detected = detect_runner_capabilities()
        return RunnerCapabilities(
            mode=EXECUTION_MODE_IN_PROCESS,
            available=True,
            spawn_supported=detected.spawn_supported,
            bounded_json_protocol=True,
            platform=detected.platform,
            termux_detected=detected.termux_detected,
            python_version=detected.python_version,
            reason="explicit_opt_in",
            requires_cgroups=False,
            requires_prctl=False,
        )

    def run_operation(
        self,
        operation: str,
        plan: Any,
        *,
        target: Any,
        adapter: Optional[str] = None,
        snapshot: Any = None,
        expected_state_hash: Any = "",
        timeout_seconds: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> CompensationOperationResult:
        started = self._monotonic()
        try:
            adapter_name = self._resolve_adapter_name(adapter)
        except CompensationFailed as exc:
            raise CompensationFailed(
                str(exc),
                reason_code=exc.reason_code,
                audit=self._invalid_adapter_audit(
                    operation,
                    adapter,
                    mode=self.execution_mode,
                    explicit_opt_in=True,
                    started=started,
                ),
            ) from None
        try:
            request, timeout = _build_request(
                operation=operation,
                adapter_name=adapter_name,
                adapter_ref=self._allowlist[adapter_name],
                plan=plan,
                target=target,
                snapshot=snapshot,
                expected_state_hash=expected_state_hash,
                timeout_seconds=timeout_seconds,
            )
        except CompensationFailed as exc:
            raise CompensationFailed(
                str(exc),
                reason_code=exc.reason_code,
                audit=_audit_record(
                    operation=operation if isinstance(operation, str) and operation in OPERATIONS else "",
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=True,
                    timeout_seconds=0.0,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code=exc.reason_code,
                    terminated=False,
                    killed=False,
                    reaped=False,
                ),
            ) from None
        if cancel_event is not None and cancel_event.is_set():
            raise CompensationRunnerCancelled(
                "compensation operation was cancelled",
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=True,
                    timeout_seconds=timeout,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code="cancelled",
                    terminated=False,
                    killed=False,
                    reaped=False,
                ),
            )
        try:
            adapter_instance = _load_adapter_ref(
                self._allowlist[adapter_name], self._import_paths
            )
            payload = _execute_adapter(
                operation=operation,
                adapter=adapter_instance,
                request=request,
            )
            _ensure_no_secret_like(payload)
        except _WorkerError as exc:
            raise CompensationFailed(
                "compensation operation failed",
                reason_code=exc.code,
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=True,
                    timeout_seconds=timeout,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code=exc.code,
                    terminated=False,
                    killed=False,
                    reaped=False,
                ),
            ) from None
        except CompensationFailed as exc:
            raise CompensationFailed(
                "compensation operation failed",
                reason_code=exc.reason_code,
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=True,
                    timeout_seconds=timeout,
                    elapsed_seconds=self._monotonic() - started,
                    status="failed",
                    reason_code=exc.reason_code,
                    terminated=False,
                    killed=False,
                    reaped=False,
                ),
            ) from None
        elapsed = max(0.0, self._monotonic() - started)
        if cancel_event is not None and cancel_event.is_set():
            raise CompensationRunnerCancelled(
                "compensation operation was cancelled",
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=True,
                    timeout_seconds=timeout,
                    elapsed_seconds=elapsed,
                    status="failed",
                    reason_code="cancelled",
                    terminated=False,
                    killed=False,
                    reaped=False,
                ),
            )
        if elapsed > timeout:
            raise CompensationRunnerTimeout(
                "compensation operation timed out",
                audit=_audit_record(
                    operation=operation,
                    adapter=adapter_name,
                    execution_mode=self.execution_mode,
                    explicit_opt_in=True,
                    timeout_seconds=timeout,
                    elapsed_seconds=elapsed,
                    status="failed",
                    reason_code="timeout",
                    terminated=False,
                    killed=False,
                    reaped=False,
                ),
            )
        return CompensationOperationResult(
            operation=operation,
            adapter=adapter_name,
            payload=payload,
            execution_mode=self.execution_mode,
            explicit_opt_in=True,
            timeout_seconds=timeout,
            elapsed_seconds=elapsed,
            protocol=PROTOCOL_ID,
            fallback_used=False,
            terminated=False,
            killed=False,
            reaped=True,
        )


def build_compensation_runner(
    *,
    mode: str = EXECUTION_MODE_SUBPROCESS,
    allow_in_process: bool = False,
    adapter_allowlist: Optional[Mapping[str, str]] = None,
    default_adapter: Optional[str] = "noop",
    adapter_import_paths: Sequence[Union[str, Path]] = (),
    capabilities: Optional[RunnerCapabilities] = None,
) -> CompensationRunner:
    if mode == EXECUTION_MODE_SUBPROCESS:
        return SubprocessSpawnRunner(
            adapter_allowlist=adapter_allowlist,
            default_adapter=default_adapter,
            adapter_import_paths=adapter_import_paths,
            capabilities=capabilities,
        )
    if mode == EXECUTION_MODE_IN_PROCESS:
        if allow_in_process is not True:
            raise CompensationRunnerUnavailable(
                "in-process compensation runner requires explicit opt-in",
                reason_code="in_process_not_opted_in",
            )
        return InProcessCompensationRunner(
            adapter_allowlist=adapter_allowlist,
            default_adapter=default_adapter,
            adapter_import_paths=adapter_import_paths,
            allow_in_process=True,
        )
    raise CompensationRunnerUnavailable(
        "unsupported compensation runner mode",
        reason_code="unsupported_mode",
    )


if __name__ == "__main__":
    raise SystemExit(_worker_main())
