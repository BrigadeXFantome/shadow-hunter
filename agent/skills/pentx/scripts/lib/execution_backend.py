#!/usr/bin/env python3
"""Unified bounded local execution backend for pentx tool launches (ADR-0025)."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterator, Mapping, Optional, Sequence, Tuple, Union

import network_policy
from host_capabilities import (
    ASSURANCE_NON_SANDBOXED,
    ASSURANCE_OS_ISOLATED,
    ExecutionProfileError,
    ExecutionProfileUnavailable,
    ExecutionSelection,
    LOCAL_BACKEND_NAME,
    PROFILE_ISOLATED,
    PROFILE_LOCAL_CONSTRAINED,
    PROFILE_REMOTE,
)

DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_OUTPUT_LIMIT_BYTES = 1024 * 1024
DEFAULT_TERMINATE_GRACE_SECONDS = 0.5
_PIPE_CHUNK_BYTES = 4096
_MAX_PIPE_JOIN_SECONDS = 1.5

_SAFE_ENV_NAMES = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TERM",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PREFIX",
    "ANDROID_ROOT",
    "ANDROID_DATA",
    "TERMUX_VERSION",
)
_TEST_ENV_PREFIXES = ("PENTX_FAKE_", "PENTX_FIXTURE_")
_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
_NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
_PROXY_LOOKUP_KEYS = (
    "PENTX_NETWORK_PROXY",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
)
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]*$")
_DIGEST_IMAGE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._/:+-]*@sha256:[0-9a-f]{64}$"
)
_HARD_MAX_CPUS = 8.0
_HARD_MAX_MEMORY_BYTES = 4 * 1024 * 1024 * 1024
_HARD_MAX_PIDS = 512
_HARD_MAX_CPU_TIMEOUT_SECONDS = 3600.0
_HARD_MAX_WORKSPACE_BYTES = 256 * 1024 * 1024
_HARD_MAX_OPEN_FILES = 1024
_HARD_MAX_ARTIFACTS = 256
_HARD_MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
_HARD_MAX_TMPFS_BYTES = 64 * 1024 * 1024


class ExecutionAuthorityError(ValueError):
    """Raised when an execution request lacks valid, active authority."""


class CommandValidationError(ValueError):
    """Raised when a command cannot be represented as a safe argv."""


def _positive_bounded_float(value: Any, name: str, maximum: float) -> float:
    parsed = _validate_number(value, name)
    if parsed > maximum:
        raise ValueError(f"{name} must not exceed {maximum:g}")
    return parsed


def _positive_bounded_int(
    value: Any,
    name: str,
    maximum: int,
    *,
    allow_zero: bool = False,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    minimum = 0 if allow_zero else 1
    if value < minimum or value > maximum:
        comparator = "between 0 and" if allow_zero else "between 1 and"
        raise ValueError(f"{name} must be {comparator} {maximum}")
    return value


@dataclass(frozen=True)
class ContainerLimits:
    """Bounded resource defaults for an isolated container execution."""

    cpus: float = 1.0
    memory_bytes: int = 256 * 1024 * 1024
    pids_limit: int = 128
    cpu_timeout_seconds: float = 120.0
    workspace_bytes: int = 64 * 1024 * 1024
    open_files: int = 256
    artifact_count: int = 64
    artifact_bytes: int = 8 * 1024 * 1024
    tmpfs_bytes: int = 16 * 1024 * 1024

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "cpus",
            _positive_bounded_float(self.cpus, "cpus", _HARD_MAX_CPUS),
        )
        object.__setattr__(
            self,
            "memory_bytes",
            _positive_bounded_int(
                self.memory_bytes, "memory_bytes", _HARD_MAX_MEMORY_BYTES
            ),
        )
        object.__setattr__(
            self,
            "pids_limit",
            _positive_bounded_int(self.pids_limit, "pids_limit", _HARD_MAX_PIDS),
        )
        object.__setattr__(
            self,
            "cpu_timeout_seconds",
            _positive_bounded_float(
                self.cpu_timeout_seconds,
                "cpu_timeout_seconds",
                _HARD_MAX_CPU_TIMEOUT_SECONDS,
            ),
        )
        object.__setattr__(
            self,
            "workspace_bytes",
            _positive_bounded_int(
                self.workspace_bytes, "workspace_bytes", _HARD_MAX_WORKSPACE_BYTES
            ),
        )
        object.__setattr__(
            self,
            "open_files",
            _positive_bounded_int(
                self.open_files, "open_files", _HARD_MAX_OPEN_FILES
            ),
        )
        object.__setattr__(
            self,
            "artifact_count",
            _positive_bounded_int(
                self.artifact_count,
                "artifact_count",
                _HARD_MAX_ARTIFACTS,
                allow_zero=True,
            ),
        )
        object.__setattr__(
            self,
            "artifact_bytes",
            _positive_bounded_int(
                self.artifact_bytes,
                "artifact_bytes",
                _HARD_MAX_ARTIFACT_BYTES,
                allow_zero=True,
            ),
        )
        object.__setattr__(
            self,
            "tmpfs_bytes",
            _positive_bounded_int(
                self.tmpfs_bytes, "tmpfs_bytes", _HARD_MAX_TMPFS_BYTES
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cpus": self.cpus,
            "memory_bytes": self.memory_bytes,
            "pids_limit": self.pids_limit,
            "cpu_timeout_seconds": self.cpu_timeout_seconds,
            "workspace_bytes": self.workspace_bytes,
            "open_files": self.open_files,
            "artifact_count": self.artifact_count,
            "artifact_bytes": self.artifact_bytes,
            "tmpfs_bytes": self.tmpfs_bytes,
        }


def _validate_input_artifacts(raw: Any) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes, os.PathLike)):
        items: Sequence[Any] = (raw,)
    elif isinstance(raw, (list, tuple)):
        items = raw
    else:
        raise ValueError("input_artifacts must be a sequence of paths")
    result = []
    seen = set()
    for item in items:
        if isinstance(item, bytes) or not isinstance(item, (str, os.PathLike)):
            raise ValueError("input_artifacts entries must be string paths")
        text = os.fspath(item)
        if isinstance(text, bytes):
            raise ValueError("input_artifacts entries must be string paths")
        if (
            not text
            or "\x00" in text
            or "\n" in text
            or "\r" in text
            or "," in text
        ):
            raise ValueError("input_artifacts contains an unsafe path")
        path = Path(text)
        if not path.is_absolute():
            raise ValueError("input_artifacts paths must be absolute")
        if ".." in path.parts:
            raise ValueError("input_artifacts paths must not contain '..'")
        normalized = str(path)
        if normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    if len(result) > 64:
        raise ValueError("input_artifacts has too many entries")
    return tuple(result)


def _validate_authority_shape(
    context: Any,
    lease: Any,
    actor: Any,
    action_id: str,
) -> None:
    if context is None and lease is None and actor is None and not action_id:
        return
    from runtime_contracts import ActorRef, BranchLease, ExecutionContext

    if context is not None and not isinstance(context, ExecutionContext):
        raise ValueError("context must be an ExecutionContext")
    if lease is not None and not isinstance(lease, BranchLease):
        raise ValueError("lease must be a BranchLease")
    if actor is not None and not isinstance(actor, ActorRef):
        raise ValueError("actor must be an ActorRef")
    if not isinstance(action_id, str):
        raise ValueError("action_id must be a string")
    if action_id and (
        len(action_id) > 128 or _IDENTIFIER_RE.fullmatch(action_id) is None
    ):
        raise ValueError("action_id must be a canonical identifier")
    if context is not None and actor is not None and context.actor != actor:
        raise ValueError("authority actor mismatch")
    if context is not None and lease is not None:
        if lease.mission_id != context.mission_id:
            raise ValueError("branch lease mission mismatch")
        if lease.branch_id != context.branch_id:
            raise ValueError("branch lease branch mismatch")
        if lease.holder != context.actor:
            raise ValueError("branch lease holder mismatch")
    if lease is not None and actor is not None and lease.holder != actor:
        raise ValueError("branch lease holder mismatch")


@dataclass(frozen=True)
class ExecutionAuthority:
    """Explicit authority bundle for isolated execution."""

    context: Any
    lease: Any
    actor: Any
    action_id: str
    mandate_approved: bool = False
    scope_approved: bool = False
    gate_approved: bool = False
    budget_approved: bool = False

    def __post_init__(self) -> None:
        _validate_authority_shape(
            self.context, self.lease, self.actor, self.action_id
        )
        for name in (
            "mandate_approved",
            "scope_approved",
            "gate_approved",
            "budget_approved",
        ):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be a boolean")


def validate_execution_authority(
    request: "ExecutionRequest",
    *,
    now: Optional[Any] = None,
) -> Dict[str, Any]:
    """Validate complete authority for a strict isolated request."""
    context = request.context
    lease = request.lease
    actor = request.actor
    action_id = request.action_id
    if context is None:
        raise ExecutionAuthorityError("ExecutionContext is required")
    if lease is None:
        raise ExecutionAuthorityError("an active BranchLease is required")
    if actor is None:
        actor = getattr(context, "actor", None)
    if actor is None:
        raise ExecutionAuthorityError("ActorRef is required")
    if not action_id:
        raise ExecutionAuthorityError("action_id is required")
    try:
        _validate_authority_shape(context, lease, actor, action_id)
    except (ValueError, TypeError) as exc:
        raise ExecutionAuthorityError(str(exc)) from exc
    for name in (
        "mandate_approved",
        "scope_approved",
        "gate_approved",
        "budget_approved",
    ):
        if getattr(request, name) is not True:
            raise ExecutionAuthorityError(f"{name} must be explicitly granted")
    current = now if now is not None else datetime.now(timezone.utc)
    try:
        lease.assert_active(
            current,
            actor=actor,
            mission_id=context.mission_id,
            branch_id=context.branch_id,
            epoch=lease.epoch,
        )
    except Exception as exc:
        raise ExecutionAuthorityError(str(exc)) from exc
    return {
        "request_id": context.request_id,
        "mission_id": context.mission_id,
        "branch_id": context.branch_id,
        "actor_id": actor.actor_id,
        "actor_kind": actor.kind,
        "action_id": action_id,
        "lease_id": lease.lease_id,
        "lease_epoch": lease.epoch,
        "mandate_id": context.mandate_id,
    }



def normalize_command(command: Any) -> Tuple[str, ...]:
    if isinstance(command, str):
        try:
            args = tuple(shlex.split(command))
        except ValueError as exc:
            raise CommandValidationError(f"INVALID COMMAND: {exc}") from exc
    elif isinstance(command, (list, tuple)):
        parts = []
        for part in command:
            if isinstance(part, bytes) or not isinstance(part, (str, os.PathLike)):
                raise CommandValidationError(
                    "INVALID COMMAND: arguments must be strings or paths"
                )
            text = os.fspath(part)
            if isinstance(text, bytes):
                raise CommandValidationError(
                    "INVALID COMMAND: arguments must be strings or paths"
                )
            parts.append(text)
        args = tuple(parts)
    else:
        raise CommandValidationError(
            "INVALID COMMAND: expected a string or argument list"
        )
    if not args or not args[0]:
        raise CommandValidationError("INVALID COMMAND: empty command")
    if any("\x00" in arg for arg in args):
        raise CommandValidationError("INVALID COMMAND: NUL byte is not allowed")
    return args


def _validate_number(value: Any, name: str, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(parsed):
        raise ValueError(f"{name} must be finite")
    if parsed < 0 or (not allow_zero and parsed == 0):
        comparator = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be {comparator}")
    return parsed


def _validate_env(env: Any) -> Mapping[str, str]:
    if env is None:
        return MappingProxyType({})
    if not isinstance(env, Mapping):
        raise ValueError("env must be a mapping of strings")
    normalized: Dict[str, str] = {}
    for raw_key, raw_value in env.items():
        key = str(raw_key)
        value = str(raw_value)
        if not key or "=" in key or "\x00" in key or "\x00" in value:
            raise ValueError("env contains an invalid key or value")
        normalized[key] = value
    return MappingProxyType(normalized)


@dataclass(frozen=True)
class ExecutionRequest:
    argv: Tuple[str, ...]
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    cwd: Optional[str] = None
    env: Mapping[str, str] = field(default_factory=dict)
    tool: str = ""
    workspace: Optional[str] = None
    output_limit_bytes: int = DEFAULT_OUTPUT_LIMIT_BYTES
    proxy_url: Optional[str] = None
    terminate_grace_seconds: float = DEFAULT_TERMINATE_GRACE_SECONDS
    limits: Optional[ContainerLimits] = None
    input_artifacts: Tuple[str, ...] = ()
    context: Any = None
    lease: Any = None
    actor: Any = None
    action_id: str = ""
    mandate_approved: bool = False
    scope_approved: bool = False
    gate_approved: bool = False
    budget_approved: bool = False

    def __post_init__(self) -> None:
        argv = normalize_command(self.argv)
        object.__setattr__(self, "argv", argv)
        object.__setattr__(
            self, "timeout", _validate_number(self.timeout, "timeout")
        )
        object.__setattr__(self, "cwd", None if self.cwd is None else str(self.cwd))
        object.__setattr__(self, "env", _validate_env(self.env))
        object.__setattr__(self, "tool", str(self.tool or ""))
        object.__setattr__(
            self,
            "workspace",
            None if self.workspace is None else str(self.workspace),
        )
        limit = self.output_limit_bytes
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit <= 0
        ):
            raise ValueError("output_limit_bytes must be a positive integer")
        if self.proxy_url is not None:
            object.__setattr__(self, "proxy_url", str(self.proxy_url).strip())
        object.__setattr__(
            self,
            "terminate_grace_seconds",
            _validate_number(
                self.terminate_grace_seconds,
                "terminate_grace_seconds",
                allow_zero=True,
            ),
        )
        if self.limits is None:
            object.__setattr__(self, "limits", ContainerLimits())
        elif not isinstance(self.limits, ContainerLimits):
            raise ValueError("limits must be a ContainerLimits instance")
        object.__setattr__(
            self, "input_artifacts", _validate_input_artifacts(self.input_artifacts)
        )
        _validate_authority_shape(
            self.context, self.lease, self.actor, self.action_id
        )
        for name in (
            "mandate_approved",
            "scope_approved",
            "gate_approved",
            "budget_approved",
        ):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be a boolean")

    @classmethod
    def from_command(cls, command: Any, **kwargs: Any) -> "ExecutionRequest":
        return cls(argv=normalize_command(command), **kwargs)


@dataclass(frozen=True)
class ExecutionResult:
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    duration_ms: float = 0.0
    timed_out: bool = False
    terminated: bool = False
    killed: bool = False
    reaped: bool = True
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    backend: str = ""
    profile: str = ""
    assurance: str = ""
    workspace: str = ""
    error: str = ""
    policy_blocked: bool = False
    runtime: str = ""
    image_digest: str = ""
    container_id: str = ""
    cleanup_ok: bool = True
    incomplete: bool = False
    limit_exceeded: bool = False
    artifact_count: int = 0
    artifact_bytes: int = 0
    evidence_digest: str = ""
    artifacts: Tuple[Mapping[str, Any], ...] = ()
    correlation: Mapping[str, Any] = field(default_factory=dict)
    redaction_applied: Tuple[str, ...] = ()

    @property
    def output_truncated(self) -> bool:
        return self.stdout_truncated or self.stderr_truncated

    @property
    def ok(self) -> bool:
        return (
            self.returncode == 0
            and not self.timed_out
            and not self.error
            and not self.policy_blocked
            and self.cleanup_ok
            and not self.incomplete
            and not self.limit_exceeded
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stdout": self.stdout,
            "stderr": self.stderr,
            "returncode": self.returncode,
            "duration_ms": round(self.duration_ms, 3),
            "timed_out": self.timed_out,
            "terminated": self.terminated,
            "killed": self.killed,
            "reaped": self.reaped,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "output_truncated": self.output_truncated,
            "backend": self.backend,
            "profile": self.profile,
            "assurance": self.assurance,
            "workspace": self.workspace,
            "error": self.error,
            "policy_blocked": self.policy_blocked,
            "runtime": self.runtime,
            "image_digest": self.image_digest,
            "container_id": self.container_id,
            "cleanup_ok": self.cleanup_ok,
            "incomplete": self.incomplete,
            "limit_exceeded": self.limit_exceeded,
            "artifact_count": self.artifact_count,
            "artifact_bytes": self.artifact_bytes,
            "evidence_digest": self.evidence_digest,
            "artifacts": [dict(item) for item in self.artifacts],
            "artifact_manifest": [dict(item) for item in self.artifacts],
            "correlation": dict(self.correlation),
            "redaction_applied": list(self.redaction_applied),
        }


class ExecutionBackend(ABC):
    """Interface for an execution backend; profile and assurance are explicit."""

    name = "unconfigured"
    profile = ""
    assurance = ""

    @abstractmethod
    def run(self, request: ExecutionRequest) -> ExecutionResult:
        raise NotImplementedError


class _BoundedPipeReader(threading.Thread):
    """Drain a pipe completely while retaining at most ``limit`` bytes."""

    def __init__(self, stream: Any, limit: int, name: str) -> None:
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
                if callable(read1):
                    chunk = read1(_PIPE_CHUNK_BYTES)
                else:
                    chunk = self._stream.read(_PIPE_CHUNK_BYTES)
                if not chunk:
                    break
                with self._lock:
                    remaining = self._limit - len(self._buffer)
                    if remaining > 0:
                        self._buffer.extend(chunk[:remaining])
                    if len(chunk) > max(0, remaining):
                        self.overflow = True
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


def _decode_output(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _join_readers(readers: Sequence[_BoundedPipeReader], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    for reader in readers:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            reader.join(timeout=0.0)
        else:
            reader.join(timeout=remaining)


def _proxy_url_from_env(env: Mapping[str, str]) -> str:
    for key in _PROXY_LOOKUP_KEYS:
        value = str(env.get(key, "") or "").strip()
        if value:
            return value
    return ""


def _preflight_safe_error(exc: Any) -> str:
    try:
        import findings_schema

        return findings_schema.redact_text(str(exc) or exc.__class__.__name__)
    except Exception:
        return "proxy preflight failed"


def _correlation_from_request(request: ExecutionRequest) -> Dict[str, Any]:
    context = request.context
    lease = request.lease
    actor = request.actor
    if actor is None and context is not None:
        actor = getattr(context, "actor", None)

    def value(source: Any, key: str) -> Any:
        if isinstance(source, Mapping):
            return source.get(key)
        return getattr(source, key, None)

    mission_id = value(context, "mission_id") or value(lease, "mission_id") or ""
    branch_id = value(context, "branch_id") or value(lease, "branch_id") or ""
    request_id = value(context, "request_id") or ""
    lease_id = value(lease, "lease_id") or ""
    lease_epoch = value(lease, "epoch")
    if lease_epoch is None:
        lease_epoch = value(lease, "lease_epoch")
    actor_id = value(actor, "actor_id")
    if actor_id is None:
        actor_id = value(actor, "id")
    actor_kind = value(actor, "actor_kind") or value(actor, "kind")
    return {
        "mission_id": mission_id,
        "branch_id": branch_id,
        "request_id": request_id,
        "action_id": request.action_id,
        "lease_id": lease_id,
        "lease_epoch": lease_epoch,
        "actor_id": actor_id,
        "actor_kind": actor_kind,
    }


def _build_child_env(
    request: ExecutionRequest,
    workspace: str,
) -> Dict[str, str]:
    source = os.environ
    env: Dict[str, str] = {}
    for name in _SAFE_ENV_NAMES:
        value = source.get(name)
        if value is not None:
            env[name] = str(value)
    for name, value in source.items():
        if name.startswith(_TEST_ENV_PREFIXES):
            env[name] = str(value)
    for name, value in request.env.items():
        env[name] = value

    if request.proxy_url is None:
        proxy_url = _proxy_url_from_env(request.env)
        if not proxy_url:
            proxy_url = _proxy_url_from_env(source)
    else:
        proxy_url = request.proxy_url

    for name in ("TMPDIR", "TEMP", "TMP"):
        env[name] = workspace
    env["PENTX_EXECUTION_WORKSPACE"] = workspace

    if proxy_url:
        for key in _PROXY_ENV_KEYS:
            env[key] = proxy_url
        for key in _NO_PROXY_KEYS:
            env[key] = ""
        env["PENTX_NETWORK_PROXY"] = proxy_url
    return env


def _group_alive(pid: int) -> bool:
    if os.name != "posix" or pid <= 0:
        return False
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _signal_group(proc: subprocess.Popen[Any], sig: int) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            return
        return
    try:
        if sig == signal.SIGTERM:
            proc.terminate()
        else:
            proc.kill()
    except OSError:
        pass


def _stop_process_group(
    proc: subprocess.Popen[Any],
    grace_seconds: float,
) -> Tuple[bool, bool, bool]:
    terminated = False
    killed = False
    if proc.poll() is None or _group_alive(proc.pid):
        _signal_group(proc, signal.SIGTERM)
        terminated = True
    deadline = time.monotonic() + grace_seconds
    while True:
        if proc.poll() is not None and not _group_alive(proc.pid):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.02, remaining))
    if proc.poll() is None or _group_alive(proc.pid):
        _signal_group(proc, signal.SIGKILL)
        killed = True
    try:
        proc.wait(timeout=max(0.5, grace_seconds))
        reaped = True
    except subprocess.TimeoutExpired:
        reaped = False
    return terminated, killed, reaped


def _workspace_for(request: ExecutionRequest) -> Tuple[str, bool]:
    if request.workspace:
        workspace_path = Path(request.workspace)
        workspace_path.mkdir(parents=True, exist_ok=True)
        return str(workspace_path), False
    workspace = tempfile.mkdtemp(prefix="pentx-exec-")
    return workspace, True


class LocalConstrainedBackend(ExecutionBackend):
    """Host-local bounded process launcher; explicitly non-sandboxed."""

    name = LOCAL_BACKEND_NAME
    profile = PROFILE_LOCAL_CONSTRAINED
    assurance = ASSURANCE_NON_SANDBOXED

    def __init__(
        self,
        *,
        proxy_preflight: Optional[Any] = None,
        interactive: Optional[bool] = None,
        input_fn: Optional[Any] = None,
        output_fn: Optional[Any] = None,
        evidence_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self._proxy_preflight = proxy_preflight
        self._preflight_interactive = interactive
        self._preflight_input = input_fn
        self._preflight_output = output_fn
        self._preflight_evidence_path = evidence_path

    def _proxy_preflight_for(self, request: ExecutionRequest) -> Any:
        from proxy_preflight import ProxyPreflight

        config = self._proxy_preflight
        if isinstance(config, Mapping):
            return ProxyPreflight.from_mapping(
                config,
                profile=PROFILE_LOCAL_CONSTRAINED,
                interactive=self._preflight_interactive,
                input_fn=self._preflight_input,
                output_fn=self._preflight_output,
                evidence_path=self._preflight_evidence_path,
            )
        if config is None:
            return ProxyPreflight.from_environment(
                PROFILE_LOCAL_CONSTRAINED,
                source_env=os.environ,
                interactive=self._preflight_interactive,
                input_fn=self._preflight_input,
                output_fn=self._preflight_output,
                evidence_path=self._preflight_evidence_path,
            )
        if not hasattr(config, "evaluate"):
            raise TypeError("proxy_preflight must provide evaluate()")
        return config

    def _preflight_result(self, request: ExecutionRequest) -> Any:
        config = self._proxy_preflight_for(request)
        return config.evaluate(
            profile=PROFILE_LOCAL_CONSTRAINED,
            request=request,
            correlation=_correlation_from_request(request),
            interactive=self._preflight_interactive,
            input_fn=self._preflight_input,
            output_fn=self._preflight_output,
        )

    def _base_result(self, **kwargs: Any) -> ExecutionResult:
        defaults: Dict[str, Any] = {
            "backend": self.name,
            "profile": self.profile,
            "assurance": self.assurance,
        }
        defaults.update(kwargs)
        return ExecutionResult(**defaults)

    def run(self, request: ExecutionRequest) -> ExecutionResult:
        started = time.monotonic()
        if network_policy.subprocess_blocked():
            mode = network_policy.current_mode()
            message = (
                f"BLOCKED: network policy '{mode}' forbids subprocess execution"
            )
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=(time.monotonic() - started) * 1000.0,
                error=f"network policy '{mode}' forbids subprocess execution",
                policy_blocked=True,
            )
        try:
            preflight = self._preflight_result(request)
        except Exception as exc:
            detail = _preflight_safe_error(exc)
            message = f"BLOCKED: proxy preflight failed: {detail}"
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=(time.monotonic() - started) * 1000.0,
                error=f"proxy preflight failed: {detail}",
                policy_blocked=True,
            )
        if not getattr(preflight, "allowed", False):
            detail = _preflight_safe_error(
                getattr(preflight, "error", "") or "proxy preflight refused execution"
            )
            message = f"BLOCKED: {detail}"
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=(time.monotonic() - started) * 1000.0,
                error=detail,
                policy_blocked=True,
            )
        effective_request = request
        selected_proxy_url = getattr(preflight, "proxy_url", None)
        if selected_proxy_url and selected_proxy_url != request.proxy_url:
            effective_request = replace(request, proxy_url=selected_proxy_url)

        workspace = ""
        workspace_owned = False
        try:
            workspace, workspace_owned = _workspace_for(effective_request)
            env = _build_child_env(effective_request, workspace)
            cwd = request.cwd
            if cwd is not None and not Path(cwd).is_dir():
                return self._base_result(
                    stderr=f"EXCEPTION: working directory does not exist: {cwd}",
                    returncode=1,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    workspace=workspace,
                    error=f"working directory does not exist: {cwd}",
                )
            popen_kwargs: Dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "shell": False,
                "cwd": cwd,
                "env": env,
                "close_fds": True,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            else:
                popen_kwargs["creationflags"] = getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0
                )
            try:
                proc = subprocess.Popen(list(request.argv), **popen_kwargs)
            except network_policy.NetworkPolicyError as exc:
                mode = network_policy.current_mode()
                return self._base_result(
                    stderr=f"BLOCKED: network policy '{mode}' forbids subprocess execution",
                    returncode=126,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    workspace=workspace,
                    error=str(exc),
                    policy_blocked=True,
                )
            except OSError as exc:
                return self._base_result(
                    stderr=f"EXCEPTION: {exc}",
                    returncode=1,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    workspace=workspace,
                    error=str(exc),
                )

            if proc.stdout is None or proc.stderr is None:
                _, _, pipe_reaped = _stop_process_group(
                    proc, request.terminate_grace_seconds
                )
                return self._base_result(
                    stderr="EXCEPTION: subprocess pipes are unavailable",
                    returncode=1,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    workspace=workspace,
                    error="subprocess pipes are unavailable",
                    reaped=pipe_reaped and proc.poll() is not None,
                )

            stdout_reader = _BoundedPipeReader(
                proc.stdout,
                request.output_limit_bytes,
                f"pentx-exec-stdout-{proc.pid}",
            )
            stderr_reader = _BoundedPipeReader(
                proc.stderr,
                request.output_limit_bytes,
                f"pentx-exec-stderr-{proc.pid}",
            )
            try:
                stdout_reader.start()
                stderr_reader.start()
            except Exception as exc:
                terminated, killed, reaped = _stop_process_group(
                    proc, request.terminate_grace_seconds
                )
                _join_readers(
                    (stdout_reader, stderr_reader),
                    request.terminate_grace_seconds + 0.5,
                )
                return self._base_result(
                    stderr=f"EXCEPTION: {exc}",
                    returncode=1,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    timed_out=False,
                    terminated=terminated,
                    killed=killed,
                    reaped=reaped,
                    workspace=workspace,
                    error=str(exc),
                )

            timed_out = False
            terminated = False
            killed = False
            reaped = True
            try:
                proc.wait(timeout=request.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                terminated, killed, reaped = _stop_process_group(
                    proc, request.terminate_grace_seconds
                )
            else:
                if _group_alive(proc.pid):
                    terminated, killed, reaped = _stop_process_group(
                        proc, request.terminate_grace_seconds
                    )
                    reaped = reaped and proc.poll() is not None

            _join_readers(
                (stdout_reader, stderr_reader),
                max(_MAX_PIPE_JOIN_SECONDS, request.terminate_grace_seconds + 0.5),
            )
            stdout = _decode_output(stdout_reader.data())
            stderr = _decode_output(stderr_reader.data())
            if timed_out:
                marker = f"TIMEOUT after {request.timeout:g}s"
                stderr = f"{stderr}\n{marker}" if stderr.strip() else marker
            return self._base_result(
                stdout=stdout,
                stderr=stderr,
                returncode=124 if timed_out else int(proc.returncode or 0),
                duration_ms=(time.monotonic() - started) * 1000.0,
                timed_out=timed_out,
                terminated=terminated,
                killed=killed,
                reaped=reaped,
                stdout_truncated=stdout_reader.overflow,
                stderr_truncated=stderr_reader.overflow,
                workspace=workspace,
            )
        except Exception as exc:
            return self._base_result(
                stderr=f"EXCEPTION: {exc}",
                returncode=1,
                duration_ms=(time.monotonic() - started) * 1000.0,
                workspace=workspace,
                error=str(exc),
            )
        finally:
            if workspace_owned and workspace:
                shutil.rmtree(workspace, ignore_errors=True)


_DEFAULT_BACKEND = LocalConstrainedBackend()
_ACTIVE_BACKEND: contextvars.ContextVar[Optional[ExecutionBackend]] = (
    contextvars.ContextVar("pentx_active_execution_backend", default=None)
)
_ACTIVE_AUTHORITY: contextvars.ContextVar[Optional[ExecutionAuthority]] = (
    contextvars.ContextVar("pentx_active_execution_authority", default=None)
)


def current_backend() -> ExecutionBackend:
    backend = _ACTIVE_BACKEND.get()
    return backend if backend is not None else _DEFAULT_BACKEND


def current_authority() -> Optional[ExecutionAuthority]:
    return _ACTIVE_AUTHORITY.get()


@contextlib.contextmanager
def execution_authority_scope(authority: ExecutionAuthority) -> Iterator[ExecutionAuthority]:
    if not isinstance(authority, ExecutionAuthority):
        raise ValueError("authority must be an ExecutionAuthority instance")
    token = _ACTIVE_AUTHORITY.set(authority)
    try:
        yield authority
    finally:
        _ACTIVE_AUTHORITY.reset(token)


def backend_for_selection(selection: ExecutionSelection) -> ExecutionBackend:
    if selection.selected_profile == PROFILE_LOCAL_CONSTRAINED:
        if selection.backend_name not in ("", LOCAL_BACKEND_NAME):
            raise ExecutionProfileError(
                "execution selection does not match the local backend"
            )
        return LocalConstrainedBackend()
    if selection.selected_profile == PROFILE_ISOLATED:
        if selection.assurance != ASSURANCE_OS_ISOLATED:
            raise ExecutionProfileUnavailable(
                "isolated execution selection lacks OS-isolation assurance"
            )
        from container_backend import IsolatedContainerBackend

        backend = IsolatedContainerBackend()
        if backend.profile != PROFILE_ISOLATED or backend.assurance != ASSURANCE_OS_ISOLATED:
            raise ExecutionProfileUnavailable(
                "isolated container backend does not provide OS-isolation assurance"
            )
        return backend
    if selection.selected_profile == PROFILE_REMOTE:
        raise ExecutionProfileUnavailable(
            "execution backend for profile 'remote' is deferred"
        )
    raise ExecutionProfileUnavailable(
        f"execution backend for profile {selection.selected_profile!r} is unavailable"
    )


@contextlib.contextmanager
def execution_backend_scope(selection: ExecutionSelection) -> Iterator[ExecutionBackend]:
    backend = backend_for_selection(selection)
    token = _ACTIVE_BACKEND.set(backend)
    try:
        yield backend
    finally:
        _ACTIVE_BACKEND.reset(token)


def run_command(
    command: Union[str, Sequence[Any]],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    cwd: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    tool: str = "",
    workspace: Optional[Union[str, Path]] = None,
    output_limit_bytes: int = DEFAULT_OUTPUT_LIMIT_BYTES,
    proxy_url: Optional[str] = None,
    terminate_grace_seconds: float = DEFAULT_TERMINATE_GRACE_SECONDS,
    limits: Optional[ContainerLimits] = None,
    input_artifacts: Optional[Sequence[Union[str, Path]]] = None,
    authority: Optional[ExecutionAuthority] = None,
    context: Any = None,
    lease: Any = None,
    actor: Any = None,
    action_id: str = "",
    mandate_approved: bool = False,
    scope_approved: bool = False,
    gate_approved: bool = False,
    budget_approved: bool = False,
) -> ExecutionResult:
    backend = current_backend()
    try:
        argv = normalize_command(command)
    except CommandValidationError as exc:
        message = str(exc)
        return ExecutionResult(
            stderr=message,
            returncode=2,
            error=message,
            backend=backend.name,
            profile=backend.profile,
            assurance=backend.assurance,
        )
    try:
        direct_authority_given = (
            context is not None
            or lease is not None
            or actor is not None
            or bool(action_id)
            or mandate_approved
            or scope_approved
            or gate_approved
            or budget_approved
        )
        if authority is not None and direct_authority_given:
            raise ValueError("cannot combine authority with explicit authority fields")
        if authority is not None:
            request_context = authority.context
            request_lease = authority.lease
            request_actor = authority.actor
            request_action_id = authority.action_id
            approvals = (
                authority.mandate_approved,
                authority.scope_approved,
                authority.gate_approved,
                authority.budget_approved,
            )
        elif direct_authority_given:
            request_context = context
            request_lease = lease
            request_actor = actor
            request_action_id = action_id
            approvals = (
                mandate_approved,
                scope_approved,
                gate_approved,
                budget_approved,
            )
        else:
            active = _ACTIVE_AUTHORITY.get()
            if active is not None:
                request_context = active.context
                request_lease = active.lease
                request_actor = active.actor
                request_action_id = active.action_id
                approvals = (
                    active.mandate_approved,
                    active.scope_approved,
                    active.gate_approved,
                    active.budget_approved,
                )
            else:
                request_context = None
                request_lease = None
                request_actor = None
                request_action_id = ""
                approvals = (False, False, False, False)
        request = ExecutionRequest(
            argv=argv,
            timeout=timeout,
            cwd=None if cwd is None else str(cwd),
            env=env or {},
            tool=tool,
            workspace=None if workspace is None else str(workspace),
            output_limit_bytes=output_limit_bytes,
            proxy_url=proxy_url,
            terminate_grace_seconds=terminate_grace_seconds,
            limits=limits,
            input_artifacts=tuple(str(item) for item in input_artifacts or ()),
            context=request_context,
            lease=request_lease,
            actor=request_actor,
            action_id=request_action_id,
            mandate_approved=approvals[0],
            scope_approved=approvals[1],
            gate_approved=approvals[2],
            budget_approved=approvals[3],
        )
    except ValueError as exc:
        message = f"INVALID REQUEST: {exc}"
        return ExecutionResult(
            stderr=message,
            returncode=2,
            error=message,
            backend=backend.name,
            profile=backend.profile,
            assurance=backend.assurance,
        )
    return backend.run(request)


def run_legacy_command(
    command: Union[str, Sequence[Any]],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    cwd: Optional[Union[str, Path]] = None,
) -> Tuple[str, str, int]:
    result = run_command(command, timeout=timeout, cwd=cwd)
    return result.stdout, result.stderr, result.returncode


def __getattr__(name: str) -> Any:
    if name in {
        "IsolatedContainerBackend",
        "RuntimeCommandResult",
        "RuntimeVerificationError",
        "SubprocessRuntimeRunner",
        "cleanup_blocked",
        "cleanup_blocked_reason",
        "reset_cleanup_state",
    }:
        import container_backend

        return getattr(container_backend, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "CommandValidationError",
    "ContainerLimits",
    "DEFAULT_OUTPUT_LIMIT_BYTES",
    "DEFAULT_TERMINATE_GRACE_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "ExecutionAuthority",
    "ExecutionAuthorityError",
    "ExecutionBackend",
    "ExecutionRequest",
    "ExecutionResult",
    "IsolatedContainerBackend",  # noqa: F822
    "LocalConstrainedBackend",
    "backend_for_selection",
    "current_authority",
    "current_backend",
    "execution_authority_scope",
    "execution_backend_scope",
    "normalize_command",
    "run_command",
    "run_legacy_command",
    "validate_execution_authority",
]
