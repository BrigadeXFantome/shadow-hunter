#!/usr/bin/env python3
"""Unified bounded local execution backend for pentx tool launches (ADR-0025)."""

from __future__ import annotations

import contextlib
import contextvars
import math
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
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


class CommandValidationError(ValueError):
    """Raised when a command cannot be represented as a safe argv."""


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

        workspace = ""
        workspace_owned = False
        try:
            workspace, workspace_owned = _workspace_for(request)
            env = _build_child_env(request, workspace)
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


def current_backend() -> ExecutionBackend:
    backend = _ACTIVE_BACKEND.get()
    return backend if backend is not None else _DEFAULT_BACKEND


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
        raise ExecutionProfileUnavailable(
            "execution backend for profile 'isolated' is not implemented in E3a.1"
        )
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


__all__ = [
    "CommandValidationError",
    "DEFAULT_OUTPUT_LIMIT_BYTES",
    "DEFAULT_TERMINATE_GRACE_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "ExecutionBackend",
    "ExecutionRequest",
    "ExecutionResult",
    "LocalConstrainedBackend",
    "backend_for_selection",
    "current_backend",
    "execution_backend_scope",
    "normalize_command",
    "run_command",
    "run_legacy_command",
]
