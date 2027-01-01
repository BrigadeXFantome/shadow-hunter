#!/usr/bin/env python3
"""Strict rootless container backend for isolated pentx execution (ADR-0025)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import execution_backend as backend
import findings_schema
import network_policy
from container_proxy_relay import (
    DEFAULT_RELAY_PORT,
    RELAY_FAILURE_MARKER,
)
from host_capabilities import (
    ASSURANCE_OS_ISOLATED,
    ExecutionProfileUnavailable,
    PROFILE_ISOLATED,
    PROFILE_LOCAL_CONSTRAINED,
)

BACKEND_NAME = "isolated-container"
RUNTIME_ENV = "PENTX_ISOLATED_RUNTIME"
IMAGE_ENV = "PENTX_ISOLATED_IMAGE"
SUPPORTED_RUNTIMES = ("podman", "docker")
_RUNTIME_INFO_LIMIT_BYTES = 1024 * 1024
_DEFAULT_COMMAND_TIMEOUT = 30.0
_WAIT_COMMAND_SLACK_SECONDS = 1.0
_WAIT_POLL_SECONDS = 0.25
_RELAY_HELPER_CONTAINER_PATH = "/run/pentx/proxy-relay"
_RELAY_SOCKET_CONTAINER_PATH = "/run/pentx/proxy.sock"
_RELAY_FAILURE_EXIT_CODE = 125
_RELAY_LEASE_FAILURE_EXIT_CODE = 126
_RELAY_MAX_HELPER_BYTES = 64 * 1024 * 1024
_CONTAINER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE[_-]?KEY|"
    r"API[_-]?KEY|ACCESS[_-]?KEY|AUTH|COOKIE|SESSION)",
    re.IGNORECASE,
)
_ALLOWED_CONTAINER_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
    }
)
_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
_NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
_RUNTIME_ENV_KEYS = (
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
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
)
_SENSITIVE_SYSTEM_ROOTS = frozenset(
    {
        "boot",
        "dev",
        "etc",
        "proc",
        "root",
        "run",
        "sys",
        "sysroot",
    }
)
_SENSITIVE_HOME_PARTS = frozenset(
    {
        ".aws",
        ".azure",
        ".config",
        ".docker",
        ".gnupg",
        ".kube",
        ".local",
        ".netrc",
        ".password-store",
        ".ssh",
    }
)
_SOCKET_NAMES = frozenset(
    {
        "docker.sock",
        "podman.sock",
        "containerd.sock",
        "crio.sock",
        "dockershim.sock",
    }
)

_CLEANUP_LOCK = threading.Lock()
_CLEANUP_BLOCK_REASON: Optional[str] = None


class RuntimeVerificationError(ValueError):
    """Raised when a container runtime cannot be safely verified."""


class ContainerCleanupError(RuntimeError):
    """Raised when container cleanup fails and new starts must be blocked."""


def cleanup_blocked() -> bool:
    with _CLEANUP_LOCK:
        return _CLEANUP_BLOCK_REASON is not None


def cleanup_blocked_reason() -> Optional[str]:
    with _CLEANUP_LOCK:
        return _CLEANUP_BLOCK_REASON


def reset_cleanup_state() -> None:
    """Clear cleanup failure state; intended for isolated test harnesses."""
    global _CLEANUP_BLOCK_REASON
    with _CLEANUP_LOCK:
        _CLEANUP_BLOCK_REASON = None


def _mark_cleanup_blocked(reason: str) -> None:
    global _CLEANUP_BLOCK_REASON
    safe_reason = _safe_error(reason)
    with _CLEANUP_LOCK:
        if _CLEANUP_BLOCK_REASON is None:
            _CLEANUP_BLOCK_REASON = safe_reason


def _safe_error(text: Any) -> str:
    value = "" if text is None else str(text)
    try:
        return findings_schema.redact_text(value)
    except Exception:
        return "redacted-error"


def _truncate_utf8(text: str, limit: int) -> Tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text, False
    return encoded[:limit].decode("utf-8", errors="ignore"), True


@dataclass(frozen=True)
class RuntimeCommandResult:
    returncode: int = 1
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _coerce_runtime_result(raw: Any) -> RuntimeCommandResult:
    if isinstance(raw, RuntimeCommandResult):
        return raw
    if isinstance(raw, Mapping):
        getter = raw.get
    else:
        getter = lambda name, default=None: getattr(raw, name, default)  # noqa: E731
    stdout = getter("stdout", "")
    stderr = getter("stderr", "")
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    try:
        returncode = int(getter("returncode", 1))
    except (TypeError, ValueError):
        returncode = 1
    return RuntimeCommandResult(
        returncode=returncode,
        stdout="" if stdout is None else str(stdout),
        stderr="" if stderr is None else str(stderr),
        timed_out=bool(getter("timed_out", False)),
        stdout_truncated=bool(getter("stdout_truncated", False)),
        stderr_truncated=bool(getter("stderr_truncated", False)),
    )


class SubprocessRuntimeRunner:
    """Bounded subprocess runner for container runtime CLI calls."""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str],
        output_limit_bytes: int = _RUNTIME_INFO_LIMIT_BYTES,
    ) -> RuntimeCommandResult:
        limit = max(1, int(output_limit_bytes))
        try:
            proc = subprocess.Popen(
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=dict(env),
                close_fds=True,
                start_new_session=os.name == "posix",
            )
        except OSError as exc:
            return RuntimeCommandResult(
                returncode=127,
                stderr=f"EXCEPTION: {exc}",
            )
        if proc.stdout is None or proc.stderr is None:
            try:
                proc.kill()
            except OSError:
                pass
            return RuntimeCommandResult(
                returncode=1,
                stderr="EXCEPTION: runtime pipes unavailable",
            )
        stdout_reader = backend._BoundedPipeReader(
            proc.stdout, limit, f"pentx-container-stdout-{proc.pid}"
        )
        stderr_reader = backend._BoundedPipeReader(
            proc.stderr, limit, f"pentx-container-stderr-{proc.pid}"
        )
        stdout_reader.start()
        stderr_reader.start()
        timed_out = False
        try:
            proc.wait(timeout=max(0.001, float(timeout)))
        except subprocess.TimeoutExpired:
            timed_out = True
            backend._stop_process_group(proc, 0.2)
        except Exception:
            backend._stop_process_group(proc, 0.2)
            raise
        backend._join_readers(
            (stdout_reader, stderr_reader),
            max(backend._MAX_PIPE_JOIN_SECONDS, 0.5),
        )
        return RuntimeCommandResult(
            returncode=int(proc.returncode if proc.returncode is not None else 1),
            stdout=backend._decode_output(stdout_reader.data()),
            stderr=backend._decode_output(stderr_reader.data()),
            timed_out=timed_out,
            stdout_truncated=stdout_reader.overflow,
            stderr_truncated=stderr_reader.overflow,
        )


def _as_exact_bool(value: Any) -> Optional[bool]:
    if type(value) is bool:
        return value
    return None


def detect_host_lsm(sys_root: Path = Path("/sys")) -> Dict[str, bool]:
    """Read host AppArmor/SELinux enablement facts without running commands."""
    try:
        apparmor_raw = (
            sys_root / "module" / "apparmor" / "parameters" / "enabled"
        ).read_text(encoding="utf-8")
    except OSError:
        apparmor_raw = ""
    try:
        selinux_raw = (sys_root / "fs" / "selinux" / "enforce").read_text(
            encoding="utf-8"
        )
    except OSError:
        selinux_raw = ""
    return {
        "apparmor": apparmor_raw.strip().lower() in {"y", "1"},
        "selinux": selinux_raw.strip() in {"0", "1"},
    }


def parse_runtime_info(
    info: Any,
    runtime: str,
    *,
    host_lsm: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Validate runtime isolation properties from runtime info JSON."""
    if not isinstance(info, Mapping):
        raise RuntimeVerificationError("runtime info must be a JSON object")
    runtime = runtime.strip().lower()
    if runtime == "podman":
        host = info.get("host")
        host_map = host if isinstance(host, Mapping) else {}
        security = host_map.get("security")
        security_map = security if isinstance(security, Mapping) else {}
        rootless = _as_exact_bool(security_map.get("rootless"))
        cgroup = host_map.get("cgroupVersion") or host_map.get("cgroupManager")
        seccomp = _as_exact_bool(security_map.get("seccompEnabled"))
        apparmor = _as_exact_bool(security_map.get("apparmorEnabled"))
        selinux = _as_exact_bool(security_map.get("selinuxEnabled"))
        version = info.get("version")
        version_text = (
            str(version.get("Version", ""))
            if isinstance(version, Mapping)
            else ""
        )
    elif runtime == "docker":
        options_raw = info.get("SecurityOptions")
        if isinstance(options_raw, (list, tuple)):
            options = [str(item).lower() for item in options_raw]
        elif isinstance(options_raw, str):
            options = [options_raw.lower()]
        else:
            options = []
        rootless = _as_exact_bool(info.get("Rootless"))
        if rootless is None:
            rootless = any("rootless" in item for item in options)
        cgroup = info.get("CgroupVersion") or info.get("CgroupDriver")
        seccomp = _as_exact_bool(info.get("SeccompEnabled"))
        if seccomp is None:
            seccomp = any(
                "seccomp" in item and "disabled" not in item for item in options
            )
        apparmor = _as_exact_bool(info.get("AppArmorEnabled"))
        if apparmor is None:
            apparmor = any("apparmor" in item for item in options)
        selinux = _as_exact_bool(info.get("SELinuxEnabled"))
        if selinux is None:
            selinux = any("selinux" in item for item in options)
        version_text = str(info.get("ServerVersion", ""))
    else:
        raise RuntimeVerificationError(f"unsupported runtime: {runtime!r}")

    cgroup_text = "" if cgroup is None else str(cgroup).strip().lower()
    cgroup_v2 = cgroup_text in {"2", "v2", "cgroup2"} or "cgroup2" in cgroup_text
    failures: List[str] = []
    if rootless is not True:
        failures.append("rootless mode is required")
    if not cgroup_v2:
        failures.append("cgroup v2 is required")
    if seccomp is not True:
        failures.append("seccomp is required")
    host_lsm_map = host_lsm if isinstance(host_lsm, Mapping) else {}
    host_apparmor = _as_exact_bool(host_lsm_map.get("apparmor")) is True
    host_selinux = _as_exact_bool(host_lsm_map.get("selinux")) is True
    runtime_lsm = apparmor is True or selinux is True
    if not runtime_lsm and not (host_apparmor or host_selinux):
        failures.append("AppArmor or SELinux is required")
    if failures:
        raise RuntimeVerificationError("; ".join(failures))
    return {
        "runtime": runtime,
        "version": version_text[:128],
        "rootless": True,
        "cgroup_version": "v2",
        "seccomp": True,
        "apparmor": apparmor is True,
        "selinux": selinux is True,
        "host_apparmor": host_apparmor,
        "host_selinux": host_selinux,
        "lsm_source": "runtime" if runtime_lsm else "host",
    }


def _sanitized_runtime_env(source: Mapping[str, str]) -> Dict[str, str]:
    env: Dict[str, str] = {}
    for name in _RUNTIME_ENV_KEYS:
        value = source.get(name)
        if value is not None:
            env[name] = str(value)
    xdg = env.get("XDG_RUNTIME_DIR", "")
    for name in ("DOCKER_HOST", "CONTAINER_HOST"):
        value = source.get(name)
        if not value:
            continue
        text = str(value)
        if any(char in text for char in ("\x00", "\n", "\r", " ", "\t")):
            continue
        if not text.startswith("unix:///"):
            continue
        socket_path = text[len("unix://") :]
        allowed_prefixes = ["/run/user/"]
        if xdg:
            allowed_prefixes.append(xdg.rstrip("/") + "/")
        if not any(socket_path.startswith(prefix) for prefix in allowed_prefixes):
            continue
        env[name] = text
    return env


def _path_is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_workspace_path(raw_workspace: Optional[str]) -> Tuple[Path, bool]:
    if raw_workspace:
        text = str(raw_workspace)
        if (
            not text
            or any(char in text for char in ("\x00", "\n", "\r", ","))
        ):
            raise ValueError("workspace path contains unsafe characters")
        original = Path(text)
        original.mkdir(parents=True, exist_ok=True)
        resolved = original.resolve()
        owned = False
    else:
        raw = tempfile.mkdtemp(prefix="pentx-container-")
        resolved = Path(raw).resolve()
        owned = True
    if resolved == Path("/"):
        raise ValueError("workspace must not be the host root directory")
    if resolved == Path.home().resolve():
        raise ValueError("workspace must not be the host home directory")
    parts = resolved.parts
    if len(parts) > 1 and parts[1] in _SENSITIVE_SYSTEM_ROOTS:
        raise ValueError("workspace must not be under a sensitive host root")
    home = Path.home().resolve()
    if _path_is_within(resolved, home):
        relative = resolved.relative_to(home)
        if relative.parts and relative.parts[0] in _SENSITIVE_HOME_PARTS:
            raise ValueError("workspace must not be a sensitive home directory")
    if resolved.name in _SOCKET_NAMES:
        raise ValueError("workspace must not expose a runtime socket")
    if not resolved.is_dir():
        raise ValueError("workspace must be a directory")
    return resolved, owned


def _is_sensitive_source(path: Path) -> bool:
    if path == Path("/"):
        return True
    parts = path.parts
    if len(parts) > 1 and parts[1] in _SENSITIVE_SYSTEM_ROOTS:
        return True
    home = Path.home().resolve()
    if _path_is_within(path, home):
        relative = path.relative_to(home)
        if relative.parts and relative.parts[0] in _SENSITIVE_HOME_PARTS:
            return True
    if path.name in _SOCKET_NAMES:
        return True
    if str(path).startswith("/var/lib/docker") or str(path).startswith(
        "/var/lib/containers"
    ):
        return True
    if _path_is_within(path, Path("/run")) or _path_is_within(
        path, Path("/var/run")
    ):
        return True
    return False


def _validate_input_artifacts(
    raw_paths: Sequence[str],
) -> List[Tuple[Path, str]]:
    mounts: List[Tuple[Path, str]] = []
    for index, raw in enumerate(raw_paths):
        path = Path(raw)
        if path.is_symlink():
            raise ValueError("input artifacts must not be symlinks")
        try:
            resolved = path.resolve(strict=True)
        except FileNotFoundError as exc:
            raise ValueError(f"input artifact does not exist: {raw}") from exc
        mode = resolved.lstat().st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise ValueError("input artifacts must be regular files or directories")
        if _is_sensitive_source(resolved):
            raise ValueError("input artifact path is sensitive and forbidden")
        if any(
            char in str(resolved) for char in ("\x00", "\n", "\r", ",")
        ):
            raise ValueError("input artifact path contains unsafe characters")
        mounts.append((resolved, f"/inputs/{index}"))
    return mounts


def _build_container_env(
    request: backend.ExecutionRequest,
    *,
    relay_proxy_url: Optional[str] = None,
) -> Dict[str, str]:
    env: Dict[str, str] = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "TEMP": "/tmp",
        "TMP": "/tmp",
    }
    for key, value in request.env.items():
        upper = key.upper()
        if upper in _PROXY_ENV_KEYS or upper in _NO_PROXY_KEYS or upper == "PENTX_NETWORK_PROXY":
            continue
        if _SENSITIVE_KEY_RE.search(key):
            raise backend.ExecutionAuthorityError(
                f"sensitive environment variable is forbidden: {key}"
            )
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise backend.ExecutionAuthorityError(
                "environment variable name is invalid"
            )
        if any(char in value for char in ("\x00", "\n", "\r")):
            raise backend.ExecutionAuthorityError(
                f"environment variable value is invalid: {key}"
            )
        try:
            secret = findings_schema.contains_secret(value)
        except Exception:
            secret = True
        if secret:
            raise backend.ExecutionAuthorityError(
                f"environment variable contains secret material: {key}"
            )
        env[key] = value
    validated_proxy_url: Optional[str] = None
    if request.proxy_url:
        proxy_url = request.proxy_url.strip()
        if not proxy_url:
            raise backend.ExecutionAuthorityError("proxy_url is empty")
        if any(char in proxy_url for char in ("\x00", "\n", "\r")):
            raise backend.ExecutionAuthorityError("proxy_url is invalid")
        try:
            secret = findings_schema.contains_secret(proxy_url)
        except Exception:
            secret = True
        if secret:
            raise backend.ExecutionAuthorityError(
                "proxy_url must not carry credentials"
            )
        validated_proxy_url = proxy_url
    effective_proxy_url = relay_proxy_url or validated_proxy_url
    if effective_proxy_url:
        for key in _PROXY_ENV_KEYS:
            env[key] = effective_proxy_url
        for key in _NO_PROXY_KEYS:
            env[key] = ""
        env["PENTX_NETWORK_PROXY"] = effective_proxy_url
    return env


@dataclass(frozen=True)
class _RelayMaterials:
    socket_path: Path
    helper_path: Path
    helper_sha256: str
    port: int = DEFAULT_RELAY_PORT

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


_RELAY_FAILURE_RE = re.compile(
    re.escape(RELAY_FAILURE_MARKER) + r"\s*([A-Za-z0-9_.:-]+)(?::\s*([^\r\n]*))?"
)


def _detect_relay_failure(stdout: str, stderr: str) -> Optional[str]:
    match = _RELAY_FAILURE_RE.search(stderr) or _RELAY_FAILURE_RE.search(stdout)
    if match is None:
        return None
    code = match.group(1) or "relay_failed"
    detail = (match.group(2) or "").strip()
    message = f"proxy relay failed closed ({code})"
    if detail:
        message += f": {_safe_error(detail)}"
    return message


def _resolve_relay_materials(preflight: Any) -> _RelayMaterials:
    socket_raw = getattr(preflight, "proxy_socket", None)
    helper_raw = getattr(preflight, "relay_helper", None)
    pin_raw = getattr(preflight, "relay_helper_sha256", "")
    if not str(socket_raw or "").strip():
        raise backend.ExecutionAuthorityError(
            "proxy preflight did not provide a validated host proxy socket"
        )
    if not str(helper_raw or "").strip():
        raise backend.ExecutionAuthorityError(
            "proxy preflight did not provide a validated relay helper"
        )
    pin = str(pin_raw or "").strip().lower()
    if pin.startswith("sha256:"):
        pin = pin[len("sha256:") :]
    if len(pin) != 64 or any(char not in "0123456789abcdef" for char in pin):
        raise backend.ExecutionAuthorityError(
            "proxy preflight relay helper SHA-256 pin is missing or malformed"
        )
    socket_path = Path(str(socket_raw))
    helper_path = Path(str(helper_raw))
    if socket_path.is_symlink():
        raise backend.ExecutionAuthorityError(
            "host proxy socket must not be a symlink"
        )
    if helper_path.is_symlink():
        raise backend.ExecutionAuthorityError(
            "relay helper must not be a symlink"
        )
    try:
        socket_info = socket_path.lstat()
    except OSError as exc:
        raise backend.ExecutionAuthorityError(
            f"host proxy socket is unavailable: {_safe_error(str(exc))}"
        ) from exc
    if not stat.S_ISSOCK(socket_info.st_mode):
        raise backend.ExecutionAuthorityError(
            "host proxy socket path is not a Unix socket"
        )
    if stat.S_IMODE(socket_info.st_mode) & 0o077:
        raise backend.ExecutionAuthorityError(
            "host proxy socket permissions must be private (0600)"
        )
    try:
        helper_info = helper_path.lstat()
    except OSError as exc:
        raise backend.ExecutionAuthorityError(
            f"relay helper is unavailable: {_safe_error(str(exc))}"
        ) from exc
    if not stat.S_ISREG(helper_info.st_mode):
        raise backend.ExecutionAuthorityError(
            "relay helper is not a regular file"
        )
    if stat.S_IMODE(helper_info.st_mode) & 0o022:
        raise backend.ExecutionAuthorityError(
            "relay helper must not be group/world writable"
        )
    if not (stat.S_IMODE(helper_info.st_mode) & stat.S_IXUSR):
        raise backend.ExecutionAuthorityError("relay helper is not executable")
    if int(helper_info.st_size) <= 0 or int(helper_info.st_size) > _RELAY_MAX_HELPER_BYTES:
        raise backend.ExecutionAuthorityError("relay helper has an invalid size")
    digest = hashlib.sha256()
    try:
        with helper_path.open("rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise backend.ExecutionAuthorityError(
            f"relay helper cannot be read: {_safe_error(str(exc))}"
        ) from exc
    actual = digest.hexdigest()
    if actual != pin:
        raise backend.ExecutionAuthorityError(
            "relay helper SHA-256 does not match the preflight pin"
        )
    try:
        resolved_socket = socket_path.resolve(strict=True)
        resolved_helper = helper_path.resolve(strict=True)
    except OSError as exc:
        raise backend.ExecutionAuthorityError(
            f"relay material path cannot be resolved: {_safe_error(str(exc))}"
        ) from exc
    return _RelayMaterials(
        socket_path=resolved_socket,
        helper_path=resolved_helper,
        helper_sha256=actual,
    )


def _format_cpus(cpus: float) -> str:
    return f"{cpus:g}"


class IsolatedContainerBackend(backend.ExecutionBackend):
    """Rootless, digest-pinned, fail-closed container execution backend."""

    name = BACKEND_NAME
    profile = PROFILE_ISOLATED
    assurance = ASSURANCE_OS_ISOLATED

    def __init__(
        self,
        *,
        runtime: Optional[str] = None,
        image: Optional[str] = None,
        runner: Optional[Any] = None,
        env: Optional[Mapping[str, str]] = None,
        clock: Optional[Any] = None,
        host_lsm: Optional[Mapping[str, Any]] = None,
        proxy_preflight: Optional[Any] = None,
        interactive: Optional[bool] = None,
        input_fn: Optional[Any] = None,
        output_fn: Optional[Any] = None,
        evidence_path: Optional[Any] = None,
    ) -> None:
        if host_lsm is not None and not isinstance(host_lsm, Mapping):
            raise ValueError("host_lsm must be a mapping")
        self._proxy_preflight = proxy_preflight
        self._preflight_interactive = interactive
        self._preflight_input = input_fn
        self._preflight_output = output_fn
        self._preflight_evidence_path = evidence_path
        self._host_lsm = (
            MappingProxyType({str(k): v for k, v in host_lsm.items()})
            if host_lsm is not None
            else None
        )
        source_env = os.environ if env is None else env
        if not isinstance(source_env, Mapping):
            raise ValueError("env must be a mapping")
        self._source_env = MappingProxyType(
            {str(k): str(v) for k, v in source_env.items()}
        )
        chosen_runtime = (
            runtime if runtime is not None else self._source_env.get(RUNTIME_ENV, "")
        )
        chosen_runtime = str(chosen_runtime).strip().lower()
        if chosen_runtime not in SUPPORTED_RUNTIMES:
            raise ExecutionProfileUnavailable(
                f"isolated container runtime is not approved; set {RUNTIME_ENV} "
                "to 'podman' or 'docker'"
            )
        chosen_image = (
            image if image is not None else self._source_env.get(IMAGE_ENV, "")
        )
        chosen_image = str(chosen_image).strip()
        if (
            not chosen_image
            or backend._DIGEST_IMAGE_RE.fullmatch(chosen_image) is None
        ):
            raise ExecutionProfileUnavailable(
                "isolated container image must be digest-pinned; set "
                f"{IMAGE_ENV} to an image@sha256:<64-hex-digest> reference"
            )
        self.runtime = chosen_runtime
        self.image = chosen_image
        self.image_digest = "sha256:" + chosen_image.rsplit("@", 1)[1].split(":")[-1]
        self._runner = runner if runner is not None else SubprocessRuntimeRunner()
        self._clock = clock if clock is not None else (lambda: datetime.now(timezone.utc))
        self._runtime_env = _sanitized_runtime_env(self._source_env)
        self.runtime_info: Dict[str, Any] = {}
        self._reconcile_lock = threading.Lock()
        self._reconciled = False
        try:
            self.verify_runtime()
        except RuntimeVerificationError as exc:
            raise ExecutionProfileUnavailable(
                "isolated container runtime verification failed: "
                + _safe_error(str(exc))
            ) from exc

    def _proxy_preflight_for(self) -> Any:
        from proxy_preflight import ProxyPreflight

        config = self._proxy_preflight
        if isinstance(config, Mapping):
            return ProxyPreflight.from_mapping(
                config,
                profile=PROFILE_ISOLATED,
                interactive=self._preflight_interactive,
                input_fn=self._preflight_input,
                output_fn=self._preflight_output,
                evidence_path=self._preflight_evidence_path,
            )
        if config is None:
            return ProxyPreflight.from_environment(
                PROFILE_ISOLATED,
                source_env=self._source_env,
                interactive=self._preflight_interactive,
                input_fn=self._preflight_input,
                output_fn=self._preflight_output,
                evidence_path=self._preflight_evidence_path,
            )
        if not hasattr(config, "evaluate"):
            raise TypeError("proxy_preflight must provide evaluate()")
        return config

    def _run_proxy_preflight(
        self,
        request: backend.ExecutionRequest,
        correlation: Mapping[str, Any],
    ) -> Any:
        config = self._proxy_preflight_for()
        return config.evaluate(
            profile=PROFILE_ISOLATED,
            request=request,
            correlation=correlation,
            interactive=self._preflight_interactive,
            input_fn=self._preflight_input,
            output_fn=self._preflight_output,
        )

    def verify_runtime(self) -> Dict[str, Any]:
        if self._runner is None:
            raise RuntimeVerificationError("runtime runner is unavailable")
        if isinstance(self._runner, SubprocessRuntimeRunner):
            import shutil

            if shutil.which(self.runtime, path=self._source_env.get("PATH")) is None:
                raise RuntimeVerificationError(
                    f"runtime executable {self.runtime!r} was not found"
                )
        if self.runtime == "podman":
            argv = [self.runtime, "info", "--format", "json"]
        else:
            argv = [self.runtime, "info", "--format", "{{json .}}"]
        result = self._call_runtime(
            argv, timeout=10.0, output_limit=_RUNTIME_INFO_LIMIT_BYTES
        )
        if result.timed_out:
            raise RuntimeVerificationError("runtime info command timed out")
        if result.returncode != 0:
            detail = _safe_error(result.stderr.strip() or f"exit {result.returncode}")
            raise RuntimeVerificationError(f"runtime info failed: {detail}")
        try:
            info = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeVerificationError("runtime info did not return valid JSON") from exc
        host_lsm = (
            self._host_lsm if self._host_lsm is not None else detect_host_lsm()
        )
        parsed = parse_runtime_info(info, self.runtime, host_lsm=host_lsm)
        self.runtime_info = parsed
        return parsed

    def _call_runtime(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        output_limit: int = _RUNTIME_INFO_LIMIT_BYTES,
    ) -> RuntimeCommandResult:
        try:
            raw = self._runner.run(
                list(argv),
                timeout=max(0.001, float(timeout)),
                env=self._runtime_env,
                output_limit_bytes=max(1, int(output_limit)),
            )
            return _coerce_runtime_result(raw)
        except (subprocess.TimeoutExpired, TimeoutError):
            return RuntimeCommandResult(returncode=124, timed_out=True)
        except Exception as exc:
            return RuntimeCommandResult(
                returncode=1,
                stderr=_safe_error(f"EXCEPTION: {exc}"),
            )

    def _ensure_reconciled(self) -> None:
        with self._reconcile_lock:
            if self._reconciled:
                return
            result = self._call_runtime(
                [
                    self.runtime,
                    "ps",
                    "-a",
                    "--filter",
                    "label=pentx.managed=true",
                    "--format",
                    "{{.ID}}|{{.Labels}}",
                ],
                timeout=10.0,
                output_limit=_RUNTIME_INFO_LIMIT_BYTES,
            )
            if result.timed_out or result.returncode != 0:
                detail = _safe_error(
                    result.stderr.strip()
                    or ("timeout" if result.timed_out else f"exit {result.returncode}")
                )
                raise ContainerCleanupError(f"startup reconciliation failed: {detail}")
            current_pid = os.getpid()
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                container_ref, _, labels_text = line.partition("|")
                container_ref = container_ref.strip()
                if _CONTAINER_ID_RE.fullmatch(container_ref) is None:
                    raise ContainerCleanupError(
                        "startup reconciliation returned an invalid container id"
                    )
                labels: Dict[str, str] = {}
                for item in labels_text.split(","):
                    if "=" in item:
                        key, _, value = item.partition("=")
                        labels[key.strip()] = value.strip()
                owner_raw = labels.get("pentx.owner_pid", "")
                owner_pid: Optional[int] = None
                if owner_raw.isdigit():
                    owner_pid = int(owner_raw)
                if owner_pid == current_pid:
                    continue
                if owner_pid is not None and owner_pid > 0:
                    try:
                        os.kill(owner_pid, 0)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        continue
                    except OSError:
                        pass
                    else:
                        continue
                cleanup = self._call_runtime(
                    [self.runtime, "rm", "-f", container_ref],
                    timeout=10.0,
                    output_limit=65536,
                )
                if cleanup.timed_out or cleanup.returncode != 0:
                    detail = _safe_error(
                        cleanup.stderr.strip()
                        or (
                            "timeout"
                            if cleanup.timed_out
                            else f"exit {cleanup.returncode}"
                        )
                    )
                    self._mark_cleanup_failure(
                        f"orphan cleanup failed for {container_ref}: {detail}"
                    )
                    raise ContainerCleanupError(
                        f"orphan cleanup failed for {container_ref}: {detail}"
                    )
            self._reconciled = True

    def _mark_cleanup_failure(self, reason: str) -> None:
        global _CLEANUP_BLOCK_REASON
        safe_reason = _safe_error(reason)
        with _CLEANUP_LOCK:
            if _CLEANUP_BLOCK_REASON is None:
                _CLEANUP_BLOCK_REASON = safe_reason

    def _stop_container(
        self,
        container_id: str,
        request: backend.ExecutionRequest,
    ) -> bool:
        stop_seconds = max(0, int(math.ceil(request.terminate_grace_seconds)))
        stop_result = self._call_runtime(
            [
                self.runtime,
                "stop",
                "--time",
                str(stop_seconds),
                container_id,
            ],
            timeout=max(5.0, stop_seconds + 5.0),
            output_limit=_RUNTIME_INFO_LIMIT_BYTES,
        )
        if stop_result.timed_out or stop_result.returncode != 0:
            self._call_runtime(
                [self.runtime, "kill", container_id],
                timeout=5.0,
                output_limit=_RUNTIME_INFO_LIMIT_BYTES,
            )
            return True
        return False

    def _cleanup_container(self, name: str) -> None:
        result = self._call_runtime(
            [self.runtime, "rm", "-f", name],
            timeout=10.0,
            output_limit=65536,
        )
        if result.timed_out or result.returncode != 0:
            detail = _safe_error(
                result.stderr.strip()
                or ("timeout" if result.timed_out else f"exit {result.returncode}")
            )
            self._mark_cleanup_failure(
                f"container cleanup failed for {name}: {detail}"
            )
            raise ContainerCleanupError(
                f"container cleanup failed for {name}: {detail}"
            )

    def _base_result(self, **kwargs: Any) -> backend.ExecutionResult:
        defaults: Dict[str, Any] = {
            "backend": self.name,
            "profile": self.profile,
            "assurance": self.assurance,
            "runtime": self.runtime,
            "image_digest": self.image_digest,
        }
        defaults.update(kwargs)
        return backend.ExecutionResult(**defaults)

    def _labels(
        self,
        request: backend.ExecutionRequest,
        correlation: Mapping[str, Any],
        name: str,
    ) -> Dict[str, str]:
        labels = {
            "pentx.managed": "true",
            "pentx.backend": self.name,
            "pentx.assurance": self.assurance,
            "pentx.image": self.image_digest,
            "pentx.container_name": name,
            "pentx.owner_pid": str(os.getpid()),
            "pentx.request_id": str(correlation.get("request_id", "")),
            "pentx.mission_id": str(correlation.get("mission_id", "")),
            "pentx.branch_id": str(correlation.get("branch_id", "")),
            "pentx.actor_id": str(correlation.get("actor_id", "")),
            "pentx.action_id": str(correlation.get("action_id", "")),
            "pentx.lease_id": str(correlation.get("lease_id", "")),
            "pentx.lease_epoch": str(correlation.get("lease_epoch", "")),
        }
        for key, value in labels.items():
            if any(char in value for char in ("\x00", "\n", "\r", ",")):
                raise backend.ExecutionAuthorityError(
                    f"container label contains unsafe characters: {key}"
                )
        return labels

    def _container_user_flags(self) -> List[str]:
        if self.runtime == "podman" and hasattr(os, "getuid") and os.getuid() != 0:
            return [
                "--userns=keep-id",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
            ]
        if self.runtime == "docker":
            # Rootless Docker maps container uid 0 to the unprivileged host
            # user, which owns the 0700 temporary workspace. Dropped
            # capabilities and no-new-privileges keep this unprivileged.
            return ["--user", "0:0"]
        return ["--user", "65534:65534"]

    def _build_create_argv(
        self,
        request: backend.ExecutionRequest,
        *,
        name: str,
        workspace: Path,
        container_cwd: str,
        input_mounts: Sequence[Tuple[Path, str]],
        labels: Mapping[str, str],
        env: Mapping[str, str],
        relay: Optional[_RelayMaterials] = None,
    ) -> List[str]:
        limits = request.limits or backend.ContainerLimits()
        wall_limit = min(
            float(request.timeout), float(limits.cpu_timeout_seconds)
        )
        argv: List[str] = [
            self.runtime,
            "create",
            "--name",
            name,
            "--pull=never",
            "--read-only",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            *self._container_user_flags(),
            "--pids-limit",
            str(limits.pids_limit),
            "--memory",
            str(limits.memory_bytes),
            "--cpus",
            _format_cpus(limits.cpus),
            "--ulimit",
            f"nofile={limits.open_files}:{limits.open_files}",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={limits.tmpfs_bytes}",
            "--workdir",
            container_cwd,
            "--mount",
            f"type=bind,source={workspace},target=/workspace",
        ]
        for host_path, target in input_mounts:
            argv.extend(
                [
                    "--mount",
                    f"type=bind,source={host_path},target={target},readonly",
                ]
            )
        if relay is not None:
            argv.extend(
                [
                    "--mount",
                    "type=bind,source="
                    f"{relay.socket_path},target={_RELAY_SOCKET_CONTAINER_PATH},readonly",
                    "--mount",
                    "type=bind,source="
                    f"{relay.helper_path},target={_RELAY_HELPER_CONTAINER_PATH},readonly",
                    "--entrypoint",
                    _RELAY_HELPER_CONTAINER_PATH,
                ]
            )
        for key in sorted(labels):
            argv.extend(["--label", f"{key}={labels[key]}"])
        for key in sorted(env):
            argv.extend(["--env", f"{key}={env[key]}"])
        argv.append(self.image)
        if relay is not None:
            idle_timeout = max(1.0, wall_limit + _WAIT_COMMAND_SLACK_SECONDS)
            argv.extend(
                [
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    str(relay.port),
                    "--unix-socket",
                    _RELAY_SOCKET_CONTAINER_PATH,
                    "--idle-timeout",
                    f"{idle_timeout:g}",
                    "--failure-exit-code",
                    str(_RELAY_FAILURE_EXIT_CODE),
                    "--",
                    *request.argv,
                ]
            )
        else:
            argv.extend(request.argv)
        return argv

    def _redact_and_bound(
        self,
        stdout_raw: str,
        stderr_raw: str,
        *,
        stdout_truncated: bool,
        stderr_truncated: bool,
        limit: int,
    ) -> Tuple[str, str, bool, bool, Tuple[str, ...], Optional[str]]:
        try:
            stdout, patterns_out = findings_schema.redact_text_with_metadata(
                stdout_raw
            )
            stderr, patterns_err = findings_schema.redact_text_with_metadata(
                stderr_raw
            )
        except Exception as exc:
            return (
                "",
                "",
                True,
                True,
                (),
                f"output redaction failed: {_safe_error(exc)}",
            )
        stdout, cut_out = _truncate_utf8(stdout, limit)
        stderr, cut_err = _truncate_utf8(stderr, limit)
        patterns = tuple(sorted(set(patterns_out) | set(patterns_err)))
        return (
            stdout,
            stderr,
            stdout_truncated or cut_out,
            stderr_truncated or cut_err,
            patterns,
            None,
        )

    def _scan_workspace_artifacts(
        self,
        workspace: Path,
        limits: backend.ContainerLimits,
    ) -> Tuple[int, int, List[Dict[str, Any]], Optional[str]]:
        count = 0
        total_bytes = 0
        manifest: List[Dict[str, Any]] = []
        root_dev = workspace.lstat().st_dev
        try:
            for directory, dirnames, filenames in os.walk(
                workspace, topdown=True, followlinks=False
            ):
                dirnames.sort()
                filenames.sort()
                for name in filenames:
                    path = Path(directory) / name
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        return (
                            count,
                            total_bytes,
                            manifest,
                            "artifact symlinks are not permitted",
                        )
                    if not stat.S_ISREG(info.st_mode):
                        return (
                            count,
                            total_bytes,
                            manifest,
                            "artifact must be a regular file",
                        )
                    count += 1
                    total_bytes += int(info.st_size)
                    if count > limits.artifact_count:
                        return (
                            count,
                            total_bytes,
                            manifest,
                            f"artifact count exceeds limit {limits.artifact_count}",
                        )
                    if total_bytes > limits.artifact_bytes:
                        return (
                            count,
                            total_bytes,
                            manifest,
                            f"artifact bytes exceed limit {limits.artifact_bytes}",
                        )
                    if total_bytes > limits.workspace_bytes:
                        return (
                            count,
                            total_bytes,
                            manifest,
                            f"workspace bytes exceed limit {limits.workspace_bytes}",
                        )
                    digest = hashlib.sha256()
                    with path.open("rb") as handle:
                        while True:
                            chunk = handle.read(65536)
                            if not chunk:
                                break
                            digest.update(chunk)
                    manifest.append(
                        {
                            "path": path.relative_to(workspace).as_posix(),
                            "size": int(info.st_size),
                            "sha256": digest.hexdigest(),
                            "source": "container-workspace",
                        }
                    )
                    if info.st_dev != root_dev:
                        return (
                            count,
                            total_bytes,
                            manifest,
                            "artifact crossed filesystem boundary",
                        )
        except OSError as exc:
            return (
                count,
                total_bytes,
                manifest,
                f"artifact scan failed: {_safe_error(exc)}",
            )
        return count, total_bytes, manifest, None

    def _evidence_digest(
        self,
        *,
        correlation: Mapping[str, Any],
        stdout: str,
        stderr: str,
        returncode: int,
        timed_out: bool,
        duration_ms: float,
        manifest: Sequence[Mapping[str, Any]],
        limits: backend.ContainerLimits,
        cleanup_ok: bool,
        container_id: str,
    ) -> str:
        record = {
            "backend": self.name,
            "profile": self.profile,
            "assurance": self.assurance,
            "runtime": self.runtime,
            "image_digest": self.image_digest,
            "container_id": container_id,
            "correlation": dict(correlation),
            "returncode": returncode,
            "timed_out": timed_out,
            "duration_ms": round(duration_ms, 3),
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            "artifacts": list(manifest),
            "limits": limits.to_dict(),
            "cleanup_ok": cleanup_ok,
        }
        encoded = json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def run(self, request: backend.ExecutionRequest) -> backend.ExecutionResult:
        started = time.monotonic()
        if not isinstance(request, backend.ExecutionRequest):
            raise TypeError("request must be an ExecutionRequest")
        base_defaults: Dict[str, Any] = {
            "runtime": self.runtime,
            "image_digest": self.image_digest,
            "correlation": MappingProxyType({}),
        }

        def elapsed_ms() -> float:
            return (time.monotonic() - started) * 1000.0

        if network_policy.subprocess_blocked():
            mode = network_policy.current_mode()
            return self._base_result(
                stderr=f"BLOCKED: network policy '{mode}' forbids subprocess execution",
                returncode=126,
                duration_ms=elapsed_ms(),
                error=f"network policy '{mode}' forbids subprocess execution",
                policy_blocked=True,
                **base_defaults,
            )
        if cleanup_blocked():
            reason = cleanup_blocked_reason() or "previous cleanup failed"
            return self._base_result(
                stderr=f"BLOCKED: container cleanup failure blocks new starts: {reason}",
                returncode=126,
                duration_ms=elapsed_ms(),
                error=f"cleanup failure blocks new starts: {reason}",
                policy_blocked=True,
                **base_defaults,
            )
        try:
            correlation = backend.validate_execution_authority(
                request, now=self._clock()
            )
        except backend.ExecutionAuthorityError as exc:
            message = f"BLOCKED: execution authority rejected: {_safe_error(exc)}"
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=elapsed_ms(),
                error=f"execution authority rejected: {_safe_error(exc)}",
                policy_blocked=True,
                **base_defaults,
            )
        base_defaults["correlation"] = MappingProxyType(dict(correlation))
        try:
            preflight = self._run_proxy_preflight(request, correlation)
        except Exception as exc:
            detail = _safe_error(exc)
            message = f"BLOCKED: proxy preflight failed: {detail}"
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=elapsed_ms(),
                error=f"proxy preflight failed: {detail}",
                policy_blocked=True,
                cleanup_ok=True,
                **base_defaults,
            )
        preflight_action = getattr(preflight, "action", "")
        preflight_allowed = bool(getattr(preflight, "allowed", False))
        if (
            preflight_allowed
            and preflight_action == "switch_profile"
            and getattr(preflight, "selected_profile", "") == PROFILE_LOCAL_CONSTRAINED
        ):
            local_backend = backend.LocalConstrainedBackend(
                proxy_preflight=self._proxy_preflight,
                interactive=self._preflight_interactive,
                input_fn=self._preflight_input,
                output_fn=self._preflight_output,
                evidence_path=self._preflight_evidence_path,
            )
            return local_backend.run(request)
        if not preflight_allowed:
            detail = _safe_error(
                getattr(preflight, "error", "") or "proxy preflight refused execution"
            )
            message = f"BLOCKED: {detail}"
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=elapsed_ms(),
                error=detail,
                policy_blocked=True,
                cleanup_ok=True,
                **base_defaults,
            )
        try:
            relay_materials = _resolve_relay_materials(preflight)
        except backend.ExecutionAuthorityError as exc:
            detail = _safe_error(str(exc))
            message = f"BLOCKED: proxy relay validation failed: {detail}"
            return self._base_result(
                stderr=message,
                returncode=126,
                duration_ms=elapsed_ms(),
                error=f"proxy relay validation failed: {detail}",
                policy_blocked=True,
                cleanup_ok=True,
                **base_defaults,
            )
        try:
            self.verify_runtime()
        except RuntimeVerificationError as exc:
            message = f"isolated runtime verification failed: {_safe_error(exc)}"
            return self._base_result(
                stderr=message,
                returncode=1,
                duration_ms=elapsed_ms(),
                error=message,
                incomplete=True,
                **base_defaults,
            )
        try:
            workspace, workspace_owned = _validate_workspace_path(request.workspace)
        except ValueError as exc:
            message = f"INVALID REQUEST: {_safe_error(exc)}"
            return self._base_result(
                stderr=message,
                returncode=2,
                duration_ms=elapsed_ms(),
                error=message,
                **base_defaults,
            )
        try:
            try:
                input_mounts = _validate_input_artifacts(request.input_artifacts)
            except ValueError as exc:
                message = f"INVALID REQUEST: {_safe_error(exc)}"
                return self._base_result(
                    stderr=message,
                    returncode=2,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=message,
                    cleanup_ok=True,
                    **base_defaults,
                )
            if request.cwd is not None:
                cwd_path = Path(request.cwd).resolve()
                if not _path_is_within(cwd_path, workspace):
                    message = "INVALID REQUEST: cwd is outside the container workspace"
                    return self._base_result(
                        stderr=message,
                        returncode=2,
                        duration_ms=elapsed_ms(),
                        workspace=str(workspace),
                        error="cwd is outside the container workspace",
                        cleanup_ok=True,
                        **base_defaults,
                    )
                if not cwd_path.is_dir():
                    message = "INVALID REQUEST: cwd is not a directory"
                    return self._base_result(
                        stderr=message,
                        returncode=2,
                        duration_ms=elapsed_ms(),
                        workspace=str(workspace),
                        error="cwd is not a directory",
                        cleanup_ok=True,
                        **base_defaults,
                    )
                relative_cwd = cwd_path.relative_to(workspace)
                container_cwd = "/workspace" + (
                    "/" + relative_cwd.as_posix() if relative_cwd.parts else ""
                )
            else:
                container_cwd = "/workspace"
            try:
                container_env = _build_container_env(
                    request, relay_proxy_url=relay_materials.proxy_url
                )
                labels = self._labels(
                    request, correlation, "pentx-" + uuid.uuid4().hex[:24]
                )
            except backend.ExecutionAuthorityError as exc:
                message = f"BLOCKED: {_safe_error(exc)}"
                return self._base_result(
                    stderr=message,
                    returncode=126,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=_safe_error(exc),
                    policy_blocked=True,
                    cleanup_ok=True,
                    **base_defaults,
                )
            except ValueError as exc:
                message = f"INVALID REQUEST: {_safe_error(exc)}"
                return self._base_result(
                    stderr=message,
                    returncode=2,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=_safe_error(exc),
                    cleanup_ok=True,
                    **base_defaults,
                )
            name = labels["pentx.container_name"]
            try:
                self._ensure_reconciled()
            except ContainerCleanupError as exc:
                message = _safe_error(str(exc))
                return self._base_result(
                    stderr=message,
                    returncode=1,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=message,
                    incomplete=True,
                    cleanup_ok=True,
                    **base_defaults,
                )
            create_argv = self._build_create_argv(
                request,
                name=name,
                workspace=workspace,
                container_cwd=container_cwd,
                input_mounts=input_mounts,
                labels=labels,
                env=container_env,
                relay=relay_materials,
            )
            limits = request.limits or backend.ContainerLimits()
            wall_limit = min(
                float(request.timeout), float(limits.cpu_timeout_seconds)
            )
            output_limit = int(request.output_limit_bytes)
            create_result = self._call_runtime(
                create_argv,
                timeout=min(_DEFAULT_COMMAND_TIMEOUT, max(0.1, wall_limit)),
                output_limit=_RUNTIME_INFO_LIMIT_BYTES,
            )
            if create_result.timed_out or create_result.returncode != 0:
                detail = _safe_error(
                    create_result.stderr.strip()
                    or (
                        "timeout"
                        if create_result.timed_out
                        else f"exit {create_result.returncode}"
                    )
                )
                error_text = f"container create failed: {detail}"
                cleanup_ok = True
                if create_result.timed_out:
                    try:
                        self._cleanup_container(name)
                    except ContainerCleanupError as exc:
                        cleanup_ok = False
                        error_text = f"{error_text}; {_safe_error(str(exc))}"
                return self._base_result(
                    stderr=f"EXCEPTION: {error_text}",
                    returncode=1,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=error_text,
                    cleanup_ok=cleanup_ok,
                    reaped=cleanup_ok,
                    incomplete=True,
                    **base_defaults,
                )
            container_id = create_result.stdout.strip()
            if not container_id:
                container_id = name
            if _CONTAINER_ID_RE.fullmatch(container_id) is None:
                error_text = "container create returned an invalid container id"
                cleanup_ok = True
                try:
                    self._cleanup_container(name)
                except ContainerCleanupError as exc:
                    cleanup_ok = False
                    error_text = f"{error_text}; {_safe_error(str(exc))}"
                return self._base_result(
                    stderr=f"EXCEPTION: {error_text}",
                    returncode=1,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=error_text,
                    container_id=container_id[:128],
                    cleanup_ok=cleanup_ok,
                    reaped=cleanup_ok,
                    incomplete=True,
                    **base_defaults,
                )

            try:
                backend.validate_execution_authority(request, now=self._clock())
            except backend.ExecutionAuthorityError as exc:
                error_text = f"execution authority rejected before start: {_safe_error(exc)}"
                cleanup_ok = True
                try:
                    self._cleanup_container(container_id)
                except ContainerCleanupError as cleanup_exc:
                    cleanup_ok = False
                    error_text = f"{error_text}; {_safe_error(str(cleanup_exc))}"
                return self._base_result(
                    stderr=f"BLOCKED: {error_text}",
                    returncode=126,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=error_text,
                    policy_blocked=True,
                    container_id=container_id,
                    cleanup_ok=cleanup_ok,
                    reaped=cleanup_ok,
                    incomplete=True,
                    **base_defaults,
                )
            start_result = self._call_runtime(
                [self.runtime, "start", container_id],
                timeout=min(_DEFAULT_COMMAND_TIMEOUT, max(0.1, wall_limit)),
                output_limit=_RUNTIME_INFO_LIMIT_BYTES,
            )
            if start_result.timed_out or start_result.returncode != 0:
                detail = _safe_error(
                    start_result.stderr.strip()
                    or (
                        "timeout"
                        if start_result.timed_out
                        else f"exit {start_result.returncode}"
                    )
                )
                error_text = f"container start failed: {detail}"
                cleanup_ok = True
                try:
                    self._cleanup_container(container_id)
                except ContainerCleanupError as exc:
                    cleanup_ok = False
                    error_text = f"{error_text}; {_safe_error(str(exc))}"
                return self._base_result(
                    stderr=f"EXCEPTION: {error_text}",
                    returncode=1,
                    duration_ms=elapsed_ms(),
                    workspace=str(workspace),
                    error=error_text,
                    container_id=container_id,
                    cleanup_ok=cleanup_ok,
                    reaped=cleanup_ok,
                    incomplete=True,
                    **base_defaults,
                )

            timed_out = False
            terminated = False
            killed = False
            exit_code = 0
            wait_error: Optional[str] = None
            runtime_lease_error = ""
            wait_timed_out = False
            wait_result: Optional[RuntimeCommandResult] = None
            deadline = started + wall_limit
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    wait_timed_out = True
                    break
                chunk_timeout = min(_WAIT_POLL_SECONDS, max(0.05, remaining))
                before_wait = time.monotonic()
                chunk_result = self._call_runtime(
                    [self.runtime, "wait", container_id],
                    timeout=chunk_timeout,
                    output_limit=_RUNTIME_INFO_LIMIT_BYTES,
                )
                waited_for = time.monotonic() - before_wait
                if chunk_result.timed_out:
                    if waited_for < max(0.05, chunk_timeout * 0.5):
                        wait_result = chunk_result
                        wait_timed_out = True
                        break
                    try:
                        backend.validate_execution_authority(
                            request, now=self._clock()
                        )
                    except backend.ExecutionAuthorityError as exc:
                        runtime_lease_error = (
                            "execution authority rejected during execution: "
                            + _safe_error(exc)
                        )
                        wait_result = chunk_result
                        break
                    wait_result = chunk_result
                    continue
                wait_result = chunk_result
                break
            if wait_result is None:
                wait_timed_out = True
            if wait_timed_out:
                timed_out = True
                terminated = True
                killed = self._stop_container(container_id, request)
                exit_code = 124
                marker = f"TIMEOUT after {wall_limit:g}s"
                wait_stderr = marker
            elif runtime_lease_error:
                terminated = True
                killed = self._stop_container(container_id, request)
                exit_code = _RELAY_LEASE_FAILURE_EXIT_CODE
                wait_stderr = f"BLOCKED: {runtime_lease_error}"
            else:
                assert wait_result is not None
                if wait_result.returncode == 0:
                    wait_text = wait_result.stdout.strip()
                    if re.fullmatch(r"\d{1,3}", wait_text):
                        exit_code = int(wait_text)
                        if exit_code > 255:
                            wait_error = "container wait returned invalid exit code"
                    elif wait_text == "":
                        wait_error = "container wait returned no exit code"
                    else:
                        wait_error = "container wait returned an invalid exit code"
                else:
                    wait_text = wait_result.stdout.strip()
                    if re.fullmatch(r"\d{1,3}", wait_text):
                        exit_code = int(wait_text)
                    else:
                        wait_error = (
                            "container wait failed: "
                            + _safe_error(
                                wait_result.stderr.strip()
                                or f"exit {wait_result.returncode}"
                            )
                        )
                wait_stderr = ""
            logs_ok = True
            log_stdout = ""
            log_stderr = ""
            log_stdout_truncated = False
            log_stderr_truncated = False
            if wait_error is not None:
                logs_ok = False
                wait_stderr = (wait_stderr + "\n" if wait_stderr else "") + wait_error
            else:
                logs_result = self._call_runtime(
                    [self.runtime, "logs", container_id],
                    timeout=10.0,
                    output_limit=output_limit,
                )
                if logs_result.timed_out or logs_result.returncode != 0:
                    logs_ok = False
                    detail = _safe_error(
                        logs_result.stderr.strip()
                        or (
                            "timeout"
                            if logs_result.timed_out
                            else f"exit {logs_result.returncode}"
                        )
                    )
                    log_stderr = f"container logs failed: {detail}"
                else:
                    log_stdout = logs_result.stdout
                    log_stderr = logs_result.stderr
                    log_stdout_truncated = logs_result.stdout_truncated
                    log_stderr_truncated = logs_result.stderr_truncated
            if wait_stderr:
                log_stderr = (
                    f"{log_stderr}\n{wait_stderr}" if log_stderr.strip() else wait_stderr
                )
            (
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                redaction_patterns,
                redaction_error,
            ) = self._redact_and_bound(
                log_stdout,
                log_stderr,
                stdout_truncated=log_stdout_truncated,
                stderr_truncated=log_stderr_truncated,
                limit=output_limit,
            )
            error_text = ""
            incomplete = False
            policy_blocked = False
            relay_failure = _detect_relay_failure(log_stdout, log_stderr)
            if redaction_error is not None:
                error_text = redaction_error
                incomplete = True
            if relay_failure is not None:
                if not runtime_lease_error:
                    exit_code = _RELAY_FAILURE_EXIT_CODE
                error_text = (
                    f"{error_text}; {relay_failure}" if error_text else relay_failure
                )
                incomplete = True
                policy_blocked = True
            if runtime_lease_error:
                error_text = (
                    f"{error_text}; {runtime_lease_error}"
                    if error_text
                    else runtime_lease_error
                )
                incomplete = True
                policy_blocked = True
            if wait_error is not None:
                error_text = (
                    f"{error_text}; {wait_error}" if error_text else wait_error
                )
                incomplete = True
            if not logs_ok and error_text == "":
                error_text = "container logs could not be read"
                incomplete = True
            try:
                backend.validate_execution_authority(request, now=self._clock())
            except backend.ExecutionAuthorityError as exc:
                authority_error = (
                    "execution authority rejected before completion: "
                    + _safe_error(exc)
                )
                error_text = (
                    f"{error_text}; {authority_error}"
                    if error_text
                    else authority_error
                )
                incomplete = True
                policy_blocked = True
            artifact_count, artifact_bytes, manifest, artifact_error = (
                self._scan_workspace_artifacts(workspace, limits)
            )
            limit_exceeded = False
            if artifact_error is not None:
                limit_exceeded = True
                error_text = (
                    f"{error_text}; {artifact_error}"
                    if error_text
                    else artifact_error
                )
                incomplete = True
            cleanup_ok = True
            try:
                self._cleanup_container(container_id)
            except ContainerCleanupError as exc:
                cleanup_ok = False
                cleanup_message = _safe_error(str(exc))
                error_text = (
                    f"{error_text}; {cleanup_message}"
                    if error_text
                    else cleanup_message
                )
                incomplete = True
            finalized_ms = elapsed_ms()
            evidence_digest = self._evidence_digest(
                correlation=correlation,
                stdout=stdout,
                stderr=stderr,
                returncode=exit_code,
                timed_out=timed_out,
                duration_ms=finalized_ms,
                manifest=manifest,
                limits=limits,
                cleanup_ok=cleanup_ok,
                container_id=container_id,
            )
            return self._base_result(
                stdout=stdout,
                stderr=stderr,
                returncode=exit_code,
                duration_ms=finalized_ms,
                timed_out=timed_out,
                terminated=terminated,
                killed=killed,
                reaped=cleanup_ok,
                stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
                workspace=str(workspace),
                error=error_text,
                policy_blocked=policy_blocked,
                container_id=container_id,
                cleanup_ok=cleanup_ok,
                incomplete=incomplete,
                limit_exceeded=limit_exceeded,
                artifact_count=artifact_count,
                artifact_bytes=artifact_bytes,
                artifacts=tuple(
                    MappingProxyType(dict(item)) for item in manifest
                ),
                evidence_digest=evidence_digest,
                redaction_applied=redaction_patterns,
                **base_defaults,
            )
        finally:
            if workspace_owned:
                import shutil

                shutil.rmtree(workspace, ignore_errors=True)


__all__ = [
    "BACKEND_NAME",
    "ContainerCleanupError",
    "IMAGE_ENV",
    "IsolatedContainerBackend",
    "RUNTIME_ENV",
    "RuntimeCommandResult",
    "RuntimeVerificationError",
    "SUPPORTED_RUNTIMES",
    "SubprocessRuntimeRunner",
    "cleanup_blocked",
    "cleanup_blocked_reason",
    "detect_host_lsm",
    "parse_runtime_info",
    "reset_cleanup_state",
]
