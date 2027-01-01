#!/usr/bin/env python3
"""Explicit, fail-closed proxy preflight for execution profile launches."""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

import findings_schema
from audit_journal import EvidenceAuditJournal
from host_capabilities import PROFILE_ISOLATED, PROFILE_LOCAL_CONSTRAINED

ACTION_USE_EXISTING = "use_existing"
ACTION_START_PROXY = "start_proxy"
ACTION_SELECT_ENDPOINT = "select_endpoint"
ACTION_SWITCH_PROFILE = "switch_profile"
ACTION_CONTINUE_WITHOUT_PROXY = "continue_without_proxy"
ACTION_CANCEL = "cancel"
ACTION_REFUSE = "refuse"

_PROXY_ENV_KEYS = (
    "PENTX_NETWORK_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
)
_MISSING_ENV_KEYS = ("PENTX_PROXY_RUNTIME_DIR", "PENTX_PROXY_SOCKET")
_TRACE_EVENT = "proxy.preflight"
_MAX_TRACE_TEXT = 480
_MAX_RELAY_BYTES = 64 * 1024 * 1024
_MAX_MENU_ATTEMPTS = 8
_CORRELATION_KEYS = (
    "mission_id",
    "branch_id",
    "request_id",
    "action_id",
    "lease_id",
    "lease_epoch",
    "actor_id",
    "actor_kind",
)


class ProxyPreflightError(ValueError):
    """Raised when a preflight configuration cannot be evaluated safely."""


@dataclass(frozen=True)
class ProxyPreflightResult:
    profile: str
    allowed: bool
    action: str
    selected_profile: str
    interactive: bool = False
    proxy_url: Optional[str] = None
    proxy_socket: Optional[str] = None
    relay_helper: Optional[str] = None
    relay_helper_sha256: str = ""
    reason_code: str = ""
    error: str = ""
    missing: Tuple[str, ...] = ()
    dropped_endpoints: Tuple[str, ...] = ()
    trace: Optional[Mapping[str, Any]] = None

    @property
    def policy_blocked(self) -> bool:
        return not self.allowed

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "allowed": self.allowed,
            "action": self.action,
            "selected_profile": self.selected_profile,
            "interactive": self.interactive,
            "proxy_url": self.proxy_url,
            "proxy_socket": self.proxy_socket,
            "relay_helper": self.relay_helper,
            "relay_helper_sha256": self.relay_helper_sha256,
            "reason_code": self.reason_code,
            "error": self.error,
            "missing": list(self.missing),
            "dropped_endpoints": list(self.dropped_endpoints),
            "policy_blocked": self.policy_blocked,
        }


@dataclass(frozen=True)
class _EndpointState:
    valid: bool
    errors: Tuple[str, ...] = ()
    missing: Tuple[str, ...] = ()
    socket_path: str = ""
    helper_path: str = ""
    helper_sha256: str = ""
    proxy_url: str = ""
    kind: str = ""
    name: str = ""

    @property
    def error_text(self) -> str:
        return "; ".join(self.errors)


def _clip(value: Any, limit: int = _MAX_TRACE_TEXT) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\x00", "").replace("\r", " ").replace("\n", " ")
    if len(text) > limit:
        text = text[:limit]
    return text


def _redact(value: Any) -> str:
    text = _clip(value)
    try:
        return _clip(findings_schema.redact_text(text))
    except Exception:
        return _clip(text)


def _safe_exception(exc: BaseException) -> str:
    return _redact(str(exc) or exc.__class__.__name__)


def _normalize_sha256(value: Any) -> str:
    candidate = str(value or "").strip().lower()
    if candidate.startswith("sha256:"):
        candidate = candidate[len("sha256:") :]
    return candidate


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _validate_proxy_url(value: Any) -> Tuple[Optional[str], Optional[str]]:
    raw = str(value or "").strip()
    if not raw:
        return None, "proxy URL is empty"
    if any(char in raw for char in ("\x00", "\n", "\r")) or any(ord(c) < 32 for c in raw):
        return None, "proxy URL contains control characters"
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        return None, f"proxy URL is invalid: {_safe_exception(exc)}"
    if parsed.scheme.lower() not in ("http", "https"):
        return None, "proxy URL must use http:// or https://"
    if not parsed.hostname:
        return None, "proxy URL must include a hostname"
    if parsed.query or parsed.fragment:
        return None, "proxy URL must not contain a query or fragment"
    if port is not None and (port < 1 or port > 65535):
        return None, "proxy URL port is invalid"
    return raw, None


def _validate_proxy_socket(path: Path) -> Tuple[Optional[str], bool]:
    if not str(path):
        return "host proxy socket path is not configured", True
    if path.is_symlink():
        return f"host proxy socket must not be a symlink: {path}", False
    try:
        info = path.lstat()
    except FileNotFoundError:
        return f"host proxy socket is missing: {path}", True
    except OSError as exc:
        return f"host proxy socket cannot be inspected: {_safe_exception(exc)}", False
    if not stat.S_ISSOCK(info.st_mode):
        return f"host proxy socket path is not a Unix socket: {path}", False
    parent = path.parent
    try:
        parent_info = parent.lstat()
    except FileNotFoundError:
        return f"host proxy runtime directory is missing: {parent}", True
    except OSError as exc:
        return f"host proxy runtime directory cannot be inspected: {_safe_exception(exc)}", False
    if not stat.S_ISDIR(parent_info.st_mode) or parent.is_symlink():
        return f"host proxy runtime directory is invalid: {parent}", False
    if stat.S_IMODE(parent_info.st_mode) & 0o077:
        return f"host proxy runtime directory must be private (0700): {parent}", False
    if stat.S_IMODE(info.st_mode) & 0o077:
        return f"host proxy socket permissions must be private (0600): {path}", False
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(str(path))
    except OSError as exc:
        return f"host proxy socket is not active: {path} ({_safe_exception(exc)})", False
    finally:
        try:
            probe.close()
        except OSError:
            pass
    return None, False


def _validate_relay_helper(path: Path, expected_sha256: str) -> Tuple[Optional[str], bool, str]:
    if not str(path):
        return "static relay helper path is not configured", True, ""
    if path.is_symlink():
        return f"static relay helper must not be a symlink: {path}", False, ""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return f"static relay helper is missing: {path}", True, ""
    except OSError as exc:
        return f"static relay helper cannot be inspected: {_safe_exception(exc)}", False, ""
    if not stat.S_ISREG(info.st_mode):
        return f"static relay helper is not a regular file: {path}", False, ""
    if stat.S_IMODE(info.st_mode) & 0o022:
        return f"static relay helper must not be group/world writable: {path}", False, ""
    if not (stat.S_IMODE(info.st_mode) & stat.S_IXUSR):
        return f"static relay helper is not executable: {path}", False, ""
    if int(info.st_size) <= 0 or int(info.st_size) > _MAX_RELAY_BYTES:
        return f"static relay helper has an invalid size: {path}", False, ""
    expected = _normalize_sha256(expected_sha256)
    if not expected:
        return "static relay helper SHA-256 pin is missing", True, ""
    if not _is_sha256(expected):
        return "static relay helper SHA-256 pin is malformed", False, ""
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        return f"static relay helper cannot be read: {_safe_exception(exc)}", False, ""
    actual = digest.hexdigest()
    if actual != expected:
        return f"static relay helper SHA-256 mismatch: {path}", False, ""
    return None, False, actual


def _lookup_value(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _command_starter(command: str) -> Optional[Callable[[], Any]]:
    raw = str(command or "").strip()
    if not raw:
        return None

    def start() -> Any:
        try:
            argv = shlex.split(raw)
        except ValueError as exc:
            raise ProxyPreflightError(f"proxy start command is invalid: {_safe_exception(exc)}") from exc
        if not argv:
            raise ProxyPreflightError("proxy start command is empty")
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ProxyPreflightError(
                f"proxy start command failed: {_safe_exception(exc)}"
            ) from exc
        if completed.returncode != 0:
            raise ProxyPreflightError(
                f"proxy start command failed with exit {completed.returncode}"
            )
        return True

    return start


def _parse_truth(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return default


def _parse_optional_bool(value: Any) -> Optional[bool]:
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return None


class ProxyPreflight:
    """Evaluate and trace proxy readiness before an execution backend starts."""

    def __init__(
        self,
        *,
        profile: str = PROFILE_LOCAL_CONSTRAINED,
        runtime_dir: Optional[Union[str, Path]] = None,
        proxy_socket_path: Optional[Union[str, Path]] = None,
        relay_helper_path: Optional[Union[str, Path]] = None,
        relay_helper_sha256: str = "",
        allowed_endpoints: Optional[Union[Mapping[str, Any], Sequence[Any]]] = None,
        allow_local_without_proxy: bool = False,
        interactive: Optional[bool] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        output_fn: Optional[Callable[[str], None]] = None,
        start_host_proxy: Optional[Callable[[], Any]] = None,
        start_local_proxy: Optional[Callable[[], Any]] = None,
        evidence_path: Optional[Union[str, Path]] = None,
        evidence_journal: Optional[Any] = None,
        correlation: Optional[Mapping[str, Any]] = None,
        engagement_mode: Optional[str] = None,
        mission_policy: Optional[Any] = None,
        mission_scope: Optional[Any] = None,
    ) -> None:
        if profile not in (PROFILE_ISOLATED, PROFILE_LOCAL_CONSTRAINED):
            raise ProxyPreflightError(f"unsupported execution profile: {profile}")
        self.profile = profile
        self.runtime_dir = None if runtime_dir is None else Path(runtime_dir)
        self.proxy_socket_path = (
            None if proxy_socket_path is None else Path(proxy_socket_path)
        )
        self.relay_helper_path = (
            None if relay_helper_path is None else Path(relay_helper_path)
        )
        self.relay_helper_sha256 = _normalize_sha256(relay_helper_sha256)
        self.allowed_endpoints = self._normalize_endpoints(allowed_endpoints)
        self.allow_local_without_proxy = bool(allow_local_without_proxy)
        self.interactive = interactive
        self.input_fn = input_fn
        self.output_fn = output_fn
        self.start_host_proxy = start_host_proxy
        self.start_local_proxy = start_local_proxy
        self.evidence_path = None if evidence_path is None else Path(evidence_path)
        self.evidence_journal = evidence_journal
        self.correlation = (
            MappingProxyType({str(k): v for k, v in correlation.items()})
            if correlation is not None
            else MappingProxyType({})
        )
        self.engagement_mode = engagement_mode
        self.mission_policy = mission_policy
        self.mission_scope = mission_scope
        self._journal: Optional[Any] = None
        if evidence_journal is not None:
            if not hasattr(evidence_journal, "append_event"):
                raise ProxyPreflightError("evidence_journal must support append_event")
            self._journal = evidence_journal
        elif self.evidence_path is not None:
            self._journal = EvidenceAuditJournal(self.evidence_path)

    @classmethod
    def from_environment(
        cls,
        profile: str,
        *,
        source_env: Optional[Mapping[str, str]] = None,
        interactive: Optional[bool] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        output_fn: Optional[Callable[[str], None]] = None,
        start_host_proxy: Optional[Callable[[], Any]] = None,
        start_local_proxy: Optional[Callable[[], Any]] = None,
        evidence_path: Optional[Union[str, Path]] = None,
        evidence_journal: Optional[Any] = None,
        correlation: Optional[Mapping[str, Any]] = None,
        engagement_mode: Optional[str] = None,
        mission_policy: Optional[Any] = None,
        mission_scope: Optional[Any] = None,
    ) -> "ProxyPreflight":
        env = os.environ if source_env is None else source_env
        runtime_raw = str(env.get("PENTX_PROXY_RUNTIME_DIR", "") or "").strip()
        if runtime_raw:
            runtime_dir = Path(runtime_raw)
        else:
            xdg = str(env.get("XDG_RUNTIME_DIR", "") or "").strip()
            if xdg:
                runtime_dir = Path(xdg) / "pentx"
            else:
                runtime_dir = Path(tempfile.gettempdir()) / "pentx-proxy"
        socket_raw = str(env.get("PENTX_PROXY_SOCKET", "") or "").strip()
        proxy_socket_path = Path(socket_raw) if socket_raw else runtime_dir / "proxy.sock"
        helper_raw = str(env.get("PENTX_PROXY_RELAY_HELPER", "") or "").strip()
        helper_path = Path(helper_raw) if helper_raw else runtime_dir / "proxy-relay"
        helper_sha = str(env.get("PENTX_PROXY_RELAY_SHA256", "") or "").strip()
        allow_local = _parse_truth(
            env.get("PENTX_PROXY_ALLOW_LOCAL_WITHOUT_PROXY", "1"), default=True
        )
        evidence_raw = str(env.get("PENTX_PROXY_PREFLIGHT_EVIDENCE", "") or "").strip()
        if evidence_path is None and evidence_raw:
            evidence_path = Path(evidence_raw)
        if interactive is None:
            interactive = _parse_optional_bool(
                env.get("PENTX_PROXY_PREFLIGHT_INTERACTIVE")
            )
        host_starter = start_host_proxy
        if host_starter is None:
            host_starter = _command_starter(env.get("PENTX_PROXY_START_COMMAND", ""))
        local_starter = start_local_proxy
        if local_starter is None:
            local_starter = _command_starter(env.get("PENTX_LOCAL_PROXY_START_COMMAND", ""))
        endpoints: Any = None
        endpoints_raw = str(env.get("PENTX_PROXY_ALLOWED_ENDPOINTS", "") or "").strip()
        if endpoints_raw:
            try:
                endpoints = json.loads(endpoints_raw)
            except json.JSONDecodeError as exc:
                raise ProxyPreflightError(
                    "PENTX_PROXY_ALLOWED_ENDPOINTS is not valid JSON"
                ) from exc
        return cls(
            profile=profile,
            runtime_dir=runtime_dir,
            proxy_socket_path=proxy_socket_path,
            relay_helper_path=helper_path,
            relay_helper_sha256=helper_sha,
            allowed_endpoints=endpoints,
            allow_local_without_proxy=allow_local,
            interactive=interactive,
            input_fn=input_fn,
            output_fn=output_fn,
            start_host_proxy=host_starter,
            start_local_proxy=local_starter,
            evidence_path=evidence_path,
            evidence_journal=evidence_journal,
            correlation=correlation,
            engagement_mode=engagement_mode,
            mission_policy=mission_policy,
            mission_scope=mission_scope,
        )

    @classmethod
    def from_mapping(
        cls,
        mapping: Mapping[str, Any],
        *,
        profile: Optional[str] = None,
        interactive: Optional[bool] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        output_fn: Optional[Callable[[str], None]] = None,
        evidence_path: Optional[Union[str, Path]] = None,
    ) -> "ProxyPreflight":
        if not isinstance(mapping, Mapping):
            raise ProxyPreflightError("proxy preflight configuration must be a mapping")
        data = dict(mapping)
        if profile is not None:
            data["profile"] = profile
        if interactive is not None:
            data["interactive"] = interactive
        if input_fn is not None:
            data["input_fn"] = input_fn
        if output_fn is not None:
            data["output_fn"] = output_fn
        if evidence_path is not None:
            data["evidence_path"] = evidence_path
        allowed_keys = {
            "profile",
            "runtime_dir",
            "proxy_socket_path",
            "relay_helper_path",
            "relay_helper_sha256",
            "allowed_endpoints",
            "allow_local_without_proxy",
            "interactive",
            "input_fn",
            "output_fn",
            "start_host_proxy",
            "start_local_proxy",
            "evidence_path",
            "evidence_journal",
            "correlation",
            "engagement_mode",
            "mission_policy",
            "mission_scope",
        }
        unknown = sorted(set(data) - allowed_keys)
        if unknown:
            raise ProxyPreflightError(
                "unknown proxy preflight configuration keys: " + ", ".join(unknown)
            )
        return cls(**data)

    def _normalize_endpoints(
        self,
        raw: Optional[Union[Mapping[str, Any], Sequence[Any]]],
    ) -> Dict[str, Dict[str, Any]]:
        endpoints: Dict[str, Dict[str, Any]] = {}
        if raw is None:
            return endpoints
        if isinstance(raw, Mapping):
            items: Iterable[Tuple[Any, Any]] = raw.items()
        elif isinstance(raw, (list, tuple)):
            items = enumerate(raw)
        else:
            raise ProxyPreflightError("allowed_endpoints must be a mapping or sequence")
        for key, value in items:
            if isinstance(value, Mapping):
                descriptor = {str(k): v for k, v in value.items()}
                name = str(_lookup_value(descriptor, "name") or key).strip()
            elif isinstance(value, str):
                name = str(key).strip()
                if value.startswith("/") or value.startswith("unix://"):
                    socket_value = value[len("unix://") :] if value.startswith("unix://") else value
                    descriptor = {"socket_path": socket_value}
                else:
                    descriptor = {"proxy_url": value}
            else:
                raise ProxyPreflightError("allowed endpoint descriptors must be mappings")
            if not name:
                raise ProxyPreflightError("allowed endpoint name is required")
            if name in endpoints:
                raise ProxyPreflightError(f"duplicate allowed endpoint: {name}")
            endpoints[name] = descriptor
        return endpoints

    @property
    def _effective_runtime_dir(self) -> Path:
        if self.runtime_dir is not None:
            return self.runtime_dir
        if self.proxy_socket_path is not None:
            return self.proxy_socket_path.parent
        return Path(tempfile.gettempdir()) / "pentx-proxy"

    @property
    def _effective_proxy_socket(self) -> Path:
        if self.proxy_socket_path is not None:
            return self.proxy_socket_path
        return self._effective_runtime_dir / "proxy.sock"

    @property
    def _effective_relay_helper(self) -> Path:
        if self.relay_helper_path is not None:
            return self.relay_helper_path
        return self._effective_runtime_dir / "proxy-relay"

    def _is_interactive(self, override: Optional[bool]) -> bool:
        if override is not None:
            return bool(override)
        if self.interactive is not None:
            return bool(self.interactive)
        try:
            return bool(sys.stdin.isatty() and sys.stdout.isatty())
        except Exception:
            return False

    def _correlation_details(
        self, extra: Optional[Mapping[str, Any]] = None
    ) -> Dict[str, str]:
        merged: Dict[str, Any] = dict(self.correlation)
        if extra:
            for key, value in extra.items():
                if value is not None:
                    merged[str(key)] = value
        details: Dict[str, str] = {}
        for key in _CORRELATION_KEYS:
            value = merged.get(key)
            if value is None:
                details[key] = ""
            elif key.startswith("actor_"):
                details[key] = _redact(getattr(value, key, value))
            else:
                details[key] = _redact(value)
        return details

    def _write_trace(
        self,
        details: Mapping[str, Any],
        *,
        allowed: bool,
    ) -> Tuple[bool, str]:
        journal = self._journal
        if journal is None:
            return True, ""
        try:
            journal.append_event(
                _TRACE_EVENT,
                artifact_id="proxy-preflight",
                engagement_mode=self.engagement_mode,
                result="allowed" if allowed else "blocked",
                details=dict(details),
            )
        except Exception as exc:
            return False, f"proxy preflight decision could not be traced: {_safe_exception(exc)}"
        return True, ""

    def _finish(
        self,
        *,
        profile: str,
        allowed: bool,
        action: str,
        selected_profile: Optional[str] = None,
        interactive: bool,
        proxy_url: Optional[str] = None,
        proxy_socket: Optional[str] = None,
        relay_helper: Optional[str] = None,
        relay_helper_sha256: str = "",
        reason_code: str = "",
        error: str = "",
        missing: Sequence[str] = (),
        dropped_endpoints: Sequence[str] = (),
        source: str = "preflight",
        endpoint_kind: str = "",
        endpoint_name: str = "",
        correlation: Optional[Mapping[str, Any]] = None,
    ) -> ProxyPreflightResult:
        details: Dict[str, Any] = {
            "decision": action,
            "profile": profile,
            "from_profile": profile,
            "selected_profile": selected_profile or profile,
            "to_profile": selected_profile or profile,
            "interactive": bool(interactive),
            "source": source,
            "reason_code": reason_code or action,
            "endpoint_kind": endpoint_kind,
            "endpoint_name": _redact(endpoint_name),
            "socket_name": Path(proxy_socket).name if proxy_socket else "",
            "relay_helper_name": Path(relay_helper).name if relay_helper else "",
            "relay_helper_sha256": relay_helper_sha256 if _is_sha256(relay_helper_sha256) else "",
            "proxy_url_present": bool(proxy_url),
            "mission_policy_configured": self.mission_policy is not None,
            "mission_scope_configured": self.mission_scope is not None,
            "missing": [_redact(item) for item in missing],
            "dropped_endpoints": [_redact(item) for item in dropped_endpoints],
            "correlation": self._correlation_details(correlation),
        }
        if error:
            details["error_summary"] = _redact(error)
        trace_ok, trace_error = self._write_trace(details, allowed=allowed)
        result = ProxyPreflightResult(
            profile=profile,
            allowed=bool(allowed),
            action=action,
            selected_profile=selected_profile or profile,
            interactive=bool(interactive),
            proxy_url=proxy_url,
            proxy_socket=proxy_socket,
            relay_helper=relay_helper,
            relay_helper_sha256=relay_helper_sha256 if _is_sha256(relay_helper_sha256) else "",
            reason_code=reason_code or action,
            error=error,
            missing=tuple(missing),
            dropped_endpoints=tuple(dropped_endpoints),
            trace=MappingProxyType(details),
        )
        if allowed and not trace_ok:
            blocked_trace = dict(details)
            blocked_trace["decision"] = ACTION_REFUSE
            blocked_trace["reason_code"] = "trace_write_failed"
            blocked_trace["error_summary"] = trace_error
            return replace(
                result,
                allowed=False,
                action=ACTION_REFUSE,
                selected_profile=profile,
                reason_code="trace_write_failed",
                error=trace_error,
                trace=MappingProxyType(blocked_trace),
            )
        if not allowed and trace_error:
            combined = f"{result.error}; {trace_error}" if result.error else trace_error
            return replace(result, error=combined)
        return result

    def evaluate(
        self,
        *,
        profile: Optional[str] = None,
        request: Any = None,
        correlation: Optional[Mapping[str, Any]] = None,
        interactive: Optional[bool] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        output_fn: Optional[Callable[[str], None]] = None,
    ) -> ProxyPreflightResult:
        effective_profile = profile or self.profile
        if effective_profile not in (PROFILE_ISOLATED, PROFILE_LOCAL_CONSTRAINED):
            raise ProxyPreflightError(f"unsupported execution profile: {effective_profile}")
        effective_interactive = self._is_interactive(interactive)
        reader = input_fn if input_fn is not None else self.input_fn
        writer = output_fn if output_fn is not None else self.output_fn
        if effective_profile == PROFILE_ISOLATED:
            return self._evaluate_isolated(
                profile=effective_profile,
                correlation=correlation,
                interactive=effective_interactive,
                reader=reader,
                writer=writer,
            )
        return self._evaluate_local(
            profile=effective_profile,
            request=request,
            correlation=correlation,
            interactive=effective_interactive,
            reader=reader,
            writer=writer,
        )

    def _check_isolated_endpoint(
        self,
        *,
        socket_path: Path,
        helper_path: Path,
        helper_sha256: str,
        name: str = "",
        kind: str = "unix_socket",
    ) -> _EndpointState:
        errors: List[str] = []
        missing: List[str] = []
        socket_error, socket_missing = _validate_proxy_socket(socket_path)
        if socket_error:
            errors.append(socket_error)
            if socket_missing:
                missing.append("proxy_socket")
        helper_error, helper_missing, actual_sha = _validate_relay_helper(
            helper_path, helper_sha256
        )
        if helper_error:
            errors.append(helper_error)
            if helper_missing:
                if "SHA-256 pin" in helper_error:
                    missing.append("relay_helper_sha256")
                else:
                    missing.append("relay_helper")
        return _EndpointState(
            valid=not errors,
            errors=tuple(errors),
            missing=tuple(missing),
            socket_path=str(socket_path),
            helper_path=str(helper_path),
            helper_sha256=actual_sha or _normalize_sha256(helper_sha256),
            kind=kind,
            name=name,
        )

    def _check_isolated_endpoint_descriptor(
        self, name: str, descriptor: Mapping[str, Any]
    ) -> _EndpointState:
        if descriptor.get("validated") is False:
            return _EndpointState(valid=False, errors=(f"endpoint {name!r} is not validated",), name=name)
        if descriptor.get("active") is False:
            return _EndpointState(valid=False, errors=(f"endpoint {name!r} is not active",), name=name)
        validator = descriptor.get("validator")
        if callable(validator):
            try:
                if not bool(validator()):
                    return _EndpointState(valid=False, errors=(f"endpoint {name!r} failed validation",), name=name)
            except Exception as exc:
                return _EndpointState(
                    valid=False,
                    errors=(f"endpoint {name!r} validation failed: {_safe_exception(exc)}",),
                    name=name,
                )
        raw_socket = _lookup_value(descriptor, "proxy_socket", "proxy_socket_path", "socket_path")
        raw_url = _lookup_value(descriptor, "proxy_url", "url")
        if raw_socket is None:
            if raw_url is not None:
                return _EndpointState(
                    valid=False,
                    errors=(f"endpoint {name!r} must provide a Unix socket for isolated execution",),
                    name=name,
                    kind="http_url",
                )
            return _EndpointState(
                valid=False,
                errors=(f"endpoint {name!r} does not provide a proxy socket",),
                missing=("proxy_socket",),
                name=name,
            )
        socket_path = Path(str(raw_socket))
        raw_helper = _lookup_value(descriptor, "relay_helper", "relay_helper_path")
        helper_path = Path(str(raw_helper)) if raw_helper is not None else self._effective_relay_helper
        raw_sha = _lookup_value(descriptor, "relay_helper_sha256", "helper_sha256", "sha256")
        helper_sha = str(raw_sha) if raw_sha is not None else self.relay_helper_sha256
        state = self._check_isolated_endpoint(
            socket_path=socket_path,
            helper_path=helper_path,
            helper_sha256=helper_sha,
            name=name,
        )
        if state.valid and raw_url is not None:
            return state
        return state

    def _connection_state(self) -> _EndpointState:
        return self._check_isolated_endpoint(
            socket_path=self._effective_proxy_socket,
            helper_path=self._effective_relay_helper,
            helper_sha256=self.relay_helper_sha256,
        )

    def _isolated_actions_text(self) -> str:
        return (
            "configure PENTX_PROXY_RUNTIME_DIR/PENTX_PROXY_SOCKET and a pinned "
            "static relay helper (PENTX_PROXY_RELAY_HELPER/PENTX_PROXY_RELAY_SHA256), "
            "or start the ADR-0020 host proxy with mission policy/scope "
            "(configure PENTX_PROXY_START_COMMAND or run the mission proxy command) "
            "and rerun; interactive sessions may start the proxy, select an "
            "authorized endpoint, switch profile, or cancel"
        )

    def _invoke_host_starter(self) -> Any:
        starter = self.start_host_proxy
        if starter is None:
            raise ProxyPreflightError("no host proxy start callback is configured")
        args: Tuple[Any, ...] = ()
        try:
            signature = inspect.signature(starter)
            required = [
                parameter
                for parameter in signature.parameters.values()
                if parameter.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            required = [
                parameter
                for parameter in required
                if parameter.default is inspect.Parameter.empty
            ]
            if len(required) == 1:
                args = (
                    {
                        "mission_policy": self.mission_policy,
                        "mission_scope": self.mission_scope,
                        "correlation": dict(self.correlation),
                    },
                )
            elif len(required) >= 2:
                args = (self.mission_policy, self.mission_scope)
        except (TypeError, ValueError):
            args = ()
        return starter(*args)

    def _isolated_blocked_error(
        self,
        state: _EndpointState,
        *,
        noninteractive: bool,
    ) -> str:
        detail = state.error_text or "proxy prerequisites are not ready"
        prefix = (
            "proxy preflight failed (non-interactive, no prompt available)"
            if noninteractive
            else "proxy preflight failed"
        )
        return f"{prefix}: {detail}; {self._isolated_actions_text()}"

    def _read_line(self, reader: Optional[Callable[[str], str]]) -> Optional[str]:
        try:
            if reader is None:
                return input("")
            return str(reader(""))
        except (EOFError, KeyboardInterrupt):
            return None

    def _write(self, writer: Optional[Callable[[str], None]], text: str) -> None:
        if writer is None:
            print(text)
            return
        writer(text)

    def _isolated_menu_text(self, state: _EndpointState) -> str:
        lines = [
            "Proxy preflight is required before isolated execution can start.",
            f"Prerequisite status: {state.error_text or 'not ready'}",
            "Choose an action:",
            "  1. Start the ADR-0020 host proxy with mission policy/scope, then rerun preflight",
            "  2. Select an already active validated endpoint from authorized configuration",
            "  3. Explicitly switch execution profile (for example local_constrained)",
            "  4. Cancel and remain blocked (fail-closed)",
        ]
        return "\n".join(lines)

    def _evaluate_isolated(
        self,
        *,
        profile: str,
        correlation: Optional[Mapping[str, Any]],
        interactive: bool,
        reader: Optional[Callable[[str], str]],
        writer: Optional[Callable[[str], None]],
    ) -> ProxyPreflightResult:
        state = self._connection_state()
        if state.valid:
            return self._finish(
                profile=profile,
                allowed=True,
                action=ACTION_USE_EXISTING,
                interactive=interactive,
                proxy_socket=state.socket_path,
                relay_helper=state.helper_path,
                relay_helper_sha256=state.helper_sha256,
                reason_code="proxy_ready",
                source="preflight",
                endpoint_kind="unix_socket",
                correlation=correlation,
            )
        if not interactive:
            error = self._isolated_blocked_error(state, noninteractive=True)
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_REFUSE,
                interactive=False,
                reason_code="proxy_prerequisites_missing",
                error=error,
                missing=state.missing,
                source="preflight",
                endpoint_kind="unix_socket",
                correlation=correlation,
            )
        for _ in range(_MAX_MENU_ATTEMPTS):
            self._write(writer, self._isolated_menu_text(state))
            choice_reader = reader
            raw_choice = self._read_line(choice_reader)
            if raw_choice is None:
                error = "proxy preflight cancelled: interactive input closed; isolated execution remains blocked (fail-closed)"
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_CANCEL,
                    interactive=True,
                    reason_code="operator_cancelled_eof",
                    error=error,
                    missing=state.missing,
                    source="operator",
                    endpoint_kind="unix_socket",
                    correlation=correlation,
                )
            choice = raw_choice.strip().lower()
            if choice in ("1", "start", "start-proxy"):
                return self._isolated_start_proxy(
                    profile=profile,
                    state=state,
                    correlation=correlation,
                )
            if choice in ("2", "select", "endpoint"):
                selected = self._isolated_select_endpoint(
                    profile=profile,
                    state=state,
                    correlation=correlation,
                    reader=reader,
                    writer=writer,
                )
                if selected is not None:
                    return selected
                continue
            if choice in ("3", "switch", "switch-profile"):
                if self._confirm_profile_switch(
                    writer=writer,
                    reader=reader,
                ):
                    return self._finish(
                        profile=profile,
                        allowed=True,
                        action=ACTION_SWITCH_PROFILE,
                        selected_profile=PROFILE_LOCAL_CONSTRAINED,
                        interactive=True,
                        reason_code="operator_confirmed_profile_switch",
                        source="operator",
                        endpoint_kind="profile_switch",
                        correlation=correlation,
                    )
                self._write(writer, "Profile switch not confirmed; isolated execution remains blocked.")
                continue
            if choice in ("4", "cancel", "quit", "abort"):
                error = "proxy preflight cancelled by operator; isolated execution remains blocked (fail-closed)"
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_CANCEL,
                    interactive=True,
                    reason_code="operator_cancelled",
                    error=error,
                    missing=state.missing,
                    source="operator",
                    endpoint_kind="unix_socket",
                    correlation=correlation,
                )
            self._write(writer, "Invalid selection; enter 1, 2, 3, or 4.")
        error = "proxy preflight cancelled after repeated invalid selections; isolated execution remains blocked (fail-closed)"
        return self._finish(
            profile=profile,
            allowed=False,
            action=ACTION_CANCEL,
            interactive=True,
            reason_code="invalid_selection_limit",
            error=error,
            missing=state.missing,
            source="operator",
            endpoint_kind="unix_socket",
            correlation=correlation,
        )

    def _isolated_start_proxy(
        self,
        *,
        profile: str,
        state: _EndpointState,
        correlation: Optional[Mapping[str, Any]],
    ) -> ProxyPreflightResult:
        if self.start_host_proxy is None:
            error = (
                "proxy preflight cannot start the host proxy: no start callback is configured; "
                f"{self._isolated_actions_text()}"
            )
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_REFUSE,
                interactive=True,
                reason_code="proxy_start_unavailable",
                error=error,
                missing=state.missing,
                source="operator",
                endpoint_kind="unix_socket",
                correlation=correlation,
            )
        try:
            started = self._invoke_host_starter()
        except Exception as exc:
            error = (
                f"proxy preflight failed to start the host proxy: {_safe_exception(exc)}; "
                f"{self._isolated_actions_text()}"
            )
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_REFUSE,
                interactive=True,
                reason_code="proxy_start_failed",
                error=error,
                missing=state.missing,
                source="operator",
                endpoint_kind="unix_socket",
                correlation=correlation,
            )
        new_state = self._state_from_start_result(started)
        if new_state.valid:
            return self._finish(
                profile=profile,
                allowed=True,
                action=ACTION_START_PROXY,
                interactive=True,
                proxy_socket=new_state.socket_path,
                relay_helper=new_state.helper_path,
                relay_helper_sha256=new_state.helper_sha256,
                reason_code="host_proxy_started",
                source="operator",
                endpoint_kind="unix_socket",
                correlation=correlation,
            )
        error = (
            "proxy preflight rerun failed after starting the host proxy: "
            f"{new_state.error_text or 'prerequisites remain missing'}; "
            f"{self._isolated_actions_text()}"
        )
        return self._finish(
            profile=profile,
            allowed=False,
            action=ACTION_REFUSE,
            interactive=True,
            reason_code="proxy_start_revalidation_failed",
            error=error,
            missing=new_state.missing,
            source="operator",
            endpoint_kind="unix_socket",
            correlation=correlation,
        )

    def _state_from_start_result(self, started: Any) -> _EndpointState:
        if isinstance(started, Mapping):
            raw_socket = _lookup_value(
                started, "proxy_socket", "proxy_socket_path", "socket_path"
            )
            raw_helper = _lookup_value(
                started, "relay_helper", "relay_helper_path", "helper_path"
            )
            raw_sha = _lookup_value(
                started, "relay_helper_sha256", "helper_sha256", "sha256"
            )
            if raw_socket is None and raw_helper is None and raw_sha is None:
                return self._connection_state()
            socket_path = (
                Path(str(raw_socket)) if raw_socket is not None else self._effective_proxy_socket
            )
            helper_path = (
                Path(str(raw_helper)) if raw_helper is not None else self._effective_relay_helper
            )
            helper_sha = str(raw_sha) if raw_sha is not None else self.relay_helper_sha256
            return self._check_isolated_endpoint(
                socket_path=socket_path,
                helper_path=helper_path,
                helper_sha256=helper_sha,
            )
        if isinstance(started, (str, os.PathLike)) and str(started).strip():
            return self._check_isolated_endpoint(
                socket_path=Path(str(started).strip()),
                helper_path=self._effective_relay_helper,
                helper_sha256=self.relay_helper_sha256,
            )
        return self._connection_state()

    def _isolated_select_endpoint(
        self,
        *,
        profile: str,
        state: _EndpointState,
        correlation: Optional[Mapping[str, Any]],
        reader: Optional[Callable[[str], str]],
        writer: Optional[Callable[[str], None]],
    ) -> Optional[ProxyPreflightResult]:
        names = sorted(self.allowed_endpoints)
        if not names:
            self._write(writer, "No authorized proxy endpoints are configured; choose another action.")
            return None
        lines = ["Authorized validated endpoints:"]
        for index, name in enumerate(names, start=1):
            lines.append(f"  {index}. {name}")
        self._write(writer, "\n".join(lines))
        raw = self._read_line(reader)
        if raw is None:
            error = "proxy preflight cancelled: interactive input closed; isolated execution remains blocked (fail-closed)"
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_CANCEL,
                interactive=True,
                reason_code="operator_cancelled_eof",
                error=error,
                missing=state.missing,
                source="operator",
                endpoint_kind="unix_socket",
                correlation=correlation,
            )
        selected = raw.strip()
        if selected.isdigit() and 1 <= int(selected) <= len(names):
            selected_name = names[int(selected) - 1]
        else:
            selected_name = selected
        if selected_name not in self.allowed_endpoints:
            self._write(writer, "Endpoint is not in the authorized configuration; choose another action.")
            return None
        endpoint_state = self._check_isolated_endpoint_descriptor(
            selected_name, self.allowed_endpoints[selected_name]
        )
        if not endpoint_state.valid:
            self._write(
                writer,
                "Selected endpoint is not active or valid: "
                f"{endpoint_state.error_text}; choose another action.",
            )
            return None
        dropped = tuple(name for name in names if name != selected_name)
        return self._finish(
            profile=profile,
            allowed=True,
            action=ACTION_SELECT_ENDPOINT,
            interactive=True,
            proxy_socket=endpoint_state.socket_path,
            relay_helper=endpoint_state.helper_path,
            relay_helper_sha256=endpoint_state.helper_sha256,
            reason_code="authorized_endpoint_selected",
            source="operator",
            endpoint_kind=endpoint_state.kind,
            endpoint_name=selected_name,
            dropped_endpoints=dropped,
            correlation=correlation,
        )

    def _confirm_profile_switch(
        self,
        *,
        writer: Optional[Callable[[str], None]],
        reader: Optional[Callable[[str], str]],
    ) -> bool:
        self._write(
            writer,
            "Explicitly switch to local_constrained? This disables OS isolation and "
            "requires a separate local proxy decision. Type 'yes' to confirm:",
        )
        raw = self._read_line(reader)
        if raw is None:
            return False
        return raw.strip().lower() in ("yes", "y")

    def _detect_local_proxy(self, request: Any) -> Tuple[Optional[str], str, Optional[str]]:
        candidates: List[Tuple[str, Any]] = []
        if request is not None:
            proxy_url = getattr(request, "proxy_url", None)
            if proxy_url is not None and str(proxy_url).strip():
                candidates.append(("proxy_url", proxy_url))
            env = getattr(request, "env", None)
            if isinstance(env, Mapping):
                for key in _PROXY_ENV_KEYS:
                    if key in env and str(env.get(key, "") or "").strip():
                        candidates.append((key, env.get(key)))
        for key in _PROXY_ENV_KEYS:
            if key in os.environ and str(os.environ.get(key, "") or "").strip():
                candidates.append((key, os.environ.get(key)))
        for source, value in candidates:
            normalized, error = _validate_proxy_url(value)
            if error is not None:
                return None, source, f"{source} is invalid: {error}"
            if normalized:
                return normalized, source, None
        return None, "", None

    def _local_menu_text(self) -> str:
        lines = [
            "No local proxy was detected for local_constrained execution.",
            "Choose an action:",
            "  1. Start or point a local proxy (HTTP_PROXY/HTTPS_PROXY)",
        ]
        if self.allow_local_without_proxy:
            lines.append(
                "  2. Continue bounded local execution without a proxy "
                "(authorized by mission policy; decision will be traced)"
            )
        lines.append("  3. Cancel and remain blocked (fail-closed)")
        return "\n".join(lines)

    def _evaluate_local(
        self,
        *,
        profile: str,
        request: Any,
        correlation: Optional[Mapping[str, Any]],
        interactive: bool,
        reader: Optional[Callable[[str], str]],
        writer: Optional[Callable[[str], None]],
    ) -> ProxyPreflightResult:
        proxy_url, source_key, url_error = self._detect_local_proxy(request)
        if url_error is not None:
            error = (
                f"proxy preflight failed: {url_error}; set HTTP_PROXY/HTTPS_PROXY to "
                "an approved local http:// or https:// proxy or remove the invalid value"
            )
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_REFUSE,
                interactive=interactive,
                reason_code="invalid_local_proxy_url",
                error=error,
                source="environment",
                endpoint_kind="http_url",
                correlation=correlation,
            )
        if proxy_url is not None:
            return self._finish(
                profile=profile,
                allowed=True,
                action=ACTION_USE_EXISTING,
                interactive=interactive,
                proxy_url=proxy_url,
                reason_code="existing_local_proxy",
                source=source_key or "environment",
                endpoint_kind="http_url",
                correlation=correlation,
            )
        if not interactive:
            if self.allow_local_without_proxy:
                return self._finish(
                    profile=profile,
                    allowed=True,
                    action=ACTION_CONTINUE_WITHOUT_PROXY,
                    interactive=False,
                    reason_code="policy_allows_local_without_proxy",
                    source="policy",
                    endpoint_kind="none",
                    correlation=correlation,
                )
            error = (
                "proxy preflight failed (non-interactive, no prompt available): no local "
                "proxy was detected and mission policy does not authorize proxy-less "
                "local execution; set HTTP_PROXY/HTTPS_PROXY to an approved local proxy "
                "or authorize local execution without proxy in the mission policy"
            )
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_REFUSE,
                interactive=False,
                reason_code="local_proxy_required",
                error=error,
                source="preflight",
                endpoint_kind="none",
                correlation=correlation,
            )
        for _ in range(_MAX_MENU_ATTEMPTS):
            self._write(writer, self._local_menu_text())
            raw_choice = self._read_line(reader)
            if raw_choice is None:
                error = "proxy preflight cancelled: interactive input closed; local execution remains blocked (fail-closed)"
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_CANCEL,
                    interactive=True,
                    reason_code="operator_cancelled_eof",
                    error=error,
                    source="operator",
                    endpoint_kind="none",
                    correlation=correlation,
                )
            choice = raw_choice.strip().lower()
            if choice in ("1", "start", "start-proxy"):
                return self._local_start_proxy(
                    profile=profile,
                    correlation=correlation,
                    reader=reader,
                    writer=writer,
                )
            if choice in ("2", "continue", "without-proxy") and self.allow_local_without_proxy:
                return self._finish(
                    profile=profile,
                    allowed=True,
                    action=ACTION_CONTINUE_WITHOUT_PROXY,
                    interactive=True,
                    reason_code="operator_confirmed_local_without_proxy",
                    source="operator",
                    endpoint_kind="none",
                    correlation=correlation,
                )
            if choice in ("3", "cancel", "quit", "abort") or (
                choice in ("2", "continue", "without-proxy")
                and not self.allow_local_without_proxy
            ):
                if choice in ("2", "continue", "without-proxy"):
                    self._write(
                        writer,
                        "Proxy-less local execution is not authorized by mission policy; choose another action.",
                    )
                    continue
                error = "proxy preflight cancelled by operator; local execution remains blocked (fail-closed)"
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_CANCEL,
                    interactive=True,
                    reason_code="operator_cancelled",
                    error=error,
                    source="operator",
                    endpoint_kind="none",
                    correlation=correlation,
                )
            self._write(writer, "Invalid selection; enter 1, 2, or 3.")
        error = "proxy preflight cancelled after repeated invalid selections; local execution remains blocked (fail-closed)"
        return self._finish(
            profile=profile,
            allowed=False,
            action=ACTION_CANCEL,
            interactive=True,
            reason_code="invalid_selection_limit",
            error=error,
            source="operator",
            endpoint_kind="none",
            correlation=correlation,
        )

    def _local_start_proxy(
        self,
        *,
        profile: str,
        correlation: Optional[Mapping[str, Any]],
        reader: Optional[Callable[[str], str]],
        writer: Optional[Callable[[str], None]],
    ) -> ProxyPreflightResult:
        candidate: Any = None
        if self.start_local_proxy is not None:
            try:
                candidate = self.start_local_proxy()
            except Exception as exc:
                error = (
                    "proxy preflight failed to start the local proxy: "
                    f"{_safe_exception(exc)}; set HTTP_PROXY/HTTPS_PROXY to an "
                    "approved local proxy or cancel"
                )
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_REFUSE,
                    interactive=True,
                    reason_code="local_proxy_start_failed",
                    error=error,
                    source="operator",
                    endpoint_kind="http_url",
                    correlation=correlation,
                )
        else:
            self._write(
                writer,
                "Enter an approved local proxy URL (http:// or https://) or leave empty to cancel:",
            )
            raw_url = self._read_line(reader)
            if raw_url is None or not raw_url.strip():
                error = "proxy preflight cancelled by operator; local execution remains blocked (fail-closed)"
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_CANCEL,
                    interactive=True,
                    reason_code="operator_cancelled",
                    error=error,
                    source="operator",
                    endpoint_kind="none",
                    correlation=correlation,
                )
            candidate = raw_url.strip()
        if isinstance(candidate, Mapping):
            candidate = _lookup_value(candidate, "proxy_url", "url", "HTTP_PROXY")
        if isinstance(candidate, (str, os.PathLike)) and str(candidate).strip():
            raw_candidate = str(candidate).strip()
        else:
            raw_candidate = ""
            proxy_url, _source, error_text = self._detect_local_proxy(None)
            if error_text is None and proxy_url is not None:
                raw_candidate = proxy_url
            else:
                error = (
                    "proxy preflight failed: local proxy start did not provide a proxy URL"
                    + (f" ({error_text})" if error_text else "")
                )
                return self._finish(
                    profile=profile,
                    allowed=False,
                    action=ACTION_REFUSE,
                    interactive=True,
                    reason_code="local_proxy_url_missing",
                    error=error,
                    source="operator",
                    endpoint_kind="http_url",
                    correlation=correlation,
                )
        normalized, validation_error = _validate_proxy_url(raw_candidate)
        if validation_error is not None or normalized is None:
            error = f"proxy preflight failed: {validation_error or 'proxy URL is invalid'}"
            return self._finish(
                profile=profile,
                allowed=False,
                action=ACTION_REFUSE,
                interactive=True,
                reason_code="invalid_local_proxy_url",
                error=error,
                source="operator",
                endpoint_kind="http_url",
                correlation=correlation,
            )
        return self._finish(
            profile=profile,
            allowed=True,
            action=ACTION_START_PROXY,
            interactive=True,
            proxy_url=normalized,
            reason_code="local_proxy_configured",
            source="operator",
            endpoint_kind="http_url",
            correlation=correlation,
        )


def run_isolated_proxy_preflight(
    *,
    correlation: Optional[Mapping[str, Any]] = None,
    interactive: Optional[bool] = None,
    source_env: Optional[Mapping[str, str]] = None,
    **kwargs: Any,
) -> ProxyPreflightResult:
    preflight = ProxyPreflight.from_environment(
        PROFILE_ISOLATED,
        source_env=source_env,
        interactive=interactive,
        correlation=correlation,
        **kwargs,
    )
    return preflight.evaluate(profile=PROFILE_ISOLATED, correlation=correlation)


def run_local_proxy_preflight(
    *,
    request: Any = None,
    correlation: Optional[Mapping[str, Any]] = None,
    interactive: Optional[bool] = None,
    source_env: Optional[Mapping[str, str]] = None,
    **kwargs: Any,
) -> ProxyPreflightResult:
    preflight = ProxyPreflight.from_environment(
        PROFILE_LOCAL_CONSTRAINED,
        source_env=source_env,
        interactive=interactive,
        correlation=correlation,
        **kwargs,
    )
    return preflight.evaluate(
        profile=PROFILE_LOCAL_CONSTRAINED,
        request=request,
        correlation=correlation,
        interactive=interactive,
    )


__all__ = [
    "ACTION_CANCEL",
    "ACTION_CONTINUE_WITHOUT_PROXY",
    "ACTION_REFUSE",
    "ACTION_SELECT_ENDPOINT",
    "ACTION_START_PROXY",
    "ACTION_SWITCH_PROFILE",
    "ACTION_USE_EXISTING",
    "ProxyPreflight",
    "ProxyPreflightError",
    "ProxyPreflightResult",
    "run_isolated_proxy_preflight",
    "run_local_proxy_preflight",
]
