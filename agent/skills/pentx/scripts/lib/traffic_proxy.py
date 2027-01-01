#!/usr/bin/env python3
"""Mandatory local traffic proxy and scope policy for ADR-0020 (E2b)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import os
import select
import socket
import socketserver
import stat
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, Union, cast

from network_evidence import (
    DECISION_ALLOW,
    DECISION_DENY,
    NetworkEvidenceError,
    NetworkEvidenceLog,
    redact_header_names,
)
from scope_resolver import ScopeResolver, canonical_host


PROXY_VERSION = "pentx-local-proxy/1"
PROXY_BIND_HOST = "127.0.0.1"
PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
PROXY_NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
PROXY_URL_ENV = "PENTX_NETWORK_PROXY"
HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_SUPPORTED_REQUEST_METHODS = HTTP_METHODS + ("TRACE",)
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_IO_TIMEOUT = 30.0
DEFAULT_RATE_LIMIT_PER_SECOND = 50.0
DEFAULT_MAX_CONCURRENCY = 16
DEFAULT_MAX_RATE_BURST = 100
DEFAULT_POLICY_HASH = hashlib.sha256(
    b"pentx-scope-version-traffic-policy-v1"
).hexdigest()
_MAX_HEADER_LINE = 65536
_MAX_HEADER_COUNT = 128
_MAX_CHUNK_LINE = 4096

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class TrafficProxyError(RuntimeError):
    """Base error for proxy operation."""


class ProxyStartupError(TrafficProxyError):
    """Raised when the proxy cannot start in a fail-closed state."""


class ProxyPolicyError(TrafficProxyError):
    """Raised when production scope policy cannot be evaluated safely."""


class ProxyStopError(TrafficProxyError):
    """Raised when proxy shutdown fails."""


class _ScopeChangedError(TrafficProxyError):
    """Internal signal: active scope changed before forwarding."""


@dataclass(frozen=True)
class ProxyRequest:
    host: str
    port: int
    protocol: str
    method: str
    header_names: Tuple[str, ...] = ()
    mission_id: str = ""
    branch_id: str = ""
    action_id: str = ""
    request_id: str = ""
    actor: Any = "mission-controller"
    scope_version: Optional[int] = None
    scope_version_hash: str = ""


@dataclass
class ProxyDecision:
    allowed: bool
    canonical_host: str
    pinned_ip: str = ""
    reason_code: str = "allowed"
    reason: str = ""
    scope_version: int = 0
    scope_version_hash: str = ""
    scope_policy_hash: str = ""
    policy_hash: str = ""
    mission_id: str = ""
    branch_id: str = ""
    action_id: str = ""
    request_id: str = ""
    actor: Any = None
    rate_limit_outcome: str = "not_evaluated"
    budget_outcome: str = "not_evaluated"
    budget_reservation_id: str = ""


@dataclass(frozen=True)
class ProxySnapshot:
    status: str
    healthy: bool
    running: bool
    url: str
    port: int
    evidence_path: str
    failure_reason: str
    requests_allowed: int
    requests_denied: int
    requests_failed: int
    active_connections: int
    unix_socket_path: str = ""


def _normalize_policy_hash(value: Any, *, name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ProxyPolicyError(f"{name} is required")
    if len(text) == 64 and all(char in "0123456789abcdef" for char in text):
        return text
    if text.startswith("sha256:") and len(text) == 71:
        digest = text[len("sha256:"):]
        if all(char in "0123456789abcdef" for char in digest):
            return digest
    raise ProxyPolicyError(f"{name} must be a SHA-256 digest")


def _select_pinned(addresses: Sequence[str]) -> str:
    parsed: List[Any] = []
    for raw in addresses:
        try:
            address = ipaddress.ip_address(str(raw))
        except ValueError:
            continue
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        parsed.append(address)
    if not parsed:
        return ""
    for address in parsed:
        if address.version == 4:
            return address.compressed
    return parsed[0].compressed


def system_dns_lookup(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    addresses: List[str] = []
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError, TypeError):
            continue
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.compressed not in addresses:
            addresses.append(address.compressed)
    return addresses


class ScopeTrafficPolicy:
    """Evaluate active immutable ScopeVersion policy before forwarding traffic."""

    def __init__(
        self,
        scope_store: Any,
        *,
        mission_id: str,
        branch_id: str,
        resolver: Optional[Callable[[str], Any]] = None,
        policy_hash: Optional[str] = None,
        allowed_methods: Iterable[str] = HTTP_METHODS,
    ):
        if not str(mission_id or "").strip():
            raise ProxyPolicyError("mission_id is required for proxy policy")
        if not str(branch_id or "").strip():
            raise ProxyPolicyError("branch_id is required for proxy policy")
        self.scope_store = scope_store
        self.mission_id = str(mission_id)
        self.branch_id = str(branch_id)
        self.resolver = resolver
        self.policy_hash = _normalize_policy_hash(
            policy_hash or DEFAULT_POLICY_HASH,
            name="policy_hash",
        )
        self.allowed_methods = frozenset(
            str(method).upper() for method in allowed_methods
        )
        self._last_version: Any = None
        self._lock = threading.RLock()
        self._load_current_version()

    def _active_version(self) -> Any:
        store = self.scope_store
        if store is None:
            raise ProxyPolicyError("scope version store is unavailable")
        if hasattr(store, "initialized") and not bool(store.initialized):
            raise ProxyPolicyError("scope version store is not initialized")
        version = store.current_version()
        if version is None:
            raise ProxyPolicyError("active scope version is unavailable")
        if getattr(version, "mission_id", None) != self.mission_id:
            raise ProxyPolicyError("active scope version mission mismatch")
        if getattr(version, "branch_id", None) != self.branch_id:
            raise ProxyPolicyError("active scope version branch mismatch")
        if not getattr(version, "content_hash", ""):
            raise ProxyPolicyError("active scope version has no content hash")
        if not getattr(version, "policy_hash", ""):
            raise ProxyPolicyError("active scope version has no policy hash")
        return version

    def _load_current_version(self) -> Any:
        version = self._active_version()
        with self._lock:
            self._last_version = version
        return version

    def _decision_for_version(
        self,
        version: Any,
        request: ProxyRequest,
        *,
        allowed: bool,
        reason_code: str,
        reason: str,
        pinned_ip: str = "",
    ) -> ProxyDecision:
        return ProxyDecision(
            allowed=allowed,
            canonical_host=str(getattr(request, "host", "") or ""),
            pinned_ip=pinned_ip,
            reason_code=reason_code,
            reason=reason,
            scope_version=int(getattr(version, "version", 0) or 0),
            scope_version_hash=str(getattr(version, "content_hash", "") or ""),
            scope_policy_hash=str(getattr(version, "policy_hash", "") or ""),
            policy_hash=self.policy_hash,
            mission_id=self.mission_id,
            branch_id=self.branch_id,
            action_id=str(getattr(request, "action_id", "") or ""),
            request_id=str(getattr(request, "request_id", "") or ""),
            actor=getattr(request, "actor", "mission-controller"),
        )

    def _resolve_host(self, host: str) -> Any:
        resolver = self.resolver or system_dns_lookup
        try:
            addresses = resolver(host)
        except Exception:
            return {"addresses": []}
        if isinstance(addresses, Mapping):
            return addresses
        if isinstance(addresses, str):
            return {"addresses": [addresses]}
        try:
            return {"addresses": [str(item) for item in addresses]}
        except TypeError:
            return {"addresses": []}

    def evaluate(self, request: ProxyRequest) -> ProxyDecision:
        with self._lock:
            cached_version = self._last_version
        try:
            version = self._load_current_version()
        except Exception as exc:
            if cached_version is None:
                raise ProxyPolicyError(str(exc)) from exc
            return self._decision_for_version(
                cached_version,
                request,
                allowed=False,
                reason_code="scope_unavailable",
                reason="active scope version cannot be verified",
            )

        canonical = canonical_host(getattr(request, "host", ""))
        if not canonical or canonical != str(getattr(request, "host", "")):
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="target_invalid",
                reason="target host is not canonical",
            )
        mission_id = str(getattr(request, "mission_id", "") or "")
        branch_id = str(getattr(request, "branch_id", "") or "")
        action_id = str(getattr(request, "action_id", "") or "")
        request_id = str(getattr(request, "request_id", "") or "")
        if not mission_id or not branch_id or not action_id or not request_id:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="missing_correlation",
                reason="mission, branch, action, and request correlation are required",
            )
        if mission_id != version.mission_id or branch_id != version.branch_id:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="correlation_mismatch",
                reason="proxy request correlation does not match active scope version",
            )
        requested_version = getattr(request, "scope_version", None)
        requested_hash = str(
            getattr(request, "scope_version_hash", "") or ""
        )
        if requested_version is not None and int(requested_version) != int(version.version):
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="scope_version_mismatch",
                reason="proxy request scope version does not match active scope",
            )
        if requested_hash and requested_hash != str(version.content_hash):
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="scope_version_hash_mismatch",
                reason="proxy request scope hash does not match active scope",
            )
        method = str(getattr(request, "method", "") or "").upper()
        if method not in self.allowed_methods and method != "CONNECT":
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="method_not_allowed",
                reason=f"HTTP method {method or 'unknown'} is not allowed",
            )
        protocol = str(getattr(request, "protocol", "") or "").lower()
        if protocol not in tuple(getattr(version, "protocols", ()) or ()):
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="protocol_not_allowed",
                reason=f"protocol {protocol or 'unknown'} is not in active scope",
            )
        try:
            port = int(getattr(request, "port", 0) or 0)
        except (TypeError, ValueError):
            port = 0
        if port not in tuple(int(item) for item in (getattr(version, "ports", ()) or ())):
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="port_not_allowed",
                reason=f"port {port} is not in active scope",
            )
        mandate = {
            "mandate_id": str(version.mandate_id),
            "mission_id": str(version.mission_id),
            "policy_version": str(version.policy_version),
            "policy_hash": str(version.policy_hash),
            "scope_roots": [dict(item) for item in version.roots],
            "scope_exclusions": list(version.excluded or ()),
        }
        policy = {
            "policy_version": str(version.policy_version),
            "epoch": 0,
        }
        try:
            resolver = ScopeResolver.from_mandate(
                mandate,
                policy=policy,
                resolver=self._resolve_host,
                allow_unresolved=False,
                mode="active",
            )
            resolution = resolver.resolve(
                canonical,
                action="ACTIVE",
                active=True,
                mandate=mandate,
                policy=policy,
            )
        except Exception:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="scope_evaluation_error",
                reason="scope resolution failed closed",
            )
        if not resolution.allowed:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code=resolution.reason_code or "scope_denied",
                reason=resolution.reason or "target is outside the active scope",
            )
        if resolution.canonical_host and resolution.canonical_host != canonical:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="target_canonicalization_mismatch",
                reason="scope resolution changed the canonical target",
            )
        pinned = _select_pinned(resolution.pinned_ips)
        if not pinned:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="scope_unresolved",
                reason="scope resolution produced no pinned address",
            )
        try:
            rechecked = self._active_version()
        except Exception:
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="scope_changed",
                reason="active scope version changed during evaluation",
            )
        if (
            int(rechecked.version) != int(version.version)
            or str(rechecked.content_hash) != str(version.content_hash)
        ):
            return self._decision_for_version(
                version,
                request,
                allowed=False,
                reason_code="scope_changed",
                reason="active scope version changed during evaluation",
            )
        return self._decision_for_version(
            version,
            request,
            allowed=True,
            reason_code="scope_allowed",
            reason=f"target matched scope version {version.version}",
            pinned_ip=pinned,
        )

    def recheck(self, decision: ProxyDecision) -> bool:
        if not decision.allowed:
            return True
        try:
            version = self._active_version()
        except Exception:
            return False
        return (
            int(version.version) == int(decision.scope_version)
            and str(version.content_hash) == str(decision.scope_version_hash)
            and self.mission_id == decision.mission_id
            and self.branch_id == decision.branch_id
        )


class TokenBucket:
    def __init__(self, rate_per_second: float, burst: int):
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        self.rate = float(rate_per_second)
        self.capacity = float(burst)
        self.tokens = float(burst)
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def take(self, tokens: float = 1.0) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self.updated)
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.updated = now
            if self.tokens + 1e-9 < tokens:
                return False
            self.tokens -= tokens
            return True


class _ProxyHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    owner: "LocalTrafficProxy"

    def __init__(self, server_address: Tuple[str, int], owner: "LocalTrafficProxy"):
        self.owner = owner
        super().__init__(server_address, _ProxyRequestHandler)


class _ProxyUnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 16
    owner: "LocalTrafficProxy"

    def __init__(self, socket_path: str, owner: "LocalTrafficProxy"):
        self.owner = owner
        super().__init__(socket_path, _ProxyRequestHandler)

    def server_bind(self) -> None:
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()


class _ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PentXProxy/1.0"
    sys_version = ""
    rbufsize = 0
    timeout = DEFAULT_IO_TIMEOUT

    @property
    def owner(self) -> "LocalTrafficProxy":
        return cast(Any, self.server).owner

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _handle_http(self) -> None:
        self.owner._handle_http(self)

    def do_GET(self) -> None:
        self._handle_http()

    def do_HEAD(self) -> None:
        self._handle_http()

    def do_POST(self) -> None:
        self._handle_http()

    def do_PUT(self) -> None:
        self._handle_http()

    def do_PATCH(self) -> None:
        self._handle_http()

    def do_DELETE(self) -> None:
        self._handle_http()

    def do_OPTIONS(self) -> None:
        self._handle_http()

    def do_TRACE(self) -> None:
        self._handle_http()

    def do_CONNECT(self) -> None:
        self.owner._handle_connect(self)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._handle_http
        raise AttributeError(name)


class LocalTrafficProxy:
    """Embedded loopback HTTP/HTTPS proxy with durable pre-forward evidence."""

    def __init__(
        self,
        evidence: Any,
        *,
        mission_id: str,
        branch_id: str,
        policy: Any,
        actor: Any = "mission-controller",
        action_id: str = "",
        request_id: str = "",
        scope_version: Optional[int] = None,
        scope_version_hash: str = "",
        context_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        upstream_proxy: Optional[str] = None,
        connector: Optional[Callable[[str, int], socket.socket]] = None,
        budget: Optional[Any] = None,
        rate_limit_per_second: Optional[float] = DEFAULT_RATE_LIMIT_PER_SECOND,
        rate_burst: int = DEFAULT_MAX_RATE_BURST,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        io_timeout: float = DEFAULT_IO_TIMEOUT,
        on_failure: Optional[Callable[[str, str], None]] = None,
        unix_socket_path: Optional[Union[str, Path]] = None,
    ):
        if not str(mission_id or "").strip():
            raise ProxyStartupError("mission_id is required")
        if not str(branch_id or "").strip():
            raise ProxyStartupError("branch_id is required")
        self.mission_id = str(mission_id)
        self.branch_id = str(branch_id)
        self.actor = actor
        base_action_id = str(action_id or "").strip()
        base_request_id = str(request_id or "").strip()
        base_scope_version = scope_version
        self._base_context: Dict[str, Any] = {
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "action_id": base_action_id,
            "request_id": base_request_id,
            "actor": actor,
            "scope_version": base_scope_version,
            "scope_version_hash": str(scope_version_hash or ""),
        }
        self.context_provider = context_provider
        self.policy = policy
        self.connector = connector
        self.budget = budget
        self.connect_timeout = max(0.1, float(connect_timeout))
        self.io_timeout = max(0.1, float(io_timeout))
        self.max_concurrency = max(1, int(max_concurrency))
        self.on_failure = on_failure
        if isinstance(evidence, NetworkEvidenceLog):
            self.evidence = evidence
            if evidence.mission_id and evidence.mission_id != self.mission_id:
                raise ProxyStartupError("evidence log belongs to another mission")
            if evidence.branch_id and evidence.branch_id != self.branch_id:
                raise ProxyStartupError("evidence log belongs to another branch")
        else:
            try:
                self.evidence = NetworkEvidenceLog(
                    Path(evidence),
                    mission_id=self.mission_id,
                    branch_id=self.branch_id,
                )
            except NetworkEvidenceError as exc:
                raise ProxyStartupError(f"network evidence is unavailable: {exc}") from exc
        self._rate_limiter = (
            TokenBucket(float(rate_limit_per_second), int(rate_burst))
            if rate_limit_per_second is not None
            else None
        )
        self._concurrency = threading.BoundedSemaphore(self.max_concurrency)
        self._upstream_proxy = self._parse_upstream_proxy(upstream_proxy)
        self._lock = threading.RLock()
        self._action_contexts: List[Dict[str, Any]] = []
        self._server: Optional[_ProxyHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._unix_socket_path = (
            None if unix_socket_path is None else Path(unix_socket_path)
        )
        self._unix_server: Optional[_ProxyUnixServer] = None
        self._unix_thread: Optional[threading.Thread] = None
        self._stopping = False
        self._running = False
        self._failure_reason = ""
        self._failure_code = ""
        self._active_sockets: set = set()
        self._active_count = 0
        self._requests_allowed = 0
        self._requests_denied = 0
        self._requests_failed = 0
        self._env_snapshot: Optional[Dict[str, str]] = None

    def __repr__(self) -> str:
        state = "running" if self._running else "stopped"
        return f"<LocalTrafficProxy {state} port={self.port}>"

    def _parse_upstream_proxy(
        self,
        upstream_proxy: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        if not upstream_proxy:
            return None
        try:
            parsed = urllib.parse.urlsplit(str(upstream_proxy))
            port = parsed.port or 80
        except ValueError as exc:
            raise ProxyStartupError("upstream proxy URL is invalid") from exc
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            raise ProxyStartupError("upstream proxy must be an http:// URL")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ProxyStartupError("upstream proxy URL must not contain a path")
        if port < 1 or port > 65535:
            raise ProxyStartupError("upstream proxy port is invalid")
        authorization = ""
        if parsed.username is not None:
            username = urllib.parse.unquote(parsed.username)
            password = urllib.parse.unquote(parsed.password or "")
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode(
                "ascii"
            )
            authorization = f"Basic {token}"
        return {
            "host": parsed.hostname,
            "port": int(port),
            "authorization": authorization,
        }

    @property
    def port(self) -> int:
        server = self._server
        if server is None:
            return 0
        return int(server.server_address[1])

    @property
    def url(self) -> str:
        port = self.port
        return f"http://{PROXY_BIND_HOST}:{port}" if port else ""

    @property
    def running(self) -> bool:
        return self._running

    @property
    def failure_reason(self) -> str:
        with self._lock:
            return self._failure_reason

    def _failure(self, code: str, reason: str, *, trip: bool) -> None:
        callback = None
        with self._lock:
            if trip and not self._failure_reason:
                self._failure_reason = reason
                self._failure_code = code
                callback = self.on_failure
                sockets = list(self._active_sockets)
            else:
                sockets = []
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if callback is not None:
            try:
                callback(code, reason)
            except Exception:
                pass

    def trip_failure(self, reason: str, *, code: str = "proxy_integrity_error") -> None:
        self._failure(code, reason, trip=True)

    def _register_socket(self, sock: socket.socket) -> None:
        with self._lock:
            if self._failure_reason:
                raise TrafficProxyError("proxy is in a failed state")
            if sock not in self._active_sockets:
                self._active_sockets.add(sock)
                self._active_count += 1

    def _unregister_socket(self, sock: socket.socket) -> None:
        with self._lock:
            if sock in self._active_sockets:
                self._active_sockets.discard(sock)
                self._active_count = max(0, self._active_count - 1)

    def _current_context(self) -> Dict[str, Any]:
        context = dict(self._base_context)
        if self.context_provider is not None:
            try:
                provided = self.context_provider()
            except Exception:
                provided = {}
            if isinstance(provided, Mapping):
                for key in (
                    "mission_id",
                    "branch_id",
                    "action_id",
                    "request_id",
                    "actor",
                    "scope_version",
                    "scope_version_hash",
                ):
                    if key in provided and provided[key] is not None:
                        context[key] = provided[key]
        with self._lock:
            if self._action_contexts:
                context.update(self._action_contexts[-1])
        context["mission_id"] = self.mission_id
        context["branch_id"] = self.branch_id
        return context

    @contextlib.contextmanager
    def action_scope(
        self,
        *,
        action_id: str,
        request_id: str,
        actor: Any = None,
        scope_version: Optional[int] = None,
        scope_version_hash: str = "",
    ) -> Iterator[None]:
        if not str(action_id or "").strip():
            raise ValueError("action_id is required")
        if not str(request_id or "").strip():
            raise ValueError("request_id is required")
        context = {
            "action_id": str(action_id),
            "request_id": str(request_id),
            "scope_version": scope_version,
            "scope_version_hash": str(scope_version_hash or ""),
        }
        if actor is not None:
            context["actor"] = actor
        with self._lock:
            self._action_contexts.append(context)
        try:
            yield
        finally:
            with self._lock:
                if self._action_contexts:
                    self._action_contexts.pop()

    def _bind_unix_server(self) -> Optional[_ProxyUnixServer]:
        path = self._unix_socket_path
        if path is None:
            return None
        raw = str(path)
        if not raw or any(char in raw for char in ("\x00", "\n", "\r")):
            raise ProxyStartupError("unix proxy socket path is invalid")
        if len(raw.encode("utf-8")) > 103:
            raise ProxyStartupError("unix proxy socket path is too long")
        if path.is_symlink():
            raise ProxyStartupError("unix proxy socket path must not be a symlink")
        if path.exists():
            raise ProxyStartupError("unix proxy socket path already exists")
        parent = path.parent
        if parent.is_symlink():
            raise ProxyStartupError("unix proxy runtime directory must not be a symlink")
        try:
            if not parent.exists():
                parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            parent_info = parent.lstat()
        except OSError as exc:
            raise ProxyStartupError(
                f"cannot prepare unix proxy runtime directory: {exc}"
            ) from exc
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ProxyStartupError("unix proxy runtime directory is not a directory")
        if stat.S_IMODE(parent_info.st_mode) & 0o077:
            raise ProxyStartupError(
                "unix proxy runtime directory must be private (0700)"
            )
        try:
            server = _ProxyUnixServer(raw, self)
        except OSError as exc:
            raise ProxyStartupError(f"cannot bind unix proxy socket: {exc}") from exc
        try:
            os.chmod(raw, 0o600)
        except OSError as exc:
            try:
                server.server_close()
            except Exception:
                pass
            try:
                path.unlink()
            except OSError:
                pass
            raise ProxyStartupError(f"cannot secure unix proxy socket: {exc}") from exc
        return server

    def start(self) -> "LocalTrafficProxy":
        with self._lock:
            if self._running:
                return self
            if self._failure_reason:
                raise ProxyStartupError(self._failure_reason)
        health = self.evidence.health()
        if not health.get("healthy"):
            detail = "; ".join(health.get("errors", [])) or str(
                health.get("failure_reason", "unhealthy")
            )
            self._failure("evidence_unhealthy", detail, trip=True)
            raise ProxyStartupError(f"network evidence is unhealthy: {detail}")
        try:
            server = _ProxyHTTPServer((PROXY_BIND_HOST, 0), self)
        except OSError as exc:
            raise ProxyStartupError(f"cannot bind local traffic proxy: {exc}") from exc
        try:
            unix_server = self._bind_unix_server()
        except Exception:
            try:
                server.server_close()
            except Exception:
                pass
            raise
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="pentx-traffic-proxy",
            daemon=True,
        )
        unix_thread = (
            threading.Thread(
                target=unix_server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="pentx-traffic-proxy-unix",
                daemon=True,
            )
            if unix_server is not None
            else None
        )
        self._server = server
        self._thread = thread
        self._unix_server = unix_server
        self._unix_thread = unix_thread
        with self._lock:
            self._stopping = False
            self._running = True
        thread.start()
        if unix_thread is not None:
            unix_thread.start()
        return self

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            unix_server = self._unix_server
            unix_thread = self._unix_thread
            unix_path = self._unix_socket_path
            self._stopping = True
            self._running = False
            sockets = list(self._active_sockets)
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
        if unix_server is not None:
            try:
                unix_server.shutdown()
            except Exception:
                pass
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        for item in (server, unix_server):
            if item is not None:
                try:
                    item.server_close()
                except Exception:
                    pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        if unix_thread is not None and unix_thread.is_alive():
            unix_thread.join(timeout=5.0)
        if unix_server is not None and unix_path is not None:
            try:
                info = unix_path.lstat()
                if stat.S_ISSOCK(info.st_mode):
                    unix_path.unlink()
            except OSError:
                pass
        self._server = None
        self._thread = None
        self._unix_server = None
        self._unix_thread = None
        self.restore_environment()

    def __enter__(self) -> "LocalTrafficProxy":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def proxy_environment(
        self,
        existing: Optional[Mapping[str, str]] = None,
        *,
        bypass: str = "",
    ) -> Dict[str, str]:
        if not self.url:
            raise TrafficProxyError("proxy is not running")
        env = dict(os.environ if existing is None else existing)
        for key in PROXY_ENV_KEYS:
            env[key] = self.url
        for key in PROXY_NO_PROXY_KEYS:
            env[key] = str(bypass or "")
        env[PROXY_URL_ENV] = self.url
        return env

    def install_environment(self) -> Dict[str, str]:
        previous = dict(os.environ)
        updated = self.proxy_environment(previous)
        for key in list(PROXY_NO_PROXY_KEYS):
            if key not in updated:
                updated[key] = ""
        os.environ.clear()
        os.environ.update(updated)
        with self._lock:
            if self._env_snapshot is None:
                self._env_snapshot = previous
        return updated

    def restore_environment(self) -> None:
        with self._lock:
            previous = self._env_snapshot
            self._env_snapshot = None
        if previous is None:
            return
        os.environ.clear()
        os.environ.update(previous)

    def _decide(
        self,
        request: ProxyRequest,
    ) -> ProxyDecision:
        try:
            evaluator = getattr(self.policy, "evaluate", None)
            if not callable(evaluator):
                evaluator = self.policy
            if not callable(evaluator):
                raise ProxyPolicyError("policy is not callable")
            decision = evaluator(request)
        except Exception as exc:
            self._failure(
                "policy_unavailable",
                f"proxy policy failed closed: {type(exc).__name__}",
                trip=True,
            )
            raise TrafficProxyError("proxy policy is unavailable") from exc
        if isinstance(decision, Mapping):
            try:
                decision = ProxyDecision(**dict(decision))
            except Exception as exc:
                self._failure(
                    "policy_invalid",
                    "proxy policy returned an invalid decision",
                    trip=True,
                )
                raise TrafficProxyError("proxy policy decision is invalid") from exc
        if not isinstance(decision, ProxyDecision):
            self._failure(
                "policy_invalid",
                "proxy policy returned an unsupported decision type",
                trip=True,
            )
            raise TrafficProxyError("proxy policy decision is invalid")
        if not decision.canonical_host:
            decision.canonical_host = request.host
        if decision.canonical_host != request.host:
            self._failure(
                "policy_invalid",
                "proxy policy decision changed the canonical target",
                trip=True,
            )
            raise TrafficProxyError("proxy policy decision is invalid")
        if decision.allowed:
            try:
                pinned = ipaddress.ip_address(str(decision.pinned_ip))
            except ValueError as exc:
                self._failure(
                    "policy_invalid",
                    "proxy policy allowed a request without a pinned address",
                    trip=True,
                )
                raise TrafficProxyError("proxy policy decision is invalid") from exc
            if pinned.version == 6 and pinned.ipv4_mapped is not None:
                decision.pinned_ip = pinned.ipv4_mapped.compressed
            else:
                decision.pinned_ip = pinned.compressed
        return decision

    def _evidence_payload(
        self,
        request: ProxyRequest,
        decision: ProxyDecision,
        context: Mapping[str, Any],
        *,
        allowed: bool,
        reason_code: str,
        reason: str,
        rate_limit_outcome: str,
        budget_outcome: str,
        budget_reservation_id: str,
    ) -> Dict[str, Any]:
        request_id = str(context.get("request_id") or f"netreq_{uuid.uuid4().hex}")
        action_id = str(context.get("action_id") or "unattributed")
        actor = context.get("actor") or decision.actor or self.actor or "mission-controller"
        return {
            "proxy_version": PROXY_VERSION,
            "attempt_id": f"netatt_{uuid.uuid4().hex}",
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "actor": actor,
            "request_id": request_id,
            "action_id": action_id,
            "scope_version": decision.scope_version,
            "scope_version_hash": decision.scope_version_hash,
            "scope_policy_hash": decision.scope_policy_hash,
            "policy_hash": decision.policy_hash,
            "canonical_host": request.host,
            "port": request.port,
            "protocol": request.protocol,
            "pinned_ip": decision.pinned_ip if allowed else "",
            "decision": DECISION_ALLOW if allowed else DECISION_DENY,
            "reason_code": reason_code,
            "reason": reason,
            "rate_limit_outcome": rate_limit_outcome,
            "budget_outcome": budget_outcome,
            "budget_reservation_id": budget_reservation_id,
            "request_header_names": list(request.header_names),
        }

    def _record_policy_denial(
        self,
        request: ProxyRequest,
        decision: ProxyDecision,
        context: Mapping[str, Any],
        *,
        reason_code: Optional[str] = None,
        reason: Optional[str] = None,
        rate_limit_outcome: Optional[str] = None,
        budget_outcome: Optional[str] = None,
    ) -> None:
        payload = self._evidence_payload(
            request,
            decision,
            context,
            allowed=False,
            reason_code=reason_code or decision.reason_code or "policy_denied",
            reason=reason or decision.reason or "request denied by proxy policy",
            rate_limit_outcome=rate_limit_outcome or decision.rate_limit_outcome,
            budget_outcome=budget_outcome or decision.budget_outcome,
            budget_reservation_id="",
        )
        try:
            self.evidence.append_decision(payload)
        except Exception as exc:
            self.trip_failure(f"network evidence write failed: {exc}")
            raise TrafficProxyError("network evidence write failed") from exc
        with self._lock:
            self._requests_denied += 1

    def _reserve_budget(
        self,
        request: ProxyRequest,
        context: Mapping[str, Any],
    ) -> Tuple[Optional[str], str, bool]:
        if self.budget is None:
            return None, "not_configured", True
        try:
            reservation = self.budget.reserve(
                requests=1,
                concurrency=1,
                ttl_seconds=60.0,
                action=str(context.get("action_id", "") or ""),
                metadata={"source": "pentx-traffic-proxy"},
            )
        except Exception:
            return None, "denied", False
        reservation_id = str(
            getattr(reservation, "reservation_id", "")
            or getattr(reservation, "id", "")
            or ""
        )
        if not reservation_id:
            return None, "denied", False
        return reservation_id, "reserved", True

    def _finish_budget(self, reservation_id: str, *, settle: bool) -> None:
        if self.budget is None or not reservation_id:
            return
        try:
            if settle:
                self.budget.settle(reservation_id, requests=1)
            else:
                self.budget.release(reservation_id, reason="proxy_not_forwarded")
        except Exception:
            pass

    def _limit_denied(
        self,
        request: ProxyRequest,
        decision: ProxyDecision,
        context: Mapping[str, Any],
        *,
        reason_code: str,
        reason: str,
        rate_outcome: str,
        budget_outcome: str,
    ) -> None:
        self._record_policy_denial(
            request,
            decision,
            context,
            reason_code=reason_code,
            reason=reason,
            rate_limit_outcome=rate_outcome,
            budget_outcome=budget_outcome,
        )

    def _policy_recheck(self, decision: ProxyDecision) -> bool:
        checker = getattr(self.policy, "recheck", None)
        if not callable(checker):
            return True
        try:
            return bool(checker(decision))
        except Exception:
            return False

    def _evaluate_request(
        self,
        request: ProxyRequest,
        context: Mapping[str, Any],
    ) -> Tuple[ProxyDecision, Optional[str], Optional[str], Optional[int]]:
        decision = self._decide(request)
        if not decision.allowed:
            self._record_policy_denial(request, decision, context)
            return decision, None, None, None
        if not self._policy_recheck(decision):
            denied = ProxyDecision(
                **{
                    **decision.__dict__,
                    "allowed": False,
                    "pinned_ip": "",
                    "reason_code": "scope_changed",
                    "reason": "active scope version changed before forwarding",
                }
            )
            self._record_policy_denial(request, denied, context)
            return denied, None, None, None
        if self._rate_limiter is not None and not self._rate_limiter.take():
            self._limit_denied(
                request,
                decision,
                context,
                reason_code="rate_limited",
                reason="local proxy rate limit exceeded",
                rate_outcome="denied",
                budget_outcome="not_evaluated",
            )
            return decision, None, None, None
        if not self._concurrency.acquire(blocking=False):
            self._limit_denied(
                request,
                decision,
                context,
                reason_code="concurrency_limited",
                reason="local proxy concurrency limit exceeded",
                rate_outcome="denied_concurrency",
                budget_outcome="not_evaluated",
            )
            return decision, None, None, None
        reservation_id, budget_outcome, budget_ok = self._reserve_budget(
            request, context
        )
        if not budget_ok:
            self._concurrency.release()
            self._limit_denied(
                request,
                decision,
                context,
                reason_code="budget_exceeded",
                reason="risk budget denied proxy forwarding",
                rate_outcome="allowed",
                budget_outcome="denied",
            )
            return decision, None, None, None
        payload = self._evidence_payload(
            request,
            decision,
            context,
            allowed=True,
            reason_code=decision.reason_code or "allowed",
            reason=decision.reason or "request allowed by proxy policy",
            rate_limit_outcome="allowed" if self._rate_limiter is not None else "not_configured",
            budget_outcome=budget_outcome,
            budget_reservation_id=reservation_id or "",
        )
        try:
            decision_record = self.evidence.append_decision(payload)
        except Exception as exc:
            self._concurrency.release()
            self._finish_budget(reservation_id or "", settle=False)
            self.trip_failure(f"network evidence write failed: {exc}")
            raise TrafficProxyError("network evidence write failed") from exc
        with self._lock:
            self._requests_allowed += 1
        return decision, str(decision_record["attempt_id"]), reservation_id, 1

    def _finish_request(
        self,
        attempt_id: str,
        *,
        outcome: str,
        status_code: Optional[int],
        bytes_sent: int,
        bytes_received: int,
        duration_ms: float,
        reason_code: str,
        reason: str,
        response_header_names: Sequence[str],
        reservation_id: Optional[str],
        release_slot: bool,
    ) -> None:
        try:
            self.evidence.append_outcome(
                attempt_id,
                outcome=outcome,
                status_code=status_code,
                bytes_sent=bytes_sent,
                bytes_received=bytes_received,
                duration_ms=duration_ms,
                reason_code=reason_code,
                reason=reason,
                response_header_names=response_header_names,
            )
        except Exception as exc:
            self.trip_failure(f"network evidence outcome failed: {exc}")
            outcome = "failed"
        if outcome == "failed":
            with self._lock:
                self._requests_failed += 1
        if release_slot:
            self._concurrency.release()
        if reservation_id:
            self._finish_budget(
                reservation_id,
                settle=outcome in ("completed", "failed"),
            )

    def _open_target(self, pinned_ip: str, port: int) -> socket.socket:
        if self.connector is not None:
            sock = self.connector(pinned_ip, port)
            sock.settimeout(self.io_timeout)
            return sock
        address = ipaddress.ip_address(pinned_ip)
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.connect_timeout)
            sock.connect((address.compressed, int(port)))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(self.io_timeout)
        except OSError:
            sock.close()
            raise
        return sock

    def _open_upstream_proxy(self) -> socket.socket:
        if self._upstream_proxy is None:
            raise TrafficProxyError("upstream proxy is not configured")
        sock = socket.create_connection(
            (
                str(self._upstream_proxy["host"]),
                int(self._upstream_proxy["port"]),
            ),
            timeout=self.connect_timeout,
        )
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.io_timeout)
        return sock

    def _send_simple_response(
        self,
        handler: _ProxyRequestHandler,
        status: int,
        message: str,
    ) -> None:
        body = (message + "\n").encode("utf-8")[:512]
        try:
            handler.send_response(status)
            handler.send_header("Content-Type", "text/plain; charset=utf-8")
            handler.send_header("Content-Length", str(len(body)))
            handler.send_header("Connection", "close")
            handler.end_headers()
            if handler.command != "HEAD":
                handler.wfile.write(body)
                handler.wfile.flush()
        except OSError:
            pass
        handler.close_connection = True

    def _target_from_connect(self, raw_path: str) -> Tuple[str, int]:
        try:
            parsed = urllib.parse.urlsplit("//" + str(raw_path))
            hostname = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ValueError("invalid CONNECT authority") from exc
        if not hostname or port is None:
            raise ValueError("CONNECT requires host:port")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("CONNECT authority contains extra components")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("CONNECT authority must not contain credentials")
        host = canonical_host(hostname)
        if not host:
            raise ValueError("CONNECT host is not canonical")
        if port < 1 or port > 65535:
            raise ValueError("CONNECT port is invalid")
        return host, int(port)

    def _target_from_http(
        self,
        handler: _ProxyRequestHandler,
    ) -> Tuple[str, int, str]:
        raw = str(handler.path or "")
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError as exc:
            raise ValueError("invalid request target") from exc
        if parsed.scheme.lower() != "http":
            raise ValueError("plain HTTP proxy requests require an http:// target")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("request target must not contain credentials")
        if not parsed.hostname:
            raise ValueError("request target has no host")
        try:
            port = parsed.port or 80
        except ValueError as exc:
            raise ValueError("request target port is invalid") from exc
        if port < 1 or port > 65535:
            raise ValueError("request target port is invalid")
        host = canonical_host(parsed.hostname)
        if not host:
            raise ValueError("request target host is not canonical")
        host_header_values = handler.headers.get_all("Host") or []
        unique_host_headers = {item.strip() for item in host_header_values}
        if len(unique_host_headers) != 1:
            raise ValueError("exactly one Host header is required")
        try:
            header_url = urllib.parse.urlsplit(
                "//" + next(iter(unique_host_headers))
            )
            header_host = canonical_host(header_url.hostname or "")
            header_port = header_url.port or 80
        except ValueError as exc:
            raise ValueError("Host header is invalid") from exc
        if header_host != host or int(header_port) != int(port):
            raise ValueError("Host header does not match request target")
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        return host, int(port), target

    def _validate_request_framing(
        self,
        handler: _ProxyRequestHandler,
        headers: Any,
    ) -> Tuple[Optional[int], bool]:
        content_lengths = handler.headers.get_all("Content-Length") or []
        transfer_encodings = handler.headers.get_all("Transfer-Encoding") or []
        if content_lengths and transfer_encodings:
            raise ValueError("conflicting Content-Length and Transfer-Encoding")
        if content_lengths:
            values = [item.strip() for item in content_lengths if item.strip()]
            if not values or len(set(values)) != 1:
                raise ValueError("ambiguous Content-Length")
            value = values[0]
            if not value.isdigit():
                raise ValueError("invalid Content-Length")
            length = int(value)
            if length < 0 or length > 2**63 - 1:
                raise ValueError("invalid Content-Length")
            return length, False
        if transfer_encodings:
            values = [item.strip().lower() for item in transfer_encodings if item.strip()]
            if values != ["chunked"]:
                raise ValueError("unsupported Transfer-Encoding")
            return None, True
        return None, False

    def _copy_request_body(
        self,
        handler: _ProxyRequestHandler,
        upstream: socket.socket,
        content_length: Optional[int],
        chunked: bool,
        *,
        initial_sent: int = 0,
    ) -> int:
        sent = 0
        if content_length is not None:
            remaining = int(content_length)
            while remaining > 0:
                chunk = handler.rfile.read(min(65536, remaining))
                if not chunk:
                    raise ConnectionError("client closed during request body")
                self._send_all(upstream, chunk)
                sent += len(chunk)
                remaining -= len(chunk)
            return sent
        if chunked:
            while True:
                line = handler.rfile.readline(_MAX_CHUNK_LINE + 1)
                if not line or len(line) > _MAX_CHUNK_LINE:
                    raise ConnectionError("invalid chunk header")
                self._send_all(upstream, line)
                sent += len(line)
                size_text = line.strip().split(b";", 1)[0]
                try:
                    size = int(size_text, 16)
                except ValueError as exc:
                    raise ConnectionError("invalid chunk size") from exc
                if size < 0:
                    raise ConnectionError("invalid chunk size")
                if size == 0:
                    while True:
                        trailer = handler.rfile.readline(_MAX_HEADER_LINE + 1)
                        if not trailer or len(trailer) > _MAX_HEADER_LINE:
                            raise ConnectionError("invalid chunk trailer")
                        self._send_all(upstream, trailer)
                        sent += len(trailer)
                        if trailer in (b"\r\n", b"\n"):
                            break
                    return sent
                remaining = size + 2
                while remaining > 0:
                    chunk = handler.rfile.read(min(65536, remaining))
                    if not chunk:
                        raise ConnectionError("client closed during chunked body")
                    self._send_all(upstream, chunk)
                    sent += len(chunk)
                    remaining -= len(chunk)
        return sent

    def _send_all(self, sock: socket.socket, data: bytes) -> None:
        if data:
            sock.sendall(data)

    def _read_response_head(
        self,
        upstream_file: Any,
    ) -> Tuple[bytes, bytes, int, List[str]]:
        status_line = upstream_file.readline(_MAX_HEADER_LINE + 1)
        if not status_line or len(status_line) > _MAX_HEADER_LINE:
            raise ConnectionError("upstream returned no response status")
        parts = status_line.split(None, 2)
        if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
            raise ConnectionError("upstream response status is invalid")
        try:
            status_code = int(parts[1])
        except ValueError as exc:
            raise ConnectionError("upstream response status is invalid") from exc
        header_lines: List[bytes] = []
        header_names: List[str] = []
        total = len(status_line)
        for _ in range(_MAX_HEADER_COUNT + 1):
            line = upstream_file.readline(_MAX_HEADER_LINE + 1)
            if not line or len(line) > _MAX_HEADER_LINE:
                raise ConnectionError("upstream response headers are invalid")
            total += len(line)
            if total > 256 * 1024:
                raise ConnectionError("upstream response headers are too large")
            if line in (b"\r\n", b"\n"):
                header_lines.append(line)
                break
            header_lines.append(line)
            if b":" in line:
                name = line.split(b":", 1)[0].decode("latin-1", "replace").strip()
                if name:
                    header_names.append(name)
        else:
            raise ConnectionError("too many upstream response headers")
        return status_line, b"".join(header_lines), status_code, header_names

    def _forward_http_exchange(
        self,
        handler: _ProxyRequestHandler,
        client_socket: socket.socket,
        upstream_socket: socket.socket,
        target: str,
        canonical_host: str,
        port: int,
        *,
        proxy_authorization: str = "",
        absolute_form: bool = False,
    ) -> Tuple[int, int, int, List[str]]:
        method = str(handler.command or "").upper()
        content_length, chunked = self._validate_request_framing(handler, handler.headers)
        connection_tokens = set()
        for value in handler.headers.get_all("Connection") or []:
            for token in value.split(","):
                token = token.strip().lower()
                if token:
                    connection_tokens.add(token)
        lines = []
        if absolute_form:
            authority = (
                canonical_host
                if port == 80
                else f"{canonical_host}:{port}"
            )
            lines.append(f"{method} http://{authority}{target} HTTP/1.1\r\n")
        else:
            lines.append(f"{method} {target} HTTP/1.1\r\n")
        host_header = canonical_host if port == 80 else f"{canonical_host}:{port}"
        skip = {"host", "connection", "proxy-connection"}
        skip.update(_HOP_BY_HOP_HEADERS)
        skip.update(connection_tokens)
        lines.append(f"Host: {host_header}\r\n")
        for name, value in handler.headers.items():
            lowered = name.lower()
            if lowered in skip:
                if not (chunked and lowered == "transfer-encoding"):
                    continue
            if lowered == "expect":
                continue
            clean_name = name.replace("\r", "").replace("\n", "")
            clean_value = value.replace("\r", "").replace("\n", "")
            lines.append(f"{clean_name}: {clean_value}\r\n")
        lines.append("Connection: close\r\n")
        if proxy_authorization:
            lines.append(f"Proxy-Authorization: {proxy_authorization}\r\n")
        lines.append("\r\n")
        expect = handler.headers.get("Expect", "")
        if expect and expect.lower() != "100-continue":
            raise ValueError("unsupported Expect header")
        header_bytes = "".join(lines).encode("latin-1", "replace")
        self._send_all(upstream_socket, header_bytes)
        bytes_sent = len(header_bytes)
        if expect:
            handler.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            handler.wfile.flush()
        bytes_sent += self._copy_request_body(
            handler,
            upstream_socket,
            content_length,
            chunked,
        )
        upstream_file = upstream_socket.makefile("rb")
        try:
            status_line, header_block, status_code, header_names = (
                self._read_response_head(upstream_file)
            )
            bytes_received = len(status_line) + len(header_block)
            handler.wfile.write(status_line)
            handler.wfile.write(header_block)
            handler.wfile.flush()
            while True:
                chunk = upstream_file.read(65536)
                if not chunk:
                    break
                handler.wfile.write(chunk)
                bytes_received += len(chunk)
            handler.wfile.flush()
            return status_code, bytes_sent, bytes_received, header_names
        finally:
            try:
                upstream_file.close()
            except Exception:
                pass

    def _tunnel(
        self,
        client_socket: socket.socket,
        upstream_socket: socket.socket,
    ) -> Tuple[int, int]:
        client_socket.setblocking(False)
        upstream_socket.setblocking(False)
        bytes_sent = 0
        bytes_received = 0
        client_open = True
        upstream_open = True
        while client_open or upstream_open:
            readers = []
            if client_open:
                readers.append(client_socket)
            if upstream_open:
                readers.append(upstream_socket)
            if not readers:
                break
            readable, _, _ = select.select(readers, [], [], 0.25)
            if not readable:
                with self._lock:
                    if self._stopping or self._failure_reason:
                        raise ConnectionError("proxy stopping or failed")
                continue
            for source in readable:
                try:
                    chunk = source.recv(65536)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    raise ConnectionError("tunnel socket failed") from exc
                if source is client_socket:
                    if not chunk:
                        client_open = False
                        try:
                            upstream_socket.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    self._send_all_nonblocking(upstream_socket, chunk)
                    bytes_sent += len(chunk)
                else:
                    if not chunk:
                        upstream_open = False
                        try:
                            client_socket.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    self._send_all_nonblocking(client_socket, chunk)
                    bytes_received += len(chunk)
        return bytes_sent, bytes_received

    def _send_all_nonblocking(self, sock: socket.socket, data: bytes) -> None:
        view = memoryview(data)
        while view:
            try:
                sent = sock.send(view)
            except BlockingIOError:
                _, writable, _ = select.select([], [sock], [], 0.5)
                if not writable:
                    with self._lock:
                        if self._stopping or self._failure_reason:
                            raise ConnectionError("proxy stopping or failed")
                continue
            except OSError as exc:
                raise ConnectionError("tunnel send failed") from exc
            if sent <= 0:
                raise ConnectionError("tunnel send failed")
            view = view[sent:]

    def _prepare_connect_tunnel(
        self,
        upstream_socket: socket.socket,
        canonical_host: str,
        port: int,
        handler: _ProxyRequestHandler,
    ) -> Tuple[int, int, bytes]:
        if self._upstream_proxy is None:
            raise TrafficProxyError("upstream proxy is not configured")
        authority = (
            f"[{canonical_host}]" if ":" in canonical_host else canonical_host
        )
        if ":" in canonical_host:
            authority = f"{authority}:{port}"
        else:
            authority = f"{canonical_host}:{port}"
        lines = [
            f"CONNECT {authority} HTTP/1.1\r\n",
            f"Host: {authority}\r\n",
        ]
        if self._upstream_proxy.get("authorization"):
            lines.append(
                f"Proxy-Authorization: {self._upstream_proxy['authorization']}\r\n"
            )
        lines.append("\r\n")
        header_bytes = "".join(lines).encode("latin-1", "replace")
        self._send_all(upstream_socket, header_bytes)
        upstream_file = upstream_socket.makefile("rb")
        try:
            status_line, header_block, status_code, _ = self._read_response_head(
                upstream_file
            )
            response = status_line + header_block
            return status_code, len(header_bytes), response
        finally:
            try:
                upstream_file.close()
            except Exception:
                pass

    def _handle_http(self, handler: _ProxyRequestHandler) -> None:
        started = time.monotonic()
        handler.close_connection = True
        client_socket = handler.connection
        if self._failure_reason:
            self._send_simple_response(handler, 503, "proxy unavailable")
            return
        context = self._current_context()
        method = str(handler.command or "").upper()
        try:
            if method not in _SUPPORTED_REQUEST_METHODS:
                raise ValueError("unsupported HTTP method")
            if handler.headers.get("Upgrade"):
                raise ValueError("protocol upgrade is not supported")
            host, port, target = self._target_from_http(handler)
            self._validate_request_framing(handler, handler.headers)
            expect = handler.headers.get("Expect", "")
            if expect and expect.lower() != "100-continue":
                raise ValueError("unsupported Expect header")
        except ValueError as exc:
            request = ProxyRequest(
                host="invalid",
                port=1,
                protocol="http",
                method=method or "UNKNOWN",
                header_names=tuple(handler.headers.keys()),
                mission_id=self.mission_id,
                branch_id=self.branch_id,
                action_id=str(context.get("action_id", "") or ""),
                request_id=str(context.get("request_id", "") or ""),
                actor=context.get("actor", self.actor),
            )
            self._record_parse_denial(handler, request, context, str(exc))
            return
        header_names = tuple(handler.headers.keys())
        request = ProxyRequest(
            host=host,
            port=port,
            protocol="http",
            method=method,
            header_names=header_names,
            mission_id=self.mission_id,
            branch_id=self.branch_id,
            action_id=str(context.get("action_id", "") or ""),
            request_id=str(context.get("request_id", "") or ""),
            actor=context.get("actor", self.actor),
            scope_version=context.get("scope_version"),
            scope_version_hash=str(context.get("scope_version_hash", "") or ""),
        )
        try:
            decision, attempt_id, reservation_id, slot = self._evaluate_request(
                request, context
            )
        except TrafficProxyError:
            self._send_simple_response(handler, 503, "proxy unavailable")
            return
        if attempt_id is None:
            self._send_simple_response(
                handler,
                403 if decision.reason_code not in ("budget_exceeded", "rate_limited", "concurrency_limited") else 429,
                "request denied by proxy policy",
            )
            return
        upstream_socket: Optional[socket.socket] = None
        bytes_sent = 0
        bytes_received = 0
        response_names: List[str] = []
        status_code: Optional[int] = None
        outcome = "failed"
        reason_code = "connect_failed"
        reason = "target connection failed"
        try:
            try:
                if not self._policy_recheck(decision):
                    raise _ScopeChangedError()
                if self._upstream_proxy is not None:
                    upstream_socket = self._open_upstream_proxy()
                    absolute_form = True
                    proxy_auth = str(self._upstream_proxy.get("authorization") or "")
                else:
                    upstream_socket = self._open_target(decision.pinned_ip, port)
                    absolute_form = False
                    proxy_auth = ""
                if not self._policy_recheck(decision):
                    raise _ScopeChangedError()
                self._register_socket(client_socket)
                self._register_socket(upstream_socket)
                status_code, bytes_sent, bytes_received, response_names = (
                    self._forward_http_exchange(
                        handler,
                        client_socket,
                        upstream_socket,
                        target,
                        host,
                        port,
                        proxy_authorization=proxy_auth,
                        absolute_form=absolute_form,
                    )
                )
                outcome = "completed"
                reason_code = "forwarded"
                reason = "HTTP response relayed"
            except _ScopeChangedError:
                outcome = "failed"
                reason_code = "scope_changed"
                reason = "active scope version changed before forwarding"
                self._send_simple_response(handler, 503, "active scope changed")
            except ValueError as exc:
                outcome = "failed"
                reason_code = "request_invalid"
                reason = str(exc)[:256]
                self._send_simple_response(handler, 400, "invalid proxy request")
            except Exception:
                outcome = "failed"
                if self._stopping:
                    outcome = "interrupted"
                    reason_code = "proxy_shutdown"
                    reason = "proxy stopped while request was active"
                elif self._failure_reason:
                    reason_code = "proxy_failure"
                    reason = "proxy failed while request was active"
                else:
                    reason_code = "upstream_failed"
                    reason = "upstream exchange failed"
                self._send_simple_response(handler, 502, "upstream request failed")
        finally:
            if upstream_socket is not None:
                self._unregister_socket(upstream_socket)
                try:
                    upstream_socket.close()
                except OSError:
                    pass
            self._unregister_socket(client_socket)
            duration_ms = (time.monotonic() - started) * 1000.0
            self._finish_request(
                attempt_id,
                outcome=outcome,
                status_code=status_code,
                bytes_sent=bytes_sent,
                bytes_received=bytes_received,
                duration_ms=duration_ms,
                reason_code=reason_code,
                reason=reason,
                response_header_names=response_names,
                reservation_id=reservation_id,
                release_slot=bool(slot),
            )

    def _record_parse_denial(
        self,
        handler: _ProxyRequestHandler,
        request: ProxyRequest,
        context: Mapping[str, Any],
        detail: str,
    ) -> None:
        try:
            decision = self._decide(request)
        except TrafficProxyError:
            self._send_simple_response(handler, 503, "proxy unavailable")
            return
        decision = ProxyDecision(
            **{
                **decision.__dict__,
                "allowed": False,
                "pinned_ip": "",
                "reason_code": "request_invalid",
                "reason": detail[:256],
            }
        )
        try:
            self._record_policy_denial(request, decision, context)
        except TrafficProxyError:
            self._send_simple_response(handler, 503, "proxy unavailable")
            return
        self._send_simple_response(handler, 400, "invalid proxy request")

    def _handle_connect(self, handler: _ProxyRequestHandler) -> None:
        started = time.monotonic()
        handler.close_connection = True
        client_socket = handler.connection
        if self._failure_reason:
            self._send_simple_response(handler, 503, "proxy unavailable")
            return
        context = self._current_context()
        header_names = tuple(handler.headers.keys())
        try:
            host, port = self._target_from_connect(handler.path)
        except ValueError as exc:
            request = ProxyRequest(
                host="invalid",
                port=1,
                protocol="tcp",
                method="CONNECT",
                header_names=header_names,
                mission_id=self.mission_id,
                branch_id=self.branch_id,
                action_id=str(context.get("action_id", "") or ""),
                request_id=str(context.get("request_id", "") or ""),
                actor=context.get("actor", self.actor),
            )
            self._record_parse_denial(handler, request, context, str(exc))
            return
        protocol = "https" if int(port) == 443 else "tcp"
        request = ProxyRequest(
            host=host,
            port=port,
            protocol=protocol,
            method="CONNECT",
            header_names=header_names,
            mission_id=self.mission_id,
            branch_id=self.branch_id,
            action_id=str(context.get("action_id", "") or ""),
            request_id=str(context.get("request_id", "") or ""),
            actor=context.get("actor", self.actor),
            scope_version=context.get("scope_version"),
            scope_version_hash=str(context.get("scope_version_hash", "") or ""),
        )
        try:
            decision, attempt_id, reservation_id, slot = self._evaluate_request(
                request, context
            )
        except TrafficProxyError:
            self._send_simple_response(handler, 503, "proxy unavailable")
            return
        if attempt_id is None:
            self._send_simple_response(
                handler,
                403
                if decision.reason_code not in ("budget_exceeded", "rate_limited", "concurrency_limited")
                else 429,
                "request denied by proxy policy",
            )
            return
        upstream_socket: Optional[socket.socket] = None
        bytes_sent = 0
        bytes_received = 0
        status_code: Optional[int] = None
        response_names: List[str] = []
        outcome = "failed"
        reason_code = "connect_failed"
        reason = "target connection failed"
        try:
            try:
                if not self._policy_recheck(decision):
                    raise _ScopeChangedError()
                if self._upstream_proxy is not None:
                    upstream_socket = self._open_upstream_proxy()
                    if not self._policy_recheck(decision):
                        raise _ScopeChangedError()
                    proxy_status, handshake_sent, handshake_response = (
                        self._prepare_connect_tunnel(
                            upstream_socket, host, port, handler
                        )
                    )
                    bytes_sent += handshake_sent
                    bytes_received += len(handshake_response)
                    status_code = proxy_status
                    if proxy_status < 200 or proxy_status >= 300:
                        handler.wfile.write(handshake_response)
                        handler.wfile.flush()
                        outcome = "failed"
                        reason_code = "upstream_rejected"
                        reason = "upstream proxy rejected CONNECT"
                        return
                    if not self._policy_recheck(decision):
                        raise _ScopeChangedError()
                    handler.wfile.write(
                        b"HTTP/1.1 200 Connection Established\r\n"
                        b"Proxy-Agent: PentXProxy/1.0\r\n\r\n"
                    )
                    handler.wfile.flush()
                    status_code = 200
                else:
                    upstream_socket = self._open_target(decision.pinned_ip, port)
                    if not self._policy_recheck(decision):
                        raise _ScopeChangedError()
                    handler.wfile.write(
                        b"HTTP/1.1 200 Connection Established\r\n"
                        b"Proxy-Agent: PentXProxy/1.0\r\n\r\n"
                    )
                    handler.wfile.flush()
                    status_code = 200
                self._register_socket(client_socket)
                self._register_socket(upstream_socket)
                tunnel_sent, tunnel_received = self._tunnel(
                    client_socket, upstream_socket
                )
                bytes_sent += tunnel_sent
                bytes_received += tunnel_received
                outcome = "completed"
                reason_code = "tunnel_closed"
                reason = "CONNECT tunnel closed"
            except _ScopeChangedError:
                outcome = "failed"
                reason_code = "scope_changed"
                reason = "active scope version changed before forwarding"
                if status_code is None:
                    self._send_simple_response(handler, 503, "active scope changed")
            except Exception:
                outcome = "failed"
                if self._stopping:
                    outcome = "interrupted"
                    reason_code = "proxy_shutdown"
                    reason = "proxy stopped while tunnel was active"
                elif self._failure_reason:
                    reason_code = "proxy_failure"
                    reason = "proxy failed while tunnel was active"
                elif status_code is None:
                    reason_code = "connect_failed"
                    reason = "target connection failed"
                else:
                    reason_code = "tunnel_failed"
                    reason = "tunnel exchange failed"
                if status_code is None:
                    self._send_simple_response(handler, 502, "tunnel failed")
        finally:
            if upstream_socket is not None:
                self._unregister_socket(upstream_socket)
                try:
                    upstream_socket.close()
                except OSError:
                    pass
            self._unregister_socket(client_socket)
            duration_ms = (time.monotonic() - started) * 1000.0
            self._finish_request(
                attempt_id,
                outcome=outcome,
                status_code=status_code,
                bytes_sent=bytes_sent,
                bytes_received=bytes_received,
                duration_ms=duration_ms,
                reason_code=reason_code,
                reason=reason,
                response_header_names=response_names,
                reservation_id=reservation_id,
                release_slot=bool(slot),
            )

    def snapshot(self) -> ProxySnapshot:
        with self._lock:
            failed = bool(self._failure_reason)
            running = self._running
            active = self._active_count
            allowed = self._requests_allowed
            denied = self._requests_denied
            failed_requests = self._requests_failed
            failure_reason = self._failure_reason
            unix_socket = (
                str(self._unix_socket_path)
                if self._unix_socket_path is not None and self._unix_server is not None
                else ""
            )
        return ProxySnapshot(
            status="ok" if running and not failed else ("failed" if failed else "stopped"),
            healthy=running and not failed,
            running=running,
            url=self.url,
            port=self.port,
            evidence_path=str(self.evidence.path),
            failure_reason=failure_reason,
            requests_allowed=allowed,
            requests_denied=denied,
            requests_failed=failed_requests,
            active_connections=active,
            unix_socket_path=unix_socket,
        )

    def health(self) -> Dict[str, Any]:
        snapshot = self.snapshot()
        evidence_health = self.evidence.health()
        healthy = snapshot.healthy and bool(evidence_health.get("healthy"))
        return {
            **snapshot.__dict__,
            "healthy": healthy,
            "status": "ok" if healthy else "error",
            "evidence": evidence_health,
        }


def proxy_environment(
    proxy_url: str,
    existing: Optional[Mapping[str, str]] = None,
    *,
    bypass: str = "",
) -> Dict[str, str]:
    env = dict(os.environ if existing is None else existing)
    for key in PROXY_ENV_KEYS:
        env[key] = str(proxy_url)
    for key in PROXY_NO_PROXY_KEYS:
        env[key] = str(bypass or "")
    env[PROXY_URL_ENV] = str(proxy_url)
    return env


def active_proxy_url(env: Optional[Mapping[str, str]] = None) -> str:
    source = os.environ if env is None else env
    return str(
        source.get(PROXY_URL_ENV)
        or source.get("HTTPS_PROXY")
        or source.get("https_proxy")
        or source.get("HTTP_PROXY")
        or source.get("http_proxy")
        or ""
    ).strip()


__all__ = [
    "DEFAULT_POLICY_HASH",
    "HTTP_METHODS",
    "LocalTrafficProxy",
    "PROXY_VERSION",
    "ProxyDecision",
    "ProxyPolicyError",
    "ProxyRequest",
    "ProxySnapshot",
    "ProxyStartupError",
    "ProxyStopError",
    "ScopeTrafficPolicy",
    "TokenBucket",
    "TrafficProxyError",
    "active_proxy_url",
    "proxy_environment",
    "system_dns_lookup",
]
