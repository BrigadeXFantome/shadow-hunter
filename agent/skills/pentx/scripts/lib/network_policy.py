#!/usr/bin/env python3
"""Opt-in process-wide network and subprocess restrictions for Pentx."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import socket
import subprocess
import threading
from typing import Any, Callable, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

NORMAL = "normal"
OFFLINE = "offline"
LOOPBACK_ONLY = "loopback-only"

VALID_MODES = (NORMAL, LOOPBACK_ONLY, OFFLINE)
_RESTRICTION_RANK = {NORMAL: 0, LOOPBACK_ONLY: 1, OFFLINE: 2}

_POLICY_LOCK = threading.RLock()
_ACTIVE_MODE = NORMAL


class NetworkPolicyError(PermissionError):
    """Raised when network or subprocess access violates the active policy."""


def normalize_mode(mode: Any) -> str:
    if mode is None:
        return NORMAL
    value = str(mode).strip().lower()
    if value not in VALID_MODES:
        raise ValueError(
            f"unknown network policy mode {mode!r}; "
            f"expected one of {', '.join(VALID_MODES)}"
        )
    return value


def current_mode() -> str:
    with _POLICY_LOCK:
        return _ACTIVE_MODE


def subprocess_blocked() -> bool:
    return current_mode() != NORMAL


def _denied(operation: str, target: Any, mode: str) -> NetworkPolicyError:
    return NetworkPolicyError(
        f"network policy '{mode}' blocked {operation} for {target!r}"
    )


def _normalize_host(host: Any) -> Optional[str]:
    if isinstance(host, bytes):
        host = host.decode("utf-8", errors="replace")
    if host is None:
        return None
    try:
        value = str(host).strip().lower()
    except Exception:
        return None
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    value = value.rstrip(".")
    return value or None


def is_loopback_host(host: Any) -> bool:
    value = _normalize_host(host)
    if value is None:
        return False
    if value == "localhost":
        return True
    candidate = value.split("%", 1)[0]
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


def _address_host(address: Any) -> Any:
    if isinstance(address, (tuple, list)) and address:
        return address[0]
    return address


def check_host(host: Any, operation: str = "network access") -> None:
    mode = current_mode()
    if mode == NORMAL:
        return
    if mode == OFFLINE:
        raise _denied(operation, host, mode)
    if not is_loopback_host(host):
        raise _denied(operation, host, mode)


def check_address(address: Any, operation: str = "network access") -> None:
    mode = current_mode()
    if mode == NORMAL:
        return
    host = _address_host(address)
    if mode == OFFLINE or not is_loopback_host(host):
        raise _denied(operation, address, mode)


def check_url(url: Any, operation: str = "HTTP request") -> None:
    mode = current_mode()
    if mode == NORMAL:
        return
    if mode == OFFLINE:
        raise _denied(operation, url, mode)
    parsed = urlparse(str(url or ""))
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise _denied(operation, url, mode)
    if not is_loopback_host(parsed.hostname):
        raise _denied(operation, url, mode)


def check_subprocess(command: Any = None) -> None:
    mode = current_mode()
    if mode == NORMAL:
        return
    suffix = "" if command is None else f": {command!r}"
    raise NetworkPolicyError(
        f"network policy '{mode}' blocked subprocess execution{suffix}"
    )


def _install_guards() -> Callable[[], None]:
    patches: List[Tuple[Any, str, Any]] = []

    def patch(obj: Any, name: str, factory: Callable[[Any], Any]) -> None:
        if not hasattr(obj, name):
            return
        original = getattr(obj, name)
        setattr(obj, name, factory(original))
        patches.append((obj, name, original))

    def restore() -> None:
        for obj, name, original in reversed(patches):
            setattr(obj, name, original)

    def wrap_dns(original: Any) -> Callable[..., Any]:
        def guarded(host: Any = "", *args: Any, **kwargs: Any) -> Any:
            check_host(host, "DNS lookup")
            return original(host, *args, **kwargs)

        return guarded

    def wrap_getaddrinfo(original: Any) -> Callable[..., Any]:
        def guarded(host: Any, *args: Any, **kwargs: Any) -> Any:
            check_host(host, "DNS lookup")
            return original(host, *args, **kwargs)

        return guarded

    def wrap_nameinfo(original: Any) -> Callable[..., Any]:
        def guarded(sockaddr: Any, *args: Any, **kwargs: Any) -> Any:
            check_address(sockaddr, "reverse DNS lookup")
            return original(sockaddr, *args, **kwargs)

        return guarded

    def wrap_create_connection(original: Any) -> Callable[..., Any]:
        def guarded(address: Any, *args: Any, **kwargs: Any) -> Any:
            check_address(address, "connect")
            return original(address, *args, **kwargs)

        return guarded

    def wrap_socket_address(original: Any, operation: str) -> Callable[..., Any]:
        def guarded(self: Any, address: Any, *args: Any, **kwargs: Any) -> Any:
            check_address(address, operation)
            return original(self, address, *args, **kwargs)

        return guarded

    def wrap_sendto(original: Any) -> Callable[..., Any]:
        def guarded(self: Any, data: Any, *args: Any, **kwargs: Any) -> Any:
            address = kwargs.get("address")
            if address is None and args:
                address = args[-1]
            check_address(address, "sendto")
            return original(self, data, *args, **kwargs)

        return guarded

    def wrap_process_launch(original: Any) -> Callable[..., Any]:
        def guarded(*args: Any, **kwargs: Any) -> Any:
            command = args[0] if args else kwargs.get("args")
            check_subprocess(command)
            return original(*args, **kwargs)

        return guarded

    try:
        for name in (
            "gethostbyname",
            "gethostbyname_ex",
            "gethostbyaddr",
            "getfqdn",
        ):
            patch(socket, name, wrap_dns)
        patch(socket, "getaddrinfo", wrap_getaddrinfo)
        patch(socket, "getnameinfo", wrap_nameinfo)
        patch(socket, "create_connection", wrap_create_connection)
        patch(
            socket.socket,
            "connect",
            lambda original: wrap_socket_address(original, "connect"),
        )
        patch(
            socket.socket,
            "connect_ex",
            lambda original: wrap_socket_address(original, "connect_ex"),
        )
        patch(socket.socket, "sendto", wrap_sendto)

        patch(subprocess, "run", wrap_process_launch)
        patch(subprocess, "Popen", wrap_process_launch)
        for name in (
            "system",
            "popen",
            "fork",
            "forkpty",
            "posix_spawn",
            "posix_spawnp",
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
            "execl",
            "execle",
            "execlp",
            "execlpe",
            "execv",
            "execve",
            "execvp",
            "execvpe",
        ):
            patch(os, name, wrap_process_launch)
    except Exception:
        restore()
        raise
    return restore


@contextlib.contextmanager
def network_policy(mode: Any) -> Iterator[str]:
    """Activate a policy for the duration of the context.

    Nested contexts may tighten but never relax the active restriction.
    """
    global _ACTIVE_MODE
    requested = normalize_mode(mode)
    restore: Optional[Callable[[], None]] = None
    with _POLICY_LOCK:
        previous = _ACTIVE_MODE
        if _RESTRICTION_RANK[requested] >= _RESTRICTION_RANK[previous]:
            effective = requested
        else:
            effective = previous
        if previous == NORMAL and effective != NORMAL:
            restore = _install_guards()
        _ACTIVE_MODE = effective
    try:
        yield effective
    finally:
        with _POLICY_LOCK:
            _ACTIVE_MODE = previous
            if restore is not None:
                restore()
