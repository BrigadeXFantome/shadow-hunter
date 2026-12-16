#!/usr/bin/env python3
"""Loopback HTTP API for the pentx human approval journal.

The API binds to loopback only and requires an operator bearer token stored at
``~/.pentx/token`` with ``0600`` permissions for approval reads and mutations;
the health endpoint remains public.  Decisions are written to the same
fail-closed ledger the gate reads: malformed or tampered history is reported as
an integrity error and terminal decisions cannot be rewritten.  Tokens are
never logged, returned in errors, or accepted from URLs/environment variables.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import secrets
import socket
import stat
import sys
import tempfile
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union
from urllib.parse import parse_qs, unquote, urlsplit

from approvals import (
    ApprovalConflict,
    ApprovalError,
    ApprovalIntegrityError,
    ApprovalLedger,
    ApprovalNotFound,
)


MAX_BODY_BYTES = 16 * 1024
MAX_LIST_RESULTS = 200
DEFAULT_PORT = 8765
ALLOWED_DECISIONS = frozenset({"approve", "deny"})
DEFAULT_TOKEN_DIR = ".pentx"
DEFAULT_TOKEN_FILENAME = "token"
TOKEN_PERMISSIONS = 0o600


class ApprovalAuthError(ValueError):
    """Raised when the local approval API token is missing or unsafe."""


def default_token_path() -> Path:
    return Path.home() / DEFAULT_TOKEN_DIR / DEFAULT_TOKEN_FILENAME


def resolve_token_path(token_path: Optional[Union[str, Path]] = None) -> Path:
    if token_path is None or str(token_path) == "":
        return default_token_path()
    return Path(token_path).expanduser()


def load_token(token_path: Optional[Union[str, Path]] = None) -> str:
    path = resolve_token_path(token_path)
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise ApprovalAuthError(
            f"approval API token missing at {path}; run: pentx auth init"
        ) from exc
    except OSError as exc:
        raise ApprovalAuthError(
            f"cannot inspect approval API token at {path}: {exc.strerror or exc}; "
            "run: pentx auth init"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ApprovalAuthError(
            f"approval API token at {path} must be a regular file; "
            "run: pentx auth init --rotate"
        )
    mode = stat.S_IMODE(info.st_mode)
    if mode != TOKEN_PERMISSIONS:
        raise ApprovalAuthError(
            f"approval API token at {path} must have permissions 0600 "
            f"(found {mode:04o}); run: chmod 600 {path} or "
            "pentx auth init --rotate"
        )
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ApprovalAuthError(
            f"cannot read approval API token at {path}; "
            "run: pentx auth init --rotate"
        ) from exc
    token = raw.strip()
    if not token or "\n" in token or "\r" in token:
        raise ApprovalAuthError(
            f"approval API token at {path} is empty or malformed; "
            "run: pentx auth init --rotate"
        )
    return token


def init_token(
    token_path: Optional[Union[str, Path]] = None,
    *,
    rotate: bool = False,
) -> Path:
    path = resolve_token_path(token_path)
    if path.exists() or path.is_symlink():
        if not rotate:
            raise ApprovalAuthError(
                f"approval API token already exists at {path}; "
                "run: pentx auth init --rotate"
            )
        try:
            info = path.lstat()
        except OSError as exc:
            raise ApprovalAuthError(
                f"cannot inspect approval API token at {path}: "
                f"{exc.strerror or exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ApprovalAuthError(
                f"approval API token path {path} is not a regular file; "
                "remove it manually and run: pentx auth init"
            )
    parent = path.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink() or not parent.is_dir():
            raise ApprovalAuthError(
                f"approval API token directory {parent} is not a directory"
            )
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise ApprovalAuthError(
            f"cannot prepare approval API token directory {parent}: "
            f"{exc.strerror or exc}"
        ) from exc

    token = secrets.token_urlsafe(32)
    fd = -1
    tmp_name: Optional[str] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".token-", dir=str(parent))
        os.fchmod(fd, TOKEN_PERMISSIONS)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
        os.chmod(path, TOKEN_PERMISSIONS)
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise ApprovalAuthError(
            f"cannot write approval API token at {path}: {exc.strerror or exc}"
        ) from exc
    return path


def is_loopback(host: str) -> bool:
    value = str(host or "").strip().lower()
    if value in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class ApprovalApiServer:
    def __init__(
        self,
        ledger: ApprovalLedger,
        *,
        bind: str = "127.0.0.1",
        port: int = DEFAULT_PORT,
        rate_limit_per_minute: int = 120,
        operator: str = "api-operator",
        source: str = "http",
        token_path: Optional[Union[str, Path]] = None,
    ):
        self.ledger = ledger
        self.bind = str(bind or "127.0.0.1")
        if not is_loopback(self.bind):
            raise ValueError(
                "approval API must bind to a loopback address "
                "(127.0.0.1, ::1 or localhost)"
            )
        self.port = int(port)
        self.rate_limit_per_minute = max(0, int(rate_limit_per_minute))
        self.operator = str(operator or "api-operator")
        self.source = str(source or "http")
        self.token_path = resolve_token_path(token_path)
        self._token: Optional[str] = None
        self._rate_lock = threading.Lock()
        self._rate_hits: Dict[str, deque] = {}
        self.httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def address(self) -> Tuple[str, int]:
        if self.httpd is None:
            return self.bind, self.port
        host, port = self.httpd.server_address[:2]
        return str(host), int(port)

    @property
    def scheme(self) -> str:
        return "http"

    @property
    def url(self) -> str:
        host, port = self.address
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"{self.scheme}://{host}:{port}"

    def allow_request(self, address: str) -> bool:
        limit = self.rate_limit_per_minute
        if limit <= 0:
            return True
        now = time.monotonic()
        with self._rate_lock:
            hits = self._rate_hits.setdefault(str(address), deque())
            while hits and now - hits[0] >= 60.0:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True

    def _handler_class(self):
        api = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "pentx-approval/3"
            sys_version = ""
            protocol_version = "HTTP/1.1"

            def log_request(self, code: Any = "-", size: Any = "-") -> None:
                method = getattr(self, "command", "") or ""
                path = urlsplit(getattr(self, "path", "") or "").path
                sys.stderr.write(
                    f"[approval-api] {self.address_string()} "
                    f"{method} {path} {code}\n"
                )

            def log_message(self, fmt: str, *args: Any) -> None:
                message = fmt % args
                expected = api._token
                if expected:
                    message = message.replace(expected, "[REDACTED]")
                sys.stderr.write(f"[approval-api] {message}\n")

            def _send(
                self,
                status: int,
                payload: Dict[str, Any],
                headers: Optional[Dict[str, str]] = None,
            ) -> None:
                body = json.dumps(
                    payload, sort_keys=True, separators=(",", ":"), default=str
                ).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def _unauthorized(self) -> None:
                self._send(
                    401,
                    {"error": "unauthorized"},
                    headers={"WWW-Authenticate": "Bearer"},
                )

            def _require_auth(self) -> bool:
                values = self.headers.get_all("Authorization") or []
                if len(values) != 1:
                    self._unauthorized()
                    return False
                parts = str(values[0]).strip().split(None, 1)
                if len(parts) != 2 or parts[0].lower() != "bearer":
                    self._unauthorized()
                    return False
                candidate = parts[1].strip()
                try:
                    expected = load_token(api.token_path)
                except ApprovalAuthError:
                    self._unauthorized()
                    return False
                api._token = expected
                if not candidate:
                    self._unauthorized()
                    return False
                if not hmac.compare_digest(
                    candidate.encode("utf-8"),
                    expected.encode("utf-8"),
                ):
                    self._unauthorized()
                    return False
                return True

            def _rate_limit(self) -> bool:
                if api.allow_request(self.client_address[0]):
                    return True
                self._send(429, {"error": "rate limit exceeded"})
                return False

            def _read_json(self) -> Optional[Dict[str, Any]]:
                content_type = str(self.headers.get("Content-Type", ""))
                if "application/json" not in content_type.lower():
                    self._send(415, {"error": "content-type must be application/json"})
                    return None
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send(400, {"error": "invalid content-length"})
                    return None
                if length <= 0 or length > MAX_BODY_BYTES:
                    self._send(400, {"error": "invalid request body size"})
                    return None
                raw = self.rfile.read(length)
                try:
                    payload = json.loads(raw.decode())
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send(400, {"error": "invalid JSON body"})
                    return None
                if not isinstance(payload, dict):
                    self._send(400, {"error": "JSON body must be an object"})
                    return None
                return payload

            def _send_error(self, exc: Exception) -> None:
                if isinstance(exc, ApprovalIntegrityError):
                    status = 500
                elif isinstance(exc, ApprovalNotFound):
                    status = 404
                elif isinstance(exc, ApprovalConflict):
                    status = 409
                elif isinstance(exc, ApprovalError):
                    status = 400
                elif isinstance(exc, ValueError):
                    status = 400
                else:
                    status = 500
                self._send(status, {"error": str(exc) or type(exc).__name__})

            def do_GET(self) -> None:
                if not self._rate_limit():
                    return
                parsed = urlsplit(self.path)
                path = parsed.path.rstrip("/") or "/"
                if path == "/v1/health":
                    self._send(
                        200,
                        {
                            "status": "ok",
                            "service": "pentx-approval",
                            "version": "3",
                            "auth": "bearer",
                        },
                    )
                    return
                if not self._require_auth():
                    return
                try:
                    if path == "/v1/approvals":
                        query = parse_qs(parsed.query)
                        status = (query.get("status") or [""])[0] or None
                        mission_id = (query.get("mission_id") or [""])[0] or None
                        kind = (query.get("kind") or [""])[0] or None
                        rows = api.ledger.list(
                            status=status,
                            mission_id=mission_id,
                            kind=kind,
                        )
                        self._send(
                            200,
                            {
                                "approvals": [
                                    request.to_dict()
                                    for request in rows[:MAX_LIST_RESULTS]
                                ],
                                "count": min(len(rows), MAX_LIST_RESULTS),
                            },
                        )
                        return
                    prefix = "/v1/approvals/"
                    if path.startswith(prefix):
                        approval_id = unquote(path[len(prefix):])
                        if not approval_id or "/" in approval_id:
                            self._send(404, {"error": "not found"})
                            return
                        request = api.ledger.get(approval_id)
                        if request is None:
                            self._send(404, {"error": "approval not found"})
                            return
                        request.status = request.effective_status(api.ledger.clock())
                        self._send(200, {"approval": request.to_dict()})
                        return
                    self._send(404, {"error": "not found"})
                except Exception as exc:
                    self._send_error(exc)

            def do_POST(self) -> None:
                if not self._rate_limit():
                    return
                if not self._require_auth():
                    return
                parsed = urlsplit(self.path)
                parts = [part for part in parsed.path.split("/") if part]
                if len(parts) != 4 or parts[0] != "v1" or parts[1] != "approvals":
                    self._send(404, {"error": "not found"})
                    return
                approval_id, action = unquote(parts[2]), parts[3]
                if action not in ("decision", "revoke"):
                    self._send(404, {"error": "not found"})
                    return
                payload = self._read_json()
                if payload is None:
                    return
                operator = str(payload.get("operator") or api.operator)[:80]
                try:
                    if action == "revoke":
                        request = api.ledger.revoke(
                            approval_id,
                            actor=operator,
                            source=api.source,
                            reason=str(payload.get("reason", ""))[:1000],
                        )
                    else:
                        decision = str(payload.get("decision", "")).strip().lower()
                        if decision not in ALLOWED_DECISIONS:
                            self._send(
                                400,
                                {"error": "decision must be approve or deny"},
                            )
                            return
                        request = api.ledger.decide(
                            approval_id,
                            decision,
                            actor=operator,
                            source=api.source,
                            reason=str(payload.get("reason", ""))[:1000],
                            metadata={"remote": self.client_address[0]},
                        )
                    request.status = request.effective_status(api.ledger.clock())
                    self._send(
                        200,
                        {
                            "status": request.status,
                            "approval": request.to_dict(),
                        },
                    )
                except Exception as exc:
                    self._send_error(exc)

            def do_PUT(self) -> None:
                self._send(405, {"error": "method not allowed"})

            def do_DELETE(self) -> None:
                self._send(405, {"error": "method not allowed"})

        return Handler

    def start(self) -> "ApprovalApiServer":
        if self.httpd is not None:
            raise RuntimeError("approval API server already started")
        if not is_loopback(self.bind):
            raise ValueError("approval API must bind to a loopback address")
        self._token = load_token(self.token_path)
        server_cls = (
            _IPv6ThreadingHTTPServer
            if ":" in self.bind
            else ThreadingHTTPServer
        )
        httpd = server_cls((self.bind, self.port), self._handler_class())
        httpd.daemon_threads = True
        self.httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            name="pentx-approval-api",
            daemon=True,
        )
        self._thread.start()
        return self

    def wait(self, timeout: Optional[float] = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def stop(self) -> None:
        if self.httpd is None:
            return
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.httpd = None
        self._token = None
        self._thread = None


def _validate_transport(args: argparse.Namespace) -> None:
    if not is_loopback(args.bind):
        raise ValueError(
            "approval API must bind to a loopback address "
            "(127.0.0.1, ::1 or localhost); remote access is not supported"
        )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Loopback HTTP approval journal for pentx missions"
    )
    parser.add_argument("--ledger", required=True, help="approvals.jsonl path")
    parser.add_argument("--bind", default="127.0.0.1", help="loopback bind address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=120,
        help="requests per minute per client (default: 120; 0 disables)",
    )
    parser.add_argument("--operator", default="api-operator", help="decision actor name")
    parser.add_argument("--source", default="http", help="decision source label")
    parser.add_argument(
        "--token-file",
        default=None,
        help="approval token path (default: ~/.pentx/token)",
    )
    args = parser.parse_args(argv)

    try:
        _validate_transport(args)
    except ValueError as exc:
        parser.error(str(exc))

    ledger = ApprovalLedger(args.ledger)
    server = ApprovalApiServer(
        ledger,
        bind=args.bind,
        port=args.port,
        rate_limit_per_minute=args.rate_limit,
        operator=args.operator,
        source=args.source,
        token_path=args.token_file,
    )
    try:
        server.start()
    except ApprovalAuthError as exc:
        print(f"[approval-api] {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[approval-api] cannot bind {args.bind}:{args.port}: {exc}", file=sys.stderr)
        return 1
    print(f"[approval-api] listening on {server.url}", file=sys.stderr)
    print(f"[approval-api] ledger: {ledger.path}", file=sys.stderr)
    print(
        f"[approval-api] bearer token required (token file: {server.token_path})",
        file=sys.stderr,
    )
    try:
        server.wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
