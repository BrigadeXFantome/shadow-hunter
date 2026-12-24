#!/usr/bin/env python3
"""Loopback HTTP console for read-only pentx mission observation snapshots."""

from __future__ import annotations

import argparse
import hmac
import json
import socket
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from approval_api import ApprovalAuthError, is_loopback, load_token, resolve_token_path
from observation_service import (
    REPORT_ALLOWLIST,
    REPORT_FILES,
    ObservationError,
    ObservationService,
)


DEFAULT_PORT = 8766
DEFAULT_BIND = "127.0.0.1"
MAX_REPORT_BYTES = 32 * 1024 * 1024
UI_DIR = SCRIPT_DIR / "observation_ui"
REPORT_CONTENT_TYPES = {
    "html": "text/html; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "sarif": "application/json; charset=utf-8",
    "json": "application/json; charset=utf-8",
}
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class ObservationServer:
    """Serves the read-only observatory UI, snapshot API, and reports on loopback."""

    def __init__(
        self,
        mission_dir: Any,
        *,
        bind: str = DEFAULT_BIND,
        port: int = DEFAULT_PORT,
        rate_limit_per_minute: int = 120,
        token_path: Optional[Any] = None,
        clock: Optional[Any] = None,
        ui_dir: Optional[Any] = None,
    ):
        self.bind = str(bind or DEFAULT_BIND)
        if not is_loopback(self.bind):
            raise ValueError(
                "observatory must bind to a loopback address "
                "(127.0.0.1, ::1 or localhost)"
            )
        self.port = int(port)
        self.rate_limit_per_minute = max(0, int(rate_limit_per_minute))
        self.token_path = resolve_token_path(token_path)
        self.ui_dir = Path(ui_dir) if ui_dir is not None else UI_DIR
        self.service = ObservationService(mission_dir, clock=clock)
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
    def url(self) -> str:
        host, port = self.address
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{port}"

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
            server_version = "pentx-observatory/1"
            sys_version = ""
            protocol_version = "HTTP/1.1"
            timeout = 15

            def log_request(self, code: Any = "-", size: Any = "-") -> None:
                method = getattr(self, "command", "") or ""
                path = urlsplit(getattr(self, "path", "") or "").path
                sys.stderr.write(
                    f"[observatory] {self.address_string()} "
                    f"{method} {path} {code}\n"
                )

            def log_message(self, fmt: str, *args: Any) -> None:
                message = fmt % args
                expected = api._token
                if expected:
                    message = message.replace(expected, "[REDACTED]")
                sys.stderr.write(f"[observatory] {message}\n")

            def _security_headers(
                self,
                *,
                csp: str = APP_CSP,
            ) -> Dict[str, str]:
                return {
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy": csp,
                }

            def _send_bytes(
                self,
                status: int,
                body: bytes,
                content_type: str,
                *,
                headers: Optional[Dict[str, str]] = None,
                csp: str = APP_CSP,
                include_body: bool = True,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                merged = self._security_headers(csp=csp)
                merged.update(headers or {})
                for name, value in merged.items():
                    self.send_header(name, value)
                self.send_header("Connection", "close")
                self.end_headers()
                if include_body and body:
                    self.wfile.write(body)
                self.close_connection = True

            def _send_json(
                self,
                status: int,
                payload: Dict[str, Any],
                *,
                headers: Optional[Dict[str, str]] = None,
            ) -> None:
                body = json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                    allow_nan=False,
                ).encode("utf-8")
                self._send_bytes(
                    status,
                    body,
                    "application/json; charset=utf-8",
                    headers=headers,
                )

            def _unauthorized(self) -> None:
                self._send_json(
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
                if not candidate or not hmac.compare_digest(
                    candidate.encode("utf-8"),
                    expected.encode("utf-8"),
                ):
                    self._unauthorized()
                    return False
                return True

            def _rate_limit(self) -> bool:
                if api.allow_request(self.client_address[0]):
                    return True
                self._send_json(429, {"error": "rate limit exceeded"})
                return False

            def _serve_static(self, route: str) -> None:
                filename, content_type = STATIC_FILES[route]
                path = api.ui_dir / filename
                try:
                    if path.is_symlink() or not path.is_file():
                        self._send_json(404, {"error": "not found"})
                        return
                    body = path.read_bytes()
                except OSError:
                    self._send_json(404, {"error": "not found"})
                    return
                self._send_bytes(200, body, content_type)

            def _serve_report(self, name: str) -> None:
                if name not in REPORT_ALLOWLIST:
                    self._send_json(404, {"error": "not found"})
                    return
                path = api.service.out_dir / name
                try:
                    if path.is_symlink() or not path.is_file():
                        self._send_json(404, {"error": "not found"})
                        return
                    if path.stat().st_size > MAX_REPORT_BYTES:
                        self._send_json(413, {"error": "report too large"})
                        return
                    body = path.read_bytes()
                except OSError:
                    self._send_json(404, {"error": "not found"})
                    return
                fmt = next(
                    (item_fmt for item_name, _, item_fmt in REPORT_FILES if item_name == name),
                    "json",
                )
                content_type = REPORT_CONTENT_TYPES.get(
                    fmt, "application/octet-stream"
                )
                self._send_bytes(
                    200,
                    body,
                    content_type,
                    csp=REPORT_CSP,
                    headers={"Content-Disposition": f'inline; filename="{name}"'},
                )

            def _snapshot(self) -> None:
                try:
                    payload = api.service.build_snapshot()
                except ObservationError as exc:
                    message = str(exc) or "mission state unavailable"
                    status = 404 if "not found" in message.lower() else 500
                    self._send_json(status, {"error": message})
                    return
                except Exception:
                    self._send_json(500, {"error": "observation failed"})
                    return
                try:
                    self._send_json(200, payload)
                except (TypeError, ValueError):
                    self._send_json(500, {"error": "observation failed"})

            def do_GET(self) -> None:
                if not self._rate_limit():
                    return
                parsed = urlsplit(self.path)
                path = parsed.path or "/"
                if path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "service": "pentx-observatory",
                            "version": "1",
                            "auth": "bearer",
                            "read_only": True,
                        },
                    )
                    return
                if path in STATIC_FILES:
                    self._serve_static(path)
                    return
                if not self._require_auth():
                    return
                if path == "/api/snapshot":
                    self._snapshot()
                    return
                prefix = "/reports/"
                if path.startswith(prefix):
                    self._serve_report(path[len(prefix):])
                    return
                self._send_json(404, {"error": "not found"})

            def _method_not_allowed(self) -> None:
                include_body = getattr(self, "command", "") != "HEAD"
                if include_body:
                    self._send_json(
                        405,
                        {"error": "method not allowed"},
                        headers={"Allow": "GET"},
                    )
                    return
                body = b'{"error":"method not allowed"}'
                self._send_bytes(
                    405,
                    body,
                    "application/json; charset=utf-8",
                    headers={"Allow": "GET"},
                    include_body=False,
                )

            def do_POST(self) -> None:
                self._method_not_allowed()

            def do_PUT(self) -> None:
                self._method_not_allowed()

            def do_PATCH(self) -> None:
                self._method_not_allowed()

            def do_DELETE(self) -> None:
                self._method_not_allowed()

            def do_OPTIONS(self) -> None:
                self._method_not_allowed()

            def do_HEAD(self) -> None:
                self._method_not_allowed()

            def do_TRACE(self) -> None:
                self._method_not_allowed()

            def do_CONNECT(self) -> None:
                self._method_not_allowed()

        return Handler

    def start(self) -> "ObservationServer":
        if self.httpd is not None:
            raise RuntimeError("observatory server already started")
        if not is_loopback(self.bind):
            raise ValueError("observatory must bind to a loopback address")
        self._token = load_token(self.token_path)
        server_cls = (
            _IPv6ThreadingHTTPServer if ":" in self.bind else ThreadingHTTPServer
        )
        httpd = server_cls((self.bind, self.port), self._handler_class())
        httpd.daemon_threads = True
        self.httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            name="pentx-observatory",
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


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only loopback observatory for a pentx mission"
    )
    parser.add_argument(
        "--mission-dir",
        required=True,
        help="mission directory or output root containing mission/state.json",
    )
    parser.add_argument("--bind", default=DEFAULT_BIND, help="loopback bind address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=120,
        help="requests per minute per client (default: 120; 0 disables)",
    )
    parser.add_argument("--token-file", default=None)
    args = parser.parse_args(argv)
    if not is_loopback(args.bind):
        parser.error("observatory must bind to a loopback address")

    try:
        ObservationService(args.mission_dir).build_snapshot()
    except ObservationError as exc:
        print(f"[observatory] {exc}", file=sys.stderr)
        return 1
    try:
        server = ObservationServer(
            args.mission_dir,
            bind=args.bind,
            port=args.port,
            rate_limit_per_minute=args.rate_limit,
            token_path=args.token_file,
        )
        server.start()
    except ApprovalAuthError as exc:
        print(f"[observatory] {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, ObservationError) as exc:
        print(f"[observatory] cannot start: {exc}", file=sys.stderr)
        return 1
    print(f"[observatory] listening on {server.url}", file=sys.stderr)
    print(f"[observatory] mission: {server.service.out_dir}", file=sys.stderr)
    print(
        f"[observatory] bearer token required (token file: {server.token_path})",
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
