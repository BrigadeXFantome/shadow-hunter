#!/usr/bin/env python3
"""Opt-in quasi-real loopback validation runner for the Pentx mission controller."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from findings_schema import redact_data, redact_text
from mandate import create_mandate, init_key, load_mandate, save_mandate, verify_mandate
from risk_gate import compute_policy_hash

SCHEMA_VERSION = "1.0"
REPORT_SCHEMA_KIND = "quasi_real_validation"
OPT_IN_ENV = "PENTX_QUASI_REAL_OPT_IN"
DEFAULT_REPORT_PATH = (
    SCRIPT_DIR / "output" / "quasi-real-validation" / "quasi-real-report.json"
)
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1"})
ALLOWED_TOOLS = ("nmap", "ffuf", "nikto")
LAB_SCOPE_ROOT = "localhost"
LAB_GOAL = "RECON"
LAB_MAX_TIER = 1
MANDATE_TTL_SECONDS = 2 * 60 * 60
MANDATE_BUDGET = {
    "requests": 10000,
    "concurrency": 1,
    "detection_score_max": 1.0,
}
PENTX_TIMEOUT_SECONDS = 900.0
LAB_READY_TIMEOUT_SECONDS = 8.0
MAX_REPORT_TAIL_CHARS = 4000
CORE_FILES = (
    "pentx.py",
    "lib/action_executor.py",
    "lib/action_registry.py",
    "lib/action_journal.py",
    "lib/mission.py",
    "lib/planner.py",
    "lib/phase_recon.py",
    "lib/phase_scan.py",
    "lib/phase_vuln.py",
    "lib/run_context.py",
    "lib/risk_gate.py",
    "lib/mandate.py",
    "lib/pentx_common.py",
    "lib/scope_context.py",
    "lib/scope_resolver.py",
    "lib/report_gen.py",
)


class QuasiRealValidationError(RuntimeError):
    pass


class OptInRequiredError(QuasiRealValidationError):
    pass


def _utc_now_text() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_loopback_host(host: Any) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="replace")
    text = str(host).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.rstrip(".").lower()
    return text in ("", *LOOPBACK_HOSTS)


def _is_loopback_url(url: Any, *, port: Optional[int] = None) -> bool:
    try:
        from urllib.parse import urlsplit

        parsed = urlsplit(str(url))
        effective_port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "http" or parsed.username or parsed.password:
        return False
    if not _is_loopback_host(parsed.hostname):
        return False
    if effective_port is None:
        return False
    if port is not None and effective_port != int(port):
        return False
    return True


def _write_text(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def _write_jsonl_log_header(path: Path) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.touch(mode=0o600, exist_ok=True)
    os.chmod(path, 0o600)


def _hash_core_files() -> Dict[str, str]:
    result: Dict[str, str] = {}
    for relative in CORE_FILES:
        path = SCRIPT_DIR / relative
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            result[relative] = ""
        else:
            result[relative] = f"sha256:{digest}"
    return result


def _snapshot_network_counters() -> Dict[str, Any]:
    entries: Dict[str, int] = {}
    try:
        from glob import glob

        for name in sorted(glob("/sys/class/net/*/statistics/rx_packets")):
            interface = Path(name).parent.parent.name
            tx_path = Path(name).parent / "tx_packets"
            rx = int(Path(name).read_text(encoding="ascii").strip())
            tx = int(tx_path.read_text(encoding="ascii").strip())
            entries[interface] = rx + tx
    except Exception as exc:
        return {"available": False, "detail": redact_text(str(exc))}
    if not entries:
        return {"available": False, "detail": "no interface counters readable"}
    return {"available": True, "total_packets": entries}


def _resolve_tool_paths(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    ambient = os.environ if env is None else env
    search_path = str(ambient.get("PATH", ""))
    resolved: Dict[str, str] = {}
    for name in ALLOWED_TOOLS:
        found = shutil.which(name, path=search_path)
        if not found:
            raise QuasiRealValidationError(f"required tool not found in PATH: {name}")
        path = Path(found).resolve()
        if not path.is_file() or not os.access(path, os.X_OK):
            raise QuasiRealValidationError(f"required tool is not executable: {path}")
        resolved[name] = str(path)
    return resolved


def _resolve_executable(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise QuasiRealValidationError(f"required executable not found: {name}")
    path = Path(found).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise QuasiRealValidationError(f"required executable is not executable: {path}")
    return str(path)


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_process(proc: Optional[subprocess.Popen[Any]], grace_seconds: float = 4.0) -> bool:
    if proc is None:
        return True
    if proc.poll() is not None:
        return True
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_seconds)
        return True
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass
    return proc.poll() is not None


GUARD_SOURCE = r'''import json
import os
import socket
import sys
import time

_GUARD_LOG = %GUARD_LOG%
_SAFE_BIN = os.path.realpath(%SAFE_BIN%)
_ALLOWED_TOOLS = ("nmap", "ffuf", "nikto")
_REAL_TOOLS = json.loads(%REAL_TOOLS_JSON%)


def _log_event(event, kind, target="", reason=""):
    entry = {
        "ts": round(time.time(), 3),
        "pid": os.getpid(),
        "event": str(event),
        "kind": str(kind),
        "target": str(target)[:512],
        "reason": str(reason)[:300],
    }
    line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
    try:
        fd = os.open(_GUARD_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except Exception:
        pass


def _block(kind, target, reason):
    _log_event("blocked", kind, target, reason)
    raise OSError(f"quasi-real guard blocked {kind}: {target}")


def _loopback_host(host):
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="replace")
    text = str(host).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.rstrip(".").lower()
    if text in ("", "localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return True
    try:
        import ipaddress

        return ipaddress.ip_address(text).is_loopback
    except Exception:
        return False


def _address_host(address):
    if isinstance(address, tuple) and address:
        return address[0]
    if isinstance(address, str):
        return address
    return address


_WRAPPER_TOOL = ""
_WRAPPER_REAL = ""
try:
    _argv0 = os.path.realpath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if os.path.dirname(_argv0) == _SAFE_BIN:
        _candidate = os.path.basename(_argv0)
        if _candidate in _ALLOWED_TOOLS:
            _WRAPPER_TOOL = _candidate
            _WRAPPER_REAL = os.path.realpath(str(_REAL_TOOLS.get(_candidate, "")))
except Exception:
    _WRAPPER_TOOL = ""
    _WRAPPER_REAL = ""

_log_event("init", "guard", _WRAPPER_TOOL or "process", "")

_real_getaddrinfo = socket.getaddrinfo
_real_gethostbyname = socket.gethostbyname
_real_gethostbyname_ex = socket.gethostbyname_ex
_real_getfqdn = socket.getfqdn
_real_gethostbyaddr = socket.gethostbyaddr
_real_getnameinfo = socket.getnameinfo
_real_create_connection = socket.create_connection
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_sendto = socket.socket.sendto
_real_sendmsg = socket.socket.sendmsg


def _getaddrinfo(host, *args, **kwargs):
    if not _loopback_host(host):
        _block("dns", host, "non-loopback host")
    return _real_getaddrinfo(host, *args, **kwargs)


def _gethostbyname(host):
    if not _loopback_host(host):
        _block("dns", host, "non-loopback host")
    return _real_gethostbyname(host)


def _gethostbyname_ex(host):
    if not _loopback_host(host):
        _block("dns", host, "non-loopback host")
    return _real_gethostbyname_ex(host)


def _getfqdn(name=""):
    if not _loopback_host(name):
        _block("dns", name, "non-loopback host")
    return _real_getfqdn(name)


def _gethostbyaddr(address):
    if not _loopback_host(address):
        _block("dns", address, "non-loopback address")
    return _real_gethostbyaddr(address)


def _getnameinfo(sockaddr, flags=0):
    host = sockaddr[0] if isinstance(sockaddr, tuple) and sockaddr else sockaddr
    if host is not None and not _loopback_host(host):
        _block("dns", host, "non-loopback address")
    return _real_getnameinfo(sockaddr, flags)


def _create_connection(address, *args, **kwargs):
    host = _address_host(address)
    if not _loopback_host(host):
        _block("connect", address, "non-loopback socket destination")
    return _real_create_connection(address, *args, **kwargs)


def _check_sockaddr(sock, address, kind):
    try:
        if sock.family == getattr(socket, "AF_UNIX", object()):
            return
    except Exception:
        pass
    host = _address_host(address)
    if host is not None and not _loopback_host(host):
        _block(kind, address, "non-loopback socket destination")


def _connect(sock_self, address):
    _check_sockaddr(sock_self, address, "connect")
    return _real_connect(sock_self, address)


def _connect_ex(sock_self, address):
    _check_sockaddr(sock_self, address, "connect")
    return _real_connect_ex(sock_self, address)


def _sendto(sock_self, data, *args, **kwargs):
    address = kwargs.get("address")
    if address is None and args:
        candidate = args[-1]
        if candidate is not None:
            address = candidate
    if address is not None:
        _check_sockaddr(sock_self, address, "sendto")
    return _real_sendto(sock_self, data, *args, **kwargs)


def _sendmsg(sock_self, *args, **kwargs):
    address = kwargs.get("address")
    if address is None and len(args) >= 4:
        address = args[3]
    if address is not None:
        _check_sockaddr(sock_self, address, "sendto")
    return _real_sendmsg(sock_self, *args, **kwargs)


socket.getaddrinfo = _getaddrinfo
socket.gethostbyname = _gethostbyname
socket.gethostbyname_ex = _gethostbyname_ex
socket.getfqdn = _getfqdn
socket.gethostbyaddr = _gethostbyaddr
socket.getnameinfo = _getnameinfo
socket.create_connection = _create_connection
socket.socket.connect = _connect
socket.socket.connect_ex = _connect_ex
socket.socket.sendto = _sendto
socket.socket.sendmsg = _sendmsg


def _allowed_wrapper(program):
    try:
        if isinstance(program, bytes):
            program = os.fsdecode(program)
        text = os.fspath(program)
        name = os.path.basename(text)
        if name not in _ALLOWED_TOOLS:
            return ""
        if "/" not in text:
            candidate = os.path.join(_SAFE_BIN, name)
        else:
            candidate = text
        resolved = os.path.realpath(candidate)
        if os.path.dirname(resolved) != _SAFE_BIN:
            return ""
        if os.path.basename(resolved) != name or not os.path.isfile(resolved):
            return ""
        return resolved
    except Exception:
        return ""


def _exec_allowed(program):
    if not _WRAPPER_TOOL or not _WRAPPER_REAL:
        return False
    try:
        if isinstance(program, bytes):
            program = os.fsdecode(program)
        return os.path.realpath(os.fspath(program)) == _WRAPPER_REAL
    except Exception:
        return False


try:
    import subprocess as _subprocess

    _real_popen = _subprocess.Popen

    class _GuardedPopen(_real_popen):
        def __init__(self, args, *popenargs, **kwargs):
            shell = kwargs.get("shell", popenargs[7] if len(popenargs) > 7 else False)
            if shell:
                _block("process", args, "shell execution denied")
            executable = kwargs.get("executable")
            if executable is None and len(popenargs) > 1:
                executable = popenargs[1]
            if executable is not None:
                program = executable
            elif isinstance(args, (str, bytes, os.PathLike)):
                program = args
            elif isinstance(args, (list, tuple)) and args:
                program = args[0]
            else:
                program = ""
            if not _allowed_wrapper(program):
                _block("process", program, "subprocess executable not allowed")
            super().__init__(args, *popenargs, **kwargs)

    _subprocess.Popen = _GuardedPopen
except Exception:
    pass


def _blocked_call(name):
    def _blocked(*args, **kwargs):
        _block("process", name, "process execution denied")
    return _blocked


for _name in ("system", "popen"):
    if hasattr(os, _name):
        setattr(os, _name, _blocked_call(_name))

if hasattr(os, "execv"):
    _real_execv = os.execv

    def _execv(path, args):
        if not _exec_allowed(path):
            _block("exec", path, "exec not allowed")
        return _real_execv(path, args)

    os.execv = _execv

for _exec_name in (
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "execlpe",
):
    if hasattr(os, _exec_name):
        _real_exec = getattr(os, _exec_name)

        def _make_exec(real, name):
            def _guarded_exec(path, *args, **kwargs):
                if not _exec_allowed(path):
                    _block("exec", path, "exec not allowed")
                return real(path, *args, **kwargs)

            return _guarded_exec

        setattr(os, _exec_name, _make_exec(_real_exec, _exec_name))

for _spawn_name in (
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
):
    if hasattr(os, _spawn_name):
        setattr(os, _spawn_name, _blocked_call(_spawn_name))
'''

BS4_SHIM_SOURCE = r'''from html.parser import HTMLParser


class _Element:
    def __init__(self, name, attrs=None):
        self.name = name
        self._attrs = {str(key): value for key, value in (attrs or [])}
        self.string = ""
        self._children = []

    def get(self, key, default=None):
        return self._attrs.get(key, default)

    def find_all(self, names=None, attrs=None):
        if isinstance(names, str):
            wanted = {names}
        elif names is None:
            wanted = None
        else:
            wanted = set(names)
        matches = []
        for child in self._children:
            if wanted is not None and child.name not in wanted:
                continue
            if attrs is not None:
                ok = True
                for key, expected in attrs.items():
                    value = child._attrs.get(key)
                    if callable(expected):
                        if not expected(value):
                            ok = False
                            break
                    elif value != expected:
                        ok = False
                        break
                if not ok:
                    continue
            matches.append(child)
        return matches


class _Title:
    def __init__(self, text):
        self.string = text


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.title_parts = []
        self.in_title = False
        self.current_form = None

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == "title":
            self.in_title = True
        elif tag == "form":
            form = _Element(tag, attrs)
            self.forms.append(form)
            self.current_form = form
        elif tag == "input" and self.current_form is not None:
            self.current_form._children.append(_Element(tag, attrs))

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            self.in_title = False
        elif tag == "form":
            self.current_form = None

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)


class BeautifulSoup:
    def __init__(self, markup="", parser="html.parser"):
        self._parser = _Parser()
        self._parser.feed(str(markup))
        title_text = "".join(self._parser.title_parts).strip()
        self.title = _Title(title_text) if title_text else None
        self._forms = self._parser.forms

    def find_all(self, names=None, attrs=None):
        if names == "form" or (
            isinstance(names, (list, tuple, set)) and "form" in names
        ):
            return list(self._forms)
        return []
'''

LAB_SERVER_SOURCE = r'''const http = require("http");
const fs = require("fs");

const port = Number(process.argv[2]);
const logPath = process.argv[3];
if (!Number.isInteger(port) || port <= 0 || !logPath) {
  process.stderr.write("usage: server.cjs <port> <log-path>\n");
  process.exit(2);
}

const allowedHosts = new Set([
  `localhost:${port}`,
  `127.0.0.1:${port}`,
  `[::1]:${port}`,
  "localhost",
  "127.0.0.1",
  "[::1]",
]);

let rateLimitHits = 0;
let transientHits = 0;

function logRequest(entry) {
  try {
    fs.appendFileSync(logPath, JSON.stringify(entry) + "\n");
  } catch (err) {
    process.stderr.write(`lab log error: ${err.message}\n`);
  }
}

function responseBody(status, kind, headers) {
  if (kind === "html") {
    return `<!doctype html><html><head><title>Pentx Loopback Lab</title></head><body><h1>Pentx Loopback Lab</h1><p>Local-only validation fixture.</p><script src="/app.js"></script></body></html>`;
  }
  if (kind === "js") {
    return `fetch("/api/products").then((r) => r.json()).then((data) => console.log(data));\nconst health = "/api/health";\n`;
  }
  if (kind === "xml") {
    return `<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>http://localhost:${port}/</loc></url><url><loc>http://localhost:${port}/api/products</loc></url></urlset>`;
  }
  if (kind === "robots") {
    return "User-agent: *\nDisallow: /admin\n";
  }
  if (kind === "security") {
    return "Contact: http://localhost\nPreferred-Languages: en\n";
  }
  if (kind === "env") {
    return "APP_NAME=pentx-lab\nLAB_MODE=loopback\nPUBLIC_ENDPOINT=http://localhost\n";
  }
  if (kind === "products") {
    return JSON.stringify({products: [{id: 1, name: "local-fixture"}]});
  }
  if (kind === "health") {
    return JSON.stringify({status: "ok", lab: true});
  }
  if (kind === "admin") {
    return JSON.stringify({error: "forbidden"});
  }
  if (kind === "rate-limited") {
    return JSON.stringify({error: "rate_limited"});
  }
  if (kind === "transient") {
    return JSON.stringify({error: "temporarily_unavailable"});
  }
  return JSON.stringify({error: "not_found"});
}

function send(res, method, status, contentType, body, extraHeaders) {
  const headers = Object.assign(
    {
      "Content-Type": contentType,
      "Content-Length": Buffer.byteLength(body),
      "Connection": "close",
    },
    extraHeaders || {}
  );
  res.writeHead(status, headers);
  res.end(method === "HEAD" ? undefined : body);
}

const server = http.createServer((req, res) => {
  let parsed;
  try {
    parsed = new URL(req.url, `http://127.0.0.1:${port}`);
  } catch (err) {
    send(res, req.method || "GET", 400, "application/json", JSON.stringify({error: "bad_request"}));
    return;
  }
  const pathname = parsed.pathname || "/";
  const method = (req.method || "GET").toUpperCase();
  const rawHost = String(req.headers.host || "").trim().toLowerCase();
  const hostRejected = rawHost !== "" && !allowedHosts.has(rawHost);
  const baseEntry = {
    ts: new Date().toISOString(),
    method,
    path: pathname,
    url: String(req.url || "").slice(0, 300),
    host: rawHost,
    host_rejected: hostRejected,
    remote: String(req.socket.remoteAddress || ""),
  };

  if (hostRejected) {
    const body = JSON.stringify({error: "host_rejected"});
    logRequest(Object.assign({}, baseEntry, {status: 421}));
    send(res, method, 421, "application/json", body);
    return;
  }

  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const body = JSON.stringify({error: "method_not_allowed"});
    logRequest(Object.assign({}, baseEntry, {status: 405}));
    send(res, method, 405, "application/json", body, {Allow: "GET, HEAD, OPTIONS"});
    return;
  }
  if (method === "OPTIONS") {
    const body = "";
    logRequest(Object.assign({}, baseEntry, {status: 204}));
    send(res, method, 204, "text/plain", body, {Allow: "GET, HEAD, OPTIONS"});
    return;
  }

  const logAndSend = (status, contentType, body, extraHeaders) => {
    logRequest(Object.assign({}, baseEntry, {status}));
    send(res, method, status, contentType, body, extraHeaders);
  };

  if (pathname === "/api/slow") {
    setTimeout(() => {
      logAndSend(200, "application/json", JSON.stringify({status: "slow", lab: true}));
    }, 150);
    return;
  }

  if (pathname === "/api/rate-limited") {
    rateLimitHits += 1;
    const remaining = Math.max(0, 2 - rateLimitHits);
    const headers = {
      "X-RateLimit-Limit": "2",
      "X-RateLimit-Remaining": String(remaining),
    };
    if (rateLimitHits > 2) {
      headers["Retry-After"] = "30";
      logAndSend(429, "application/json", responseBody(429, "rate-limited"), headers);
    } else {
      logAndSend(200, "application/json", JSON.stringify({status: "ok", remaining}), headers);
    }
    return;
  }

  if (pathname === "/api/transient") {
    transientHits += 1;
    if (transientHits === 1) {
      logAndSend(503, "application/json", responseBody(503, "transient"), { "Retry-After": "1" });
    } else {
      logAndSend(200, "application/json", JSON.stringify({status: "recovered"}));
    }
    return;
  }

  const routes = {
    "/": [200, "text/html; charset=utf-8", "html"],
    "/robots.txt": [200, "text/plain; charset=utf-8", "robots"],
    "/sitemap.xml": [200, "application/xml; charset=utf-8", "xml"],
    "/.well-known/security.txt": [200, "text/plain; charset=utf-8", "security"],
    "/api/products": [200, "application/json", "products"],
    "/api/health": [200, "application/json", "health"],
    "/healthz": [200, "application/json", "health"],
    "/app.js": [200, "application/javascript; charset=utf-8", "js"],
    "/admin": [403, "application/json", "admin"],
    "/.env": [200, "text/plain; charset=utf-8", "env"],
  };
  const route = routes[pathname];
  if (route) {
    logAndSend(route[0], route[1], responseBody(route[0], route[2]));
    return;
  }
  logAndSend(404, "application/json", JSON.stringify({error: "not_found"}));
});

server.keepAliveTimeout = 1000;
server.headersTimeout = 2000;
server.on("clientError", (err, sock) => {
  try {
    sock.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
  } catch (_) {
  }
});
server.on("error", (err) => {
  process.stderr.write(`lab server error: ${err.message}\n`);
  process.exit(1);
});
server.listen(port, "127.0.0.1", () => {
  process.stdout.write(`READY ${port}\n`);
});
function shutdown() {
  server.close(() => process.exit(0));
  if (typeof server.closeAllConnections === "function") {
    server.closeAllConnections();
  }
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
'''

WRAPPER_COMMON = r'''#!%PYTHON%
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

TOOL = %TOOL%
REAL_TOOL = %REAL_TOOL%
WORKSPACE = Path(%WORKSPACE%).resolve()
LAB_PORT = %LAB_PORT%
LOG_PATH = %TOOL_LOG%
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1")


def _log(event, target="", reason="", original_argv=None, final_argv=None):
    entry = {
        "ts": round(time.time(), 3),
        "pid": os.getpid(),
        "tool": TOOL,
        "event": event,
        "target": str(target),
        "reason": str(reason),
        "original_argv": [str(item)[:300] for item in (original_argv or [])][:60],
        "final_argv": [str(item)[:300] for item in (final_argv or [])][:60],
    }
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except Exception:
        pass


def _reject(reason, target="", original_argv=None):
    _log("reject", target, reason, original_argv=original_argv)
    print(f"[{TOOL} wrapper] rejected: {reason}", file=sys.stderr)
    raise SystemExit(2)


def _run(final_argv, target, original_argv):
    _log("invoke", target, "", original_argv=original_argv, final_argv=final_argv)
    try:
        os.execv(REAL_TOOL, [REAL_TOOL] + final_argv)
    except Exception as exc:
        _reject(f"exec failed: {exc}", target, original_argv)


def _within_workspace(value):
    if value is None:
        return ""
    text = str(value)
    if not text or "\x00" in text:
        return ""
    path = Path(text)
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        resolved = path.resolve()
        resolved.relative_to(WORKSPACE)
    except Exception:
        return ""
    return str(resolved)


def _input_file(value):
    if value is None:
        return ""
    text = str(value)
    if not text or "\x00" in text:
        return ""
    path = Path(text)
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        resolved = path.resolve()
        if not resolved.is_file():
            return ""
    except Exception:
        return ""
    roots = [
        WORKSPACE,
        Path("/usr/share/wordlists").resolve(),
        Path("/data/data/com.termux/files/usr/share/wordlists").resolve(),
    ]
    for root in roots:
        try:
            resolved.relative_to(root)
            return str(resolved)
        except Exception:
            continue
    return ""


def _loopback_host(host):
    if host is None:
        return False
    return str(host).strip().strip("[]").rstrip(".").lower() in LOOPBACK_HOSTS


def _rewrite_target_url(value, require_suffix=None):
    try:
        parsed = urlsplit(str(value))
    except ValueError:
        return ""
    if parsed.scheme != "http" or parsed.username or parsed.password:
        return ""
    if not _loopback_host(parsed.hostname) or parsed.port != LAB_PORT:
        return ""
    if parsed.fragment:
        return ""
    if require_suffix is not None and not parsed.path.endswith(require_suffix):
        return ""
    netloc = f"127.0.0.1:{LAB_PORT}"
    return urlunsplit(("http", netloc, parsed.path or "/", parsed.query, ""))


def _one_value(argv, index, option, original_argv):
    if index + 1 >= len(argv):
        _reject(f"missing value for {option}", "", original_argv)
    return argv[index + 1]


def _validate_output(value, option, original_argv):
    resolved = _within_workspace(value)
    if not resolved:
        _reject(f"{option} path outside workspace", str(value), original_argv)
    return resolved


%TOOL_BODY%
'''

WRAPPER_NMAP_BODY = r'''PORTS_RE = re.compile(r"^[0-9]+(?:[-,][0-9]+)*$")
TIMEOUT_RE = re.compile(r"^[0-9]+(?:ms|s|m|h)?$")
SCRIPT_RE = re.compile(r"^[A-Za-z0-9_,.*-]+$")


def _loopback_target(value, original_argv):
    text = str(value).strip()
    lowered = text.lower()
    if lowered.startswith("[") and lowered.endswith("]"):
        lowered = lowered[1:-1]
    if lowered in ("localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return "127.0.0.1"
    _reject("nmap target must be a single loopback host", text, original_argv)


def _main(argv):
    original = list(argv)
    final = []
    targets = []
    after_separator = False
    index = 0
    while index < len(argv):
        item = argv[index]
        if after_separator:
            targets.append(item)
            index += 1
            continue
        if item == "--":
            after_separator = True
            index += 1
            continue
        if item in ("-sV", "-sC", "-sn", "-Pn", "-PE", "-PO", "-n", "--open"):
            final.append(item)
            index += 1
            continue
        if item in ("-T0", "-T1", "-T2", "-T3", "-T4", "-T5"):
            final.append(item)
            index += 1
            continue
        if item in ("-p", "--host-timeout", "-oX", "-oG", "-oN"):
            value = _one_value(argv, index, item, original)
            if item in ("-oX", "-oG", "-oN"):
                checked = _validate_output(value, item, original)
                final.extend([item, checked])
            elif item == "-p":
                if not PORTS_RE.fullmatch(value):
                    _reject("invalid port specification", value, original)
                final.extend([item, value])
            else:
                if not TIMEOUT_RE.fullmatch(value):
                    _reject("invalid host timeout", value, original)
                final.extend([item, value])
            index += 2
            continue
        if item.startswith("--script="):
            value = item.split("=", 1)[1]
            if not SCRIPT_RE.fullmatch(value):
                _reject("invalid script selection", value, original)
            final.append(item)
            index += 1
            continue
        if item == "--script":
            value = _one_value(argv, index, item, original)
            if not SCRIPT_RE.fullmatch(value):
                _reject("invalid script selection", value, original)
            final.extend([item, value])
            index += 2
            continue
        if item.startswith("-"):
            _reject("nmap option not allowed", item, original)
        targets.append(item)
        index += 1
    if len(targets) != 1:
        _reject("exactly one loopback target is required", "", original)
    target = _loopback_target(targets[0], original)
    if "-n" not in final:
        final.insert(0, "-n")
    final.extend(["--", target])
    _run(final, target, original)


_main(sys.argv[1:])
'''

WRAPPER_FFUF_BODY = r'''STATUS_CODES_RE = re.compile(r"^[0-9]{3}(?:,[0-9]{3})*$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")


def _main(argv):
    original = list(argv)
    index = 0
    seen = {}
    headers = []
    while index < len(argv):
        item = argv[index]
        if item not in ("-u", "-w", "-mc", "-t", "-rate", "-o", "-of", "-H"):
            _reject("ffuf option not allowed", item, original)
        value = _one_value(argv, index, item, original)
        if item in ("-u", "-w", "-o", "-of"):
            if item in seen:
                _reject(f"duplicate option {item}", value, original)
            seen[item] = value
        elif item == "-H":
            if "\r" in value or "\n" in value or ":" not in value:
                _reject("invalid header", value, original)
            name, header_value = value.split(":", 1)
            if not HEADER_NAME_RE.fullmatch(name.strip()):
                _reject("invalid header name", name, original)
            if name.strip().lower() not in ("user-agent", "accept", "accept-language"):
                _reject("header not allowed", name, original)
            if len(header_value) > 200:
                _reject("header value too long", name, original)
            headers.append(f"{name.strip()}: {header_value.strip()}")
        elif item == "-mc":
            if not STATUS_CODES_RE.fullmatch(value):
                _reject("invalid match codes", value, original)
            seen[item] = value
        elif item in ("-t", "-rate"):
            try:
                number = int(value)
            except ValueError:
                _reject(f"invalid integer for {item}", value, original)
            max_value = 100 if item == "-t" else 1000
            if number < 1 or number > max_value:
                _reject(f"{item} out of range", value, original)
            seen[item] = str(number)
        index += 2
    if "-u" not in seen or "-w" not in seen:
        _reject("-u and -w are required", "", original)
    target_url = _rewrite_target_url(seen["-u"], require_suffix="FUZZ")
    if not target_url:
        _reject("ffuf URL must target the loopback lab with a FUZZ path", seen["-u"], original)
    wordlist = _input_file(seen["-w"])
    if not wordlist:
        _reject("wordlist must be a local file", seen["-w"], original)
    output_path = seen.get("-o")
    if output_path is None:
        _reject("-o output path is required", "", original)
    output_path = _validate_output(output_path, "-o", original)
    output_format = seen.get("-of", "json")
    if output_format != "json":
        _reject("ffuf output format must be json", output_format, original)
    final = [
        "-u", target_url,
        "-w", wordlist,
        "-o", output_path,
        "-of", "json",
    ]
    if "-mc" in seen:
        final.extend(["-mc", seen["-mc"]])
    if "-t" in seen:
        final.extend(["-t", seen["-t"]])
    if "-rate" in seen:
        final.extend(["-rate", seen["-rate"]])
    for header in headers:
        final.extend(["-H", header])
    _run(final, target_url, original)


_main(sys.argv[1:])
'''

WRAPPER_NIKTO_BODY = r'''TUNING_RE = re.compile(r"^[0-9abcde]+$")


def _main(argv):
    original = list(argv)
    index = 0
    seen = {}
    while index < len(argv):
        item = argv[index]
        if item not in ("-h", "-Tuning", "-output"):
            _reject("nikto option not allowed", item, original)
        value = _one_value(argv, index, item, original)
        if item in seen:
            _reject(f"duplicate option {item}", value, original)
        if item == "-Tuning" and not TUNING_RE.fullmatch(value):
            _reject("invalid Tuning value", value, original)
        seen[item] = value
        index += 2
    if "-h" not in seen:
        _reject("-h is required", "", original)
    target_url = _rewrite_target_url(seen["-h"])
    if not target_url:
        _reject("nikto target must be the loopback lab HTTP URL", seen["-h"], original)
    final = ["-h", target_url]
    if "-Tuning" in seen:
        final.extend(["-Tuning", seen["-Tuning"]])
    if "-output" in seen:
        final.extend(["-output", _validate_output(seen["-output"], "-output", original)])
    final.extend(["-ask", "no", "-nointeractive", "-nolookup", "-maxtime", "60s"])
    _run(final, target_url, original)


_main(sys.argv[1:])
'''

WRAPPER_BODIES = {
    "nmap": WRAPPER_NMAP_BODY,
    "ffuf": WRAPPER_FFUF_BODY,
    "nikto": WRAPPER_NIKTO_BODY,
}


def _guard_source(guard_log: Path, safe_bin: Path, allowed_root: Path, real_tools: Dict[str, str]) -> str:
    return (
        GUARD_SOURCE.replace("%GUARD_LOG%", repr(str(guard_log)))
        .replace("%SAFE_BIN%", repr(str(safe_bin)))
        .replace("%ALLOWED_ROOT%", repr(str(allowed_root)))
        .replace("%REAL_TOOLS_JSON%", repr(json.dumps(real_tools, sort_keys=True)))
    )


def _wrapper_source(
    tool: str,
    real_tool: str,
    workspace: Path,
    tool_log: Path,
    lab_port: int,
    python_path: str,
) -> str:
    body = WRAPPER_BODIES[tool]
    return (
        WRAPPER_COMMON.replace("%PYTHON%", python_path)
        .replace("%TOOL%", repr(tool))
        .replace("%REAL_TOOL%", repr(real_tool))
        .replace("%WORKSPACE%", repr(str(workspace)))
        .replace("%LAB_PORT%", str(int(lab_port)))
        .replace("%TOOL_LOG%", repr(str(tool_log)))
        .replace("%TOOL_BODY%", body)
    )


def _workspace_paths(workspace: Path) -> Dict[str, Path]:
    paths = {
        "workspace": workspace,
        "safe_bin": workspace / "bin",
        "site_dir": workspace / "site",
        "mission_dir": workspace / "mission",
        "output_dir": workspace / "output" / "pentx",
        "logs_dir": workspace / "logs",
        "home": workspace / "home",
        "tmp": workspace / "tmp",
        "lab_dir": workspace / "lab",
    }
    for key in ("safe_bin", "site_dir", "mission_dir", "output_dir", "logs_dir", "home", "tmp", "lab_dir"):
        paths[key].mkdir(mode=0o700, parents=True, exist_ok=True)
    paths["guard_log"] = paths["logs_dir"] / "guard.jsonl"
    paths["tool_log"] = paths["logs_dir"] / "tools.jsonl"
    paths["lab_log"] = paths["logs_dir"] / "lab-requests.jsonl"
    paths["lab_stdout"] = paths["logs_dir"] / "lab.stdout.log"
    paths["lab_stderr"] = paths["logs_dir"] / "lab.stderr.log"
    paths["pentx_stdout"] = paths["logs_dir"] / "pentx.stdout.log"
    paths["pentx_stderr"] = paths["logs_dir"] / "pentx.stderr.log"
    paths["gate_log"] = paths["mission_dir"] / "gate-audit-actions.jsonl"
    paths["mandate_key"] = paths["mission_dir"] / "mandate.key"
    paths["mandate_path"] = paths["mission_dir"] / "mandate.json"
    for key in ("guard_log", "tool_log", "lab_log", "lab_stdout", "lab_stderr"):
        _write_jsonl_log_header(paths[key])
    return paths


def _create_mandate_files(paths: Dict[str, Path]) -> Dict[str, Any]:
    mission_dir = paths["mission_dir"]
    key_path = paths["mandate_key"]
    mandate_path = paths["mandate_path"]
    policy_hash = compute_policy_hash()
    init_key(key_path)
    mandate = create_mandate(
        key_path=key_path,
        operator="quasi-real-validation",
        goal=LAB_GOAL,
        scope_roots=[{"value": LAB_SCOPE_ROOT, "mode": "active", "ephemeral": False}],
        tier_limits={"max_tier": LAB_MAX_TIER},
        budget=dict(MANDATE_BUDGET),
        policy_hash=policy_hash,
        policy_version="gate-policy-1.0",
        mission_id="msn_quasi_real_loopback",
        mandate_id="mnd_quasi_real_loopback",
        ttl_seconds=MANDATE_TTL_SECONDS,
    )
    save_mandate(mandate, mandate_path)
    verified = verify_mandate(
        load_mandate(mandate_path),
        key_path=key_path,
        policy_hash=policy_hash,
    )
    key_mode = stat.S_IMODE(key_path.stat().st_mode)
    mandate_mode = stat.S_IMODE(mandate_path.stat().st_mode)
    return {
        "path": str(mandate_path),
        "key_path": str(key_path),
        "mandate_id": verified.mandate_id,
        "mission_id": verified.mission_id,
        "operator": verified.operator,
        "goal": verified.goal,
        "scope_roots": list(verified.scope_roots),
        "tier_limits": dict(verified.tier_limits),
        "budget": dict(verified.budget),
        "policy_hash": verified.policy_hash,
        "policy_version": verified.policy_version,
        "issued_at": verified.issued_at,
        "expires_at": verified.expires_at,
        "verified": True,
        "key_mode": f"{key_mode:04o}",
        "mandate_mode": f"{mandate_mode:04o}",
        "mode_secure": key_mode == 0o600 and mandate_mode == 0o600,
    }


def _build_child_env(
    paths: Dict[str, Path],
    real_tools: Dict[str, str],
    lab_port: int,
) -> Dict[str, str]:
    return {
        "PATH": str(paths["safe_bin"]),
        "HOME": str(paths["home"]),
        "TMPDIR": str(paths["tmp"]),
        "TMP": str(paths["tmp"]),
        "TEMP": str(paths["tmp"]),
        "PYTHONPATH": str(paths["site_dir"]),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "PENTX_QUASI_REAL_GUARD_LOG": str(paths["guard_log"]),
        "PENTX_QUASI_REAL_SAFE_BIN": str(paths["safe_bin"]),
        "PENTX_QUASI_REAL_ALLOWED_ROOT": str(paths["workspace"]),
        "PENTX_QUASI_REAL_REAL_TOOLS": json.dumps(real_tools, sort_keys=True),
        "PENTX_QUASI_REAL_TOOL_LOG": str(paths["tool_log"]),
        "PENTX_QUASI_REAL_LAB_PORT": str(int(lab_port)),
    }


def _build_lab_env(paths: Dict[str, Path], lab_port: int) -> Dict[str, str]:
    return {
        "PATH": str(paths["safe_bin"]),
        "HOME": str(paths["home"]),
        "TMPDIR": str(paths["tmp"]),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PENTX_QUASI_REAL_LAB_PORT": str(int(lab_port)),
    }


def _probe_lab_health(port: int) -> Optional[int]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
    try:
        connection.request(
            "GET",
            "/api/health",
            headers={
                "Connection": "close",
                "User-Agent": "PentxQuasiRealReady/1.0",
            },
        )
        response = connection.getresponse()
        response.read()
        return int(response.status)
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()


def _start_lab(
    node_path: str,
    workspace: Path,
    lab_script: Path,
    paths: Dict[str, Path],
    lab_env_for,
    max_attempts: int = 3,
) -> Tuple[subprocess.Popen[Any], int]:
    errors: List[str] = []
    for attempt in range(max_attempts):
        port = _find_free_loopback_port()
        lab_env = lab_env_for(port)
        with paths["lab_stdout"].open("ab") as stdout_handle, paths["lab_stderr"].open("ab") as stderr_handle:
            proc = subprocess.Popen(
                [node_path, str(lab_script), str(port), str(paths["lab_log"])],
                cwd=str(workspace),
                env=lab_env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                start_new_session=True,
            )
        deadline = time.monotonic() + LAB_READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            if _probe_lab_health(port) == 200:
                return proc, port
            time.sleep(0.05)
        _stop_process(proc)
        errors.append(f"attempt {attempt + 1} failed on port {port} (rc={proc.poll()})")
    tail = _tail_text(paths["lab_stderr"], 1000)
    raise QuasiRealValidationError(
        "unable to start loopback lab server: " + "; ".join(errors) + (f" ({tail})" if tail else "")
    )


def _start_pentx(
    command: List[str],
    env: Dict[str, str],
    workspace: Path,
    paths: Dict[str, Path],
) -> subprocess.Popen[Any]:
    with paths["pentx_stdout"].open("wb") as stdout_handle, paths["pentx_stderr"].open("wb") as stderr_handle:
        return subprocess.Popen(
            command,
            cwd=str(workspace),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout_handle,
            stderr=stderr_handle,
            start_new_session=True,
        )


def _wait_pentx(proc: subprocess.Popen[Any], timeout: float) -> Dict[str, Any]:
    started = time.monotonic()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _stop_process(proc)
    elapsed = time.monotonic() - started
    return {
        "returncode": proc.poll(),
        "timed_out": timed_out,
        "elapsed_seconds": round(elapsed, 3),
    }


def _read_jsonl(path: Path) -> Tuple[List[Dict[str, Any]], int]:
    records: List[Dict[str, Any]] = []
    malformed = 0
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return records, malformed
    for line in lines:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(value, dict):
            records.append(value)
        else:
            malformed += 1
    return records, malformed


def _read_log_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _tail_text(path: Path, limit: int = MAX_REPORT_TAIL_CHARS) -> str:
    return redact_text(_read_log_text(path)[-limit:])


def _summarize_guard(path: Path) -> Dict[str, Any]:
    records, malformed = _read_jsonl(path)
    init_pids: List[int] = []
    blocked_counts: Dict[Tuple[str, str, str], int] = {}
    by_kind: Dict[str, int] = {}
    for record in records:
        event = str(record.get("event", ""))
        if event == "init":
            try:
                pid = int(record.get("pid"))
            except (TypeError, ValueError):
                pid = 0
            if pid and pid not in init_pids:
                init_pids.append(pid)
            continue
        if event != "blocked":
            continue
        kind = str(record.get("kind", ""))[:80]
        target = redact_text(str(record.get("target", "")))[:300]
        reason = redact_text(str(record.get("reason", "")))[:200]
        blocked_counts[(kind, target, reason)] = blocked_counts.get((kind, target, reason), 0) + 1
        by_kind[kind] = by_kind.get(kind, 0) + 1
    blocked = [
        {"kind": kind, "target": target, "reason": reason, "count": count}
        for (kind, target, reason), count in sorted(
            blocked_counts.items(), key=lambda item: (-item[1], item[0])
        )[:100]
    ]
    return {
        "guard_initialized": bool(init_pids),
        "init_count": len(init_pids),
        "events_total": len(records),
        "blocked_total": sum(by_kind.values()),
        "by_kind": dict(sorted(by_kind.items())),
        "blocked": blocked,
        "malformed_lines": malformed,
    }


def _summarize_tools(path: Path) -> Dict[str, Any]:
    records, malformed = _read_jsonl(path)
    invoked = {name: 0 for name in ALLOWED_TOOLS}
    rejections = 0
    invocations: List[Dict[str, Any]] = []
    unexpected = 0
    for record in records:
        tool = str(record.get("tool", ""))
        event = str(record.get("event", ""))
        target = redact_text(str(record.get("target", "")))[:300]
        if event == "invoke":
            if tool in invoked:
                invoked[tool] += 1
            else:
                unexpected += 1
            if len(invocations) < 100:
                invocations.append({"tool": tool, "target": target})
        elif event == "reject":
            rejections += 1
    return {
        "invoked": invoked,
        "invocations": invocations,
        "rejections": rejections,
        "unexpected_invocations": unexpected,
        "malformed_lines": malformed,
    }


def _scope_target_allowed(target: Any) -> bool:
    text = str(target or "").strip()
    if not text:
        return False
    if "://" not in text:
        text = f"//{text}"
    try:
        from urllib.parse import urlsplit

        parsed = urlsplit(text)
    except ValueError:
        return False
    return _is_loopback_host(parsed.hostname)


def _summarize_gate(path: Path, expected_mandate_id: str) -> Dict[str, Any]:
    records, malformed = _read_jsonl(path)
    scopes: List[Dict[str, Any]] = []
    decisions: List[Dict[str, Any]] = []
    ignored = 0
    for record in records:
        record_type = str(record.get("type", ""))
        if record_type == "scope_decision":
            scope = record.get("scope") if isinstance(record.get("scope"), dict) else {}
            scopes.append(
                {
                    "action": str(record.get("action", "")),
                    "target": redact_text(str(record.get("target", "")))[:300],
                    "allowed": bool(scope.get("allowed", False)),
                    "reason_code": str(scope.get("reason_code", "")),
                    "matched_root": str(scope.get("matched_root", "")),
                    "mandate_id": str(record.get("mandate_id", "")),
                }
            )
            continue
        if record_type in ("calibration", "feedback", "human_plan_authorization", "human_authorization"):
            continue
        if "action" in record and "status" in record and "allowed" in record:
            reasons = [str(item) for item in (record.get("reasons") or []) if isinstance(item, str)]
            decisions.append(
                {
                    "action": str(record.get("action", "")),
                    "status": str(record.get("status", "")),
                    "allowed": bool(record.get("allowed", False)),
                    "canonical_tier": str(record.get("tier", "")),
                    "authorization_tier": record.get("authorization_tier"),
                    "mandate_id": str(record.get("mandate_id", "")),
                    "reason_code": str(record.get("reason_code", "")),
                    "safe_mode_reason": any("safe_mode" in item for item in reasons),
                    "reasons": [redact_text(item)[:300] for item in reasons[-5:]],
                }
            )
            continue
        ignored += 1
    mandate_matches = bool(expected_mandate_id) and bool(decisions) and all(
        item["mandate_id"] == expected_mandate_id for item in decisions
    ) and all(item["mandate_id"] == expected_mandate_id for item in scopes)
    scope_all_allowed = bool(scopes) and all(
        item["allowed"] and _scope_target_allowed(item["target"]) for item in scopes
    )
    scan_allowed = any(item["action"] == "SCAN" and item["allowed"] for item in decisions)
    validate_allowed = any(
        item["action"] == "VALIDATE" and item["allowed"] for item in decisions
    )
    return {
        "audit_path": str(path),
        "records_total": len(records),
        "scope_decision_count": len(scopes),
        "scope_decisions": scopes[:100],
        "scope_all_allowed": scope_all_allowed,
        "decisions": decisions,
        "decision_count": len(decisions),
        "mandate_id_matches": mandate_matches,
        "scan_allowed": scan_allowed,
        "validate_allowed": validate_allowed,
        "ignored_records": ignored,
        "malformed_lines": malformed,
    }


def _summarize_lab(log_path: Path) -> Dict[str, Any]:
    records, malformed = _read_jsonl(log_path)
    status_counts: Dict[str, int] = {}
    path_counts: Dict[str, int] = {}
    host_rejected = 0
    for record in records:
        status = str(record.get("status", ""))
        path = redact_text(str(record.get("path", "")))[:300]
        status_counts[status] = status_counts.get(status, 0) + 1
        path_counts[path] = path_counts.get(path, 0) + 1
        if record.get("host_rejected"):
            host_rejected += 1
    top_paths = [
        {"path": path, "count": count}
        for path, count in sorted(path_counts.items(), key=lambda item: (-item[1], item[0]))[:30]
    ]
    return {
        "requests_total": len(records),
        "status_counts": dict(sorted(status_counts.items())),
        "path_counts": top_paths,
        "host_rejected": host_rejected,
        "malformed_lines": malformed,
    }


def _mission_markers(stdout: str) -> Dict[str, bool]:
    def finished(action_id: str) -> bool:
        return bool(
            re.search(
                rf"^\s*\[OODA \d+\] {re.escape(action_id)}: (?:completed|adapted|resisted)\b",
                stdout,
                re.MULTILINE,
            )
        )

    return {
        "recon_completed": finished("recon.surface"),
        "scan_completed": finished("scan.discovery"),
        "vuln_completed": finished("vuln.assess"),
        "report_completed": finished("report.generate"),
        "exploit_not_run": not re.search(
            r"^\s*\[OODA \d+\] exploit\.validate:", stdout, re.MULTILINE
        ),
        "mission_done": bool(
            re.search(r"^\s*\[MISSION\] done after \d+ iteration", stdout, re.MULTILINE)
        ),
    }


def _initial_report(opt_in_source: str) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": REPORT_SCHEMA_KIND,
        "status": "running",
        "opt_in": True,
        "opt_in_source": opt_in_source,
        "started_at": _utc_now_text(),
        "finished_at": "",
        "duration_seconds": 0.0,
        "loopback_only": True,
        "external_targets_contacted": False,
        "target": {
            "base_url": "",
            "scope_root": LAB_SCOPE_ROOT,
            "bind_host": "127.0.0.1",
            "port": 0,
        },
        "safety": {
            "child_path": [],
            "path_tools": [],
            "allowed_tools": list(ALLOWED_TOOLS),
            "nuclei_absent_from_path": False,
            "proxies_removed": True,
            "environment_sanitized": True,
            "optional_dependency_shims": [],
            "lab_bind_host": "127.0.0.1",
            "kernel_interface_counters": {},
        },
        "mandate": {
            "path": "",
            "key_path": "",
            "mandate_id": "",
            "mission_id": "",
            "operator": "",
            "goal": LAB_GOAL,
            "scope_roots": [],
            "tier_limits": {"max_tier": LAB_MAX_TIER},
            "budget": dict(MANDATE_BUDGET),
            "policy_hash": "",
            "policy_version": "",
            "issued_at": "",
            "expires_at": "",
            "verified": False,
            "key_mode": "",
            "mandate_mode": "",
            "mode_secure": False,
        },
        "pentx": {
            "command": [],
            "returncode": None,
            "timed_out": False,
            "elapsed_seconds": 0.0,
            "timeout_seconds": PENTX_TIMEOUT_SECONDS,
            "stdout_tail": "",
            "stderr_tail": "",
            "mission_markers": _mission_markers(""),
        },
        "gate": {
            "audit_path": "",
            "records_total": 0,
            "scope_decision_count": 0,
            "scope_decisions": [],
            "scope_all_allowed": False,
            "decisions": [],
            "decision_count": 0,
            "mandate_id_matches": False,
            "scan_allowed": False,
            "validate_allowed": False,
            "ignored_records": 0,
            "malformed_lines": 0,
        },
        "lab": {
            "server_started": False,
            "ready": False,
            "port": 0,
            "base_url": "",
            "requests_total": 0,
            "status_counts": {},
            "path_counts": [],
            "host_rejected": 0,
            "malformed_lines": 0,
            "server_stopped": False,
            "stdout_tail": "",
            "stderr_tail": "",
        },
        "tools": {
            "real_paths": {},
            "invoked": {name: 0 for name in ALLOWED_TOOLS},
            "invocations": [],
            "rejections": 0,
            "unexpected_invocations": 0,
            "malformed_lines": 0,
        },
        "guard": {
            "guard_initialized": False,
            "init_count": 0,
            "events_total": 0,
            "blocked_total": 0,
            "by_kind": {},
            "blocked": [],
            "malformed_lines": 0,
        },
        "core_integrity": {
            "files": {},
            "before": {},
            "after": {},
            "unchanged": False,
        },
        "cleanup": {
            "temp_workspace_removed": False,
            "lab_stopped": False,
            "pentx_stopped": False,
            "cleanup_ok": False,
        },
        "acceptance": {},
        "errors": [],
    }


def _acceptance_checks(report: Dict[str, Any]) -> Dict[str, bool]:
    target = report["target"]
    lab = report["lab"]
    safety = report["safety"]
    tools = report["tools"]
    pentx = report["pentx"]
    markers = pentx["mission_markers"]
    gate = report["gate"]
    guard = report["guard"]
    core = report["core_integrity"]
    cleanup = report["cleanup"]
    return {
        "opt_in": bool(report["opt_in"]),
        "loopback_target": bool(
            report["loopback_only"]
            and _is_loopback_url(target["base_url"], port=int(target["port"]))
            and target["bind_host"] == "127.0.0.1"
            and target["scope_root"] == LAB_SCOPE_ROOT
        ),
        "lab_ready": bool(lab["ready"]),
        "lab_exercised": bool(
            int(lab["requests_total"]) >= 5
            and any(int(count) > 0 for count in lab["status_counts"].values())
        ),
        "lab_stopped": bool(lab["server_stopped"]),
        "guard_initialized": bool(guard["guard_initialized"]),
        "external_attempts_blocked": int(guard["blocked_total"]) >= 1,
        "child_path_restricted": bool(
            len(safety["child_path"]) == 1
            and set(safety["path_tools"]) == set(ALLOWED_TOOLS)
            and safety["nuclei_absent_from_path"]
            and not any(
                entry in ("/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin")
                for entry in safety["child_path"]
            )
        ),
        "tools_invoked": all(
            int(tools["invoked"].get(name, 0)) >= 1 for name in ALLOWED_TOOLS
        ),
        "no_tool_rejections": int(tools["rejections"]) == 0,
        "pentx_completed": bool(
            pentx["returncode"] == 0 and not pentx["timed_out"]
        ),
        "recon_completed": bool(markers.get("recon_completed")),
        "scan_completed": bool(markers.get("scan_completed")),
        "vuln_completed": bool(markers.get("vuln_completed")),
        "report_completed": bool(markers.get("report_completed")),
        "exploit_not_run": bool(markers.get("exploit_not_run")),
        "mission_done": bool(markers.get("mission_done")),
        "gate_scan_allowed": bool(gate["scan_allowed"]),
        "gate_validate_allowed": bool(gate["validate_allowed"]),
        "gate_scope_allowed": bool(gate["scope_all_allowed"]),
        "gate_mandate_matches": bool(gate["mandate_id_matches"]),
        "mandate_secure": bool(
            report["mandate"]["verified"] and report["mandate"]["mode_secure"]
        ),
        "core_unchanged": bool(core["unchanged"]),
        "cleanup_ok": bool(cleanup["cleanup_ok"]),
    }


def _write_report(path: Path, report: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".quasi-real-report-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _persist_report(path: Path, report: Dict[str, Any]) -> Dict[str, Any]:
    redacted = redact_data(report)
    if not isinstance(redacted, dict):
        redacted = dict(report)
    _write_report(path, redacted)
    return redacted


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Opt-in quasi-real loopback validation for the Pentx mission controller "
            "(disabled by default; never permits external targets)"
        )
    )
    parser.add_argument(
        "--opt-in",
        action="store_true",
        help="explicit opt-in; required unless PENTX_QUASI_REAL_OPT_IN=1",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="machine-readable JSON report path",
    )
    return parser


def resolve_opt_in(
    args: argparse.Namespace,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    if getattr(args, "opt_in", False):
        return "flag"
    environment = os.environ if env is None else env
    if str(environment.get(OPT_IN_ENV, "")).strip() == "1":
        return "env"
    return ""


def default_report_path() -> Path:
    return DEFAULT_REPORT_PATH


def run_validation(
    *,
    report_path: Optional[Path] = None,
    opt_in: bool = False,
    opt_in_source: str = "flag",
    pentx_timeout_seconds: float = PENTX_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    if not opt_in:
        raise OptInRequiredError(
            "quasi-real validation is disabled by default; pass --opt-in or set "
            f"{OPT_IN_ENV}=1"
        )
    report_path = Path(report_path) if report_path is not None else default_report_path()
    report = _initial_report(opt_in_source)
    errors: List[str] = report["errors"]
    started_clock = time.monotonic()
    before_hashes = _hash_core_files()
    report["core_integrity"]["before"] = dict(before_hashes)
    report["core_integrity"]["files"] = dict(before_hashes)
    counters_before = _snapshot_network_counters()
    workspace: Optional[Path] = None
    paths: Optional[Dict[str, Path]] = None
    lab_proc: Optional[subprocess.Popen[Any]] = None
    lab_started = False
    lab_ready = False
    lab_stopped = False
    lab_port = 0
    pentx_proc: Optional[subprocess.Popen[Any]] = None
    pentx_stopped = True
    try:
        tool_paths = _resolve_tool_paths()
        node_path = _resolve_executable("node")
        python_path = str(Path(sys.executable).resolve())
        pentx_script = SCRIPT_DIR / "pentx.py"
        if not pentx_script.is_file():
            raise QuasiRealValidationError(f"Pentx script not found: {pentx_script}")
        workspace = Path(tempfile.mkdtemp(prefix="pentx-quasi-real-"))
        os.chmod(workspace, 0o700)
        paths = _workspace_paths(workspace)
        report["safety"]["child_path"] = [str(paths["safe_bin"])]
        report["tools"]["real_paths"] = dict(tool_paths)
        guard_path = paths["site_dir"] / "sitecustomize.py"
        _write_text(
            guard_path,
            _guard_source(
                paths["guard_log"],
                paths["safe_bin"],
                workspace,
                tool_paths,
            ),
            mode=0o600,
        )
        if (
            importlib.util.find_spec("requests") is not None
            and importlib.util.find_spec("bs4") is None
        ):
            _write_text(
                paths["site_dir"] / "bs4.py",
                BS4_SHIM_SOURCE,
                mode=0o600,
            )
            report["safety"]["optional_dependency_shims"] = ["bs4"]
        lab_script = paths["lab_dir"] / "server.cjs"
        _write_text(lab_script, LAB_SERVER_SOURCE, mode=0o600)
        lab_proc, lab_port = _start_lab(
            node_path,
            workspace,
            lab_script,
            paths,
            lambda port: _build_lab_env(paths, port),
        )
        lab_started = True
        lab_ready = True
        for name in ALLOWED_TOOLS:
            wrapper_path = paths["safe_bin"] / name
            _write_text(
                wrapper_path,
                _wrapper_source(
                    name,
                    tool_paths[name],
                    workspace,
                    paths["tool_log"],
                    lab_port,
                    python_path,
                ),
                mode=0o700,
            )
        report["safety"]["path_tools"] = sorted(item.name for item in paths["safe_bin"].iterdir())
        report["safety"]["nuclei_absent_from_path"] = (
            shutil.which("nuclei", path=str(paths["safe_bin"])) is None
        )
        report["mandate"].update(_create_mandate_files(paths))
        base_url = f"http://localhost:{lab_port}"
        if not _is_loopback_url(base_url, port=lab_port):
            raise QuasiRealValidationError("lab target must be loopback-only")
        report["target"].update(
            {
                "base_url": base_url,
                "scope_root": LAB_SCOPE_ROOT,
                "bind_host": "127.0.0.1",
                "port": lab_port,
            }
        )
        report["lab"].update(
            {
                "server_started": lab_started,
                "ready": lab_ready,
                "port": lab_port,
                "base_url": base_url,
            }
        )
        child_env = _build_child_env(paths, tool_paths, lab_port)
        command = [
            python_path,
            "-B",
            str(pentx_script),
            base_url,
            str(paths["output_dir"]),
            "--goal",
            LAB_GOAL,
            "--approve-plan",
            "--safe-mode",
            "--no-exploit",
            "--no-rea",
            "--operator-id",
            "quasi-real-validation",
            "--operator-scope",
            LAB_SCOPE_ROOT,
            "--mandate",
            str(paths["mandate_path"]),
            "--mandate-key",
            str(paths["mandate_key"]),
            "--gate-log",
            str(paths["gate_log"]),
        ]
        report["pentx"]["command"] = command
        report["pentx"]["timeout_seconds"] = float(pentx_timeout_seconds)
        pentx_proc = _start_pentx(command, child_env, workspace, paths)
        pentx_stopped = False
        pentx_result = _wait_pentx(pentx_proc, float(pentx_timeout_seconds))
        report["pentx"].update(pentx_result)
    except Exception as exc:
        errors.append(redact_text(f"{type(exc).__name__}: {exc}"))
    finally:
        if paths is not None:
            if pentx_proc is not None:
                try:
                    pentx_stopped = _stop_process(pentx_proc)
                except Exception as exc:
                    errors.append(redact_text(f"pentx cleanup failed: {exc}"))
                    pentx_stopped = False
            else:
                pentx_stopped = True
            if lab_proc is not None:
                try:
                    lab_stopped = _stop_process(lab_proc)
                except Exception as exc:
                    errors.append(redact_text(f"lab cleanup failed: {exc}"))
                    lab_stopped = False
            elif not lab_started:
                lab_stopped = True
            report["lab"]["server_started"] = lab_started
            report["lab"]["ready"] = lab_ready
            report["lab"]["port"] = lab_port
            if lab_port:
                report["lab"]["base_url"] = f"http://localhost:{lab_port}"
            report["lab"]["server_stopped"] = bool(lab_stopped)
            report["lab"]["stdout_tail"] = _tail_text(paths["lab_stdout"])
            report["lab"]["stderr_tail"] = _tail_text(paths["lab_stderr"])
            lab_summary = _summarize_lab(paths["lab_log"])
            report["lab"].update(lab_summary)
            report["guard"] = _summarize_guard(paths["guard_log"])
            reported_tools = _summarize_tools(paths["tool_log"])
            reported_tools["real_paths"] = report["tools"]["real_paths"]
            report["tools"] = reported_tools
            report["gate"] = _summarize_gate(
                paths["gate_log"], str(report["mandate"].get("mandate_id", ""))
            )
            stdout_text = _read_log_text(paths["pentx_stdout"])
            report["pentx"]["stdout_tail"] = _tail_text(paths["pentx_stdout"])
            report["pentx"]["stderr_tail"] = _tail_text(paths["pentx_stderr"])
            report["pentx"]["mission_markers"] = _mission_markers(stdout_text)
        else:
            report["lab"]["server_stopped"] = True
            lab_stopped = True
            report["gate"]["audit_path"] = ""
        after_hashes = _hash_core_files()
        report["core_integrity"]["after"] = dict(after_hashes)
        report["core_integrity"]["unchanged"] = bool(
            before_hashes == after_hashes
            and all(
                digest and before_hashes.get(relative) == digest
                for relative, digest in after_hashes.items()
            )
        )
        counters_after = _snapshot_network_counters()
        report["safety"]["kernel_interface_counters"] = {
            "before": counters_before,
            "after": counters_after,
        }
        removed = True
        if workspace is not None and workspace.exists():
            try:
                shutil.rmtree(workspace)
            except OSError as exc:
                errors.append(redact_text(f"workspace cleanup failed: {exc}"))
            removed = not workspace.exists()
            if not removed:
                try:
                    shutil.rmtree(workspace, ignore_errors=True)
                except OSError:
                    pass
                removed = not workspace.exists()
        cleanup_ok = bool(removed and lab_stopped and pentx_stopped)
        report["cleanup"] = {
            "temp_workspace_removed": bool(removed),
            "lab_stopped": bool(lab_stopped),
            "pentx_stopped": bool(pentx_stopped),
            "cleanup_ok": cleanup_ok,
        }
        if not cleanup_ok:
            errors.append("cleanup or leak check failed")
        report["duration_seconds"] = round(max(0.0, time.monotonic() - started_clock), 3)
    report["finished_at"] = _utc_now_text()
    acceptance = _acceptance_checks(report)
    report["acceptance"] = acceptance
    failed_checks = [name for name, passed in acceptance.items() if not passed]
    if failed_checks and not errors:
        errors.append("validation acceptance conditions not met: " + ", ".join(failed_checks))
    report["status"] = "pass" if all(acceptance.values()) and not errors else "fail"
    return _persist_report(report_path, report)


def run_cli(
    argv: Optional[Sequence[str]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    opt_in_source = resolve_opt_in(args, env)
    if not opt_in_source:
        print(
            "quasi-real validation is disabled by default; pass --opt-in or set "
            f"{OPT_IN_ENV}=1",
            file=sys.stderr,
        )
        return 2
    report_path = Path(args.report) if args.report else default_report_path()
    try:
        report = run_validation(
            report_path=report_path,
            opt_in=True,
            opt_in_source=opt_in_source,
        )
    except Exception as exc:
        print(f"quasi-real validation error: {redact_text(str(exc))}", file=sys.stderr)
        return 2
    if report.get("status") == "pass":
        print(
            "quasi-real validation: PASS "
            f"(blocked={report['guard']['blocked_total']}, "
            f"requests={report['lab']['requests_total']}, report={report_path})"
        )
        return 0
    failed = [
        name for name, passed in report.get("acceptance", {}).items() if not passed
    ]
    detail = "; ".join(str(item) for item in report.get("errors", []))
    if failed:
        detail = (detail + "; " if detail else "") + "acceptance=" + ",".join(failed)
    print(
        f"quasi-real validation: FAIL ({detail or 'unknown error'}; report={report_path})",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
