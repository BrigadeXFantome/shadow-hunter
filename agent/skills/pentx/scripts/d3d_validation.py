#!/usr/bin/env python3
"""D3d opt-in loopback lab validation runner (smoke and 4-hour soak)."""

from __future__ import annotations

import argparse
import contextlib
import gc
import http.client
import io
import json
import os
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
import tracemalloc
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from findings_schema import redact_data, redact_text
from mandate import create_mandate
from risk_engine import RiskManager
from risk_gate import GateAudit, OperatorGrant, RiskGate
from run_context import RunContext

SCHEMA_VERSION = "1.0"
D3D_OPT_IN_ENV = "PENTX_D3D_OPT_IN"
REPORT_SCHEMA_KIND = "d3d_validation"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
LAB_SCOPE_ROOT = "localhost"
LAB_GOAL = "RECON"
LAB_ACTION = "SCAN"
LAB_MAX_TIER = 2
MANDATE_TTL_SECONDS = 24 * 60 * 60
MANDATE_BUDGET = {
    "requests": 100000,
    "concurrency": 100,
    "detection_score_max": 1.0,
}

REQUEST_TIMEOUT_SECONDS = 2.0
MAX_ATTEMPTS_PER_REQUEST = 2
DEFAULT_RETRY_BACKOFF_SECONDS = 0.02
MAX_RETRY_BACKOFF_SECONDS = 0.05
RATE_LIMIT_RETRY_AFTER = 3600
RATE_LIMIT_PATH = "/lab/rate-limit"

SMOKE_DURATION_SECONDS = 2.0
SMOKE_CYCLE_INTERVAL_SECONDS = 0.25
SMOKE_TIMEOUT_SECONDS = 30.0
SMOKE_CHECKPOINT_INTERVAL_SECONDS = 1.0
SMOKE_MAX_WORKSPACE_BYTES = 2 * 1024 * 1024
SMOKE_MAX_MEMORY_BYTES = 64 * 1024 * 1024

SOAK_DURATION_SECONDS = 4 * 60 * 60
SOAK_CYCLE_INTERVAL_SECONDS = 60.0
SOAK_TIMEOUT_SECONDS = SOAK_DURATION_SECONDS + 600.0
SOAK_CHECKPOINT_INTERVAL_SECONDS = 300.0
SOAK_MAX_WORKSPACE_BYTES = 16 * 1024 * 1024
SOAK_MAX_MEMORY_BYTES = 128 * 1024 * 1024


class D3dValidationError(RuntimeError):
    pass


class OptInRequiredError(D3dValidationError):
    pass


@dataclass(frozen=True)
class ValidationProfile:
    name: str
    duration_seconds: float
    cycle_interval_seconds: float
    timeout_seconds: float
    checkpoint_interval_seconds: float
    max_workspace_bytes: int
    max_memory_bytes: int


PROFILES: Dict[str, ValidationProfile] = {
    "smoke": ValidationProfile(
        name="smoke",
        duration_seconds=SMOKE_DURATION_SECONDS,
        cycle_interval_seconds=SMOKE_CYCLE_INTERVAL_SECONDS,
        timeout_seconds=SMOKE_TIMEOUT_SECONDS,
        checkpoint_interval_seconds=SMOKE_CHECKPOINT_INTERVAL_SECONDS,
        max_workspace_bytes=SMOKE_MAX_WORKSPACE_BYTES,
        max_memory_bytes=SMOKE_MAX_MEMORY_BYTES,
    ),
    "soak": ValidationProfile(
        name="soak",
        duration_seconds=SOAK_DURATION_SECONDS,
        cycle_interval_seconds=SOAK_CYCLE_INTERVAL_SECONDS,
        timeout_seconds=SOAK_TIMEOUT_SECONDS,
        checkpoint_interval_seconds=SOAK_CHECKPOINT_INTERVAL_SECONDS,
        max_workspace_bytes=SOAK_MAX_WORKSPACE_BYTES,
        max_memory_bytes=SOAK_MAX_MEMORY_BYTES,
    ),
}

SCENARIO_ORDER = ("ok", "403", "429", "503", "rate_limit", "reset")
SCENARIO_PATHS = {
    "ok": "/lab/ok",
    "403": "/lab/forbidden",
    "429": "/lab/too-many-requests",
    "503": "/lab/unavailable",
    "rate_limit": RATE_LIMIT_PATH,
    "reset": "/lab/reset",
}
SCENARIO_EXPECTED = {
    "ok": 200,
    "403": 403,
    "429": 429,
    "503": 503,
    "rate_limit": 429,
    "reset": None,
}
RETRYABLE_SCENARIOS = frozenset({"429", "503", "rate_limit", "reset"})
_PATH_TO_SCENARIO = {path: name for name, path in SCENARIO_PATHS.items()}


def _utc_now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_loopback_host(host: Any) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode(errors="replace")
    text = str(host).strip().strip("[]").lower()
    return text in ("", *LOOPBACK_HOSTS)


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(str(url))
    except ValueError:
        return False
    return (
        parsed.scheme == "http"
        and parsed.hostname is not None
        and _is_loopback_host(parsed.hostname)
        and parsed.port is not None
    )


class LoopbackNetworkGuard:
    def __init__(self) -> None:
        self.violations: List[Any] = []
        self._saved: Dict[str, Any] = {}
        self._entered = False

    def __enter__(self) -> "LoopbackNetworkGuard":
        if self._entered:
            return self
        real_getaddrinfo = socket.getaddrinfo
        real_create_connection = socket.create_connection
        real_gethostbyname = socket.gethostbyname
        real_getfqdn = socket.getfqdn
        real_gethostbyaddr = socket.gethostbyaddr
        real_connect = socket.socket.connect
        real_connect_ex = socket.socket.connect_ex
        self._saved = {
            "getaddrinfo": real_getaddrinfo,
            "create_connection": real_create_connection,
            "gethostbyname": real_gethostbyname,
            "getfqdn": real_getfqdn,
            "gethostbyaddr": real_gethostbyaddr,
            "connect": real_connect,
            "connect_ex": real_connect_ex,
        }

        def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
            if not _is_loopback_host(host):
                self.violations.append(("dns", str(host)))
                raise OSError(f"loopback guard blocked DNS lookup for {host!r}")
            return real_getaddrinfo(host, *args, **kwargs)

        def create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
            host = address[0] if isinstance(address, tuple) and address else address
            if not _is_loopback_host(host):
                self.violations.append(("connect", str(address)))
                raise OSError(f"loopback guard blocked connection to {host!r}")
            return real_create_connection(address, *args, **kwargs)

        def _check_socket_address(address: Any) -> None:
            host = address[0] if isinstance(address, tuple) and address else address
            if not _is_loopback_host(host):
                self.violations.append(("connect", str(address)))
                raise OSError(f"loopback guard blocked connection to {host!r}")

        def connect(sock_self: socket.socket, address: Any) -> Any:
            _check_socket_address(address)
            return real_connect(sock_self, address)

        def connect_ex(sock_self: socket.socket, address: Any) -> Any:
            _check_socket_address(address)
            return real_connect_ex(sock_self, address)

        def gethostbyname(host: Any) -> Any:
            if not _is_loopback_host(host):
                self.violations.append(("dns", str(host)))
                raise OSError(f"loopback guard blocked DNS lookup for {host!r}")
            return real_gethostbyname(host)

        def getfqdn(name: str = "") -> Any:
            if not _is_loopback_host(name):
                self.violations.append(("dns", str(name)))
                raise OSError(f"loopback guard blocked DNS lookup for {name!r}")
            return real_getfqdn(name)

        def gethostbyaddr(address: Any) -> Any:
            if not _is_loopback_host(address):
                self.violations.append(("dns", str(address)))
                raise OSError(
                    f"loopback guard blocked reverse lookup for {address!r}"
                )
            return real_gethostbyaddr(address)

        socket.getaddrinfo = getaddrinfo
        socket.create_connection = create_connection
        socket.gethostbyname = gethostbyname
        socket.getfqdn = getfqdn
        socket.gethostbyaddr = gethostbyaddr
        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        self._entered = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._entered:
            return
        for name in (
            "getaddrinfo",
            "create_connection",
            "gethostbyname",
            "getfqdn",
            "gethostbyaddr",
        ):
            setattr(socket, name, self._saved[name])
        socket.socket.connect = self._saved["connect"]
        socket.socket.connect_ex = self._saved["connect_ex"]
        self._saved.clear()
        self._entered = False


class LoopbackLabServer(HTTPServer):
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _LabHandler)
        self._hit_lock = threading.Lock()
        self._hits = {name: 0 for name in SCENARIO_ORDER}

    @property
    def base_url(self) -> str:
        return f"http://localhost:{self.server_address[1]}"

    def record(self, scenario: str) -> None:
        with self._hit_lock:
            self._hits[scenario] = self._hits.get(scenario, 0) + 1

    def hits(self) -> Dict[str, int]:
        with self._hit_lock:
            return dict(self._hits)


class _LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PentxD3dLab/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def log_error(self, format: str, *args: Any) -> None:
        return

    def finish(self) -> None:
        try:
            super().finish()
        except OSError:
            pass

    def do_GET(self) -> None:
        self._respond()

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _respond(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        scenario = _PATH_TO_SCENARIO.get(path)
        if scenario is None:
            self._send_bytes(404, b'{"error":"not found"}')
            return
        assert isinstance(self.server, LoopbackLabServer)
        self.server.record(scenario)
        if scenario == "reset":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.connection.close()
            except OSError:
                pass
            return
        body = json.dumps({"scenario": scenario, "fixture": True}).encode("utf-8")
        headers: Dict[str, str] = {}
        if scenario == "rate_limit":
            headers["Retry-After"] = str(RATE_LIMIT_RETRY_AFTER)
            headers["X-RateLimit-Remaining"] = "0"
            headers["X-Pentx-Resistance"] = "rate-limit"
        elif scenario == "429":
            headers["X-Pentx-Resistance"] = "429"
        elif scenario == "403":
            headers["X-Pentx-Resistance"] = "403"
        elif scenario == "503":
            headers["X-Pentx-Resistance"] = "503"
        self._send_bytes(int(SCENARIO_EXPECTED[scenario]), body, headers)


@dataclass(frozen=True)
class ScenarioResult:
    scenario: str
    attempts: int
    status: Optional[int]
    max_backoff_seconds: float


class LabClient:
    def __init__(
        self,
        base_url: str,
        *,
        sleep: Callable[[float], None],
        request_timeout: float = REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        if not _is_loopback_url(base_url):
            raise D3dValidationError(f"lab target must be loopback-only: {base_url!r}")
        parsed = urlparse(base_url)
        self.base_url = base_url
        self.host = parsed.hostname or ""
        self.port = parsed.port or 0
        self.sleep = sleep
        self.request_timeout = float(request_timeout)

    def _backoff_from_headers(self, headers: Dict[str, str]) -> float:
        wait = DEFAULT_RETRY_BACKOFF_SECONDS
        for key, value in headers.items():
            if key.lower() != "retry-after":
                continue
            try:
                parsed = float(str(value).strip())
            except (TypeError, ValueError):
                parsed = 0.0
            if parsed > 0:
                wait = parsed
        return min(max(0.0, wait), MAX_RETRY_BACKOFF_SECONDS)

    def _single_get(self, path: str) -> tuple[int, Dict[str, str]]:
        if not _is_loopback_url(self.base_url):
            raise D3dValidationError(
                f"lab target must be loopback-only: {self.base_url!r}"
            )
        connection = http.client.HTTPConnection(
            self.host,
            self.port,
            timeout=self.request_timeout,
        )
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Connection": "close",
                    "User-Agent": "PentxD3dValidation/1.0",
                },
            )
            response = connection.getresponse()
            status = int(response.status)
            headers = {str(key): str(value) for key, value in response.getheaders()}
            response.read(1024)
            return status, headers
        finally:
            connection.close()

    def execute(self, scenario: str) -> ScenarioResult:
        path = SCENARIO_PATHS.get(scenario)
        if path is None:
            raise D3dValidationError(f"unknown lab scenario: {scenario!r}")
        expected = SCENARIO_EXPECTED[scenario]
        attempts = 0
        max_backoff = 0.0
        while attempts < MAX_ATTEMPTS_PER_REQUEST:
            attempts += 1
            transport_error = False
            error: Optional[BaseException] = None
            status: Optional[int] = None
            headers: Dict[str, str] = {}
            try:
                status, headers = self._single_get(path)
            except (http.client.HTTPException, OSError) as exc:
                transport_error = True
                error = exc

            if scenario == "reset":
                if transport_error:
                    if attempts >= MAX_ATTEMPTS_PER_REQUEST:
                        return ScenarioResult(
                            scenario=scenario,
                            attempts=attempts,
                            status=None,
                            max_backoff_seconds=max_backoff,
                        )
                    wait = min(
                        DEFAULT_RETRY_BACKOFF_SECONDS,
                        MAX_RETRY_BACKOFF_SECONDS,
                    )
                    self.sleep(wait)
                    max_backoff = max(max_backoff, wait)
                    continue
                raise D3dValidationError(
                    f"scenario reset unexpectedly returned status {status}"
                )

            if transport_error:
                raise D3dValidationError(
                    f"lab transport error for {scenario}: {redact_text(str(error))}"
                )

            if status != expected:
                raise D3dValidationError(
                    f"lab scenario {scenario} returned {status}, expected {expected}"
                )

            if scenario in RETRYABLE_SCENARIOS and attempts < MAX_ATTEMPTS_PER_REQUEST:
                wait = self._backoff_from_headers(headers)
                self.sleep(wait)
                max_backoff = max(max_backoff, wait)
                continue

            return ScenarioResult(
                scenario=scenario,
                attempts=attempts,
                status=status,
                max_backoff_seconds=max_backoff,
            )

        raise D3dValidationError(f"retry bound exceeded for scenario {scenario}")


def _authorize_lab(context: RunContext, base_url: str) -> Dict[str, Any]:
    if not context.allows_host(base_url):
        raise D3dValidationError("loopback lab target denied by scope context")
    if context.allows_host("https://outside.invalid/"):
        raise D3dValidationError("scope context failed to deny external target")
    with contextlib.redirect_stdout(io.StringIO()):
        phase_auth = context.authorize_phase(
            LAB_ACTION,
            "D3d loopback lab",
            phase=1,
            target=base_url,
        )
    if not phase_auth.allowed:
        raise D3dValidationError(
            f"loopback lab phase denied: {phase_auth.reason or 'unknown'}"
        )
    decision = context.require_action(LAB_ACTION, target=base_url)
    if not getattr(decision, "allowed", False):
        raise D3dValidationError("loopback lab action denied by risk gate")
    authorization_tier = getattr(decision, "authorization_tier", None)
    if isinstance(authorization_tier, int) and authorization_tier >= 3:
        raise D3dValidationError("Tier 3 actions are forbidden in D3d lab validation")
    mandate_id = str(
        getattr(decision, "mandate_id", "")
        or getattr(getattr(context.gate, "mandate", None), "mandate_id", "")
    )
    return {
        "enforced": True,
        "phase_action": LAB_ACTION,
        "phase_allowed": True,
        "phase_reason": phase_auth.reason,
        "action_allowed": bool(getattr(decision, "allowed", False)),
        "canonical_tier": str(getattr(decision, "canonical_tier", "")),
        "authorization_tier": authorization_tier,
        "policy_hash": str(getattr(context.gate, "policy_hash", "")),
        "mandate_id": mandate_id,
        "safe_mode": bool(context.safe_mode),
        "max_tier": LAB_MAX_TIER,
        "scope_allows_loopback": True,
        "scope_denies_external": True,
    }


def _build_gate_context(
    workspace: Path,
    base_url: str,
) -> tuple[RunContext, Dict[str, Any]]:
    mission_dir = workspace / "mission"
    mission_dir.mkdir(parents=True, exist_ok=True)
    out_dir = workspace / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    mandate = create_mandate(
        key=key,
        operator="d3d-lab",
        goal=LAB_GOAL,
        scope_roots=[
            {"value": LAB_SCOPE_ROOT, "mode": "active", "ephemeral": False}
        ],
        tier_limits={"max_tier": LAB_MAX_TIER},
        budget=dict(MANDATE_BUDGET),
        mission_id="msn_d3d_lab",
        mandate_id="mnd_d3d_lab",
        ttl_seconds=MANDATE_TTL_SECONDS,
    )
    gate = RiskGate(
        manager=RiskManager(),
        operator_grant=OperatorGrant(),
        audit=GateAudit(mission_dir / "gate-audit.jsonl"),
        approval_ledger_path=str(mission_dir / "approvals.jsonl"),
        mandate=mandate,
        mandate_key=key,
        safe_mode=True,
        quick_approval_prompt=lambda request: False,
    )
    context = RunContext.create(
        base_url,
        out_dir,
        base_url,
        goal=LAB_GOAL,
        gate=gate,
        safe_mode=True,
        phase=1,
        scope=[LAB_SCOPE_ROOT],
    )
    info = _authorize_lab(context, base_url)
    return context, info


def _initial_report(
    config: ValidationProfile,
    *,
    opt_in_source: str,
) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": REPORT_SCHEMA_KIND,
        "profile": config.name,
        "status": "running",
        "opt_in": True,
        "opt_in_source": opt_in_source,
        "started_at": _utc_now_text(),
        "finished_at": "",
        "loopback_only": True,
        "external_targets_contacted": False,
        "target": {"base_url": "", "loopback_only": True},
        "duration": {
            "requested_seconds": config.duration_seconds,
            "elapsed_seconds": 0.0,
            "timeout_seconds": config.timeout_seconds,
            "bounded_timeout_ok": False,
        },
        "bounds": {
            "cycle_interval_seconds": config.cycle_interval_seconds,
            "checkpoint_interval_seconds": config.checkpoint_interval_seconds,
            "max_workspace_bytes": config.max_workspace_bytes,
            "max_memory_bytes": config.max_memory_bytes,
            "max_attempts_per_request": MAX_ATTEMPTS_PER_REQUEST,
            "request_timeout_seconds": REQUEST_TIMEOUT_SECONDS,
            "max_retry_backoff_seconds": MAX_RETRY_BACKOFF_SECONDS,
        },
        "resistance": {
            "scenarios": list(SCENARIO_ORDER),
            "observed": {name: 0 for name in SCENARIO_ORDER},
            "server_hits": {name: 0 for name in SCENARIO_ORDER},
            "initial_sweep_completed": False,
            "attempts_total": 0,
            "retries_total": 0,
            "max_attempts_observed": 0,
            "max_attempts_per_request": MAX_ATTEMPTS_PER_REQUEST,
            "max_backoff_observed_seconds": 0.0,
            "unbounded_retry_detected": False,
        },
        "gate": {
            "enforced": False,
            "phase_action": LAB_ACTION,
            "phase_allowed": False,
            "phase_reason": "",
            "action_allowed": False,
            "canonical_tier": "",
            "authorization_tier": None,
            "policy_hash": "",
            "mandate_id": "",
            "safe_mode": True,
            "max_tier": LAB_MAX_TIER,
            "scope_allows_loopback": False,
            "scope_denies_external": False,
        },
        "metrics": {
            "cycles_completed": 0,
            "scenario_executions": 0,
            "requests_total": 0,
            "workspace_bytes": 0,
            "workspace_peak_bytes": 0,
            "memory_baseline_bytes": 0,
            "memory_current_bytes": 0,
            "memory_peak_bytes": 0,
            "memory_peak_growth_bytes": 0,
            "checkpoints": 0,
        },
        "checkpoints": [],
        "cleanup": {
            "temp_workspace_removed": False,
            "artifacts_retained": False,
            "artifacts_path": "",
            "server_stopped": False,
            "open_fd_before": None,
            "open_fd_after": None,
            "open_fd_delta": None,
            "cleanup_ok": False,
        },
        "errors": [],
    }


def _tree_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    for item in path.rglob("*"):
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def _open_fd_count() -> Optional[int]:
    fd_dir = Path("/proc/self/fd")
    if not fd_dir.is_dir():
        return None
    try:
        return len(list(fd_dir.iterdir()))
    except OSError:
        return None


def _write_report(path: Path, report: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".d3d-report-", dir=str(path.parent))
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


def _append_log(log_path: Path, line: str) -> None:
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(redact_text(line) + "\n")


def _retain_workspace(workspace: Path, target: Path) -> None:
    if target.exists():
        if not target.is_dir() or any(target.iterdir()):
            raise D3dValidationError(
                "keep-artifacts target must be absent or an empty directory"
            )
    else:
        target.mkdir(parents=True, exist_ok=True)
    for child in list(workspace.iterdir()):
        shutil.move(str(child), str(target / child.name))
    workspace.rmdir()


def _option_strings(parser: argparse.ArgumentParser) -> List[str]:
    options: List[str] = []
    for action in parser._actions:
        options.extend(action.option_strings)
    return sorted(options)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "D3d opt-in loopback lab validation (disabled by default; "
            "never contacts external targets)"
        )
    )
    parser.add_argument(
        "--opt-in",
        action="store_true",
        help="explicit opt-in; required unless PENTX_D3D_OPT_IN=1",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="smoke",
        help="validation profile (default: smoke; soak runs 4 hours)",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="machine-readable JSON report path",
    )
    parser.add_argument(
        "--keep-artifacts",
        default=None,
        metavar="DIR",
        help="explicitly retain temporary workspace artifacts in DIR",
    )
    return parser


def resolve_opt_in(
    args: argparse.Namespace,
    env: Optional[Dict[str, str]] = None,
) -> str:
    if getattr(args, "opt_in", False):
        return "flag"
    environment = os.environ if env is None else env
    if str(environment.get(D3D_OPT_IN_ENV, "")).strip() == "1":
        return "env"
    return ""


def default_report_path(profile: str) -> Path:
    return Path("output") / "d3d-validation" / f"d3d-{profile}-report.json"


def run_validation(
    profile: str = "smoke",
    *,
    report_path: Path,
    keep_artifacts: Optional[Path] = None,
    opt_in: bool = False,
    opt_in_source: str = "flag",
    clock: Optional[Callable[[], float]] = None,
    sleep: Optional[Callable[[float], None]] = None,
    config: Optional[ValidationProfile] = None,
) -> Dict[str, Any]:
    if not opt_in:
        raise OptInRequiredError(
            "D3d validation is disabled by default; pass --opt-in or set "
            f"{D3D_OPT_IN_ENV}=1"
        )
    selected = config if config is not None else PROFILES.get(profile)
    if selected is None:
        raise D3dValidationError(f"unknown validation profile: {profile!r}")
    clock_fn = clock if clock is not None else time.monotonic
    sleep_fn = sleep if sleep is not None else time.sleep
    report_path = Path(report_path)
    retain_target: Optional[Path] = None
    if keep_artifacts is not None:
        retain_target = Path(keep_artifacts)
        if retain_target.exists() and (
            not retain_target.is_dir() or any(retain_target.iterdir())
        ):
            raise D3dValidationError(
                "keep-artifacts target must be absent or an empty directory"
            )
        resolved_report = report_path.resolve()
        resolved_target = retain_target.resolve()
        if resolved_report == resolved_target or (
            resolved_target in resolved_report.parents
        ):
            raise D3dValidationError(
                "report path must be outside the keep-artifacts directory"
            )

    report = _initial_report(selected, opt_in_source=opt_in_source)
    errors: List[str] = report["errors"]
    started_clock = clock_fn()
    started_fd = _open_fd_count()
    guard = LoopbackNetworkGuard()
    workspace: Optional[Path] = None
    server: Optional[LoopbackLabServer] = None
    server_thread: Optional[threading.Thread] = None
    server_stopped = False
    started_tracing = False
    baseline_current = 0
    memory_current = 0
    memory_peak = 0
    memory_peak_growth = 0
    workspace_bytes = 0
    workspace_peak_bytes = 0
    log_path: Optional[Path] = None
    retained_path = ""
    artifacts_retained = False
    temp_workspace_removed = False

    def refresh_resources() -> None:
        nonlocal memory_current, memory_peak, memory_peak_growth
        nonlocal workspace_bytes, workspace_peak_bytes
        if tracemalloc.is_tracing():
            memory_current, memory_peak = tracemalloc.get_traced_memory()
            memory_peak_growth = max(0, int(memory_peak) - baseline_current)
        if workspace is not None and workspace.exists():
            workspace_bytes = _tree_bytes(workspace)
            workspace_peak_bytes = max(workspace_peak_bytes, workspace_bytes)
        metrics = report["metrics"]
        metrics["workspace_bytes"] = workspace_bytes
        metrics["workspace_peak_bytes"] = workspace_peak_bytes
        metrics["memory_baseline_bytes"] = baseline_current
        metrics["memory_current_bytes"] = memory_current
        metrics["memory_peak_bytes"] = memory_peak
        metrics["memory_peak_growth_bytes"] = memory_peak_growth

    def check_bounds() -> None:
        refresh_resources()
        if workspace_peak_bytes > selected.max_workspace_bytes:
            raise D3dValidationError(
                "workspace bytes exceeded bound: "
                f"{workspace_peak_bytes} > {selected.max_workspace_bytes}"
            )
        if memory_peak_growth > selected.max_memory_bytes:
            raise D3dValidationError(
                "memory growth exceeded bound: "
                f"{memory_peak_growth} > {selected.max_memory_bytes}"
            )

    def record_result(result: ScenarioResult) -> None:
        resistance = report["resistance"]
        resistance["observed"][result.scenario] += 1
        resistance["attempts_total"] += result.attempts
        resistance["retries_total"] += max(0, result.attempts - 1)
        resistance["max_attempts_observed"] = max(
            int(resistance["max_attempts_observed"]),
            result.attempts,
        )
        resistance["max_backoff_observed_seconds"] = max(
            float(resistance["max_backoff_observed_seconds"]),
            result.max_backoff_seconds,
        )
        if result.attempts > MAX_ATTEMPTS_PER_REQUEST:
            resistance["unbounded_retry_detected"] = True
        report["metrics"]["requests_total"] += result.attempts
        report["metrics"]["scenario_executions"] += 1
        if log_path is not None:
            _append_log(
                log_path,
                f"scenario={result.scenario} attempts={result.attempts} "
                f"status={result.status}",
            )
        check_bounds()

    def maybe_checkpoint() -> None:
        elapsed = max(0.0, clock_fn() - started_clock)
        while elapsed >= next_checkpoint[0]:
            refresh_resources()
            check_bounds()
            report["metrics"]["cycles_completed"] = cycles_completed
            report["metrics"]["checkpoints"] = len(report["checkpoints"]) + 1
            report["checkpoints"].append(
                {
                    "sequence": len(report["checkpoints"]) + 1,
                    "elapsed_seconds": round(elapsed, 3),
                    "cycles_completed": cycles_completed,
                    "scenario_executions": report["metrics"]["scenario_executions"],
                    "workspace_bytes": workspace_bytes,
                    "memory_peak_growth_bytes": memory_peak_growth,
                    "status": "running",
                }
            )
            report["duration"]["elapsed_seconds"] = round(elapsed, 3)
            _persist_report(report_path, report)
            next_checkpoint[0] += selected.checkpoint_interval_seconds

    next_checkpoint = [selected.checkpoint_interval_seconds]
    cycles_completed = 0

    try:
        guard.__enter__()
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            started_tracing = True
        if hasattr(tracemalloc, "reset_peak"):
            tracemalloc.reset_peak()
        baseline_current, _ = tracemalloc.get_traced_memory()
        report["metrics"]["memory_baseline_bytes"] = baseline_current
        workspace = Path(tempfile.mkdtemp(prefix=f"pentx-d3d-{selected.name}-"))
        out_dir = workspace / "output"
        out_dir.mkdir(parents=True, exist_ok=True)
        log_path = out_dir / "d3d-lab.log"
        server = LoopbackLabServer()
        server_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        server_thread.start()
        base_url = server.base_url
        if not _is_loopback_url(base_url):
            raise D3dValidationError("lab server did not produce a loopback URL")
        report["target"] = {"base_url": base_url, "loopback_only": True}
        _context, gate_info = _build_gate_context(workspace, base_url)
        report["gate"].update(gate_info)
        client = LabClient(base_url, sleep=sleep_fn)
        deadline = started_clock + selected.duration_seconds
        hard_deadline = started_clock + selected.timeout_seconds

        for scenario in SCENARIO_ORDER:
            if clock_fn() >= hard_deadline:
                raise D3dValidationError("validation timeout exceeded before sweep")
            record_result(client.execute(scenario))
        report["resistance"]["initial_sweep_completed"] = True

        cycle_index = 0
        while clock_fn() < deadline:
            if clock_fn() >= hard_deadline:
                raise D3dValidationError("validation timeout exceeded")
            scenario = SCENARIO_ORDER[cycle_index % len(SCENARIO_ORDER)]
            cycle_index += 1
            record_result(client.execute(scenario))
            cycles_completed += 1
            report["metrics"]["cycles_completed"] = cycles_completed
            maybe_checkpoint()
            if clock_fn() >= hard_deadline:
                raise D3dValidationError("validation timeout exceeded")
            if clock_fn() >= deadline:
                break
            remaining_hard = hard_deadline - clock_fn()
            wait = min(
                selected.cycle_interval_seconds,
                max(0.0, deadline - clock_fn()),
                max(0.0, remaining_hard),
            )
            if wait > 0:
                sleep_fn(wait)
            if clock_fn() >= hard_deadline and clock_fn() < deadline:
                raise D3dValidationError("validation timeout exceeded")
            maybe_checkpoint()

        elapsed = max(0.0, clock_fn() - started_clock)
        report["duration"]["elapsed_seconds"] = round(elapsed, 3)
        if elapsed > selected.timeout_seconds:
            raise D3dValidationError(
                "validation timeout exceeded: "
                f"{elapsed:.3f}s > {selected.timeout_seconds:.3f}s"
            )
        report["duration"]["bounded_timeout_ok"] = True
        refresh_resources()
        check_bounds()
        missing = [
            name
            for name in SCENARIO_ORDER
            if report["resistance"]["observed"].get(name, 0) < 1
        ]
        if missing:
            raise D3dValidationError(
                "resistance scenarios not exercised: " + ", ".join(missing)
            )
    except Exception as exc:
        errors.append(redact_text(f"{type(exc).__name__}: {exc}"))
    finally:
        if server is not None:
            try:
                report["resistance"]["server_hits"] = server.hits()
                server.shutdown()
                server.server_close()
                if server_thread is not None:
                    server_thread.join(timeout=5.0)
                    server_stopped = not server_thread.is_alive()
                else:
                    server_stopped = True
            except Exception as exc:
                errors.append(redact_text(f"server cleanup failed: {exc}"))
                server_stopped = False
        refresh_resources()
        for violation in guard.violations:
            errors.append(redact_text(f"network guard violation: {violation}"))
        guard.__exit__(None, None, None)
        if workspace is not None and workspace.exists():
            try:
                if retain_target is not None:
                    _retain_workspace(workspace, retain_target)
                    artifacts_retained = retain_target.is_dir()
                    retained_path = str(retain_target)
                    temp_workspace_removed = not workspace.exists()
                else:
                    shutil.rmtree(workspace)
                    temp_workspace_removed = not workspace.exists()
            except Exception as exc:
                errors.append(redact_text(f"workspace cleanup failed: {exc}"))
                if not retain_target:
                    try:
                        shutil.rmtree(workspace)
                    except OSError:
                        pass
                    temp_workspace_removed = not workspace.exists()
        elif workspace is None:
            temp_workspace_removed = True
        else:
            temp_workspace_removed = True
        gc.collect()
        ended_fd = _open_fd_count()
        fd_ok = True
        fd_delta: Optional[int] = None
        if started_fd is not None and ended_fd is not None:
            fd_delta = ended_fd - started_fd
            fd_ok = fd_delta <= 0
        cleanup_ok = bool(server_stopped) and fd_ok
        if retain_target is not None:
            cleanup_ok = cleanup_ok and artifacts_retained
        else:
            cleanup_ok = cleanup_ok and temp_workspace_removed
        report["cleanup"] = {
            "temp_workspace_removed": temp_workspace_removed,
            "artifacts_retained": artifacts_retained,
            "artifacts_path": retained_path,
            "server_stopped": server_stopped,
            "open_fd_before": started_fd,
            "open_fd_after": ended_fd,
            "open_fd_delta": fd_delta,
            "cleanup_ok": cleanup_ok,
        }
        if not cleanup_ok:
            errors.append("cleanup or leak check failed")
        if started_tracing:
            tracemalloc.stop()
        finished_elapsed = max(0.0, clock_fn() - started_clock)
        if "elapsed_seconds" not in report["duration"]:
            report["duration"]["elapsed_seconds"] = round(finished_elapsed, 3)
        elif not report["duration"]["bounded_timeout_ok"]:
            report["duration"]["elapsed_seconds"] = max(
                float(report["duration"]["elapsed_seconds"]),
                round(finished_elapsed, 3),
            )

    report["metrics"]["workspace_bytes"] = workspace_bytes
    report["metrics"]["workspace_peak_bytes"] = workspace_peak_bytes
    report["metrics"]["memory_baseline_bytes"] = baseline_current
    report["metrics"]["memory_current_bytes"] = memory_current
    report["metrics"]["memory_peak_bytes"] = memory_peak
    report["metrics"]["memory_peak_growth_bytes"] = memory_peak_growth
    report["metrics"]["checkpoints"] = len(report["checkpoints"])
    report["finished_at"] = _utc_now_text()
    report["duration"]["bounded_timeout_ok"] = (
        bool(report["duration"]["bounded_timeout_ok"])
        and float(report["duration"]["elapsed_seconds"]) <= selected.timeout_seconds
    )
    pass_conditions = (
        not errors
        and report["duration"]["bounded_timeout_ok"]
        and report["resistance"]["initial_sweep_completed"]
        and all(
            report["resistance"]["observed"].get(name, 0) >= 1
            for name in SCENARIO_ORDER
        )
        and not report["resistance"]["unbounded_retry_detected"]
        and int(report["resistance"]["max_attempts_observed"])
        <= MAX_ATTEMPTS_PER_REQUEST
        and float(report["resistance"]["max_backoff_observed_seconds"])
        <= MAX_RETRY_BACKOFF_SECONDS
        and report["gate"]["enforced"]
        and report["gate"]["phase_allowed"]
        and report["gate"]["action_allowed"]
        and report["gate"]["scope_allows_loopback"]
        and report["gate"]["scope_denies_external"]
        and report["cleanup"]["cleanup_ok"]
        and workspace_peak_bytes <= selected.max_workspace_bytes
        and memory_peak_growth <= selected.max_memory_bytes
        and not guard.violations
    )
    report["status"] = "pass" if pass_conditions else "fail"
    if report["status"] == "fail" and not errors:
        errors.append("validation acceptance conditions not met")
    return _persist_report(report_path, report)


def run_cli(
    argv: Optional[Sequence[str]] = None,
    *,
    env: Optional[Dict[str, str]] = None,
    clock: Optional[Callable[[], float]] = None,
    sleep: Optional[Callable[[float], None]] = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    opt_in_source = resolve_opt_in(args, env)
    if not opt_in_source:
        print(
            "D3d validation is disabled by default; pass --opt-in or set "
            f"{D3D_OPT_IN_ENV}=1",
            file=sys.stderr,
        )
        return 2
    report_path = (
        Path(args.report)
        if args.report
        else default_report_path(args.profile)
    )
    keep_artifacts = (
        Path(args.keep_artifacts) if args.keep_artifacts else None
    )
    try:
        report = run_validation(
            args.profile,
            report_path=report_path,
            keep_artifacts=keep_artifacts,
            opt_in=True,
            opt_in_source=opt_in_source,
            clock=clock,
            sleep=sleep,
        )
    except Exception as exc:
        print(
            f"D3d validation error: {redact_text(str(exc))}",
            file=sys.stderr,
        )
        return 2
    status = report.get("status", "fail")
    if status == "pass":
        print(
            f"D3d {report['profile']} validation: PASS "
            f"(cycles={report['metrics']['cycles_completed']}, "
            f"report={report_path})"
        )
        return 0
    detail = "; ".join(str(item) for item in report.get("errors", []))
    print(
        f"D3d {report['profile']} validation: FAIL "
        f"({detail or 'unknown error'}; report={report_path})",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
