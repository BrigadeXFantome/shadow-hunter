#!/usr/bin/env python3
"""Benchmark the local traffic proxy overhead against a loopback fixture.

Runs the ADR-0012/ADR-0020 E2b proxy budget check: after warmups, alternate
direct loopback requests and requests through the mandatory local proxy for
N samples, then report p50/p95 overhead (proxied - direct).
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS / "lib") not in sys.path:
    sys.path.insert(0, str(SCRIPTS / "lib"))
if str(SCRIPTS / "tests") not in sys.path:
    sys.path.insert(0, str(SCRIPTS / "tests"))

from _gate_fixtures import FIXTURE_KEY, FIXTURE_MISSION_ID, fixture_mandate
from network_evidence import EVIDENCE_FILENAME, NetworkEvidenceLog
from scope_versions import ScopeVersionStore
from traffic_proxy import LocalTrafficProxy, ScopeTrafficPolicy

DEFAULT_SAMPLES = 20
DEFAULT_WARMUPS = 2
DEFAULT_TARGET_MS = 50.0
TERMUX_TARGET_MS = 150.0


def _running_on_termux() -> bool:
    if os.environ.get("TERMUX_VERSION"):
        return True
    prefix = os.environ.get("PREFIX", "")
    if "com.termux" in prefix:
        return True
    if str(Path.home()).startswith("/data/data/com.termux"):
        return True
    if str(Path(__file__).resolve()).startswith("/data/data/com.termux"):
        return True
    return False


def _default_target_ms() -> float:
    env_target = os.environ.get("PENTX_PROXY_BENCHMARK_TARGET_MS")
    if env_target:
        return float(env_target)
    if _running_on_termux():
        return TERMUX_TARGET_MS
    return DEFAULT_TARGET_MS
FIXTURE_HOST = "example.com"
FIXTURE_PINNED_IP = "93.184.216.34"
BRANCH_ID = "main"
RESPONSE_BODY = b'{"status":"ok","fixture":"benchmark"}'


class _BenchmarkHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(RESPONSE_BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(RESPONSE_BODY)

    do_GET = _respond
    do_HEAD = _respond
    do_POST = _respond


class _BenchmarkFixture(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _BenchmarkHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


def _percentile(values: Sequence[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = max(1, math.ceil((percentile / 100.0) * len(ordered)))
    return float(ordered[min(len(ordered), rank) - 1])


def _stats(values: Sequence[float]) -> Dict[str, float]:
    if not values:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0}
    return {
        "count": len(values),
        "mean_ms": round(sum(values) / len(values), 3),
        "p50_ms": round(_percentile(values, 50.0), 3),
        "p95_ms": round(_percentile(values, 95.0), 3),
    }


def _direct_request(port: int) -> float:
    started = time.perf_counter_ns()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(
            "GET",
            "/benchmark",
            headers={"Host": f"{FIXTURE_HOST}:80", "Connection": "close"},
        )
        response = conn.getresponse()
        body = response.read()
        if response.status != 200 or body != RESPONSE_BODY:
            raise RuntimeError("direct benchmark fixture returned an unexpected response")
    finally:
        conn.close()
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    return elapsed_ms


def _proxied_request(port: int) -> float:
    started = time.perf_counter_ns()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(
            "GET",
            f"http://{FIXTURE_HOST}:80/benchmark",
            headers={"Host": f"{FIXTURE_HOST}:80", "Connection": "close"},
        )
        response = conn.getresponse()
        body = response.read()
        if response.status != 200 or body != RESPONSE_BODY:
            raise RuntimeError("proxied benchmark fixture returned an unexpected response")
    finally:
        conn.close()
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    return elapsed_ms


def run_benchmark(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmups: int = DEFAULT_WARMUPS,
    target_ms: Optional[float] = None,
) -> Dict[str, Any]:
    if target_ms is None:
        target_ms = _default_target_ms()
    target_ms = float(target_ms)
    if samples < 1:
        raise ValueError("samples must be at least 1")
    if warmups < 0:
        raise ValueError("warmups must not be negative")
    if target_ms <= 0:
        raise ValueError("target_ms must be positive")

    fixture = _BenchmarkFixture()
    thread = threading.Thread(
        target=fixture.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    with tempfile.TemporaryDirectory(prefix="pentx-proxy-bench-") as temp_dir:
        root = Path(temp_dir)
        proxy: Optional[LocalTrafficProxy] = None
        try:
            mandate = fixture_mandate()
            store = ScopeVersionStore(
                root / "scope_versions.jsonl",
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
            )
            store.initialize(mandate, key=FIXTURE_KEY)
            version = store.current_version()
            policy = ScopeTrafficPolicy(
                store,
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
                resolver=lambda host: (
                    [FIXTURE_PINNED_IP] if host == FIXTURE_HOST else []
                ),
            )
            evidence = NetworkEvidenceLog(
                root / EVIDENCE_FILENAME,
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
            )

            def connector(pinned_ip: str, port: int) -> socket.socket:
                return socket.create_connection(("127.0.0.1", fixture.port), timeout=5)

            proxy = LocalTrafficProxy(
                evidence,
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
                policy=policy,
                actor="agent:mission-controller",
                action_id="act_benchmark",
                request_id="req_benchmark",
                scope_version=version.version,
                scope_version_hash=version.content_hash,
                connector=connector,
                rate_limit_per_second=10000.0,
                max_concurrency=32,
                connect_timeout=5.0,
                io_timeout=5.0,
            )
            proxy.start()

            for _ in range(warmups):
                _direct_request(fixture.port)
                _proxied_request(proxy.port)

            direct_ms: List[float] = []
            proxied_ms: List[float] = []
            overhead_ms: List[float] = []
            for index in range(samples):
                if index % 2 == 0:
                    direct = _direct_request(fixture.port)
                    proxied = _proxied_request(proxy.port)
                else:
                    proxied = _proxied_request(proxy.port)
                    direct = _direct_request(fixture.port)
                direct_ms.append(direct)
                proxied_ms.append(proxied)
                overhead_ms.append(proxied - direct)

            direct_stats = _stats(direct_ms)
            proxied_stats = _stats(proxied_ms)
            overhead_stats = _stats(overhead_ms)
            health = proxy.health()
            evidence_health = evidence.health()
            passed = (
                overhead_stats["p95_ms"] <= float(target_ms)
                and bool(health.get("healthy"))
                and bool(evidence_health.get("healthy"))
            )
            return {
                "schema_version": 1,
                "scenario": "e2b-mandatory-traffic-proxy-loopback",
                "fixture": {
                    "bind": "127.0.0.1",
                    "port": fixture.port,
                    "target_host": FIXTURE_HOST,
                    "pinned_ip": FIXTURE_PINNED_IP,
                },
                "samples": int(samples),
                "warmups": int(warmups),
                "target_ms": round(float(target_ms), 3),
                "passed": passed,
                "direct_ms": direct_stats,
                "proxied_ms": proxied_stats,
                "overhead_ms": overhead_stats,
                "proxy": {
                    "url": proxy.url,
                    "healthy": bool(health.get("healthy")),
                    "requests_allowed": int(proxy.snapshot().requests_allowed),
                    "requests_denied": int(proxy.snapshot().requests_denied),
                    "requests_failed": int(proxy.snapshot().requests_failed),
                },
                "evidence": {
                    "healthy": bool(evidence_health.get("healthy")),
                    "records": int(
                        replay_records(root / EVIDENCE_FILENAME)
                    ),
                    "bytes": int((root / EVIDENCE_FILENAME).stat().st_size)
                    if (root / EVIDENCE_FILENAME).exists()
                    else 0,
                },
            }
        finally:
            if proxy is not None:
                proxy.stop()
            fixture.shutdown()
            fixture.server_close()
            thread.join(timeout=3.0)


def replay_records(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def _format_human(result: Dict[str, Any]) -> str:
    direct = result["direct_ms"]
    proxied = result["proxied_ms"]
    overhead = result["overhead_ms"]
    status = "PASS" if result["passed"] else "FAIL"
    return "\n".join(
        [
            f"E2b traffic proxy benchmark: {status}",
            f"  fixture: http://127.0.0.1:{result['fixture']['port']} "
            f"({result['fixture']['target_host']} -> {result['fixture']['pinned_ip']})",
            f"  samples: {result['samples']} (warmups: {result['warmups']})",
            f"  direct:  mean={direct['mean_ms']:.3f} ms p50={direct['p50_ms']:.3f} ms "
            f"p95={direct['p95_ms']:.3f} ms",
            f"  proxied: mean={proxied['mean_ms']:.3f} ms p50={proxied['p50_ms']:.3f} ms "
            f"p95={proxied['p95_ms']:.3f} ms",
            f"  overhead: mean={overhead['mean_ms']:.3f} ms p50={overhead['p50_ms']:.3f} ms "
            f"p95={overhead['p95_ms']:.3f} ms (budget p95 <= {result['target_ms']:.3f} ms)",
            f"  evidence: records={result['evidence']['records']} "
            f"bytes={result['evidence']['bytes']} healthy={result['evidence']['healthy']}",
        ]
    )


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark local E2b traffic proxy overhead against a loopback fixture."
    )
    parser.add_argument("--samples", type=int, default=DEFAULT_SAMPLES)
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument(
        "--target-ms",
        type=float,
        default=None,
        help=(
            f"p95 overhead budget in milliseconds (default: env "
            f"PENTX_PROXY_BENCHMARK_TARGET_MS, otherwise "
            f"{TERMUX_TARGET_MS:g} on Termux or {DEFAULT_TARGET_MS:g} elsewhere)"
        ),
    )
    parser.add_argument(
        "--termux",
        action="store_true",
        help=f"use the Termux budget of {TERMUX_TARGET_MS:g} ms unless --target-ms is set",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON instead of the human summary",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="optional path to write the JSON result",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    env_target = os.environ.get("PENTX_PROXY_BENCHMARK_TARGET_MS")
    if args.target_ms is not None:
        target_ms = float(args.target_ms)
    elif env_target:
        try:
            target_ms = float(env_target)
        except ValueError:
            print(
                "PENTX_PROXY_BENCHMARK_TARGET_MS must be a number",
                file=sys.stderr,
            )
            return 2
    elif args.termux:
        target_ms = TERMUX_TARGET_MS
    else:
        target_ms = _default_target_ms()
    try:
        result = run_benchmark(
            samples=args.samples,
            warmups=args.warmups,
            target_ms=target_ms,
        )
    except Exception as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 2
    encoded = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).write_text(encoded + "\n", encoding="utf-8")
    if args.json:
        print(encoded)
    else:
        print(_format_human(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
