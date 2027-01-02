#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import copy
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))
sys.path.insert(0, str(SCRIPTS / "tests"))

import benchmark_proxy

from _gate_fixtures import FIXTURE_KEY, FIXTURE_MISSION_ID, fixture_mandate

import pentx_common
from network_evidence import (
    DECISION_ALLOW,
    DECISION_DENY,
    EVIDENCE_FILENAME,
    GENESIS_HASH,
    NetworkEvidenceError,
    NetworkEvidenceIntegrityError,
    NetworkEvidenceLog,
    NetworkEvidenceWriteError,
    compute_hash,
    replay_network_evidence,
    verify_network_evidence,
)
from scope_versions import ScopeVersionStore
from traffic_proxy import (
    LocalTrafficProxy,
    ProxyDecision,
    ProxyPolicyError,
    ProxyRequest,
    ProxyStartupError,
    ScopeTrafficPolicy,
    TokenBucket,
    TrafficProxyError,
    _normalize_policy_hash,
    _select_pinned,
    active_proxy_url,
    proxy_environment,
    system_dns_lookup,
)

BRANCH_ID = "main"
SHA_A = "sha256:" + "a" * 64


def decision_payload(**overrides):
    payload = {
        "mission_id": FIXTURE_MISSION_ID,
        "branch_id": BRANCH_ID,
        "actor": "agent:mission-controller",
        "request_id": "req_fixture",
        "action_id": "act_fixture",
        "scope_version": 1,
        "scope_version_hash": SHA_A,
        "scope_policy_hash": SHA_A,
        "policy_hash": SHA_A,
        "canonical_host": "example.com",
        "port": 80,
        "protocol": "http",
        "pinned_ip": "127.0.0.1",
        "decision": DECISION_ALLOW,
        "reason_code": "allowed",
        "reason": "fixture allow",
        "rate_limit_outcome": "allowed",
        "budget_outcome": "not_configured",
        "budget_reservation_id": "",
        "request_header_names": ["Host", "Authorization", "X-Api-Key"],
    }
    payload.update(overrides)
    return payload


class _FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            parts = []
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    break
                size = int(line.split(b";", 1)[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                parts.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(parts)
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status, body, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _handle(self):
        body = self._read_body()
        self.server.record(self.command, self.path, dict(self.headers), body)
        if self.path.startswith("/slow"):
            time.sleep(0.25)
        if self.path == "/status/404":
            self._send(404, b'{"status":"missing"}')
            return
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Set-Cookie", "session=fixture-cookie-secret")
            self.end_headers()
            for part in (b"hello ", b"chunked"):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        payload = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "body": body.decode("utf-8", "replace"),
                "authorization": self.headers.get("Authorization", ""),
            },
            sort_keys=True,
        ).encode()
        headers = {
            "Set-Cookie": "session=fixture-cookie-secret",
            "X-Api-Key": "fixture-response-secret",
        }
        self._send(200, payload, headers)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


class _FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _FixtureHandler)
        self.records = []
        self._lock = threading.Lock()

    def record(self, method, path, headers, body):
        with self._lock:
            self.records.append(
                {"method": method, "path": path, "headers": headers, "body": body}
            )

    @property
    def port(self):
        return int(self.server_address[1])


class _EchoServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = int(self.sock.getsockname()[1])
        self._stopping = threading.Event()
        self._clients = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stopping.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._clients.append(conn)
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    def _echo(self, conn):
        try:
            conn.settimeout(2.0)
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stopping.set()
        try:
            self.sock.close()
        except OSError:
            pass
        for conn in self._clients:
            try:
                conn.close()
            except OSError:
                pass
        self._thread.join(timeout=2)


class _ProxyTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = _FixtureServer()
        cls.fixture_thread = threading.Thread(
            target=cls.fixture.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        cls.fixture_thread.start()
        cls.echo = _EchoServer()

    @classmethod
    def tearDownClass(cls):
        cls.fixture.shutdown()
        cls.fixture.server_close()
        cls.fixture_thread.join(timeout=3)
        cls.echo.close()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.mandate = fixture_mandate()
        self.store = ScopeVersionStore(
            self.root / "scope_versions.jsonl",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
        )
        self.store.initialize(self.mandate, key=FIXTURE_KEY)
        self.version = self.store.current_version()
        self.resolver = lambda host: (
            ["93.184.216.34"] if host in {"example.com", "other.test", "one.test", "two.test"} else []
        )
        self.policy = ScopeTrafficPolicy(
            self.store,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            resolver=self.resolver,
        )
        self.evidence_path = self.root / EVIDENCE_FILENAME
        self.evidence = NetworkEvidenceLog(
            self.evidence_path,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
        )
        self.proxies = []

    def tearDown(self):
        for proxy in reversed(self.proxies):
            try:
                proxy.stop()
            except Exception:
                pass
        for key in ("PENTX_NETWORK_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            os.environ.pop(key, None)

    def connector_for(self, target_port=None):
        def connect(pinned_ip, requested_port):
            if target_port is not None:
                port = int(target_port)
            elif int(requested_port) == 443:
                port = self.echo.port
            else:
                port = self.fixture.port
            return socket.create_connection(("127.0.0.1", port), timeout=2)

        return connect

    def make_proxy(self, **overrides):
        kwargs = {
            "mission_id": FIXTURE_MISSION_ID,
            "branch_id": BRANCH_ID,
            "policy": self.policy,
            "actor": "agent:mission-controller",
            "action_id": "act_fixture",
            "request_id": "req_fixture",
            "scope_version": self.version.version,
            "scope_version_hash": self.version.content_hash,
            "connector": self.connector_for(),
            "rate_limit_per_second": 1000.0,
            "max_concurrency": 16,
            "connect_timeout": 2.0,
            "io_timeout": 3.0,
        }
        kwargs.update(overrides)
        evidence = kwargs.pop("evidence", self.evidence)
        proxy = LocalTrafficProxy(evidence, **kwargs)
        self.proxies.append(proxy)
        proxy.start()
        return proxy

    def raw_request(self, proxy, method, target, headers=None, body=b"", host="example.com:80"):
        lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", "Connection: close"]
        for key, value in (headers or {}).items():
            lines.append(f"{key}: {value}")
        if body:
            lines.append(f"Content-Length: {len(body)}")
        data = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        try:
            sock.settimeout(5)
            sock.sendall(data)
            chunks = []
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            sock.close()

    def request(self, proxy, method, path, host="example.com", port=80, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        try:
            conn.request(method, f"http://{host}:{port}{path}", body=body, headers=headers or {})
            response = conn.getresponse()
            payload = response.read()
            return response.status, dict(response.getheaders()), payload
        finally:
            conn.close()

    def wait_for_evidence(self, *, records=None, attempts=None, timeout=2.0):
        deadline = time.monotonic() + timeout
        report = replay_network_evidence(self.evidence_path)
        while time.monotonic() < deadline:
            report = replay_network_evidence(self.evidence_path)
            if records is not None and report["records"] < records:
                time.sleep(0.01)
                continue
            if attempts is not None and len(report["attempts"]) < attempts:
                time.sleep(0.01)
                continue
            return report
        return report


class NetworkEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / EVIDENCE_FILENAME
        self.log = NetworkEvidenceLog(
            self.path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )

    def test_allow_decision_outcome_chain_and_replay(self):
        decision = self.log.append_decision(decision_payload())
        self.assertEqual(decision["sequence"], 1)
        self.assertEqual(decision["prev_hash"], GENESIS_HASH)
        outcome = self.log.append_outcome(
            decision["attempt_id"],
            outcome="completed",
            status_code=200,
            bytes_sent=10,
            bytes_received=20,
            duration_ms=1.5,
            response_header_names=["Content-Type", "Set-Cookie", "X-Api-Key"],
        )
        self.assertEqual(outcome["sequence"], 2)
        self.assertEqual(outcome["prev_hash"], decision["hash"])
        report = replay_network_evidence(
            self.path, expected_mission_id=FIXTURE_MISSION_ID, expected_branch_id=BRANCH_ID
        )
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], 2)
        self.assertEqual(len(report["attempts"]), 1)
        attempt = report["attempts"][0]
        self.assertEqual(attempt["decision"], DECISION_ALLOW)
        self.assertEqual(attempt["outcome"], "completed")
        self.assertEqual(attempt["status_code"], 200)
        self.assertEqual(attempt["bytes_received"], 20)
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn("fixture-cookie-secret", raw)
        self.assertIn("Authorization", raw)
        self.assertIn('"request_redacted_headers":["Authorization","X-Api-Key"]', raw)
        self.assertIn("Set-Cookie", raw)
        self.assertIn("[REDACTED]", raw)

    def test_denied_decision_and_redaction_marker(self):
        record = self.log.append_decision(
            decision_payload(
                decision=DECISION_DENY,
                pinned_ip="",
                reason_code="scope_denied",
                reason="outside scope",
            )
        )
        self.assertEqual(record["outcome"], "denied")
        self.assertEqual(record["decision"], DECISION_DENY)
        report = replay_network_evidence(self.path)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["attempts"][0]["outcome"], "denied")
        self.assertEqual(report["pending_attempts"], [])

    def test_tamper_and_truncation_are_detected(self):
        self.log.append_decision(decision_payload())
        original = self.path.read_text(encoding="utf-8")
        tampered = original.replace("fixture allow", "tampered allow")
        self.path.write_text(tampered, encoding="utf-8")
        report = replay_network_evidence(self.path)
        self.assertFalse(report["valid"])
        self.assertTrue(any("hash mismatch" in err for err in report["errors"]))
        with self.assertRaises(NetworkEvidenceIntegrityError):
            verify_network_evidence(self.path)
        self.path.write_text(original[:-5], encoding="utf-8")
        report = replay_network_evidence(self.path)
        self.assertFalse(report["valid"])
        self.assertTrue(any("incomplete trailing" in err for err in report["errors"]))

    def test_crash_recovery_appends_interrupted_without_mutation(self):
        decision = self.log.append_decision(decision_payload())
        recovered = NetworkEvidenceLog(
            self.path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )
        report = replay_network_evidence(self.path)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], 2)
        self.assertEqual(report["attempts"][0]["outcome"], "interrupted")
        self.assertFalse(report["attempts"][0]["incomplete"])
        self.assertEqual(report["pending_attempts"], [])
        self.assertTrue(decision["attempt_id"].startswith("netatt_"))
        second = recovered.recover_incomplete()
        self.assertEqual(second, 0)

    def test_capacity_limits_fail_closed(self):
        log = NetworkEvidenceLog(
            self.path,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            max_records=1,
            max_bytes=1024 * 1024,
        )
        log.append_decision(decision_payload())
        with self.assertRaises(NetworkEvidenceWriteError):
            log.append_decision(decision_payload())
        self.assertTrue(log.failed)

    def test_offline_scope_replay_rejects_version_mismatch(self):
        root = self.root / "scope.jsonl"
        mandate = fixture_mandate()
        store = ScopeVersionStore(root, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID)
        store.initialize(mandate, key=FIXTURE_KEY)
        version = store.current_version()
        log = NetworkEvidenceLog(
            self.path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )
        decision = log.append_decision(
            decision_payload(
                pinned_ip="93.184.216.34",
                scope_version=version.version,
                scope_version_hash=version.content_hash,
                scope_policy_hash=version.policy_hash,
            )
        )
        log.append_outcome(decision["attempt_id"], outcome="failed", reason_code="connect_failed")
        good = replay_network_evidence(self.path, scope_store=store)
        self.assertTrue(good["valid"], good["errors"])
        bad = NetworkEvidenceLog(self.root / "bad.jsonl")
        bad.append_decision(
            decision_payload(
                pinned_ip="93.184.216.34",
                scope_version=version.version,
                scope_version_hash=SHA_A,
                scope_policy_hash=version.policy_hash,
            )
        )
        bad_report = replay_network_evidence(self.root / "bad.jsonl", scope_store=store)
        self.assertFalse(bad_report["valid"])
        self.assertTrue(any("scope_version_hash" in err or "mismatch" in err for err in bad_report["errors"]))

    def test_symlink_evidence_path_is_rejected(self):
        target = self.root / "target.jsonl"
        target.write_text("", encoding="utf-8")
        link = self.root / "link.jsonl"
        link.symlink_to(target)
        with self.assertRaises(NetworkEvidenceIntegrityError):
            NetworkEvidenceLog(link, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID)


class ScopeTrafficPolicyTests(_ProxyTestCase):
    def test_allows_in_scope_pinned_target(self):
        request = ProxyRequest(
            host="example.com",
            port=80,
            protocol="http",
            method="GET",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            action_id="act_fixture",
            request_id="req_fixture",
        )
        decision = self.policy.evaluate(request)
        self.assertTrue(decision.allowed, decision.reason)
        self.assertEqual(decision.pinned_ip, "93.184.216.34")
        self.assertEqual(decision.scope_version, self.version.version)
        self.assertTrue(self.policy.recheck(decision))

    def test_denies_scope_protocol_port_correlation_method_and_loopback(self):
        base = {
            "host": "example.com",
            "port": 80,
            "protocol": "http",
            "method": "GET",
            "mission_id": FIXTURE_MISSION_ID,
            "branch_id": BRANCH_ID,
            "action_id": "act_fixture",
            "request_id": "req_fixture",
        }
        cases = [
            ({"host": "evil.test"}, "scope_denied"),
            ({"protocol": "tcp"}, "protocol_not_allowed"),
            ({"port": 8080}, "port_not_allowed"),
            ({"method": "TRACE"}, "method_not_allowed"),
            ({"request_id": ""}, "missing_correlation"),
            ({"branch_id": "other"}, "correlation_mismatch"),
            ({"scope_version": 99}, "scope_version_mismatch"),
            ({"scope_version_hash": SHA_A}, "scope_version_hash_mismatch"),
            ({"host": "localhost"}, "scope_denied"),
        ]
        for overrides, expected in cases:
            with self.subTest(expected=expected, overrides=overrides):
                values = dict(base)
                values.update(overrides)
                decision = self.policy.evaluate(ProxyRequest(**values))
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason_code, expected)

    def test_trace_denied_through_proxy_without_forwarding(self):
        proxy = self.make_proxy()
        before = len(self.fixture.records)
        response = self.raw_request(proxy, "TRACE", "http://example.com:80/trace")
        self.assertIn(b" 403 ", response.split(b"\r\n", 1)[0] + b" ")
        self.assertEqual(len(self.fixture.records), before)
        report = replay_network_evidence(self.evidence_path)
        self.assertEqual(report["attempts"][-1]["decision"], DECISION_DENY)
        self.assertEqual(report["attempts"][-1]["reason_code"], "method_not_allowed")

    def test_active_scope_version_change_denies_inflight_request(self):
        proxy = self.make_proxy()
        before = len(self.fixture.records)
        self.store.initialize(self.mandate, key=FIXTURE_KEY)
        with mock.patch.object(self.policy, "recheck", side_effect=[True, False]):
            response = self.raw_request(proxy, "GET", "http://example.com:80/scope")
        self.assertIn(b" 503 ", response)
        self.assertEqual(len(self.fixture.records), before)
        report = replay_network_evidence(self.evidence_path)
        self.assertEqual(report["attempts"][-1]["outcome"], "failed")
        raw_records = [
            json.loads(line) for line in self.evidence_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(raw_records[-1]["reason_code"], "scope_changed")

    def test_scope_unavailable_after_cache_fails_closed(self):
        decision_request = ProxyRequest(
            host="example.com",
            port=80,
            protocol="http",
            method="GET",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            action_id="act_fixture",
            request_id="req_fixture",
        )
        bad_store = mock.Mock()
        bad_store.initialized = True
        bad_store.current_version.side_effect = RuntimeError("store offline")
        policy = ScopeTrafficPolicy(
            self.store,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            resolver=self.resolver,
        )
        policy.scope_store = bad_store
        decision = policy.evaluate(decision_request)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "scope_unavailable")


class LocalTrafficProxyTests(_ProxyTestCase):
    def test_http_get_post_status_and_evidence_order(self):
        proxy = self.make_proxy()
        status, _, body = self.request(proxy, "GET", "/hello?x=1")
        self.assertEqual(status, 200)
        parsed = json.loads(body)
        self.assertEqual(parsed["method"], "GET")
        self.assertEqual(parsed["path"], "/hello?x=1")
        status, _, body = self.request(
            proxy,
            "POST",
            "/submit",
            body=b"a=1&b=2",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Bearer secret-token"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["body"], "a=1&b=2")
        status, _, body = self.request(proxy, "GET", "/status/404")
        self.assertEqual(status, 404)
        raw = self.evidence_path.read_text(encoding="utf-8")
        self.assertNotIn("secret-token", raw)
        self.assertIn('"request_header_names":', raw)
        self.assertNotIn("Authorization", json.loads(raw.splitlines()[0])["request_header_names"])
        self.wait_for_evidence(records=6)
        report = replay_network_evidence(
            self.evidence_path,
            expected_mission_id=FIXTURE_MISSION_ID,
            expected_branch_id=BRANCH_ID,
        )
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], 6)
        self.assertTrue(all(a["outcome"] == "completed" for a in report["attempts"]))
        first = json.loads(raw.splitlines()[0])
        second = json.loads(raw.splitlines()[1])
        self.assertEqual(first["event_type"], "decision")
        self.assertEqual(second["event_type"], "outcome")
        self.assertEqual(second["attempt_id"], first["attempt_id"])
        self.assertGreater(second["bytes_sent"], 0)
        self.assertGreater(second["bytes_received"], 0)
        self.assertEqual(proxy.snapshot().requests_allowed, 3)

    def test_chunked_request_and_response(self):
        proxy = self.make_proxy()
        body = b"chunked-request-body"
        request = (
            b"POST http://example.com:80/chunked HTTP/1.1\r\n"
            b"Host: example.com:80\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            + f"{len(body):x}\r\n".encode()
            + body
            + b"\r\n0\r\n\r\n"
        )
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        try:
            sock.sendall(request)
            response = b""
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                response += chunk
        finally:
            sock.close()
        self.assertIn(b"200", response.split(b"\r\n", 1)[0])
        self.assertIn(b"hello ", response)
        self.assertIn(b"chunked", response)
        self.assertTrue(any(r["path"] == "/chunked" and r["body"] == body for r in self.fixture.records))

    def test_denied_http_returns_403_without_forwarding(self):
        proxy = self.make_proxy()
        before = len(self.fixture.records)
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        try:
            sock.sendall(
                b"GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n"
            )
            response = sock.recv(4096)
        finally:
            sock.close()
        self.assertIn(b" 403 ", response.split(b"\r\n", 1)[0] + b" ")
        self.assertEqual(len(self.fixture.records), before)
        report = replay_network_evidence(self.evidence_path)
        self.assertEqual(report["attempts"][-1]["decision"], DECISION_DENY)
        self.assertEqual(report["attempts"][-1]["canonical_host"], "evil.test")

    def test_connect_tunnel_echo_records_completed_outcome(self):
        proxy = self.make_proxy(connector=self.connector_for(self.echo.port))
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        try:
            sock.settimeout(5)
            sock.sendall(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            )
            head = b""
            while b"\r\n\r\n" not in head:
                head += sock.recv(1024)
            self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
            sock.sendall(b"tunnel-payload")
            echoed = sock.recv(1024)
            self.assertEqual(echoed, b"tunnel-payload")
        finally:
            sock.close()
        time.sleep(0.1)
        report = replay_network_evidence(self.evidence_path)
        self.assertTrue(report["valid"], report["errors"])
        attempt = report["attempts"][-1]
        self.assertEqual(attempt["protocol"], "https")
        self.assertEqual(attempt["outcome"], "completed")
        self.assertEqual(attempt["status_code"], 200)
        self.assertGreaterEqual(attempt["bytes_sent"], len(b"tunnel-payload"))
        self.assertGreaterEqual(attempt["bytes_received"], len(b"tunnel-payload"))

    def test_connect_failure_records_failed_and_closes(self):
        bad = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        bad.bind(("127.0.0.1", 0))
        port = bad.getsockname()[1]
        bad.close()

        def fail_connect(pinned_ip, requested_port):
            raise OSError("fixture connection refused")

        proxy = self.make_proxy(connector=fail_connect)
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        try:
            sock.sendall(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            )
            response = sock.recv(4096)
        finally:
            sock.close()
        self.assertIn(b" 502 ", response.split(b"\r\n", 1)[0] + b" ")
        deadline = time.monotonic() + 2.0
        report = replay_network_evidence(self.evidence_path)
        while time.monotonic() < deadline:
            report = replay_network_evidence(self.evidence_path)
            attempt = report["attempts"][-1]
            if attempt["outcome"] != "interrupted":
                break
            time.sleep(0.02)
        attempt = report["attempts"][-1]
        self.assertEqual(attempt["decision"], DECISION_ALLOW)
        self.assertEqual(attempt["outcome"], "failed")
        raw_records = [
            json.loads(line) for line in self.evidence_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(raw_records[-1]["reason_code"], "connect_failed")

    def test_environment_injection_no_proxy_bypass_and_restore(self):
        proxy = self.make_proxy()
        prior = {"HTTP_PROXY": "http://old:1", "NO_PROXY": "example.com", "PENTX_NETWORK_PROXY": ""}
        saved = {k: os.environ.get(k) for k in prior}
        os.environ.update(prior)
        try:
            updated = proxy.install_environment()
            self.assertEqual(updated["PENTX_NETWORK_PROXY"], proxy.url)
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                self.assertEqual(updated[key], proxy.url)
            self.assertEqual(updated["NO_PROXY"], "")
            self.assertEqual(updated["no_proxy"], "")
            status, _, body = self._proxied_http_helper()
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["path"], "/via-helper")
            proxy.stop()
            self.assertEqual(os.environ.get("HTTP_PROXY"), "http://old:1")
            self.assertEqual(os.environ.get("NO_PROXY"), "example.com")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def _proxied_http_helper(self):
        _, response, status = pentx_common.http_request(
            "GET", "http://example.com:80/via-helper", timeout=5
        )
        body = response.split("\r\n\r\n", 1)[-1]
        return status, response, body.encode()

    def test_http_helper_requires_requests_and_open_tcp_connection_tunnels(self):
        proxy = self.make_proxy()
        self.evidence  # keep reference
        prior = os.environ.get("PENTX_NETWORK_PROXY")
        os.environ["PENTX_NETWORK_PROXY"] = proxy.url
        try:
            with mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", False), \
                    mock.patch.object(pentx_common, "requests", None):
                with self.assertRaisesRegex(
                    pentx_common.MissingDependencyError, "requests"
                ):
                    pentx_common.http_request(
                        "GET", "http://example.com:80/raw", timeout=5
                    )
            sock = pentx_common.open_tcp_connection("example.com", 443, timeout=3)
            try:
                sock.sendall(b"raw-tunnel")
                self.assertEqual(sock.recv(1024), b"raw-tunnel")
            finally:
                sock.close()
        finally:
            if prior is None:
                os.environ.pop("PENTX_NETWORK_PROXY", None)
            else:
                os.environ["PENTX_NETWORK_PROXY"] = prior

    def test_http_helper_uses_proxy_for_https_connect_errors_cleanly(self):
        proxy = self.make_proxy(connector=self.connector_for(self.echo.port))
        prior = os.environ.get("PENTX_NETWORK_PROXY")
        os.environ["PENTX_NETWORK_PROXY"] = proxy.url
        try:
            _req, response, status = pentx_common.http_request(
                "GET", "https://example.com/secure", timeout=2
            )
            self.assertEqual(status, 0)
            self.assertIn("ERROR:", response)
            report = replay_network_evidence(self.evidence_path)
            self.assertEqual(report["attempts"][-1]["protocol"], "https")
        finally:
            if prior is None:
                os.environ.pop("PENTX_NETWORK_PROXY", None)
            else:
                os.environ["PENTX_NETWORK_PROXY"] = prior

    def test_upstream_proxy_chaining(self):
        upstream_evidence = NetworkEvidenceLog(
            self.root / "upstream-evidence.jsonl",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
        )
        upstream = LocalTrafficProxy(
            upstream_evidence,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            policy=self.policy,
            actor="agent:mission-controller",
            action_id="act_fixture",
            request_id="req_upstream",
            scope_version=self.version.version,
            scope_version_hash=self.version.content_hash,
            connector=self.connector_for(),
            rate_limit_per_second=1000.0,
        )
        self.proxies.append(upstream)
        upstream.start()
        proxy = self.make_proxy(upstream_proxy=upstream.url)
        status, _, body = self.request(proxy, "GET", "/chained")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["path"], "/chained")
        self.assertTrue(replay_network_evidence(self.evidence_path)["valid"])
        upstream_report = replay_network_evidence(self.root / "upstream-evidence.jsonl")
        self.assertTrue(upstream_report["valid"], upstream_report["errors"])

    def test_tampered_evidence_blocks_traffic_and_trips_failure(self):
        proxy = self.make_proxy()
        failures = []
        proxy.on_failure = lambda code, reason: failures.append((code, reason))
        status, _, _ = self.request(proxy, "GET", "/first")
        self.assertEqual(status, 200)
        report = self.wait_for_evidence(records=2)
        self.assertGreaterEqual(report["records"], 2)
        text = self.evidence_path.read_text(encoding="utf-8")
        tampered = text.replace('"scope_allowed"', '"scope_denied"', 1)
        self.assertNotEqual(tampered, text)
        self.evidence_path.write_text(tampered, encoding="utf-8")
        before = len(self.fixture.records)
        status, _, body = self.request(proxy, "GET", "/second")
        self.assertEqual(status, 503)
        self.assertIn(b"proxy unavailable", body)
        self.assertEqual(len(self.fixture.records), before)
        snapshot = proxy.snapshot()
        self.assertFalse(snapshot.healthy)
        self.assertEqual(snapshot.status, "failed")
        self.assertEqual(proxy.health()["status"], "error")
        self.assertTrue(failures)
        self.assertTrue(any("evidence" in reason for _, reason in failures))

    def test_unhealthy_evidence_at_startup_refuses_to_start(self):
        self.evidence_path.write_text("{not json}\n", encoding="utf-8")
        with self.assertRaises(ProxyStartupError):
            self.make_proxy()
        self.assertEqual(list(self.root.glob(EVIDENCE_FILENAME)), [self.evidence_path])

    def test_evidence_append_failure_blocks_before_forwarding(self):
        def fail_append(payload):
            raise NetworkEvidenceWriteError("disk full")

        proxy = self.make_proxy()
        before = len(self.fixture.records)
        with mock.patch.object(self.evidence, "append_decision", side_effect=fail_append):
            status, _, body = self.request(proxy, "GET", "/blocked")
        self.assertEqual(status, 503)
        self.assertEqual(len(self.fixture.records), before)
        self.assertFalse(proxy.snapshot().healthy)

    def test_max_records_limit_blocks_before_forwarding(self):
        evidence = NetworkEvidenceLog(
            self.evidence_path,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            max_records=2,
        )
        proxy = self.make_proxy(evidence=evidence)
        status, _, _ = self.request(proxy, "GET", "/one")
        self.assertEqual(status, 200)
        before = len(self.fixture.records)
        status, _, _ = self.request(proxy, "GET", "/two")
        self.assertEqual(status, 503)
        self.assertEqual(len(self.fixture.records), before)
        self.assertTrue(evidence.failed or not proxy.snapshot().healthy)

    def test_rate_limit_and_concurrency_limits_record_denials(self):
        proxy = self.make_proxy(rate_limit_per_second=0.01, rate_burst=1)
        status, _, _ = self.request(proxy, "GET", "/one")
        self.assertEqual(status, 200)
        status2, _, _ = self.request(proxy, "GET", "/two")
        self.assertIn(status2, (403, 429))
        report = replay_network_evidence(self.evidence_path)
        self.assertEqual(report["attempts"][-1]["decision"], DECISION_DENY)
        self.assertEqual(report["attempts"][-1]["reason_code"], "rate_limited")

    def test_snapshot_reports_health_and_read_only_observation(self):
        proxy = self.make_proxy()
        self.request(proxy, "GET", "/observed")
        snap = proxy.snapshot()
        self.assertTrue(snap.healthy)
        self.assertTrue(snap.running)
        self.assertTrue(snap.url.startswith("http://127.0.0.1:"))
        self.assertEqual(snap.requests_allowed, 1)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            report = replay_network_evidence(
                self.evidence_path, expected_mission_id=FIXTURE_MISSION_ID
            )
            if report["records"] >= 2 and not report["pending_attempts"]:
                break
            time.sleep(0.01)
        else:
            self.fail("proxy outcome was not recorded")
        before = self.evidence_path.stat().st_mtime_ns
        self.evidence.read_only_snapshot()
        self.assertEqual(self.evidence_path.stat().st_mtime_ns, before)

    def test_malformed_http_records_request_invalid(self):
        proxy = self.make_proxy()
        before = len(self.fixture.records)
        status, _, _ = self.request(proxy, "FOO", "/test")
        self.assertEqual(status, 400)
        report = replay_network_evidence(
            self.evidence_path, expected_mission_id=FIXTURE_MISSION_ID
        )
        self.assertEqual(report["attempts"][-1]["decision"], DECISION_DENY)
        self.assertEqual(report["attempts"][-1]["reason_code"], "request_invalid")
        raw_lines = self.evidence_path.read_text(encoding="utf-8").splitlines()
        last = json.loads(raw_lines[-1])
        self.assertEqual(last.get("pinned_ip"), "")



class NetworkEvidenceCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / EVIDENCE_FILENAME
        self.log = NetworkEvidenceLog(
            self.path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )

    def _write_chain(self, records, *, sequences=None):
        previous = GENESIS_HASH
        lines = []
        for index, raw in enumerate(records, 1):
            record = copy.deepcopy(raw)
            record.pop("hash", None)
            record.pop("content_hash", None)
            record["sequence"] = sequences[index - 1] if sequences else index
            record["prev_hash"] = previous
            digest = compute_hash(record)
            record["hash"] = digest
            record["content_hash"] = digest
            lines.append(json.dumps(record, sort_keys=True, separators=(",", ":")))
            previous = digest
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _seed_records(self):
        decision = self.log.append_decision(decision_payload())
        self.log.append_outcome(
            decision["attempt_id"],
            outcome="completed",
            status_code=200,
            bytes_sent=10,
            bytes_received=20,
            duration_ms=1.5,
        )
        return [
            json.loads(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
        ]

    def test_payload_errors_and_alternate_normalizations(self):
        unbound = NetworkEvidenceLog(self.root / "unbound.jsonl")
        with self.assertRaisesRegex(
            NetworkEvidenceError, "mission_id and branch_id correlation are required"
        ):
            unbound._validate_correlation(
                decision_payload(mission_id="", branch_id="")
            )
        bad_cases = [
            ({"mission_id": "other"}, "mission_id does not match"),
            ({"branch_id": "other"}, "branch_id does not match"),
            ({"actor": "   "}, "actor is required"),
            ({"actor": {"kind": "agent"}}, "actor_id is required"),
            ({"actor": {"actor_id": "x", "kind": "root"}}, "unsupported actor kind"),
            (
                {"actor": SimpleNamespace(actor_id="x", kind="root")},
                "unsupported actor kind",
            ),
            ({"actor": "a" * 600}, "actor is too long"),
            ({"actor": "a\x01b"}, "actor contains control characters"),
            ({"request_id": "bad id"}, "request_id is invalid"),
            ({"action_id": ""}, "action_id is required"),
            ({"action_id": "bad id"}, "action_id is invalid"),
            ({"canonical_host": "Example.COM"}, "canonical_host must be canonical"),
            ({"port": True}, "port must be an integer"),
            ({"port": "bad"}, "port must be an integer"),
            ({"port": 0}, "port must be between 1 and 65535"),
            ({"port": 65536}, "port must be between 1 and 65535"),
            ({"protocol": "ftp"}, "unsupported protocol"),
            ({"decision": "maybe"}, "decision must be allow or deny"),
            ({"pinned_ip": ""}, "pinned_ip is required"),
            ({"pinned_ip": "not-an-ip"}, "pinned_ip must be an IP address"),
            ({"scope_version": True}, "scope_version is invalid"),
            ({"scope_version": 0}, "scope_version is invalid"),
            ({"scope_version_hash": ""}, "scope_version_hash is required"),
            ({"scope_version_hash": "bad"}, "scope_version_hash must be a SHA-256"),
            ({"scope_policy_hash": ""}, "scope_policy_hash is required"),
            ({"scope_policy_hash": "bad"}, "scope_policy_hash must be a SHA-256"),
            ({"policy_hash": ""}, "policy_hash is required"),
            ({"policy_hash": "bad"}, "policy_hash must be a SHA-256"),
            ({"proxy_version": "bad version"}, "proxy_version or attempt_id is invalid"),
            ({"attempt_id": "bad id"}, "proxy_version or attempt_id is invalid"),
            ({"reason_code": " "}, "reason_code is required"),
            ({"reason": "x" * 600}, "reason is too long"),
        ]
        for overrides, expected in bad_cases:
            with self.subTest(expected=expected, overrides=overrides):
                with self.assertRaisesRegex(NetworkEvidenceError, expected):
                    self.log._validate_correlation(decision_payload(**overrides))

        normalized = self.log._validate_correlation(
            decision_payload(
                actor=SimpleNamespace(actor_id="agent-one", kind="agent"),
                pinned_ip="::ffff:127.0.0.1",
                scope_version_hash="a" * 64,
                scope_policy_hash="sha256:" + "b" * 64,
                policy_hash="c" * 64,
                request_header_names={"Authorization": "secret", "X-Test": "ok"},
                response_header_names=[
                    None,
                    "",
                    123,
                    "Set-Cookie",
                    "set-cookie",
                    "A" * 129,
                    "X-Ok",
                ],
            )
        )
        self.assertEqual(normalized["actor"], {"actor_id": "agent-one", "kind": "agent"})
        self.assertEqual(normalized["pinned_ip"], "127.0.0.1")
        self.assertEqual(normalized["request_header_names"], ["Authorization", "X-Test"])
        self.assertEqual(normalized["request_redacted_headers"], ["Authorization"])
        self.assertEqual(
            normalized["response_header_names"],
            ["123", "Set-Cookie", "X-Ok", "set-cookie"],
        )
        self.assertEqual(
            normalized["response_redacted_headers"], ["Set-Cookie", "set-cookie"]
        )
        plain = self.log._validate_correlation(
            decision_payload(actor="mission-controller")
        )
        self.assertEqual(
            plain["actor"], {"actor_id": "mission-controller", "kind": "service"}
        )
        mapped = self.log._validate_correlation(
            decision_payload(actor={"actor_id": "svc-1", "kind": "service"})
        )
        self.assertEqual(mapped["actor"], {"actor_id": "svc-1", "kind": "service"})

    def test_clock_values_are_normalized(self):
        values = [
            None,
            datetime(2026, 1, 1, 12, 0, 0),
            datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            "   ",
        ]
        for index, value in enumerate(values):
            with self.subTest(value=value):
                log = NetworkEvidenceLog(
                    self.root / f"clock-{index}.jsonl",
                    mission_id=FIXTURE_MISSION_ID,
                    branch_id=BRANCH_ID,
                    clock=lambda value=value: value,
                )
                record = log.append_decision(decision_payload())
                self.assertTrue(record["timestamp"].endswith("Z"))
                self.assertGreater(len(record["timestamp"]), 10)

    def test_outcome_errors_limits_and_private_directory(self):
        nested = NetworkEvidenceLog(self.root / "a" / "b" / EVIDENCE_FILENAME)
        nested_record = nested.append_decision(decision_payload())
        self.assertTrue(nested.path.exists())
        self.assertEqual(nested_record["sequence"], 1)

        with self.assertRaisesRegex(NetworkEvidenceError, "unsupported outcome"):
            self.log.append_outcome("netatt_missing", outcome="bogus")

        limited = NetworkEvidenceLog(
            self.root / "limited.jsonl",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            max_bytes=1024,
        )
        with self.assertRaisesRegex(NetworkEvidenceWriteError, "max_bytes"):
            limited.append_decision(decision_payload(reason="x" * 500))
        self.assertTrue(limited.failed)
        with self.assertRaisesRegex(NetworkEvidenceWriteError, "unhealthy"):
            limited.append_decision(decision_payload())

        decision = self.log.append_decision(decision_payload())
        outcome = self.log.append_outcome(
            decision["attempt_id"],
            outcome="completed",
            status_code=200,
            bytes_sent=-5,
            bytes_received=-2,
            duration_ms=-3.5,
            response_header_names={"Set-Cookie": "secret", "X-Ok": "yes"},
        )
        self.assertEqual(outcome["bytes_sent"], 0)
        self.assertEqual(outcome["bytes_received"], 0)
        self.assertEqual(outcome["duration_ms"], 0.0)
        with self.assertRaisesRegex(NetworkEvidenceWriteError, "already recorded"):
            self.log.append_outcome(decision["attempt_id"], outcome="completed")

        unknown_log = NetworkEvidenceLog(
            self.root / "unknown.jsonl",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
        )
        unknown_log.append_decision(decision_payload())
        with self.assertRaisesRegex(NetworkEvidenceWriteError, "no decision record"):
            unknown_log.append_outcome("netatt_missing", outcome="completed")

        denied_log = NetworkEvidenceLog(
            self.root / "denied.jsonl",
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
        )
        denied = denied_log.append_decision(
            decision_payload(decision=DECISION_DENY, pinned_ip="")
        )
        with self.assertRaisesRegex(
            NetworkEvidenceWriteError, "can only follow allow"
        ):
            denied_log.append_outcome(denied["attempt_id"], outcome="completed")

    def test_append_detects_tampering_before_and_during_write(self):
        self.log.append_decision(decision_payload())
        original_compose = self.log._compose

        def tamper_before(payload, **kwargs):
            record = original_compose(payload, **kwargs)
            with open(self.path, "ab") as handle:
                handle.write(b" ")
            return record

        with mock.patch.object(self.log, "_compose", side_effect=tamper_before):
            with self.assertRaisesRegex(
                NetworkEvidenceIntegrityError, "changed before append"
            ):
                self.log.append_decision(decision_payload(request_id="req_before"))
        self.assertTrue(self.log.failed)

        second_path = self.root / "second.jsonl"
        second = NetworkEvidenceLog(
            second_path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )
        second.append_decision(decision_payload())
        real_sync = os.fdatasync

        def tamper_during(fd):
            real_sync(fd)
            with open(second_path, "ab") as handle:
                handle.write(b" ")

        with mock.patch("network_evidence.os.fdatasync", side_effect=tamper_during):
            with self.assertRaisesRegex(
                NetworkEvidenceIntegrityError, "changed during append"
            ):
                second.append_decision(decision_payload(request_id="req_during"))
        self.assertTrue(second.failed)

    def test_replay_reports_file_and_parse_errors(self):
        missing = self.root / "missing.jsonl"
        report = replay_network_evidence(missing)
        self.assertFalse(report["valid"])
        self.assertTrue(any("is missing" in error for error in report["errors"]))

        target = self.root / "target.jsonl"
        target.write_text("", encoding="utf-8")
        link = self.root / "link.jsonl"
        link.symlink_to(target)
        report = replay_network_evidence(link)
        self.assertFalse(report["valid"])
        self.assertTrue(any("symlink" in error for error in report["errors"]))

        invalid_utf8 = self.root / "invalid-utf8.jsonl"
        invalid_utf8.write_bytes(b"\xff\n")
        report = replay_network_evidence(invalid_utf8)
        self.assertFalse(report["valid"])
        self.assertTrue(any("not UTF-8" in error for error in report["errors"]))

        directory = self.root / "directory"
        directory.mkdir()
        report = replay_network_evidence(directory)
        self.assertFalse(report["valid"])
        self.assertTrue(any("cannot read" in error for error in report["errors"]))

        raw_cases = [
            ("\n", "is blank"),
            ("{bad\n", "not valid JSON"),
            ("[]\n", "not a JSON object"),
            ('{"prev_hash":"bad"}\n', "breaks the hash chain"),
        ]
        for raw, expected in raw_cases:
            with self.subTest(expected=expected):
                self.path.write_text(raw, encoding="utf-8")
                report = replay_network_evidence(self.path)
                self.assertFalse(report["valid"])
                self.assertTrue(
                    any(expected in error for error in report["errors"]),
                    report["errors"],
                )

        self.path.write_text("", encoding="utf-8")
        log = NetworkEvidenceLog(
            self.path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )
        log.append_decision(decision_payload())
        record = json.loads(self.path.read_text(encoding="utf-8").splitlines()[0])
        tampered = dict(record, reason="tampered")
        self.path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
        report = replay_network_evidence(self.path)
        self.assertTrue(any("hash mismatch" in error for error in report["errors"]))
        bad_content = dict(record, content_hash="bad")
        self.path.write_text(json.dumps(bad_content) + "\n", encoding="utf-8")
        report = replay_network_evidence(self.path)
        self.assertTrue(
            any("content hash mismatch" in error for error in report["errors"])
        )
        self.path.write_text(json.dumps(record), encoding="utf-8")
        report = replay_network_evidence(self.path)
        self.assertTrue(
            any("incomplete trailing" in error for error in report["errors"])
        )

    def test_replay_rejects_invalid_records_with_valid_hashes(self):
        decision, outcome = self._seed_records()

        def assert_invalid(records, expected, sequences=None):
            with self.subTest(expected=expected):
                self._write_chain(records, sequences=sequences)
                report = replay_network_evidence(self.path)
                self.assertFalse(report["valid"], report["errors"])
                self.assertTrue(
                    any(expected in error for error in report["errors"]),
                    (expected, report["errors"]),
                )

        missing = copy.deepcopy(decision)
        missing.pop("reason")
        assert_invalid([missing], "missing fields")
        event = copy.deepcopy(decision)
        event["event_type"] = "other"
        assert_invalid([event], "invalid event type")
        schema = copy.deepcopy(decision)
        schema["schema_version"] = "2.0"
        assert_invalid([schema], "unsupported schema version")
        assert_invalid([copy.deepcopy(decision)], "invalid sequence", sequences=[True])
        second = copy.deepcopy(decision)
        second["attempt_id"] = "netatt_second"
        assert_invalid([decision, second], "breaks sequence continuity", sequences=[1, 3])

        mutations = [
            ({"timestamp": 123}, "invalid timestamp"),
            ({"request_id": "bad id"}, "invalid request_id"),
            ({"timestamp": "2026-01-01"}, "invalid timestamp"),
            ({"actor": {"actor_id": "x", "kind": "root"}}, "unsupported actor kind"),
            ({"port": 0}, "port must be between"),
            ({"canonical_host": "Example.COM"}, "canonical_host is not canonical"),
            ({"protocol": "ftp"}, "protocol is invalid"),
            ({"decision": "maybe"}, "decision is invalid"),
            ({"scope_version": 0}, "scope_version is invalid"),
            ({"scope_version_hash": "bad"}, "scope_version_hash must be"),
            ({"scope_policy_hash": "bad"}, "scope_policy_hash must be"),
            ({"pinned_ip": "not-ip"}, "pinned_ip must be an IP"),
            ({"request_header_names": "Host"}, "request_header_names is invalid"),
            ({"request_header_names": ["A" * 129]}, "request_header_names is invalid"),
            (
                {"request_header_names": [f"H{i}" for i in range(65)]},
                "request_header_names is invalid",
            ),
            ({"rate_limit_outcome": 123}, "invalid rate_limit_outcome"),
            ({"outcome": "completed"}, "must not contain an outcome"),
            (
                {
                    "decision": DECISION_DENY,
                    "outcome": "completed",
                    "pinned_ip": "",
                },
                "must have denied outcome",
            ),
        ]
        for overrides, expected in mutations:
            record = copy.deepcopy(decision)
            record.update(overrides)
            assert_invalid([record], expected)

        duplicate_decision = copy.deepcopy(decision)
        assert_invalid(
            [copy.deepcopy(decision), duplicate_decision], "duplicates attempt_id"
        )

        orphan = copy.deepcopy(outcome)
        orphan["attempt_id"] = "netatt_missing"
        assert_invalid([orphan], "has no prior decision")

        denied = copy.deepcopy(decision)
        denied.update(
            {
                "decision": DECISION_DENY,
                "outcome": "denied",
                "attempt_id": outcome["attempt_id"],
                "pinned_ip": "127.0.0.1",
            }
        )
        assert_invalid([denied, copy.deepcopy(outcome)], "follows a denied decision")

        duplicate_outcome = copy.deepcopy(outcome)
        assert_invalid(
            [copy.deepcopy(decision), copy.deepcopy(outcome), duplicate_outcome],
            "duplicates outcome",
        )

        changed = copy.deepcopy(outcome)
        changed["canonical_host"] = "other.test"
        assert_invalid([copy.deepcopy(decision), changed], "changes canonical_host")

        outcome_mutations = [
            ({"decision": DECISION_DENY, "pinned_ip": ""}, "reference an allow decision"),
            ({"outcome": "cancelled"}, "invalid outcome"),
            ({"status_code": True}, "invalid status_code"),
            ({"status_code": 1000}, "invalid status_code"),
            ({"bytes_sent": -1}, "invalid bytes_sent"),
            ({"bytes_received": True}, "invalid bytes_received"),
            ({"duration_ms": "slow"}, "invalid duration_ms"),
            ({"duration_ms": -1.0}, "invalid duration_ms"),
            ({"response_header_names": [123]}, "response_header_names is invalid"),
        ]
        for overrides, expected in outcome_mutations:
            record = copy.deepcopy(outcome)
            record.update(overrides)
            assert_invalid([copy.deepcopy(decision), record], expected)

    def test_replay_scope_verifier_export_and_expected_errors(self):
        self.log.append_decision(
            decision_payload(pinned_ip="93.184.216.34")
        )
        report = replay_network_evidence(self.path, expected_mission_id="other")
        self.assertFalse(report["valid"])
        self.assertTrue(any("mission_id" in error for error in report["errors"]))
        report = replay_network_evidence(self.path, expected_branch_id="other")
        self.assertFalse(report["valid"])
        self.assertTrue(any("branch_id" in error for error in report["errors"]))
        with self.assertRaises(NetworkEvidenceIntegrityError):
            verify_network_evidence(self.path, expected_mission_id="other")

        def raising_verifier(record):
            raise RuntimeError("boom")

        report = replay_network_evidence(self.path, decision_verifier=raising_verifier)
        self.assertTrue(any("decision verifier failed" in e for e in report["errors"]))
        report = replay_network_evidence(
            self.path, decision_verifier=lambda record: False
        )
        self.assertTrue(any("rejected recorded decision" in e for e in report["errors"]))
        report = replay_network_evidence(
            self.path, decision_verifier=lambda record: "custom denial"
        )
        self.assertIn("custom denial", report["errors"])
        report = replay_network_evidence(self.path, decision_verifier=lambda record: True)
        self.assertTrue(report["valid"], report["errors"])

        export = self.root / "out" / "report.json"
        report = replay_network_evidence(self.path, export_path=export)
        exported = json.loads(export.read_text(encoding="utf-8"))
        self.assertEqual(exported["records"], report["records"])
        self.assertTrue(exported["valid"])

        scope_path = self.root / "scope.jsonl"
        scope_log = NetworkEvidenceLog(
            scope_path, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID
        )
        scope_log.append_decision(decision_payload(pinned_ip="93.184.216.34"))

        class Store:
            def __init__(self, version=None, error=None):
                self.version = version
                self.error = error

            def get_version(self, version):
                if self.error is not None:
                    raise self.error
                return self.version

        def version_obj(**overrides):
            data = {
                "version": 1,
                "content_hash": SHA_A,
                "mission_id": FIXTURE_MISSION_ID,
                "branch_id": BRANCH_ID,
                "policy_hash": SHA_A,
                "mandate_id": "mnd_test_fixture",
                "policy_version": "1",
                "roots": [{"value": "example.com", "mode": "active", "ephemeral": False}],
                "excluded": (),
                "protocols": ("http", "https"),
                "ports": (80, 443),
            }
            data.update(overrides)
            return SimpleNamespace(**data)

        report = replay_network_evidence(
            scope_path, scope_store=Store(error=RuntimeError("disk"))
        )
        self.assertTrue(any("cannot be loaded" in e for e in report["errors"]))

        mismatch_cases = [
            ({"version": 2}, "scope_version mismatch"),
            ({"content_hash": "sha256:" + "b" * 64}, "scope_version_hash mismatch"),
            ({"mission_id": "other"}, "scope mission mismatch"),
            ({"branch_id": "other"}, "scope branch mismatch"),
            ({"policy_hash": "sha256:" + "b" * 64}, "scope policy hash mismatch"),
        ]
        for overrides, expected in mismatch_cases:
            with self.subTest(expected=expected):
                report = replay_network_evidence(
                    scope_path, scope_store=Store(version_obj(**overrides))
                )
                self.assertTrue(
                    any(expected in error for error in report["errors"]),
                    report["errors"],
                )

        denied = version_obj(
            roots=[{"value": "other.test", "mode": "active", "ephemeral": False}]
        )
        report = replay_network_evidence(scope_path, scope_store=Store(denied))
        self.assertFalse(report["valid"])
        self.assertTrue(any("scope" in e.lower() for e in report["errors"]))
        proto = version_obj(protocols=("https",))
        report = replay_network_evidence(scope_path, scope_store=Store(proto))
        self.assertTrue(
            any("protocol http not in active scope version" in e for e in report["errors"])
        )
        port = version_obj(ports=(443,))
        report = replay_network_evidence(scope_path, scope_store=Store(port))
        self.assertTrue(
            any("port not in active scope version" in e for e in report["errors"])
        )
        broken = version_obj()
        del broken.roots
        report = replay_network_evidence(scope_path, scope_store=Store(broken))
        self.assertTrue(
            any("offline scope verification failed" in e for e in report["errors"])
        )


class TrafficProxyCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.counter = 0

    def _proxy(self, **overrides):
        self.counter += 1
        kwargs = {
            "mission_id": FIXTURE_MISSION_ID,
            "branch_id": BRANCH_ID,
            "policy": mock.Mock(),
            "rate_limit_per_second": None,
        }
        kwargs.update(overrides)
        evidence = kwargs.pop("evidence", self.root / f"evidence-{self.counter}.jsonl")
        return LocalTrafficProxy(evidence, **kwargs)

    def _version(self, **overrides):
        data = {
            "version": 1,
            "content_hash": SHA_A,
            "mission_id": FIXTURE_MISSION_ID,
            "branch_id": BRANCH_ID,
            "policy_hash": SHA_A,
            "mandate_id": "mnd_test_fixture",
            "policy_version": "1",
            "roots": [{"value": "example.com", "mode": "active", "ephemeral": False}],
            "excluded": (),
            "protocols": ("http", "https"),
            "ports": (80, 443),
        }
        data.update(overrides)
        return SimpleNamespace(**data)

    def _policy(self, *, version=None, resolver=None, policy_hash=None):
        store = SimpleNamespace(
            initialized=True,
            current_version=lambda: version or self._version(),
        )
        return ScopeTrafficPolicy(
            store,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            resolver=resolver,
            policy_hash=policy_hash,
        )

    def _request(self, **overrides):
        data = {
            "host": "example.com",
            "port": 80,
            "protocol": "http",
            "method": "GET",
            "mission_id": FIXTURE_MISSION_ID,
            "branch_id": BRANCH_ID,
            "action_id": "act_fixture",
            "request_id": "req_fixture",
            "scope_version": 1,
            "scope_version_hash": SHA_A,
        }
        data.update(overrides)
        return ProxyRequest(**data)

    def test_policy_helpers_and_constructor_validation(self):
        self.assertEqual(_normalize_policy_hash("a" * 64, name="h"), "a" * 64)
        self.assertEqual(_normalize_policy_hash("sha256:" + "b" * 64, name="h"), "b" * 64)
        for bad in ("", "bad", "g" * 64, "sha256:" + "g" * 64):
            with self.subTest(bad=bad):
                with self.assertRaises(ProxyPolicyError):
                    _normalize_policy_hash(bad, name="h")

        self.assertEqual(
            _select_pinned(["bad", "::ffff:123.45.67.89"]), "123.45.67.89"
        )
        self.assertEqual(_select_pinned(["2001:db8::1"]), "2001:db8::1")
        self.assertEqual(_select_pinned(["bad"]), "")

        with mock.patch(
            "traffic_proxy.socket.getaddrinfo", side_effect=OSError("dns down")
        ):
            self.assertEqual(system_dns_lookup("example.com"), [])
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("bad", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ()),
        ]
        with mock.patch("traffic_proxy.socket.getaddrinfo", return_value=infos):
            self.assertEqual(system_dns_lookup("example.com"), ["127.0.0.1"])

        with self.assertRaises(ProxyPolicyError):
            ScopeTrafficPolicy(None, mission_id="", branch_id=BRANCH_ID)
        with self.assertRaises(ProxyPolicyError):
            ScopeTrafficPolicy(None, mission_id=FIXTURE_MISSION_ID, branch_id="")
        with self.assertRaises(ProxyPolicyError):
            ScopeTrafficPolicy(
                SimpleNamespace(initialized=True, current_version=lambda: self._version()),
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
                policy_hash="bad",
            )
        with self.assertRaisesRegex(ProxyPolicyError, "unavailable"):
            ScopeTrafficPolicy(None, mission_id=FIXTURE_MISSION_ID, branch_id=BRANCH_ID)
        with self.assertRaisesRegex(ProxyPolicyError, "not initialized"):
            ScopeTrafficPolicy(
                SimpleNamespace(initialized=False),
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
            )
        with self.assertRaisesRegex(ProxyPolicyError, "active scope version is unavailable"):
            ScopeTrafficPolicy(
                SimpleNamespace(initialized=True, current_version=lambda: None),
                mission_id=FIXTURE_MISSION_ID,
                branch_id=BRANCH_ID,
            )
        for overrides, expected in (
            ({"mission_id": "other"}, "mission mismatch"),
            ({"branch_id": "other"}, "branch mismatch"),
            ({"content_hash": ""}, "no content hash"),
            ({"policy_hash": ""}, "no policy hash"),
        ):
            with self.subTest(expected=expected):
                version = self._version(**overrides)
                with self.assertRaisesRegex(ProxyPolicyError, expected):
                    ScopeTrafficPolicy(
                        SimpleNamespace(
                            initialized=True,
                            current_version=lambda version=version: version,
                        ),
                        mission_id=FIXTURE_MISSION_ID,
                        branch_id=BRANCH_ID,
                    )

        for resolver, expected in (
            (mock.Mock(side_effect=RuntimeError("dns")), {"addresses": []}),
            (lambda host: {"addresses": ["1.2.3.4"]}, {"addresses": ["1.2.3.4"]}),
            (lambda host: "1.2.3.4", {"addresses": ["1.2.3.4"]}),
            (lambda host: [1, 2], {"addresses": ["1", "2"]}),
            (lambda host: 42, {"addresses": []}),
        ):
            with self.subTest(resolver=resolver):
                policy = self._policy(resolver=resolver)
                self.assertEqual(policy._resolve_host("example.com"), expected)

    def test_policy_evaluate_recheck_and_denial_paths(self):
        policy = self._policy()
        self.assertEqual(policy.evaluate(self._request(host="Example.COM")).reason_code, "target_invalid")
        self.assertEqual(
            policy.evaluate(
                ProxyRequest(host="example.com", port=80, protocol="http", method="GET")
            ).reason_code,
            "missing_correlation",
        )
        self.assertEqual(
            policy.evaluate(self._request(mission_id="other")).reason_code,
            "correlation_mismatch",
        )
        self.assertEqual(policy.evaluate(self._request(scope_version=2)).reason_code, "scope_version_mismatch")
        self.assertEqual(
            policy.evaluate(
                self._request(scope_version_hash="sha256:" + "b" * 64)
            ).reason_code,
            "scope_version_hash_mismatch",
        )
        self.assertEqual(policy.evaluate(self._request(method="TRACE")).reason_code, "method_not_allowed")
        self.assertEqual(policy.evaluate(self._request(protocol="ftp")).reason_code, "protocol_not_allowed")
        self.assertEqual(policy.evaluate(self._request(port="bad")).reason_code, "port_not_allowed")
        broken = self._policy(version=self._version(roots=[{}]))
        self.assertEqual(broken.evaluate(self._request()).reason_code, "scope_evaluation_error")

        allowed = self._policy(resolver=lambda host: ["93.184.216.34"])
        self.assertTrue(allowed.evaluate(self._request()).allowed)

        def resolution(**overrides):
            data = {
                "allowed": True,
                "canonical_host": "example.com",
                "pinned_ips": ["127.0.0.1"],
                "reason_code": "",
                "reason": "",
            }
            data.update(overrides)
            return SimpleNamespace(**data)

        fake_resolver = mock.Mock()
        with mock.patch(
            "traffic_proxy.ScopeResolver.from_mandate", return_value=fake_resolver
        ):
            fake_resolver.resolve.return_value = resolution(canonical_host="other.test")
            self.assertEqual(
                policy.evaluate(self._request()).reason_code,
                "target_canonicalization_mismatch",
            )
            fake_resolver.resolve.return_value = resolution(pinned_ips=["bad"])
            self.assertEqual(policy.evaluate(self._request()).reason_code, "scope_unresolved")
            fake_resolver.resolve.return_value = resolution()
            with mock.patch.object(
                policy, "_active_version", side_effect=[self._version(), RuntimeError("gone")]
            ):
                self.assertEqual(policy.evaluate(self._request()).reason_code, "scope_changed")
            changed = self._version(version=2)
            with mock.patch.object(
                policy, "_active_version", side_effect=[self._version(), changed]
            ):
                self.assertEqual(policy.evaluate(self._request()).reason_code, "scope_changed")

        self.assertTrue(
            policy.recheck(ProxyDecision(allowed=False, canonical_host="example.com"))
        )
        with mock.patch.object(
            policy, "_active_version", side_effect=RuntimeError("gone")
        ):
            self.assertFalse(
                policy.recheck(ProxyDecision(allowed=True, canonical_host="example.com"))
            )

    def test_proxy_init_upstream_environment_and_context(self):
        with self.assertRaisesRegex(ProxyStartupError, "mission_id"):
            self._proxy(mission_id="")
        with self.assertRaisesRegex(ProxyStartupError, "branch_id"):
            self._proxy(branch_id="")

        other_mission = NetworkEvidenceLog(
            self.root / "other-mission.jsonl", mission_id="other", branch_id=BRANCH_ID
        )
        with self.assertRaisesRegex(ProxyStartupError, "another mission"):
            self._proxy(evidence=other_mission)
        other_branch = NetworkEvidenceLog(
            self.root / "other-branch.jsonl", mission_id=FIXTURE_MISSION_ID, branch_id="other"
        )
        with self.assertRaisesRegex(ProxyStartupError, "another branch"):
            self._proxy(evidence=other_branch)
        target = self.root / "target.jsonl"
        target.write_text("", encoding="utf-8")
        link = self.root / "link.jsonl"
        link.symlink_to(target)
        with self.assertRaisesRegex(ProxyStartupError, "network evidence is unavailable"):
            self._proxy(evidence=link)

        with_auth = self._proxy(upstream_proxy="http://user:p%40ss@proxy.test:8080")
        self.assertEqual(with_auth._upstream_proxy["host"], "proxy.test")
        self.assertEqual(with_auth._upstream_proxy["port"], 8080)
        self.assertTrue(with_auth._upstream_proxy["authorization"].startswith("Basic "))
        for bad in (
            "http://proxy.test:bad",
            "ftp://proxy.test",
            "http://proxy.test/path",
            "http://proxy.test?x=1",
            "http://proxy.test:70000",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ProxyStartupError):
                    self._proxy(upstream_proxy=bad)

        inactive = self._proxy()
        self.assertIn("stopped", repr(inactive))
        self.assertEqual(inactive.port, 0)
        self.assertEqual(inactive.url, "")
        self.assertFalse(inactive.running)
        with self.assertRaisesRegex(TrafficProxyError, "not running"):
            inactive.proxy_environment(existing={})

        env = proxy_environment(
            "http://127.0.0.1:1234", existing={"HTTP_PROXY": "old"}, bypass="localhost"
        )
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:1234")
        self.assertEqual(env["NO_PROXY"], "localhost")
        self.assertEqual(env["PENTX_NETWORK_PROXY"], "http://127.0.0.1:1234")
        self.assertEqual(active_proxy_url(env), "http://127.0.0.1:1234")
        self.assertEqual(active_proxy_url({"HTTPS_PROXY": "https://proxy"}), "https://proxy")
        self.assertEqual(active_proxy_url({}), "")

        with self.assertRaises(ValueError):
            TokenBucket(0, 1)
        with self.assertRaises(ValueError):
            TokenBucket(1, 0)

        def failing_provider():
            raise RuntimeError("provider down")

        provider_proxy = self._proxy(context_provider=failing_provider)
        self.assertEqual(
            provider_proxy._current_context()["mission_id"], FIXTURE_MISSION_ID
        )
        provider_proxy.context_provider = lambda: object()
        self.assertEqual(
            provider_proxy._current_context()["mission_id"], FIXTURE_MISSION_ID
        )
        provider_proxy.context_provider = lambda: {
            "action_id": "act_provider",
            "actor": "agent:provider",
            "scope_version": 3,
        }
        context = provider_proxy._current_context()
        self.assertEqual(context["action_id"], "act_provider")
        self.assertEqual(context["scope_version"], 3)
        with self.assertRaises(ValueError):
            with provider_proxy.action_scope(action_id="", request_id="req"):
                pass
        with self.assertRaises(ValueError):
            with provider_proxy.action_scope(action_id="act", request_id=""):
                pass
        with provider_proxy.action_scope(
            action_id="act_scope",
            request_id="req_scope",
            actor="operator:tester",
            scope_version=4,
            scope_version_hash=SHA_A,
        ):
            context = provider_proxy._current_context()
            self.assertEqual(context["action_id"], "act_scope")
            self.assertEqual(context["request_id"], "req_scope")
            self.assertEqual(context["actor"], "operator:tester")
        self.assertEqual(provider_proxy._current_context()["action_id"], "act_provider")

        failure_calls = []

        def failing_callback(code, reason):
            failure_calls.append((code, reason))
            raise RuntimeError("callback failed")

        failed_proxy = self._proxy(on_failure=failing_callback)
        fake_sock = mock.Mock()
        fake_sock.shutdown.side_effect = OSError("closed")
        fake_sock.close.side_effect = OSError("closed")
        failed_proxy._active_sockets.add(fake_sock)
        failed_proxy.trip_failure("integrity")
        self.assertEqual(failed_proxy._failure_reason, "integrity")
        self.assertEqual(failure_calls, [("proxy_integrity_error", "integrity")])
        real_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(real_sock.close)
        with self.assertRaisesRegex(TrafficProxyError, "failed state"):
            failed_proxy._register_socket(real_sock)

    def test_decide_mapping_normalization_and_invalid_policies(self):
        request = self._request()

        def make(policy):
            return self._proxy(policy=policy)

        with self.assertRaisesRegex(TrafficProxyError, "unavailable"):
            make(object())._decide(request)
        raising = mock.Mock()
        raising.evaluate.side_effect = RuntimeError("boom")
        with self.assertRaisesRegex(TrafficProxyError, "unavailable"):
            make(raising)._decide(request)
        bad_mapping = mock.Mock()
        bad_mapping.evaluate.return_value = {"bad_key": 1}
        with self.assertRaisesRegex(TrafficProxyError, "invalid"):
            make(bad_mapping)._decide(request)
        bad_type = mock.Mock()
        bad_type.evaluate.return_value = "not-a-decision"
        with self.assertRaisesRegex(TrafficProxyError, "invalid"):
            make(bad_type)._decide(request)
        changed = mock.Mock()
        changed.evaluate.return_value = ProxyDecision(
            allowed=True, canonical_host="other.test", pinned_ip="127.0.0.1"
        )
        with self.assertRaisesRegex(TrafficProxyError, "invalid"):
            make(changed)._decide(request)
        bad_pin = mock.Mock()
        bad_pin.evaluate.return_value = ProxyDecision(
            allowed=True, canonical_host="example.com", pinned_ip="bad"
        )
        with self.assertRaisesRegex(TrafficProxyError, "invalid"):
            make(bad_pin)._decide(request)

        mapped = mock.Mock()
        mapped.evaluate.return_value = {
            "allowed": True,
            "canonical_host": "",
            "pinned_ip": "::ffff:127.0.0.1",
        }
        decision = make(mapped)._decide(request)
        self.assertEqual(decision.canonical_host, "example.com")
        self.assertEqual(decision.pinned_ip, "127.0.0.1")
        ipv6 = mock.Mock()
        ipv6.evaluate.return_value = ProxyDecision(
            allowed=True, canonical_host="example.com", pinned_ip="2001:db8::1"
        )
        self.assertEqual(make(ipv6)._decide(request).pinned_ip, "2001:db8::1")

        denied = mock.Mock()
        denied.evaluate.side_effect = RuntimeError("denied")
        proxy = make(denied)
        proxy.evidence.append_decision = mock.Mock(side_effect=RuntimeError("disk"))
        with self.assertRaisesRegex(TrafficProxyError, "network evidence write failed"):
            proxy._record_policy_denial(
                request,
                ProxyDecision(allowed=False, canonical_host="example.com"),
                {},
            )

    def test_budget_finish_recheck_and_request_helpers(self):
        request = self._request()

        class Budget:
            def __init__(self, result=None, error=None, finish_error=None):
                self.result = result
                self.error = error
                self.finish_error = finish_error
                self.calls = []

            def reserve(self, **kwargs):
                self.calls.append(("reserve", kwargs))
                if self.error is not None:
                    raise self.error
                return self.result

            def settle(self, reservation_id, **kwargs):
                self.calls.append(("settle", reservation_id, kwargs))
                if self.finish_error is not None:
                    raise self.finish_error

            def release(self, reservation_id, **kwargs):
                self.calls.append(("release", reservation_id, kwargs))
                if self.finish_error is not None:
                    raise self.finish_error

        for budget, expected in (
            (Budget(error=RuntimeError("no budget")), (None, "denied", False)),
            (Budget(result=None), (None, "denied", False)),
            (Budget(result=SimpleNamespace(reservation_id="")), (None, "denied", False)),
            (Budget(result=SimpleNamespace(id="res-fallback")), ("res-fallback", "reserved", True)),
            (
                Budget(result=SimpleNamespace(reservation_id="res-1")),
                ("res-1", "reserved", True),
            ),
        ):
            with self.subTest(expected=expected):
                proxy = self._proxy(budget=budget)
                self.assertEqual(
                    proxy._reserve_budget(request, {"action_id": "act"}), expected
                )

        budget_proxy = self._proxy(
            budget=Budget(finish_error=RuntimeError("finish failed"))
        )
        budget_proxy._finish_budget("res-1", settle=True)
        budget_proxy._finish_budget("res-1", settle=False)
        self._proxy()._finish_budget("", settle=True)

        policy = mock.Mock()
        policy.evaluate.return_value = ProxyDecision(
            allowed=True,
            canonical_host="example.com",
            pinned_ip="127.0.0.1",
            scope_version=1,
            scope_version_hash=SHA_A,
            scope_policy_hash=SHA_A,
            policy_hash=SHA_A,
            mission_id=FIXTURE_MISSION_ID,
            branch_id=BRANCH_ID,
            action_id="act_fixture",
            request_id="req_fixture",
            actor="agent:x",
        )
        policy.recheck.return_value = False
        proxy = self._proxy(policy=policy, budget=None)
        decision, attempt_id, reservation_id, slot = proxy._evaluate_request(
            request, {"action_id": "act", "request_id": "req", "actor": "agent:x"}
        )
        self.assertFalse(decision.allowed)
        self.assertIsNone(attempt_id)
        self.assertIsNone(reservation_id)
        self.assertIsNone(slot)

        policy.recheck.return_value = True
        budget_denied = self._proxy(
            policy=policy, budget=Budget(error=RuntimeError("no budget"))
        )
        decision, attempt_id, reservation_id, slot = budget_denied._evaluate_request(
            request, {"action_id": "act", "request_id": "req", "actor": "agent:x"}
        )
        self.assertTrue(decision.allowed)
        self.assertIsNone(attempt_id)
        self.assertIsNone(reservation_id)

        no_check = self._proxy(policy=object())
        self.assertTrue(no_check._policy_recheck(decision))
        raising_check = self._proxy(
            policy=SimpleNamespace(recheck=mock.Mock(side_effect=RuntimeError("boom")))
        )
        self.assertFalse(raising_check._policy_recheck(decision))

        finish_proxy = self._proxy()
        finish_proxy.evidence.append_outcome = mock.Mock(
            side_effect=RuntimeError("disk full")
        )
        finish_proxy._finish_request(
            "netatt_finish",
            outcome="completed",
            status_code=200,
            bytes_sent=1,
            bytes_received=1,
            duration_ms=1.0,
            reason_code="forwarded",
            reason="ok",
            response_header_names=[],
            reservation_id=None,
            release_slot=False,
        )
        self.assertIn("network evidence outcome failed", finish_proxy.failure_reason)
        self.assertEqual(finish_proxy._requests_failed, 1)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        open_proxy = self._proxy()
        connected = open_proxy._open_target("127.0.0.1", listener.getsockname()[1])
        self.addCleanup(connected.close)
        self.assertEqual(connected.getpeername()[0], "127.0.0.1")

        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        with self.assertRaises(OSError):
            open_proxy._open_target("127.0.0.1", closed_port)
        with self.assertRaisesRegex(TrafficProxyError, "not configured"):
            open_proxy._open_upstream_proxy()

        target_proxy = self._proxy()
        for bad in (
            "example.com",
            ":443",
            "user@example.com:443",
            "example.com:443/path",
            "example.com:0",
            "bad host:443",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    target_proxy._target_from_connect(bad)
        self.assertEqual(
            target_proxy._target_from_connect("example.com:443"),
            ("example.com", 443),
        )

        class FakeHeaders:
            def __init__(self, values):
                self.values = values

            def get_all(self, name):
                return self.values.get(name, [])

        def http_target(path, hosts=None):
            headers = FakeHeaders({"Host": hosts} if hosts is not None else {})
            return target_proxy._target_from_http(
                SimpleNamespace(path=path, headers=headers)
            )

        self.assertEqual(
            http_target("http://example.com/a?x=1", ["example.com"]),
            ("example.com", 80, "/a?x=1"),
        )
        for path, hosts in (
            ("https://example.com/", ["example.com"]),
            ("http://user@example.com/", ["example.com"]),
            ("http:///path", ["example.com"]),
            ("http://example.com:bad/", ["example.com"]),
            ("http://example.com:70000/", ["example.com"]),
            ("http://bad_host/", ["bad_host"]),
            ("http://example.com/", []),
            ("http://example.com/", ["example.com", "other.test"]),
            ("http://example.com/", ["other.test"]),
            ("http://example.com/", ["[bad"]),
        ):
            with self.subTest(path=path, hosts=hosts):
                with self.assertRaises(ValueError):
                    http_target(path, hosts)

        def framing(content_lengths=None, transfer_encodings=None):
            headers = FakeHeaders(
                {
                    "Content-Length": content_lengths or [],
                    "Transfer-Encoding": transfer_encodings or [],
                }
            )
            return target_proxy._validate_request_framing(
                SimpleNamespace(headers=headers), headers
            )

        self.assertEqual(framing(["5"]), (5, False))
        self.assertEqual(framing(transfer_encodings=["chunked"]), (None, True))
        for args in (
            {"content_lengths": ["1"], "transfer_encodings": ["chunked"]},
            {"content_lengths": ["1", "2"]},
            {"content_lengths": ["bad"]},
            {"content_lengths": [" "]},
            {"transfer_encodings": ["gzip"]},
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    framing(**args)

    def test_response_head_errors_and_nonblocking_helpers(self):
        proxy = self._proxy()
        too_many = b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 130 + b"\r\n"
        for raw, expected in (
            (b"", "no response status"),
            (b"not-http\r\n\r\n", "status is invalid"),
            (b"HTTP/1.1 bad\r\n\r\n", "response status is invalid"),
            (too_many, "too many upstream response headers"),
        ):
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ConnectionError, expected):
                    proxy._read_response_head(io.BytesIO(raw))

        sock = mock.Mock()
        sock.send.side_effect = OSError("send failed")
        with self.assertRaisesRegex(ConnectionError, "tunnel send failed"):
            proxy._send_all_nonblocking(sock, b"data")
