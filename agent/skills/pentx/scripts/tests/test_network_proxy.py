#!/usr/bin/env python3
from __future__ import annotations

import contextlib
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
    replay_network_evidence,
    verify_network_evidence,
)
from scope_versions import ScopeVersionStore
from traffic_proxy import (
    LocalTrafficProxy,
    ProxyRequest,
    ProxyStartupError,
    ScopeTrafficPolicy,
    TrafficProxyError,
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

    def test_raw_http_helper_through_proxy_and_connect(self):
        proxy = self.make_proxy()
        self.evidence  # keep reference
        prior = os.environ.get("PENTX_NETWORK_PROXY")
        os.environ["PENTX_NETWORK_PROXY"] = proxy.url
        try:
            with mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", False):
                _, response, status = pentx_common.http_request(
                    "GET", "http://example.com:80/raw", timeout=5
                )
            self.assertEqual(status, 200)
            self.assertIn("/raw", response)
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
            with mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", False):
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

