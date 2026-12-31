#!/usr/bin/env python3
from __future__ import annotations

import os
import socket
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _hermetic_harness import HermeticHarness

import pentx_common
from pentx_common import FindingsStore, make_evidence_artifact


class _FakeSocket:
    def __init__(self, response: bytes = b"", error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.sent = b""
        self.closed = False

    def sendall(self, data: bytes) -> None:
        if self.error is not None:
            raise self.error
        self.sent += data

    def settimeout(self, timeout: float) -> None:
        return

    def recv(self, size: int) -> bytes:
        chunk = self.response
        self.response = b""
        return chunk

    def close(self) -> None:
        self.closed = True


class _TimeoutSocket(_FakeSocket):
    def recv(self, size: int) -> bytes:
        raise socket.timeout("timed out")


class PentxCommonHermeticTests(unittest.TestCase):
    def test_raw_http_helper_post_and_status_detection(self):
        fake = _FakeSocket(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        with HermeticHarness():
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False), patch.object(
                pentx_common.socket, "create_connection", return_value=fake
            ):
                request, response, code = pentx_common.http_request(
                    "POST",
                    "http://localhost:4321/login",
                    headers={"X-Fixture": "1"},
                    data="username=fixture",
                    timeout=3,
                )
            self.assertEqual(code, 200)
            self.assertIn("HTTP/1.1 200 OK", response)
            self.assertIn("POST /login HTTP/1.1", request)
            self.assertIn("Host: localhost:4321", request)
            self.assertIn("X-Fixture: 1", request)
            self.assertIn("Content-Length: 16", request)
            self.assertIn("\r\n\r\nusername=fixture", request)
            self.assertIn(b"X-Fixture: 1", fake.sent)
            self.assertTrue(fake.closed)

        fake_get = _FakeSocket(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        with HermeticHarness():
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False), patch.object(
                pentx_common.socket, "create_connection", return_value=fake_get
            ):
                request, response, code = pentx_common.http_request(
                    "GET",
                    "http://localhost:4321/missing?x=1",
                    timeout=3,
                )
            self.assertEqual(code, 404)
            self.assertTrue(request.endswith("\r\n\r\n"))
            self.assertTrue(fake_get.sent.endswith(b"\r\n\r\n"))
            self.assertIn("GET /missing?x=1 HTTP/1.1", request)
            self.assertTrue(fake_get.closed)

        malformed = _FakeSocket(b"not-an-http-response")
        with HermeticHarness():
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False), patch.object(
                pentx_common.socket, "create_connection", return_value=malformed
            ):
                _, _, malformed_code = pentx_common.http_request(
                    "GET",
                    "http://localhost:4321/",
                    timeout=3,
                )
            self.assertEqual(malformed_code, 0)
            self.assertTrue(malformed.closed)

    def test_raw_http_helper_error_timeout_and_loopback(self):
        with HermeticHarness():
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False), patch.object(
                pentx_common.socket,
                "create_connection",
                side_effect=OSError("fixture connection refused"),
            ):
                request, response, code = pentx_common.http_request(
                    "GET",
                    "http://localhost:4321/",
                    timeout=2,
                )
            self.assertEqual(code, 0)
            self.assertIn("fixture connection refused", response)
            self.assertIn("GET / HTTP/1.1", request)

        timed_out = _TimeoutSocket()
        with HermeticHarness():
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False), patch.object(
                pentx_common.socket, "create_connection", return_value=timed_out
            ):
                request, response, code = pentx_common.http_request(
                    "GET",
                    "http://localhost:4321/",
                    timeout=2,
                )
            self.assertEqual(code, 0)
            self.assertIn("timed out", response)
            self.assertIn("GET / HTTP/1.1", request)
            self.assertTrue(timed_out.closed)

        with HermeticHarness() as harness:
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False):
                request, response, code = pentx_common.http_request(
                    "GET",
                    harness.base_url + "/",
                    timeout=2,
                )
                missing_request, missing_response, missing_code = pentx_common.http_request(
                    "GET",
                    harness.base_url + "/missing",
                    timeout=2,
                )
            self.assertEqual(code, 200)
            self.assertIn("Fixture Lab", response)
            self.assertTrue(request.endswith("\r\n\r\n"))
            self.assertEqual(missing_code, 404)
            self.assertIn("Not Found", missing_response)
            self.assertTrue(missing_request.endswith("\r\n\r\n"))

    def test_requests_branch_observations_profile_and_failure(self):
        recorded_calls: list[dict] = []

        class FakeResponse:
            status_code = 200
            reason = "OK"
            headers = {"Content-Type": "text/html"}
            text = "fixture body"

        class FakeRequestError(Exception):
            pass

        def fake_request(method, url, **kwargs):
            recorded_calls.append({"method": method, "url": url, **kwargs})
            if len(recorded_calls) == 2:
                raise FakeRequestError("fixture requests failure")
            return FakeResponse()

        fake_session = SimpleNamespace(request=fake_request, trust_env=True)
        fake_requests = SimpleNamespace(
            request=fake_request,
            session=lambda: fake_session,
            exceptions=SimpleNamespace(RequestException=FakeRequestError),
        )
        pentx_common.clear_http_profile()
        self.addCleanup(pentx_common.clear_http_profile)
        with HermeticHarness():
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", True), patch.object(
                pentx_common, "requests", fake_requests, create=True
            ):
                pentx_common.set_http_profile(
                    SimpleNamespace(rate_limit=0.0, timeout=2)
                )
                with pentx_common.http_observation_recorder() as recorder:
                    request, response, code = pentx_common.http_request(
                        "GET",
                        "http://localhost:4321/health",
                        headers={"X-Fixture": "1"},
                        timeout=10,
                    )
                    _, error_response, error_code = pentx_common.http_request(
                        "GET",
                        "http://localhost:4321/failure",
                        timeout=10,
                    )
            self.assertEqual(code, 200)
            self.assertIn("HTTP/1.1 200 OK", response)
            self.assertIn("fixture body", response)
            self.assertIn("GET /health HTTP/1.1", request)
            self.assertTrue(request.endswith("\r\n\r\n"))
            self.assertEqual(recorded_calls[0]["timeout"], 2)
            self.assertTrue(recorded_calls[0]["verify"])
            self.assertTrue(recorded_calls[0]["allow_redirects"])
            self.assertFalse(fake_session.trust_env)
            self.assertEqual(error_code, 0)
            self.assertIn("fixture requests failure", error_response)
            self.assertEqual(len(recorder.rows), 2)
            self.assertEqual(recorder.rows[0]["status"], 200)
            self.assertEqual(recorder.rows[0]["method"], "GET")
            self.assertEqual(recorder.rows[1]["status"], 0)
            self.assertIn("fixture requests failure", recorder.rows[1]["error"])

    def test_store_evidence_redaction_validation_and_reload(self):
        raw = (
            "HTTP/1.1 200 OK\n"
            "Authorization: Bearer fixturetoken12345\n"
            "password=fixturepass999\n"
        )
        with HermeticHarness() as harness:
            store_dir = harness.out / "direct-store"
            store = FindingsStore(store_dir)
            artifact = make_evidence_artifact(
                raw,
                tool="fixture-tool",
                tool_version="1.0",
                command="fixture command",
                target="http://localhost",
                mission_id="msn_fixture",
                action_id="act_fixture",
            )
            key = store.add(
                "localhost",
                80,
                "web",
                "fixture-finding",
                "High",
                "Confirmed",
                {"note": "password=fixturepass999"},
                "description token=FixtureToken12345",
                "fixture remediation",
                7.5,
                evidence_artifact=artifact,
                poc_response=raw,
            )
            self.assertTrue(key)
            self.assertEqual(store.validate(), [])
            finding = store.get_all()[0]
            self.assertEqual(finding["status"], "Confirmed")
            self.assertTrue(
                (store_dir / finding["evidence_artifact"]["artifact_path"]).exists()
            )
            persisted = (store_dir / "findings.jsonl").read_text()
            self.assertNotIn("fixturepass999", persisted)
            self.assertNotIn("fixturetoken12345", persisted)
            self.assertNotIn("FixtureToken12345", persisted)
            self.assertIn("[REDACTED]", persisted)
            reloaded = FindingsStore(store_dir)
            self.assertEqual(reloaded.get_all()[0]["status"], "Confirmed")
            self.assertIn("[REDACTED]", pentx_common.redact_text(raw))
            redacted_data = pentx_common.redact_data({"raw": raw})
            self.assertNotIn("fixturepass999", str(redacted_data))
            self.assertTrue(pentx_common.find_secret_patterns(raw))

    def test_evidence_inventory_and_prune_failure_paths(self):
        with HermeticHarness() as harness:
            inventory = pentx_common.inventory_evidence(harness.out)
            self.assertEqual(inventory["summary"]["artifacts"], 0)
            self.assertEqual(inventory["summary"]["orphans"], 0)
            with self.assertRaises(pentx_common.EvidencePruneError):
                pentx_common.prune_evidence(harness.out, confirm=False)
            evidence_dir = harness.out / "evidence"
            evidence_dir.mkdir(parents=True, exist_ok=True)
            tampered = evidence_dir / f"{'0' * 64}.txt"
            tampered.write_bytes(b"fixture tampered evidence")
            with self.assertRaises(pentx_common.EvidencePruneError):
                pentx_common.prune_evidence(harness.out, confirm=True)
            self.assertTrue(tampered.exists())
            self.assertFalse((harness.out / "mission" / "retention.jsonl").exists())

    def test_port_scan_and_dir_brute_loopback(self):
        with HermeticHarness() as harness:
            assert harness.server is not None
            open_port = harness.server.server_address[1]
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
            probe.close()
            open_ports = pentx_common.port_scan(
                "127.0.0.1",
                [open_port, closed_port],
                timeout=0.5,
                threads=2,
            )
            found_ports = {port for port, _banner in open_ports}
            self.assertIn(open_port, found_ports)
            self.assertNotIn(closed_port, found_ports)

            with patch.object(pentx_common, "REQUESTS_AVAILABLE", True), patch.object(
                pentx_common, "http_request", harness.fixture_http_request
            ):
                results = pentx_common.dir_brute(
                    harness.base_url,
                    wordlist=["admin", "missing-fixture-path"],
                    threads=2,
                    timeout=2,
                )
            self.assertEqual(len(results), 2)
            by_path = {urlparse(result["url"]).path: result for result in results}
            self.assertEqual(by_path["/admin"]["status"], 200)
            self.assertEqual(by_path["/missing-fixture-path"]["status"], 404)
            self.assertEqual(results[0]["status"], 200)

            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False):
                self.assertEqual(
                    pentx_common.dir_brute(harness.base_url, wordlist=["admin"]),
                    [],
                )

    def test_common_command_helpers_and_timeout(self):
        with HermeticHarness() as harness:
            self.assertIsNone(pentx_common.which_tool(None))
            self.assertIsNone(pentx_common.which_tool("  "))
            located = pentx_common.which_tool("nmap")
            self.assertTrue(str(located).startswith(str(harness.fakebin)))
            self.assertTrue(pentx_common.command_available("nmap"))
            stdout, stderr, rc = pentx_common.run_cmd("nmap --version", timeout=5)
            self.assertEqual(rc, 0)
            self.assertIn("fixture", stdout)
            self.assertEqual(stderr, "")
            self.assertEqual(pentx_common.run_cmd("'unterminated")[2], 2)
            self.assertEqual(pentx_common.run_cmd([])[2], 2)
            self.assertEqual(pentx_common.run_cmd(123)[2], 2)
            with patch.dict(os.environ, {"PENTX_FAKE_SH_MODE": "timeout"}):
                _, timeout_error, timeout_rc = pentx_common.run_cmd(
                    ["sh"], timeout=1
                )
            self.assertEqual(timeout_rc, 124)
            self.assertIn("TIMEOUT after 1s", timeout_error)


if __name__ == "__main__":
    unittest.main()
