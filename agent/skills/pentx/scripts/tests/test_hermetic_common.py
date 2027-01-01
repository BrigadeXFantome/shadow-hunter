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


class PentxCommonHermeticTests(unittest.TestCase):
    def test_raw_request_builder_and_status_parser(self):
        request, parsed, headers = pentx_common._build_raw_http_request(
            "POST",
            "http://localhost:4321/login?x=1",
            {"X-Fixture": "1"},
            "username=fixture",
        )
        self.assertEqual(parsed.hostname, "localhost")
        self.assertEqual(headers["X-Fixture"], "1")
        self.assertIn("POST /login?x=1 HTTP/1.1", request)
        self.assertIn("Host: localhost:4321", request)
        self.assertIn("X-Fixture: 1", request)
        self.assertIn("Content-Length: 16", request)
        self.assertIn("\r\n\r\nusername=fixture", request)

        get_request, _, _ = pentx_common._build_raw_http_request(
            "GET", "http://localhost:4321/missing?x=1", None, None
        )
        self.assertTrue(get_request.endswith("\r\n\r\n"))
        self.assertIn("GET /missing?x=1 HTTP/1.1", get_request)

        self.assertEqual(
            pentx_common._parse_http_status(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            ),
            200,
        )
        self.assertEqual(
            pentx_common._parse_http_status("HTTP/1.1 404 Not Found\r\n"), 404
        )
        self.assertEqual(pentx_common._parse_http_status("not-an-http-response"), 0)
        self.assertEqual(pentx_common._parse_http_status(""), 0)

    def test_missing_runtime_dependencies_fail_explicitly(self):
        with HermeticHarness() as harness:
            with patch.object(pentx_common, "REQUESTS_AVAILABLE", False), patch.object(
                pentx_common, "requests", None
            ):
                with self.assertRaisesRegex(
                    pentx_common.MissingDependencyError, "requests"
                ):
                    pentx_common.http_tool_identity()
                with self.assertRaisesRegex(
                    pentx_common.MissingDependencyError, "requests"
                ):
                    pentx_common.http_request("GET", harness.base_url + "/", timeout=2)
                with self.assertRaisesRegex(
                    pentx_common.MissingDependencyError, "requests"
                ):
                    pentx_common.dir_brute(harness.base_url, wordlist=["admin"])

            with patch.object(pentx_common, "BS4_AVAILABLE", False), patch.object(
                pentx_common, "BeautifulSoup", None
            ), patch.object(pentx_common, "REQUESTS_AVAILABLE", True), patch.object(
                pentx_common, "requests", SimpleNamespace(__version__="fixture"), create=True
            ):
                with self.assertRaisesRegex(
                    pentx_common.MissingDependencyError, "beautifulsoup4"
                ):
                    pentx_common.dir_brute(harness.base_url, wordlist=["admin"])

            with patch.object(pentx_common, "REQUESTS_AVAILABLE", True), patch.object(
                pentx_common, "requests", SimpleNamespace(__version__="fixture"), create=True
            ):
                self.assertEqual(
                    pentx_common.http_tool_identity(), ("python-requests", "fixture")
                )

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

            class _TitleOnlySoup:
                def __init__(self, markup="", parser="html.parser"):
                    self.title = None

            with patch.object(pentx_common, "REQUESTS_AVAILABLE", True), patch.object(
                pentx_common, "requests", SimpleNamespace(__version__="fixture"), create=True
            ), patch.object(pentx_common, "BS4_AVAILABLE", True), patch.object(
                pentx_common, "BeautifulSoup", _TitleOnlySoup
            ), patch.object(pentx_common, "http_request", harness.fixture_http_request):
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

            with patch.object(pentx_common, "REQUESTS_AVAILABLE", True), patch.object(
                pentx_common, "requests", SimpleNamespace(__version__="fixture"), create=True
            ), patch.object(pentx_common, "BS4_AVAILABLE", False), patch.object(
                pentx_common, "BeautifulSoup", None
            ), patch.object(pentx_common, "http_request") as http_mock:
                with self.assertRaisesRegex(
                    pentx_common.MissingDependencyError, "beautifulsoup4"
                ):
                    pentx_common.dir_brute(harness.base_url, wordlist=["admin"])
                http_mock.assert_not_called()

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
