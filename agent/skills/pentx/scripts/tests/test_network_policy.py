#!/usr/bin/env python3
from __future__ import annotations

import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(SCRIPTS_DIR / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _hermetic_harness import HermeticHarness

import network_policy
import pentx
import pentx_common


class NetworkPolicyUnitTests(unittest.TestCase):
    def test_mode_validation_nesting_and_restoration(self):
        self.assertEqual(network_policy.normalize_mode(None), network_policy.NORMAL)
        self.assertEqual(
            network_policy.normalize_mode(" LOOPBACK-ONLY "),
            network_policy.LOOPBACK_ONLY,
        )
        with self.assertRaises(ValueError):
            network_policy.normalize_mode("unbounded")

        originals = (
            socket.getaddrinfo,
            socket.create_connection,
            subprocess.run,
            subprocess.Popen,
        )
        with network_policy.network_policy(network_policy.NORMAL):
            self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)
            self.assertIs(socket.getaddrinfo, originals[0])

        with network_policy.network_policy(network_policy.LOOPBACK_ONLY):
            installed = socket.getaddrinfo
            self.assertIsNot(installed, originals[0])
            self.assertEqual(network_policy.current_mode(), network_policy.LOOPBACK_ONLY)

            with network_policy.network_policy(network_policy.OFFLINE):
                self.assertEqual(network_policy.current_mode(), network_policy.OFFLINE)
                self.assertIs(socket.getaddrinfo, installed)
            self.assertEqual(network_policy.current_mode(), network_policy.LOOPBACK_ONLY)
            self.assertIs(socket.getaddrinfo, installed)

        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)
        self.assertIs(socket.getaddrinfo, originals[0])
        self.assertIs(socket.create_connection, originals[1])
        self.assertIs(subprocess.run, originals[2])
        self.assertIs(subprocess.Popen, originals[3])

        with network_policy.network_policy(network_policy.OFFLINE):
            with network_policy.network_policy(network_policy.LOOPBACK_ONLY):
                self.assertEqual(network_policy.current_mode(), network_policy.OFFLINE)
            self.assertEqual(network_policy.current_mode(), network_policy.OFFLINE)
        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)

    def test_restores_guards_after_exceptions_and_system_exit(self):
        originals = (
            socket.getaddrinfo,
            socket.create_connection,
            subprocess.run,
            subprocess.Popen,
            os.system,
        )
        with self.assertRaises(RuntimeError):
            with network_policy.network_policy(network_policy.OFFLINE):
                raise RuntimeError("fixture failure")
        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)
        self.assertIs(socket.getaddrinfo, originals[0])
        self.assertIs(socket.create_connection, originals[1])
        self.assertIs(subprocess.run, originals[2])
        self.assertIs(subprocess.Popen, originals[3])
        self.assertIs(os.system, originals[4])

        with self.assertRaises(SystemExit):
            with network_policy.network_policy(network_policy.LOOPBACK_ONLY):
                raise SystemExit(2)
        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)
        self.assertIs(socket.getaddrinfo, originals[0])
        self.assertIs(subprocess.run, originals[2])

    def test_loopback_classification(self):
        for host in (
            "localhost",
            "LOCALHOST.",
            "[::1]",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
            b"127.0.0.1",
        ):
            with self.subTest(host=host):
                self.assertTrue(network_policy.is_loopback_host(host))
        for host in (
            None,
            "",
            "example.com",
            "localhost.example.com",
            "10.0.0.1",
            "192.0.2.10",
            "0.0.0.0",
            "::",
            b"example.com",
        ):
            with self.subTest(host=host):
                self.assertFalse(network_policy.is_loopback_host(host))

    def test_loopback_and_offline_socket_and_dns_guards(self):
        with HermeticHarness() as harness:
            assert harness.server is not None
            port = harness.server.server_address[1]
            with network_policy.network_policy(network_policy.LOOPBACK_ONLY):
                infos = socket.getaddrinfo("127.0.0.1", 80, type=socket.SOCK_STREAM)
                self.assertTrue(infos)
                connection = socket.create_connection(("127.0.0.1", port), timeout=1)
                connection.close()

                with self.assertRaises(network_policy.NetworkPolicyError):
                    socket.getaddrinfo("example.com", 80)
                with self.assertRaises(network_policy.NetworkPolicyError):
                    socket.gethostbyname("example.com")
                with self.assertRaises(network_policy.NetworkPolicyError):
                    socket.create_connection(("192.0.2.10", 80), timeout=1)

                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    with self.assertRaises(network_policy.NetworkPolicyError):
                        udp.sendto(b"fixture", ("192.0.2.10", 53))
                finally:
                    udp.close()

                blocked = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    with self.assertRaises(network_policy.NetworkPolicyError):
                        blocked.connect(("192.0.2.10", 80))
                finally:
                    blocked.close()

            with network_policy.network_policy(network_policy.OFFLINE):
                with self.assertRaises(network_policy.NetworkPolicyError):
                    socket.getaddrinfo("127.0.0.1", 80)
                with self.assertRaises(network_policy.NetworkPolicyError):
                    socket.create_connection(("127.0.0.1", port), timeout=1)

    def test_http_request_policy_variants(self):
        with HermeticHarness() as harness:
            with network_policy.network_policy(network_policy.LOOPBACK_ONLY), \
                    mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", True), \
                    mock.patch.object(
                        pentx_common,
                        "requests",
                        harness.fixture_requests_module(),
                        create=True,
                    ):
                request, response, code = pentx_common.http_request(
                    "GET", harness.base_url + "/", timeout=2
                )
                _, external_response, external_code = pentx_common.http_request(
                    "GET", "http://example.com/", timeout=2
                )
            self.assertEqual(code, 200)
            self.assertIn("Fixture Lab", response)
            self.assertTrue(request.endswith("\r\n\r\n"))
            self.assertEqual(external_code, 0)
            self.assertIn("loopback-only", external_response)

            with network_policy.network_policy(network_policy.OFFLINE), \
                    mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", True), \
                    mock.patch.object(
                        pentx_common,
                        "requests",
                        harness.fixture_requests_module(),
                        create=True,
                    ):
                request, response, code = pentx_common.http_request(
                    "GET", harness.base_url + "/", timeout=2
                )
            self.assertEqual(code, 0)
            self.assertIn("offline", response)
            self.assertTrue(request.endswith("\r\n\r\n"))

        calls = []

        class FakeResponse:
            status_code = 200
            reason = "OK"
            headers = {"Content-Type": "text/html"}
            text = "fixture body"

        class FakeRequestError(Exception):
            pass

        def fake_request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return FakeResponse()

        fake_session = SimpleNamespace(request=fake_request, trust_env=True)
        fake_requests = SimpleNamespace(
            request=fake_request,
            session=lambda: fake_session,
            exceptions=SimpleNamespace(RequestException=FakeRequestError),
        )
        with mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", True), \
                mock.patch.object(pentx_common, "requests", fake_requests, create=True):
            with network_policy.network_policy(network_policy.LOOPBACK_ONLY):
                with pentx_common.http_observation_recorder() as recorder:
                    _, response, code = pentx_common.http_request(
                        "GET", "http://localhost:4321/health", timeout=2
                    )
                    _, denied_response, denied_code = pentx_common.http_request(
                        "GET", "https://example.com/", timeout=2
                    )
            self.assertEqual(code, 200)
            self.assertIn("fixture body", response)
            self.assertEqual(denied_code, 0)
            self.assertIn("loopback-only", denied_response)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1], "http://localhost:4321/health")
            self.assertFalse(fake_session.trust_env)
            self.assertEqual(len(recorder.rows), 2)
            self.assertEqual(recorder.rows[0]["status"], 200)
            self.assertEqual(recorder.rows[1]["status"], 0)
            self.assertIn("loopback-only", recorder.rows[1]["error"])

            with network_policy.network_policy(network_policy.OFFLINE):
                _, offline_response, offline_code = pentx_common.http_request(
                    "GET", "http://localhost:4321/health", timeout=2
                )
            self.assertEqual(offline_code, 0)
            self.assertIn("offline", offline_response)
            self.assertEqual(len(calls), 1)

    def test_subprocess_policy_blocks_direct_calls_and_run_cmd(self):
        with HermeticHarness() as harness:
            for mode in (network_policy.OFFLINE, network_policy.LOOPBACK_ONLY):
                with self.subTest(mode=mode), \
                        network_policy.network_policy(mode):
                    stdout, stderr, rc = pentx_common.run_cmd(
                        "nmap --version", timeout=5
                    )
                    self.assertEqual((stdout, rc), ("", 126))
                    self.assertIn(mode, stderr)
                    with self.assertRaises(network_policy.NetworkPolicyError):
                        subprocess.run(
                            ["nmap", "--version"],
                            capture_output=True,
                            text=True,
                        )
                    with self.assertRaises(network_policy.NetworkPolicyError):
                        subprocess.Popen(["nmap", "--version"])
                    with self.assertRaises(network_policy.NetworkPolicyError):
                        os.system("true")
                self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)
            self.assertEqual(harness.subprocess_calls, [])


class NetworkPolicyCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def _run_cli(self, extra_args, side_effect):
        fake_session = SimpleNamespace(
            session_id="session-1", workspace=str(self.out)
        )
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "https://example.com", str(self.out), *extra_args],
        ), mock.patch.object(
            pentx, "resolve_session", return_value=fake_session
        ), mock.patch.object(pentx, "build_gate", return_value=object()), \
                mock.patch.object(pentx, "run_mission", side_effect=side_effect) as run_mission:
            pentx.main()
        return run_mission

    def test_offline_cli_applies_policy_during_mission(self):
        observed = {}

        def side_effect(*args, **kwargs):
            observed["mode"] = network_policy.current_mode()
            observed["cmd"] = pentx_common.run_cmd("nmap --version", timeout=5)
            observed["http"] = pentx_common.http_request(
                "GET", "http://127.0.0.1:1/", timeout=1
            )
            return "state"

        with HermeticHarness() as harness:
            with mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", True), \
                    mock.patch.object(
                        pentx_common,
                        "requests",
                        harness.fixture_requests_module(),
                        create=True,
                    ):
                run_mission = self._run_cli(["--offline"], side_effect)

        self.assertEqual(observed["mode"], network_policy.OFFLINE)
        self.assertEqual(observed["cmd"][2], 126)
        self.assertIn("offline", observed["cmd"][1])
        self.assertEqual(observed["http"][2], 0)
        self.assertIn("offline", observed["http"][1])
        self.assertEqual(run_mission.call_count, 1)
        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)

    def test_loopback_only_cli_allows_fixture_and_blocks_external(self):
        observed = {}
        with HermeticHarness() as harness:
            with mock.patch.object(pentx_common, "REQUESTS_AVAILABLE", True), \
                    mock.patch.object(
                        pentx_common,
                        "requests",
                        harness.fixture_requests_module(),
                        create=True,
                    ):
                def side_effect(*args, **kwargs):
                    observed["mode"] = network_policy.current_mode()
                    _, response, code = pentx_common.http_request(
                        "GET", harness.base_url + "/", timeout=2
                    )
                    _, denied_response, denied_code = pentx_common.http_request(
                        "GET", "https://example.com/", timeout=2
                    )
                    observed["response"] = response
                    observed["code"] = code
                    observed["denied_response"] = denied_response
                    observed["denied_code"] = denied_code
                    return "state"

                run_mission = self._run_cli(["--loopback-only"], side_effect)

        self.assertEqual(observed["mode"], network_policy.LOOPBACK_ONLY)
        self.assertEqual(observed["code"], 200)
        self.assertIn("Fixture Lab", observed["response"])
        self.assertEqual(observed["denied_code"], 0)
        self.assertIn("loopback-only", observed["denied_response"])
        self.assertEqual(run_mission.call_count, 1)
        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)

    def test_cli_network_flags_are_mutually_exclusive_and_restore_policy(self):
        originals = (socket.getaddrinfo, socket.create_connection, subprocess.run)
        stderr = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            [
                "pentx.py",
                "https://example.com",
                str(self.out),
                "--offline",
                "--loopback-only",
            ],
        ), mock.patch.object(pentx, "resolve_session") as resolve_session, \
                mock.patch.object(pentx, "run_mission") as run_mission, \
                redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pentx.main()

        self.assertEqual(raised.exception.code, 2)
        self.assertIn("not allowed with argument", stderr.getvalue())
        resolve_session.assert_not_called()
        run_mission.assert_not_called()
        self.assertEqual(network_policy.current_mode(), network_policy.NORMAL)
        self.assertIs(socket.getaddrinfo, originals[0])
        self.assertIs(socket.create_connection, originals[1])
        self.assertIs(subprocess.run, originals[2])

    def test_cli_network_mode_argv_detection(self):
        self.assertEqual(
            pentx._network_mode_from_argv(["--offline"]),
            network_policy.OFFLINE,
        )
        self.assertEqual(
            pentx._network_mode_from_argv(["--loopback-only"]),
            network_policy.LOOPBACK_ONLY,
        )
        self.assertEqual(
            pentx._network_mode_from_argv(["--off"]),
            network_policy.OFFLINE,
        )
        self.assertEqual(
            pentx._network_mode_from_argv(["--", "--offline"]),
            network_policy.NORMAL,
        )


if __name__ == "__main__":
    unittest.main()
