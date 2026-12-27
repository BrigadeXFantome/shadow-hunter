#!/usr/bin/env python3
from __future__ import annotations

import ast
import dataclasses
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parents[3]
sys.path.insert(0, str(SCRIPTS))

import d3d_validation as d3d


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(float(seconds))
        self.value += float(seconds)


class D3dValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)
        self.report = self.out / "reports" / "d3d-report.json"

    def test_default_disabled_requires_opt_in_and_creates_nothing(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = d3d.run_cli(
                ["--profile", "soak", "--report", str(self.report)],
                env={},
                clock=FakeClock().now,
                sleep=FakeClock().sleep,
            )
        self.assertEqual(code, 2)
        self.assertIn("--opt-in", stderr.getvalue())
        self.assertIn("PENTX_D3D_OPT_IN", stderr.getvalue())
        self.assertFalse(self.report.exists())
        self.assertFalse(self.report.parent.exists())

    def test_opt_in_resolution_accepts_flag_or_exact_env_value(self):
        parser = d3d.build_parser()
        self.assertEqual(
            d3d.resolve_opt_in(parser.parse_args(["--opt-in"]), env={}),
            "flag",
        )
        self.assertEqual(
            d3d.resolve_opt_in(
                parser.parse_args([]), env={"PENTX_D3D_OPT_IN": "1"}
            ),
            "env",
        )
        for env in ({}, {"PENTX_D3D_OPT_IN": ""}, {"PENTX_D3D_OPT_IN": "true"}):
            self.assertEqual(
                d3d.resolve_opt_in(parser.parse_args([]), env=env),
                "",
            )

    def test_env_opt_in_runs_default_smoke_profile(self):
        clock = FakeClock()
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            code = d3d.run_cli(
                ["--report", str(self.report)],
                env={"PENTX_D3D_OPT_IN": "1"},
                clock=clock.now,
                sleep=clock.sleep,
            )
        self.assertEqual(code, 0)
        report = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["profile"], "smoke")
        self.assertEqual(report["opt_in_source"], "env")
        self.assertEqual(report["duration"]["requested_seconds"], 2.0)
        self.assertTrue(report["duration"]["bounded_timeout_ok"])
        self.assertTrue(report["cleanup"]["temp_workspace_removed"])
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertIn("PASS", stdout.getvalue())
        self.assertNotIn("[CONTEXT]", stdout.getvalue())

    def test_cli_real_smoke_is_bounded_and_removes_workspace(self):
        tmp_root = self.out / "tmp"
        tmp_root.mkdir()
        env = dict(os.environ)
        env.pop("PENTX_D3D_OPT_IN", None)
        env["TMPDIR"] = str(tmp_root)
        started = time.monotonic()
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "d3d_validation.py"),
                "--opt-in",
                "--report",
                str(self.report),
            ],
            cwd=str(SCRIPTS),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLess(elapsed, 15.0)
        report = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["opt_in_source"], "flag")
        self.assertTrue(report["cleanup"]["temp_workspace_removed"])
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertEqual(list(tmp_root.glob("pentx-d3d-*")), [])
        self.assertNotIn("[CONTEXT]", proc.stdout)

    def test_smoke_metrics_real_gate_and_checkpoint_persistence(self):
        clock = FakeClock()
        created: list[Path] = []
        real_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args, **kwargs):
            path = real_mkdtemp(*args, **kwargs)
            created.append(Path(path))
            return path

        with mock.patch.object(d3d.tempfile, "mkdtemp", recording_mkdtemp):
            report = d3d.run_validation(
                "smoke",
                report_path=self.report,
                opt_in=True,
                opt_in_source="flag",
                clock=clock.now,
                sleep=clock.sleep,
            )

        self.assertEqual(report["status"], "pass", report["errors"])
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["kind"], "d3d_validation")
        self.assertEqual(report["profile"], "smoke")
        self.assertTrue(report["loopback_only"])
        self.assertFalse(report["external_targets_contacted"])
        self.assertGreaterEqual(report["duration"]["elapsed_seconds"], 2.0)
        self.assertLessEqual(
            report["duration"]["elapsed_seconds"],
            report["duration"]["timeout_seconds"],
        )
        self.assertEqual(
            report["resistance"]["scenarios"],
            list(d3d.SCENARIO_ORDER),
        )
        for scenario in d3d.SCENARIO_ORDER:
            self.assertGreaterEqual(report["resistance"]["observed"][scenario], 1)
            self.assertGreaterEqual(report["resistance"]["server_hits"][scenario], 1)
        self.assertTrue(report["resistance"]["initial_sweep_completed"])
        self.assertEqual(report["resistance"]["max_attempts_observed"], 2)
        self.assertGreater(report["resistance"]["retries_total"], 0)
        self.assertLessEqual(
            report["resistance"]["max_backoff_observed_seconds"],
            d3d.MAX_RETRY_BACKOFF_SECONDS,
        )
        self.assertFalse(report["resistance"]["unbounded_retry_detected"])
        self.assertTrue(report["gate"]["enforced"])
        self.assertTrue(report["gate"]["phase_allowed"])
        self.assertTrue(report["gate"]["action_allowed"])
        self.assertTrue(report["gate"]["safe_mode"])
        self.assertEqual(report["gate"]["max_tier"], 2)
        self.assertTrue(report["gate"]["scope_allows_loopback"])
        self.assertTrue(report["gate"]["scope_denies_external"])
        self.assertNotEqual(report["gate"]["canonical_tier"], "High")
        self.assertTrue(report["gate"]["mandate_id"])
        self.assertTrue(report["gate"]["policy_hash"].startswith("sha256:"))
        self.assertGreater(report["metrics"]["cycles_completed"], 0)
        self.assertGreater(report["metrics"]["requests_total"], 0)
        self.assertGreater(report["metrics"]["workspace_peak_bytes"], 0)
        self.assertLessEqual(
            report["metrics"]["workspace_peak_bytes"],
            d3d.PROFILES["smoke"].max_workspace_bytes,
        )
        self.assertGreater(report["metrics"]["memory_peak_growth_bytes"], 0)
        self.assertLessEqual(
            report["metrics"]["memory_peak_growth_bytes"],
            d3d.PROFILES["smoke"].max_memory_bytes,
        )
        self.assertGreaterEqual(len(report["checkpoints"]), 1)
        self.assertEqual(
            report["metrics"]["checkpoints"],
            len(report["checkpoints"]),
        )
        self.assertEqual(
            report["checkpoints"][-1]["status"],
            "running",
        )
        self.assertEqual(report["checkpoints"][-1]["sequence"], len(report["checkpoints"]))
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertTrue(report["cleanup"]["server_stopped"])
        self.assertEqual(report["cleanup"]["open_fd_delta"], 0)
        self.assertEqual(len(created), 1)
        for path in created:
            self.assertFalse(path.exists())
        persisted = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(persisted, report)

    def test_soak_profile_simulates_full_four_hours_with_fake_clock(self):
        clock = FakeClock()
        report = d3d.run_validation(
            "soak",
            report_path=self.report,
            opt_in=True,
            clock=clock.now,
            sleep=clock.sleep,
        )
        self.assertEqual(report["status"], "pass", report["errors"])
        self.assertEqual(report["profile"], "soak")
        self.assertEqual(report["duration"]["requested_seconds"], 14400.0)
        self.assertEqual(report["duration"]["timeout_seconds"], 15000.0)
        self.assertGreaterEqual(report["duration"]["elapsed_seconds"], 14400.0)
        self.assertLessEqual(report["duration"]["elapsed_seconds"], 15000.0)
        self.assertGreaterEqual(report["metrics"]["cycles_completed"], 239)
        self.assertGreaterEqual(len(report["checkpoints"]), 48)
        self.assertEqual(report["resistance"]["max_attempts_observed"], 2)
        self.assertLessEqual(
            report["resistance"]["max_backoff_observed_seconds"],
            d3d.MAX_RETRY_BACKOFF_SECONDS,
        )
        for scenario in d3d.SCENARIO_ORDER:
            self.assertGreaterEqual(report["resistance"]["observed"][scenario], 1)
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertTrue(self.report.exists())

    def test_soak_and_smoke_profile_constants_match_contract(self):
        self.assertEqual(d3d.SOAK_DURATION_SECONDS, 4 * 60 * 60)
        self.assertEqual(d3d.PROFILES["soak"].duration_seconds, 14400.0)
        self.assertLess(d3d.PROFILES["smoke"].duration_seconds, 10.0)
        self.assertLessEqual(d3d.MAX_ATTEMPTS_PER_REQUEST, 2)
        self.assertLessEqual(d3d.MAX_RETRY_BACKOFF_SECONDS, 0.05)
        self.assertGreater(
            d3d.PROFILES["soak"].max_workspace_bytes,
            d3d.PROFILES["smoke"].max_workspace_bytes,
        )
        self.assertGreater(
            d3d.PROFILES["soak"].max_memory_bytes,
            d3d.PROFILES["smoke"].max_memory_bytes,
        )

    def test_bound_failures_are_reported_cleaned_and_redacted_safe(self):
        cases = (
            ({"max_workspace_bytes": 1}, "workspace"),
            ({"max_memory_bytes": 1}, "memory"),
            ({"duration_seconds": 2.0, "timeout_seconds": 0.5}, "timeout"),
        )
        for overrides, needle in cases:
            with self.subTest(overrides=overrides):
                report_path = self.report.with_name(f"fail-{needle}.json")
                config = dataclasses.replace(d3d.PROFILES["smoke"], **overrides)
                clock = FakeClock()
                report = d3d.run_validation(
                    "smoke",
                    report_path=report_path,
                    opt_in=True,
                    clock=clock.now,
                    sleep=clock.sleep,
                    config=config,
                )
                self.assertEqual(report["status"], "fail")
                self.assertTrue(report["errors"])
                self.assertTrue(
                    any(needle in error.lower() for error in report["errors"]),
                    report["errors"],
                )
                self.assertTrue(report["cleanup"]["temp_workspace_removed"])
                self.assertTrue(report["cleanup"]["cleanup_ok"])
                persisted = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(persisted["status"], "fail")
                self.assertTrue(persisted["errors"])

    def test_explicit_artifact_retention_keeps_redacted_logs(self):
        keep = self.out / "kept-artifacts"
        clock = FakeClock()
        report = d3d.run_validation(
            "smoke",
            report_path=self.report,
            keep_artifacts=keep,
            opt_in=True,
            clock=clock.now,
            sleep=clock.sleep,
        )
        self.assertEqual(report["status"], "pass", report["errors"])
        self.assertTrue(report["cleanup"]["artifacts_retained"])
        self.assertTrue(report["cleanup"]["temp_workspace_removed"])
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertEqual(report["cleanup"]["artifacts_path"], str(keep))
        self.assertTrue((keep / "output" / "d3d-lab.log").is_file())
        self.assertTrue((keep / "mission" / "gate-audit.jsonl").is_file())
        self.assertNotIn("fixturePass999", (keep / "output" / "d3d-lab.log").read_text())

    def test_keep_artifacts_rejects_nonempty_target_and_report_inside_target(self):
        nonempty = self.out / "nonempty"
        nonempty.mkdir()
        (nonempty / "existing").write_text("x", encoding="utf-8")
        clock = FakeClock()
        with self.assertRaises(d3d.D3dValidationError):
            d3d.run_validation(
                "smoke",
                report_path=self.report,
                keep_artifacts=nonempty,
                opt_in=True,
                clock=clock.now,
                sleep=clock.sleep,
            )
        self.assertFalse(self.report.exists())
        empty = self.out / "empty"
        empty.mkdir()
        with self.assertRaises(d3d.D3dValidationError):
            d3d.run_validation(
                "smoke",
                report_path=empty / "report.json",
                keep_artifacts=empty,
                opt_in=True,
                clock=clock.now,
                sleep=clock.sleep,
            )
        self.assertFalse((empty / "report.json").exists())

    def test_failure_report_redacts_secret_values(self):
        clock = FakeClock()
        secret = "fixturePass999"
        token = "fixtureToken888"

        def fail_with_secret(*args, **kwargs):
            raise d3d.D3dValidationError(
                f"password={secret} token={token}"
            )

        with mock.patch.object(d3d, "_build_gate_context", fail_with_secret):
            report = d3d.run_validation(
                "smoke",
                report_path=self.report,
                opt_in=True,
                clock=clock.now,
                sleep=clock.sleep,
            )
        self.assertEqual(report["status"], "fail")
        raw = self.report.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertNotIn(token, raw)
        self.assertIn("[REDACTED]", raw)
        self.assertTrue(report["cleanup"]["temp_workspace_removed"])
        self.assertTrue(report["cleanup"]["cleanup_ok"])

    def test_loopback_guard_blocks_external_dns_and_connections(self):
        original_getaddrinfo = socket.getaddrinfo
        original_create_connection = socket.create_connection
        original_connect = socket.socket.connect
        original_connect_ex = socket.socket.connect_ex
        self.assertTrue(d3d._is_loopback_url("http://127.0.0.1:8080"))
        self.assertTrue(d3d._is_loopback_url("http://localhost:8080"))
        self.assertTrue(d3d._is_loopback_url("http://[::1]:8080"))
        self.assertFalse(d3d._is_loopback_url("http://example.com:80"))
        self.assertFalse(d3d._is_loopback_url("https://localhost:443"))
        with d3d.LoopbackNetworkGuard() as guard:
            with self.assertRaises(OSError):
                socket.getaddrinfo("example.com", 80)
            with self.assertRaises(OSError):
                socket.create_connection(("example.com", 80))
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                with self.assertRaises(OSError):
                    raw.connect(("example.com", 80))
                with self.assertRaises(OSError):
                    raw.connect_ex(("1.1.1.1", 80))
            finally:
                raw.close()
            self.assertGreaterEqual(len(guard.violations), 4)
            self.assertTrue(
                socket.getaddrinfo("127.0.0.1", 80, type=socket.SOCK_STREAM)
            )
            self.assertTrue(
                socket.getaddrinfo("localhost", 80, type=socket.SOCK_STREAM)
            )
        self.assertIs(socket.getaddrinfo, original_getaddrinfo)
        self.assertIs(socket.create_connection, original_create_connection)
        self.assertIs(socket.socket.connect, original_connect)
        self.assertIs(socket.socket.connect_ex, original_connect_ex)
        with self.assertRaises(d3d.D3dValidationError):
            d3d.LabClient("http://example.com:80", sleep=lambda _: None)

    def test_authorization_rejects_tier3_and_gate_denial(self):
        base_url = "http://localhost:4321"
        context = mock.Mock()
        context.allows_host.side_effect = lambda target: target == base_url
        context.authorize_phase.return_value = SimpleNamespace(
            allowed=True, reason=""
        )
        context.require_action.return_value = SimpleNamespace(
            allowed=True,
            authorization_tier=3,
            mandate_id="mnd_test",
            canonical_tier="High",
        )
        context.gate = SimpleNamespace(
            policy_hash="sha256:test",
            mandate=SimpleNamespace(mandate_id="mnd_test"),
        )
        context.safe_mode = True
        with self.assertRaisesRegex(d3d.D3dValidationError, "Tier 3"):
            d3d._authorize_lab(context, base_url)
        context.require_action.return_value = SimpleNamespace(
            allowed=False,
            authorization_tier=1,
            mandate_id="mnd_test",
            canonical_tier="Low",
        )
        with self.assertRaisesRegex(d3d.D3dValidationError, "risk gate"):
            d3d._authorize_lab(context, base_url)

    def test_lab_client_bounds_retries_and_caps_retry_after(self):
        clock = FakeClock()
        with d3d.LoopbackNetworkGuard() as guard:
            server = d3d.LoopbackLabServer()
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            )
            thread.start()
            try:
                client = d3d.LabClient(server.base_url, sleep=clock.sleep)
                rate = client.execute("rate_limit")
                self.assertEqual(rate.attempts, d3d.MAX_ATTEMPTS_PER_REQUEST)
                self.assertEqual(rate.status, 429)
                self.assertLessEqual(rate.max_backoff_seconds, 0.05)
                self.assertEqual(server.hits()["rate_limit"], 2)
                limited = client.execute("429")
                self.assertEqual(limited.attempts, 2)
                self.assertEqual(limited.status, 429)
                reset = client.execute("reset")
                self.assertEqual(reset.attempts, 2)
                self.assertIsNone(reset.status)
                self.assertEqual(server.hits()["reset"], 2)
                ok = client.execute("ok")
                self.assertEqual(ok.attempts, 1)
                self.assertEqual(ok.status, 200)
                forbidden = client.execute("403")
                self.assertEqual(forbidden.attempts, 1)
                self.assertEqual(forbidden.status, 403)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)
        self.assertFalse(guard.violations)
        self.assertTrue(all(0.0 <= item <= 0.05 for item in clock.sleeps))

    def test_real_scope_denial_for_external_target_fails_closed(self):
        out_dir = self.out / "scope-out"
        out_dir.mkdir()
        base_url = "http://localhost:9999"
        context = d3d.RunContext.create(
            base_url,
            out_dir,
            base_url,
            goal="RECON",
            scope=["example.com"],
        )
        self.assertFalse(context.allows_host(base_url))
        with self.assertRaises(d3d.D3dValidationError):
            d3d._authorize_lab(context, base_url)

    def test_runner_has_no_safety_disable_flags_or_shell_true(self):
        options = set(d3d._option_strings(d3d.build_parser()))
        self.assertEqual(
            options,
            {
                "-h",
                "--help",
                "--opt-in",
                "--profile",
                "--report",
                "--keep-artifacts",
            },
        )
        source_path = SCRIPTS / "d3d_validation.py"
        source = source_path.read_text(encoding="utf-8")
        self.assertNotIn("subprocess", source)
        tree = ast.parse(source, filename=str(source_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for keyword in node.keywords:
                if (
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                ):
                    self.fail("shell execution enabled in d3d_validation.py")

    def test_workflow_and_runbook_contract(self):
        workflow = REPO / ".github" / "workflows" / "d3d-soak.yml"
        runbook = (
            SCRIPTS.parent / "docs" / "dev" / "d3d-validation-runbook.md"
        )
        self.assertTrue(workflow.is_file())
        self.assertTrue(runbook.is_file())
        wf = workflow.read_text(encoding="utf-8")
        self.assertIn("schedule:", wf)
        self.assertIn("workflow_dispatch:", wf)
        self.assertNotIn("pull_request:", wf)
        self.assertNotIn("push:", wf)
        self.assertIn("--profile soak", wf)
        self.assertIn("--opt-in", wf)
        self.assertIn("timeout-minutes:", wf)
        self.assertIn("actions/upload-artifact", wf)
        tests_workflow = (
            REPO / ".github" / "workflows" / "tests.yml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("d3d_validation.py --opt-in", tests_workflow)
        self.assertNotIn("--profile soak", tests_workflow)
        docs = runbook.read_text(encoding="utf-8")
        for needle in (
            "signed mandate",
            "written authorization",
            "safe mode",
            "human approval",
            "Tier 3",
            "two-signal",
            "redacted",
            "smoke",
            "soak",
            "loopback",
        ):
            self.assertIn(needle, docs)


if __name__ == "__main__":
    unittest.main()
