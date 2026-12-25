#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR / "lib"))
sys.path.insert(0, str(TESTS_DIR))

from compensation_runner import (
    CompensationFailed,
    CompensationRunnerCancelled,
    CompensationRunnerProtocolError,
    CompensationRunnerTimeout,
    CompensationRunnerUnavailable,
    EXECUTION_MODE_IN_PROCESS,
    EXECUTION_MODE_SUBPROCESS,
    InProcessCompensationRunner,
    RunnerCapabilities,
    SubprocessSpawnRunner,
    build_compensation_runner,
    detect_runner_capabilities,
)
from compensation_runner_fakes import LEAK_SECRET


def make_plan(*, notes="", timeout_seconds=3.0):
    return {
        "compensation_id": "comp-runner-1",
        "action_id": "EXPLOIT_OTHER",
        "strategy": "rollback",
        "snapshot_ref": "snapshot://runner-1",
        "restore_ref": "restore://runner-1",
        "verify_ref": "verify://runner-1",
        "timeout_seconds": timeout_seconds,
        "expected_state_hash": "sha256:" + "a" * 64,
        "possible": True,
        "notes": notes,
    }


def make_fake_runner(adapter_name, ref_name, **overrides):
    values = {
        "adapter_allowlist": {adapter_name: f"compensation_runner_fakes:{ref_name}"},
        "default_adapter": adapter_name,
        "adapter_import_paths": [TESTS_DIR],
        "poll_interval_seconds": 0.01,
    }
    values.update(overrides)
    return SubprocessSpawnRunner(**values)


def wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


class CompensationRunnerContractTests(unittest.TestCase):
    def assert_no_secret_leak(self, exc):
        secret = LEAK_SECRET
        self.assertNotIn(secret, str(exc))
        self.assertNotIn(secret, repr(exc))
        self.assertNotIn(secret, json.dumps(exc.audit_record(), sort_keys=True))

    def test_default_builder_uses_subprocess_runner_and_traces_mode(self):
        runner = build_compensation_runner()
        self.assertIsInstance(runner, SubprocessSpawnRunner)
        result = runner.capture(make_plan(), "127.0.0.1")
        self.assertEqual(result.execution_mode, EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(result.explicit_opt_in)
        self.assertFalse(result.fallback_used)
        audit = result.audit_record()
        self.assertEqual(audit["execution_mode"], EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(audit["explicit_opt_in"])
        self.assertFalse(audit["fallback_used"])
        self.assertEqual(audit["status"], "ok")
        self.assertTrue(audit["reaped"])
        self.assertEqual(result.journal_record(), audit)

    def test_noop_capture_restore_verify_roundtrip(self):
        plan = make_plan()
        runner = build_compensation_runner()
        capture = runner.capture(plan, "127.0.0.1")
        self.assertEqual(
            capture.payload,
            {
                "snapshot_ref": "snapshot://runner-1",
                "state_hash": plan["expected_state_hash"],
            },
        )
        restore = runner.restore(plan, capture.payload, "127.0.0.1")
        self.assertEqual(
            restore.payload,
            {"restored": True, "restore_ref": "restore://runner-1"},
        )
        verify = runner.verify(
            plan, "127.0.0.1", plan["expected_state_hash"]
        )
        self.assertEqual(
            verify.payload,
            {"verified": True, "state_hash": plan["expected_state_hash"]},
        )
        for result in (capture, restore, verify):
            self.assertEqual(result.execution_mode, EXECUTION_MODE_SUBPROCESS)
            self.assertFalse(result.explicit_opt_in)
            self.assertFalse(result.fallback_used)

    def test_audit_record_excludes_payload_plan_target_and_snapshot(self):
        plan = make_plan(notes="private-note-value")
        result = build_compensation_runner().capture(plan, "secret-target.example")
        audit = result.audit_record()
        self.assertNotIn("payload", audit)
        self.assertNotIn("plan", audit)
        self.assertNotIn("target", audit)
        self.assertNotIn("snapshot", audit)
        serialized = json.dumps(audit, sort_keys=True)
        self.assertNotIn("private-note-value", serialized)
        self.assertNotIn("secret-target.example", serialized)
        self.assertNotIn("snapshot://runner-1", serialized)

    def test_unknown_adapter_is_rejected_and_invalid_allowlist_is_rejected(self):
        runner = build_compensation_runner()
        with self.assertRaises(CompensationFailed) as caught:
            runner.capture(make_plan(), "127.0.0.1", adapter="not-allowed")
        self.assertEqual(caught.exception.reason_code, "adapter_not_allowed")
        with self.assertRaises(CompensationFailed) as config_error:
            SubprocessSpawnRunner(adapter_allowlist={"bad": "not a valid ref"})
        self.assertEqual(config_error.exception.reason_code, "invalid_config")

    def test_unavailable_capabilities_fail_closed_without_fallback(self):
        capabilities = RunnerCapabilities(
            mode=EXECUTION_MODE_SUBPROCESS,
            available=False,
            spawn_supported=False,
            bounded_json_protocol=True,
            platform=sys.platform,
            termux_detected=False,
            python_version="3.14.0",
            reason="spawn_disabled",
        )
        runner = SubprocessSpawnRunner(capabilities=capabilities)
        with self.assertRaises(CompensationRunnerUnavailable) as caught:
            runner.capture(make_plan(), "127.0.0.1")
        self.assertIsInstance(caught.exception, CompensationFailed)
        self.assertEqual(caught.exception.reason_code, "runner_unavailable")
        audit = caught.exception.audit_record()
        self.assertEqual(audit["execution_mode"], EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(audit["explicit_opt_in"])
        self.assertFalse(audit["fallback_used"])
        self.assertEqual(audit["status"], "failed")

    def test_in_process_mode_requires_explicit_opt_in_and_is_traced(self):
        with self.assertRaises(CompensationRunnerUnavailable) as caught:
            build_compensation_runner(mode=EXECUTION_MODE_IN_PROCESS)
        self.assertEqual(caught.exception.reason_code, "in_process_not_opted_in")
        with self.assertRaises(CompensationRunnerUnavailable):
            InProcessCompensationRunner()
        runner = build_compensation_runner(
            mode=EXECUTION_MODE_IN_PROCESS, allow_in_process=True
        )
        self.assertIsInstance(runner, InProcessCompensationRunner)
        result = runner.capture(make_plan(), "127.0.0.1")
        self.assertEqual(result.execution_mode, EXECUTION_MODE_IN_PROCESS)
        self.assertTrue(result.explicit_opt_in)
        self.assertFalse(result.fallback_used)
        audit = result.audit_record()
        self.assertEqual(audit["execution_mode"], EXECUTION_MODE_IN_PROCESS)
        self.assertTrue(audit["explicit_opt_in"])
        self.assertFalse(audit["fallback_used"])
        self.assertEqual(runner.capabilities().mode, EXECUTION_MODE_IN_PROCESS)

    def test_capability_detection_is_portable_and_reports_termux(self):
        base = detect_runner_capabilities(env={}, executable=sys.executable)
        self.assertTrue(base.available)
        self.assertTrue(base.spawn_supported)
        self.assertTrue(base.bounded_json_protocol)
        self.assertFalse(base.requires_cgroups)
        self.assertFalse(base.requires_prctl)
        self.assertFalse(base.termux_detected)

        termux = detect_runner_capabilities(
            env={
                "PREFIX": "/data/data/com.termux/files/usr",
                "TERMUX_VERSION": "0.118.0",
            },
            executable=sys.executable,
        )
        self.assertTrue(termux.termux_detected)
        self.assertTrue(termux.available)
        self.assertFalse(termux.requires_cgroups)
        self.assertFalse(termux.requires_prctl)

        missing_exe = detect_runner_capabilities(
            env={}, executable="/nonexistent/pentx-python"
        )
        self.assertFalse(missing_exe.available)
        self.assertIn("python_executable_unavailable", missing_exe.reason)

        old_python = detect_runner_capabilities(
            env={}, executable=sys.executable, version_info=(3, 10, 0)
        )
        self.assertFalse(old_python.available)
        self.assertIn("python_version_unsupported", old_python.reason)

    def test_secret_target_and_oversized_request_are_rejected(self):
        runner = build_compensation_runner()
        secret_target = f"https://user:{LEAK_SECRET}@example.com"
        with self.assertRaises(CompensationFailed) as caught:
            runner.capture(make_plan(), secret_target)
        self.assertEqual(caught.exception.reason_code, "secret_detected")
        self.assert_no_secret_leak(caught.exception)

        tiny = SubprocessSpawnRunner(max_request_bytes=128)
        with self.assertRaises(CompensationFailed) as too_large:
            tiny.capture(make_plan(), "127.0.0.1")
        self.assertEqual(too_large.exception.reason_code, "request_too_large")
        self.assertEqual(too_large.exception.audit_record()["status"], "failed")


class CompensationRunnerProcessTests(unittest.TestCase):
    def assert_no_secret_leak(self, exc):
        secret = LEAK_SECRET
        self.assertNotIn(secret, str(exc))
        self.assertNotIn(secret, repr(exc))
        self.assertNotIn(secret, json.dumps(exc.audit_record(), sort_keys=True))

    def test_pre_cancelled_event_never_spawns_adapter(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            marker_dir = Path(temp_dir)
            runner = make_fake_runner("blocked", "BlockedAdapter")
            plan = make_plan(notes=str(marker_dir), timeout_seconds=5.0)
            cancel_event = threading.Event()
            cancel_event.set()
            with self.assertRaises(CompensationRunnerCancelled) as caught:
                runner.capture(
                    plan,
                    "127.0.0.1",
                    timeout_seconds=5.0,
                    cancel_event=cancel_event,
                )
            self.assertEqual(caught.exception.reason_code, "cancelled")
            self.assertTrue(caught.exception.audit_record()["reaped"])
            self.assertFalse((marker_dir / "started").exists())

    def test_timeout_escalates_to_kill_and_blocks_post_timeout_effects(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            marker_dir = Path(temp_dir)
            runner = make_fake_runner(
                "blocked",
                "BlockedTermIgnoringAdapter",
                terminate_grace_seconds=0.2,
                reap_timeout_seconds=1.0,
            )
            plan = make_plan(notes=str(marker_dir), timeout_seconds=5.0)
            started_at = time.monotonic()
            with self.assertRaises(CompensationRunnerTimeout) as caught:
                runner.capture(plan, "127.0.0.1", timeout_seconds=1.2)
            elapsed = time.monotonic() - started_at
            exc = caught.exception
            self.assertEqual(exc.reason_code, "timeout")
            audit = exc.audit_record()
            self.assertTrue(audit["terminated"])
            self.assertTrue(audit["killed"])
            self.assertTrue(audit["reaped"])
            self.assertFalse(audit["fallback_used"])
            self.assertLess(elapsed, 4.0)
            self.assertTrue((marker_dir / "started").is_file())
            heartbeat = marker_dir / "heartbeat"
            self.assertTrue(heartbeat.is_file())
            first_size = heartbeat.stat().st_size
            self.assertGreater(first_size, 0)
            time.sleep(0.25)
            self.assertEqual(first_size, heartbeat.stat().st_size)
            self.assertFalse((marker_dir / "finished").exists())

    def test_cancel_terminates_worker_and_blocks_post_cancel_effects(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            marker_dir = Path(temp_dir)
            runner = make_fake_runner(
                "blocked",
                "BlockedAdapter",
                terminate_grace_seconds=0.2,
                reap_timeout_seconds=1.0,
            )
            plan = make_plan(notes=str(marker_dir), timeout_seconds=5.0)
            cancel_event = threading.Event()
            outcome = {}

            def run():
                try:
                    outcome["result"] = runner.capture(
                        plan,
                        "127.0.0.1",
                        timeout_seconds=5.0,
                        cancel_event=cancel_event,
                    )
                except BaseException as exc:
                    outcome["error"] = exc

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.assertTrue(
                wait_until(lambda: (marker_dir / "started").is_file(), timeout=2.0)
            )
            cancel_event.set()
            thread.join(timeout=3.0)
            self.assertFalse(thread.is_alive())
            exc = outcome.get("error")
            self.assertIsInstance(exc, CompensationRunnerCancelled)
            self.assertEqual(exc.reason_code, "cancelled")
            audit = exc.audit_record()
            self.assertTrue(audit["terminated"])
            self.assertFalse(audit["killed"])
            self.assertTrue(audit["reaped"])
            heartbeat = marker_dir / "heartbeat"
            self.assertTrue(heartbeat.is_file())
            first_size = heartbeat.stat().st_size
            time.sleep(0.25)
            self.assertEqual(first_size, heartbeat.stat().st_size)
            self.assertFalse((marker_dir / "finished").exists())

    def test_malformed_response_fails_closed_with_protocol_error(self):
        runner = make_fake_runner("malformed", "MalformedAdapter")
        with self.assertRaises(CompensationRunnerProtocolError) as caught:
            runner.capture(make_plan(), "127.0.0.1")
        self.assertEqual(caught.exception.reason_code, "invalid_response")
        audit = caught.exception.audit_record()
        self.assertEqual(audit["status"], "failed")
        self.assertFalse(audit["fallback_used"])

    def test_oversize_response_is_bounded_and_fails_closed(self):
        runner = make_fake_runner(
            "oversize", "OversizeAdapter", max_response_bytes=512
        )
        started_at = time.monotonic()
        with self.assertRaises(CompensationRunnerProtocolError) as caught:
            runner.capture(make_plan(), "127.0.0.1")
        self.assertEqual(caught.exception.reason_code, "response_too_large")
        self.assertLess(time.monotonic() - started_at, 3.0)
        self.assertEqual(caught.exception.audit_record()["status"], "failed")

    def test_worker_crash_fails_closed(self):
        runner = make_fake_runner("crash", "CrashAdapter")
        with self.assertRaises(CompensationFailed) as caught:
            runner.capture(make_plan(), "127.0.0.1")
        self.assertEqual(caught.exception.reason_code, "worker_crashed")
        self.assertTrue(caught.exception.audit_record()["reaped"])

    def test_secret_return_error_and_raw_response_never_leak(self):
        cases = [
            ("secret-return", "SecretReturnAdapter"),
            ("secret-error", "SecretErrorAdapter"),
            ("raw-secret", "RawSecretAdapter"),
        ]
        for adapter_name, ref_name in cases:
            with self.subTest(adapter=ref_name):
                runner = make_fake_runner(adapter_name, ref_name)
                with self.assertRaises(CompensationFailed) as caught:
                    runner.capture(make_plan(), "127.0.0.1")
                if ref_name == "SecretErrorAdapter":
                    self.assertEqual(caught.exception.reason_code, "adapter_error")
                else:
                    self.assertEqual(
                        caught.exception.reason_code, "secret_detected"
                    )
                self.assert_no_secret_leak(caught.exception)

    def test_worker_environment_is_sanitized(self):
        previous = os.environ.get("PENTX_RUNNER_TEST_SECRET")
        os.environ["PENTX_RUNNER_TEST_SECRET"] = LEAK_SECRET
        try:
            runner = make_fake_runner("env", "EnvProbeAdapter")
            result = runner.capture(make_plan(), "127.0.0.1")
        finally:
            if previous is None:
                os.environ.pop("PENTX_RUNNER_TEST_SECRET", None)
            else:
                os.environ["PENTX_RUNNER_TEST_SECRET"] = previous
        self.assertEqual(result.payload["env_seen"], False)
        self.assertEqual(result.payload["env_value"], "")
        self.assertNotIn(
            LEAK_SECRET, json.dumps(result.audit_record(), sort_keys=True)
        )
        self.assertNotIn(LEAK_SECRET, json.dumps(result.payload, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
