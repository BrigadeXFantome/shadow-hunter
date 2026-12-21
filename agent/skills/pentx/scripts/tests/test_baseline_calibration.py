#!/usr/bin/env python3
import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from baseline_calibration import (
    ALLOWED_CALIBRATION_METHODS,
    CALIBRATION_SCHEMA_VERSION,
    DEFAULT_CALIBRATION_RATE_LIMIT,
    DEFAULT_MAX_DURATION_SECONDS,
    FALLBACK_CONCURRENCY,
    FALLBACK_RATE_LIMIT,
    BaselineCalibrator,
    CalibrationConfigError,
    CalibrationMethodError,
    CalibrationPolicy,
    CalibrationProbe,
    CalibrationResponseError,
    CalibrationResult,
    CalibrationSample,
    calibration_result_from_value,
    validate_calibration_method,
)
from risk_gate import (
    GateAudit,
    GateStatus,
    OperatorGrant,
    RiskGate,
    compute_policy_hash,
    load_gate_policy,
)


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += float(seconds)
        return self.now


class AdvancingSleeper:
    def __init__(self, clock):
        self.clock = clock
        self.calls = []

    def __call__(self, seconds):
        self.calls.append(seconds)
        self.clock.advance(seconds)


class RecordingTransport:
    def __init__(
        self,
        clock=None,
        latency_seconds=0.0,
        error=None,
        response=200,
        on_call=None,
    ):
        self.clock = clock
        self.latency_seconds = latency_seconds
        self.error = error
        self.response = response
        self.on_call = on_call
        self.calls = []
        self.times = []

    def __call__(self, probe, *, timeout):
        if self.clock is not None:
            self.times.append(self.clock())
        self.calls.append((probe, timeout))
        if self.on_call is not None:
            self.on_call(probe, timeout)
        if self.clock is not None and self.latency_seconds:
            self.clock.advance(self.latency_seconds)
        if self.error is not None:
            raise self.error
        if callable(self.response):
            return self.response(probe, timeout)
        return self.response


def completed_result(minutes=1):
    return CalibrationResult(
        state="completed",
        fallback=False,
        samples=(CalibrationSample(method="GET", url="https://example.com/"),),
        elapsed_seconds=0.2,
        max_duration_seconds=minutes * 60.0,
    )


def fallback_result(reason="transport failed"):
    return CalibrationResult.fallback_result(
        reason=reason,
        samples=(
            CalibrationSample(
                method="GET",
                url="https://example.com/",
                ok=False,
                error="TransportError",
            ),
        ),
        elapsed_seconds=0.5,
        timed_out=True,
    )


class CalibrationPolicyTests(unittest.TestCase):
    def test_defaults_and_mapping(self):
        policy = CalibrationPolicy()
        self.assertEqual(policy.max_duration_seconds, 300.0)
        self.assertEqual(policy.max_duration_seconds, DEFAULT_MAX_DURATION_SECONDS)
        self.assertEqual(policy.rate_limit, 1.0)
        self.assertEqual(policy.rate_limit, DEFAULT_CALIBRATION_RATE_LIMIT)
        self.assertEqual(policy.interval_seconds, 1.0)
        self.assertEqual(policy.request_timeout_seconds, 10.0)
        self.assertEqual(CalibrationPolicy.from_mapping(None), policy)
        self.assertIs(CalibrationPolicy.from_mapping(policy), policy)

        custom = CalibrationPolicy.from_mapping(
            {
                "max_duration_seconds": 0.5,
                "rate_limit": 0.5,
                "request_timeout_seconds": 0.25,
            }
        )
        self.assertEqual(custom.max_duration_seconds, 0.5)
        self.assertEqual(custom.rate_limit, 0.5)
        self.assertEqual(custom.interval_seconds, 2.0)
        self.assertEqual(custom.to_dict()["request_timeout_seconds"], 0.25)

    def test_policy_rejects_invalid_values(self):
        invalid = [
            "bad",
            {"unknown": 1},
            {"max_duration_seconds": 0},
            {"max_duration_seconds": -1},
            {"max_duration_seconds": True},
            {"max_duration_seconds": float("nan")},
            {"max_duration_seconds": "300"},
            {"rate_limit": 0},
            {"rate_limit": -0.1},
            {"rate_limit": 1.1},
            {"rate_limit": True},
            {"request_timeout_seconds": 0},
            {"request_timeout_seconds": -1},
            {"request_timeout_seconds": float("inf")},
        ]
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaises(CalibrationConfigError):
                    CalibrationPolicy.from_mapping(payload)

    def test_only_get_and_head_are_allowed(self):
        self.assertEqual(ALLOWED_CALIBRATION_METHODS, frozenset({"GET", "HEAD"}))
        self.assertEqual(validate_calibration_method("get"), "GET")
        self.assertEqual(validate_calibration_method(" head "), "HEAD")
        for method in ("POST", "PUT", "PATCH", "DELETE", "CONNECT", "", None, 1):
            with self.subTest(method=method):
                with self.assertRaises(CalibrationMethodError) as caught:
                    validate_calibration_method(method)
                self.assertEqual(caught.exception.reason_code, "disallowed_method")

    def test_probe_validation_and_redaction(self):
        probe = CalibrationProbe("https://example.com/path?token=secret#frag", "head")
        self.assertEqual(probe.method, "HEAD")
        self.assertEqual(probe.safe_url, "https://example.com/path")
        self.assertNotIn("secret", probe.to_dict()["url"])
        self.assertEqual(probe.to_dict(), {"method": "HEAD", "url": "https://example.com/path"})

        for payload in (
            {"url": ""},
            {"url": "ftp://example.com"},
            {"url": "https://user:pass@example.com"},
            {"url": "https:///missing-host"},
            {"url": "https://example.com:bad"},
            {"url": "https://example.com/path\nX-Test: 1"},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(CalibrationConfigError):
                    CalibrationProbe(**payload)
        with self.assertRaises(CalibrationMethodError):
            CalibrationProbe("https://example.com", "POST")

    def test_sample_and_result_validation(self):
        sample = CalibrationSample(
            method="GET",
            url="https://user:secret@example.com/a?token=abc",
            status_code=200,
            latency_ms=12.3456,
        )
        self.assertEqual(sample.url, "https://example.com/a")
        self.assertEqual(sample.latency_ms, 12.346)
        self.assertEqual(CalibrationSample.from_dict(sample.to_dict()), sample)

        with self.assertRaises(CalibrationResponseError):
            CalibrationSample(method="GET", url="https://example.com", status_code=99)
        with self.assertRaises(CalibrationResponseError):
            CalibrationSample(method="GET", url="https://example.com", status_code=True)
        with self.assertRaises(CalibrationMethodError):
            CalibrationSample(method="POST", url="https://example.com")
        with self.assertRaises(CalibrationConfigError):
            CalibrationSample(method="GET", url="")

        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(state="unknown", fallback=True)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(state="completed", fallback=True)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(state="completed", fallback=False, rate_limit=1.0)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(state="failed", fallback=True)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=1,
                cancelled=True,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="completed",
                fallback=False,
                schema_version=2,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="completed",
                fallback=False,
                policy_version="",
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=1,
                elapsed_seconds=-1,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=1,
                max_duration_seconds=0,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=1,
                samples="bad",
            )
        with self.assertRaises(CalibrationResponseError):
            CalibrationSample(method="GET", url="https://example.com", ok="yes")
        with self.assertRaises(CalibrationResponseError):
            CalibrationSample(
                method="GET", url="https://example.com", error=123
            )
        failed_without_detail = CalibrationSample(
            method="GET", url="https://example.com", ok=False
        )
        self.assertEqual(failed_without_detail.error, "transport_error")
        with self.assertRaises(CalibrationConfigError):
            CalibrationSample.from_dict("bad")
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(state="failed", fallback=False)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=0.5,
                concurrency=1,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=2,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=True,
                concurrency=1,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=True,
            )
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult(
                state="failed",
                fallback=True,
                rate_limit=1.0,
                concurrency=1,
                reason=123,
            )
        ipv6 = CalibrationSample(
            method="GET", url="https://[::1]:443/path?x=1"
        )
        self.assertEqual(ipv6.url, "https://[::1]:443/path")
        invalid_port = CalibrationSample(
            method="GET", url="https://[::1]:bad/path"
        )
        self.assertEqual(invalid_port.url, "https://[::1]/path")

    def test_result_round_trip_and_fail_closed_from_dict(self):
        result = fallback_result()
        payload = result.to_dict()
        self.assertEqual(payload["schema_version"], CALIBRATION_SCHEMA_VERSION)
        self.assertTrue(payload["fallback"])
        self.assertEqual(payload["fallback_limits"]["rate_limit"], FALLBACK_RATE_LIMIT)
        self.assertEqual(payload["fallback_limits"]["concurrency"], FALLBACK_CONCURRENCY)
        restored = calibration_result_from_value(json.loads(json.dumps(payload)))
        self.assertEqual(restored, result)
        completed = completed_result()
        self.assertTrue(completed.completed)
        self.assertEqual(
            CalibrationResult.from_dict(completed.to_dict()).state,
            "completed",
        )
        with self.assertRaises(CalibrationConfigError):
            calibration_result_from_value(None)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict({"schema_version": 99})
        with self.assertRaises(CalibrationConfigError):
            bool_schema = dict(completed.to_dict())
            bool_schema["schema_version"] = True
            CalibrationResult.from_dict(bool_schema)
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict({"state": "failed", "fallback": "yes"})
        inconsistent = dict(completed.to_dict())
        inconsistent["completed"] = False
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict(inconsistent)
        bad_samples = dict(fallback_result().to_dict())
        bad_samples["samples"] = "bad"
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict(bad_samples)
        over_cap = dict(completed.to_dict())
        over_cap["elapsed_seconds"] = 20
        over_cap["max_duration_seconds"] = 10
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict(over_cap)
        minimal = {
            "schema_version": 1,
            "state": "completed",
            "fallback": False,
            "completed": True,
        }
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict(minimal)
        bad_fallback = dict(fallback_result().to_dict())
        bad_fallback["fallback"] = "yes"
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict(bad_fallback)
        bad_flags = dict(fallback_result().to_dict())
        bad_flags["cancelled"] = "yes"
        with self.assertRaises(CalibrationConfigError):
            CalibrationResult.from_dict(bad_flags)


class BaselineCalibratorTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.sleeper = AdvancingSleeper(self.clock)

    def calibrator(self, transport=None, **kwargs):
        values = {
            "policy": CalibrationPolicy(),
            "transport": transport,
            "clock": self.clock,
            "sleeper": self.sleeper,
        }
        values.update(kwargs)
        return BaselineCalibrator("example.com", **values)

    def test_default_probes_are_get_then_head_at_low_rate(self):
        transport = RecordingTransport(self.clock)

        result = self.calibrator(transport=transport).run()

        self.assertTrue(result.completed)
        self.assertFalse(result.fallback)
        self.assertIsNone(result.rate_limit)
        self.assertIsNone(result.concurrency)
        self.assertEqual(result.state, "completed")
        self.assertEqual([probe.method for probe, _ in transport.calls], ["GET", "HEAD"])
        self.assertEqual(
            [probe.url for probe, _ in transport.calls],
            ["http://example.com", "http://example.com"],
        )
        self.assertEqual(self.sleeper.calls, [1.0])
        self.assertEqual(len(result.samples), 2)
        self.assertTrue(all(sample.ok for sample in result.samples))
        self.assertEqual(result.elapsed_seconds, 1.0)
        self.assertEqual(result.max_duration_seconds, 300.0)
        self.assertEqual(
            result.to_dict()["samples"][0]["url"],
            "http://example.com/",
        )

    def test_custom_probe_forms_and_case_normalization(self):
        transport = RecordingTransport(self.clock)
        probes = [
            "/login",
            {"target": "https://example.com/admin", "method": "head"},
            ("GET", "https://example.com/api"),
            ("https://example.com/health", "HEAD"),
        ]

        result = self.calibrator(transport=transport, probes=probes).run()

        self.assertTrue(result.completed)
        self.assertEqual(
            [(probe.method, probe.url) for probe, _ in transport.calls],
            [
                ("GET", "http://example.com/login"),
                ("HEAD", "https://example.com/admin"),
                ("GET", "https://example.com/api"),
                ("HEAD", "https://example.com/health"),
            ],
        )

    def test_disallowed_method_never_reaches_transport(self):
        transport = RecordingTransport(self.clock)

        result = self.calibrator(
            transport=transport,
            probes=[{"url": "https://example.com", "method": "POST"}],
        ).run()

        self.assertTrue(result.fallback)
        self.assertFalse(result.completed)
        self.assertEqual(result.state, "failed")
        self.assertEqual(result.rate_limit, 1.0)
        self.assertEqual(result.concurrency, 1)
        self.assertIn("GET and HEAD", result.reason)
        self.assertEqual(result.samples, ())
        self.assertEqual(transport.calls, [])
        with self.assertRaises(CalibrationMethodError):
            self.calibrator(
                transport=transport,
                probes=[CalibrationProbe("https://example.com", "POST")],
            ).run()

    def test_invalid_probe_configuration_falls_back_without_requests(self):
        transport = RecordingTransport(self.clock)
        for probes in (
            [123],
            [{"url": "https://example.com", "method": "GET", "extra": 1}],
            [{"method": "GET"}],
            [("GET",)],
        ):
            with self.subTest(probes=probes):
                result = self.calibrator(transport=transport, probes=probes).run()
                self.assertTrue(result.fallback)
                self.assertEqual(transport.calls, [])

    def test_missing_transport_or_empty_probe_plan_uses_fallback(self):
        missing = BaselineCalibrator(
            "example.com",
            clock=self.clock,
            sleeper=self.sleeper,
        ).run()
        self.assertTrue(missing.fallback)
        self.assertIn("transport", missing.reason)
        self.assertEqual(missing.rate_limit, 1.0)
        self.assertEqual(missing.concurrency, 1)

        empty = self.calibrator(
            transport=RecordingTransport(self.clock), probes=[]
        ).run()
        self.assertTrue(empty.fallback)
        self.assertIn("probes", empty.reason)

    def test_duration_cap_stops_scheduling_and_applies_fallback(self):
        clock = FakeClock()
        sleeper = AdvancingSleeper(clock)
        transport = RecordingTransport(clock, latency_seconds=0.2)
        probes = [f"https://example.com/p{i}" for i in range(10)]
        calibrator = BaselineCalibrator(
            "example.com",
            policy=CalibrationPolicy(max_duration_seconds=3.0),
            transport=transport,
            probes=probes,
            clock=clock,
            sleeper=sleeper,
        )

        result = calibrator.run()

        self.assertTrue(result.fallback)
        self.assertTrue(result.timed_out)
        self.assertFalse(result.cancelled)
        self.assertEqual(result.state, "failed")
        self.assertEqual(result.rate_limit, 1.0)
        self.assertEqual(result.concurrency, 1)
        self.assertLessEqual(len(result.samples), 3)
        self.assertEqual(len(transport.calls), len(result.samples))
        self.assertLessEqual(result.elapsed_seconds, 3.0)
        self.assertEqual(result.max_duration_seconds, 3.0)
        self.assertTrue(all(timeout <= 3.0 for _, timeout in transport.calls))
        self.assertIn("duration cap", result.reason)

    def test_default_five_minute_cap_bounds_long_plans(self):
        clock = FakeClock()
        sleeper = AdvancingSleeper(clock)
        transport = RecordingTransport(clock)
        probes = [f"https://example.com/default-{i}" for i in range(305)]
        calibrator = BaselineCalibrator(
            "example.com",
            transport=transport,
            probes=probes,
            clock=clock,
            sleeper=sleeper,
        )

        result = calibrator.run()

        self.assertTrue(result.fallback)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.max_duration_seconds, 300.0)
        self.assertEqual(len(transport.calls), 300)
        self.assertEqual(result.elapsed_seconds, 300.0)
        starts = transport.times
        self.assertTrue(all(starts[index + 1] - starts[index] >= 1.0 for index in range(299)))

    def test_request_timeout_is_clamped_to_remaining_cap(self):
        transport = RecordingTransport(self.clock)
        calibrator = BaselineCalibrator(
            "example.com",
            policy=CalibrationPolicy(
                max_duration_seconds=5.0,
                rate_limit=1.0,
                request_timeout_seconds=10.0,
            ),
            transport=transport,
            clock=self.clock,
            sleeper=self.sleeper,
        )

        result = calibrator.run()

        self.assertTrue(result.completed)
        self.assertEqual([timeout for _, timeout in transport.calls], [5.0, 4.0])

    def test_low_rate_schedule_never_exceeds_one_request_per_second(self):
        clock = FakeClock()
        sleeper = AdvancingSleeper(clock)
        transport = RecordingTransport(clock)
        calibrator = BaselineCalibrator(
            "example.com",
            policy=CalibrationPolicy(rate_limit=0.5),
            transport=transport,
            probes=["/a", "/b", "/c"],
            clock=clock,
            sleeper=sleeper,
        )

        result = calibrator.run()

        self.assertTrue(result.completed)
        self.assertEqual(sleeper.calls, [2.0, 2.0])
        self.assertEqual(
            [transport.times[index + 1] - transport.times[index] for index in range(2)],
            [2.0, 2.0],
        )

    def test_transport_error_fails_fast_and_redacts_sensitive_data(self):
        transport = RecordingTransport(
            self.clock,
            error=OSError("failed https://user:secret@example.com/path?token=abc"),
        )
        calibrator = BaselineCalibrator(
            "https://example.com/path?token=abc",
            probes=["https://example.com/path?token=abc"],
            transport=transport,
            clock=self.clock,
            sleeper=self.sleeper,
        )

        result = calibrator.run()

        self.assertTrue(result.fallback)
        self.assertEqual(result.state, "failed")
        self.assertEqual(result.rate_limit, 1.0)
        self.assertEqual(result.concurrency, 1)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(len(result.samples), 1)
        self.assertFalse(result.samples[0].ok)
        encoded = json.dumps(result.to_dict())
        self.assertNotIn("secret", encoded)
        self.assertNotIn("abc", encoded)
        self.assertIn("OSError", result.samples[0].error)
        self.assertIn("transport failed", result.reason)

    def test_request_timeout_is_a_fallback(self):
        transport = RecordingTransport(self.clock, error=TimeoutError("slow"))
        result = self.calibrator(transport=transport, probes=["/"]).run()
        self.assertTrue(result.fallback)
        self.assertTrue(result.timed_out)
        self.assertIn("timed out", result.reason)
        self.assertEqual(result.rate_limit, 1.0)
        self.assertEqual(result.concurrency, 1)

    def test_response_shapes_and_invalid_responses(self):
        responses = [
            (None, None),
            ({"status_code": 204, "latency_ms": 12.5}, 204),
            ({"status": "503", "ok": True}, 503),
            (SimpleNamespace(status_code=200, latency_ms=4.0), 200),
            (("raw-request", "raw-response", 200), 200),
        ]
        for response, expected_status in responses:
            with self.subTest(response=response):
                transport = RecordingTransport(self.clock, response=response)
                result = self.calibrator(
                    transport=transport, probes=["/"]
                ).run()
                self.assertTrue(result.completed)
                self.assertTrue(result.samples[0].ok)
                self.assertEqual(result.samples[0].status_code, expected_status)
                self.assertEqual(transport.calls[0][0].method, "GET")

        rejected = RecordingTransport(
            self.clock,
            response={"code": 403, "ok": False, "error": "blocked"},
        )
        failed_result = self.calibrator(
            transport=rejected, probes=["/"]
        ).run()
        self.assertTrue(failed_result.fallback)
        self.assertFalse(failed_result.samples[0].ok)
        self.assertIn("blocked", failed_result.reason)

        for bad in (
            True,
            99,
            "abc",
            object(),
            {"status": 200, "latency_ms": -1},
            {"ok": "yes"},
        ):
            with self.subTest(bad=bad):
                transport = RecordingTransport(self.clock, response=bad)
                result = self.calibrator(
                    transport=transport, probes=["/"]
                ).run()
                self.assertTrue(result.fallback)
                self.assertIn("invalid calibration response", result.reason)

    def test_clock_and_sleep_errors_fail_closed(self):
        def broken_clock():
            raise RuntimeError("clock broken")

        initial = BaselineCalibrator(
            "example.com",
            transport=RecordingTransport(),
            clock=broken_clock,
        ).run()
        self.assertTrue(initial.fallback)
        self.assertIn("clock_error", initial.reason)

        clock = FakeClock()
        calls = {"count": 0}

        def flaky_clock():
            calls["count"] += 1
            if calls["count"] == 3:
                raise RuntimeError("clock broke")
            return clock.now

        mid = BaselineCalibrator(
            "example.com",
            transport=RecordingTransport(),
            probes=["/a", "/b"],
            clock=flaky_clock,
            sleeper=lambda seconds: clock.advance(seconds),
        ).run()
        self.assertTrue(mid.fallback)
        self.assertIn("clock_error", mid.reason)

        def broken_sleeper(seconds):
            raise OSError("sleep failed")

        wait_error = BaselineCalibrator(
            "example.com",
            transport=RecordingTransport(),
            probes=["/a", "/b"],
            clock=self.clock,
            sleeper=broken_sleeper,
        ).run()
        self.assertTrue(wait_error.fallback)
        self.assertIn("wait failed", wait_error.reason)

        static = BaselineCalibrator(
            "example.com",
            transport=RecordingTransport(self.clock),
            probes=["/a", "/b"],
            clock=self.clock,
            sleeper=lambda seconds: None,
        ).run()
        self.assertTrue(static.fallback)
        self.assertIn("did not advance", static.reason)

    def test_cancellation_before_during_wait_and_after_transport(self):
        event = threading.Event()
        event.set()
        transport = RecordingTransport(self.clock)
        before = self.calibrator(
            transport=transport,
            probes=["/a"],
            cancel_event=event,
        ).run()
        self.assertTrue(before.fallback)
        self.assertTrue(before.cancelled)
        self.assertEqual(before.state, "cancelled")
        self.assertEqual(before.rate_limit, 1.0)
        self.assertEqual(before.concurrency, 1)
        self.assertEqual(transport.calls, [])

        clock = FakeClock()
        wait_event = threading.Event()

        def cancelling_sleep(seconds):
            clock.advance(seconds)
            wait_event.set()

        wait_transport = RecordingTransport(clock)
        during_wait = BaselineCalibrator(
            "example.com",
            transport=wait_transport,
            probes=["/a", "/b"],
            clock=clock,
            sleeper=cancelling_sleep,
            cancel_event=wait_event,
        ).run()
        self.assertTrue(during_wait.fallback)
        self.assertTrue(during_wait.cancelled)
        self.assertEqual(len(wait_transport.calls), 1)
        self.assertEqual(len(during_wait.samples), 1)

        call_event = threading.Event()

        def cancel_on_call(probe, timeout):
            call_event.set()

        call_clock = FakeClock()
        call_transport = RecordingTransport(
            call_clock,
            on_call=cancel_on_call,
        )
        after_call = BaselineCalibrator(
            "example.com",
            transport=call_transport,
            probes=["/a", "/b"],
            clock=call_clock,
            sleeper=lambda seconds: call_clock.advance(seconds),
            cancel_event=call_event,
        ).run()
        self.assertTrue(after_call.fallback)
        self.assertTrue(after_call.cancelled)
        self.assertEqual(len(call_transport.calls), 1)
        self.assertEqual(len(after_call.samples), 1)

        broken_cancel = SimpleNamespace(is_set=lambda: (_ for _ in ()).throw(RuntimeError("x")))
        broken = self.calibrator(
            transport=RecordingTransport(self.clock),
            probes=["/a"],
            cancel_event=broken_cancel,
        ).run()
        self.assertTrue(broken.fallback)
        self.assertTrue(broken.cancelled)

    def test_datetime_clock_and_long_error_truncation(self):
        fixed = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        transport = RecordingTransport()
        result = BaselineCalibrator(
            "example.com",
            transport=transport,
            probes=["/"],
            clock=lambda: fixed,
        ).run()
        self.assertTrue(result.completed)

        long_error = RecordingTransport(
            self.clock, error=OSError("failure " + "x" * 300)
        )
        failed = self.calibrator(transport=long_error, probes=["/"]).run()
        self.assertTrue(failed.fallback)
        self.assertTrue(failed.samples[0].error.endswith("..."))
        self.assertLessEqual(len(failed.samples[0].error), 180)

    def test_completed_sample_crossing_deadline_is_timed_out_fallback(self):
        transport = RecordingTransport(self.clock, latency_seconds=1.0)
        result = BaselineCalibrator(
            "example.com",
            policy=CalibrationPolicy(max_duration_seconds=1.0),
            transport=transport,
            probes=["/"],
            clock=self.clock,
            sleeper=self.sleeper,
        ).run()
        self.assertTrue(result.fallback)
        self.assertTrue(result.timed_out)
        self.assertEqual(len(result.samples), 1)
        self.assertTrue(result.samples[0].ok)

    def test_non_callable_transport_and_unresolvable_probes_fallback(self):
        not_callable = self.calibrator(transport=object(), probes=["/"]).run()
        self.assertTrue(not_callable.fallback)
        self.assertIn("transport", not_callable.reason)

        class BrokenProbes:
            def __iter__(self):
                raise RuntimeError("probe iterator failed")

        broken = self.calibrator(
            transport=RecordingTransport(self.clock),
            probes=BrokenProbes(),
        ).run()
        self.assertTrue(broken.fallback)
        self.assertIn("invalid calibration probe", broken.reason)

    def test_constructor_validation_and_boolean_clock(self):
        with self.assertRaises(CalibrationConfigError):
            BaselineCalibrator("", transport=RecordingTransport())
        with self.assertRaises(CalibrationConfigError):
            BaselineCalibrator("example.com", clock="bad")
        with self.assertRaises(CalibrationConfigError):
            BaselineCalibrator("example.com", sleeper="bad")
        with self.assertRaises(CalibrationConfigError):
            BaselineCalibrator("example.com", cancel_event=object())
        result = BaselineCalibrator(
            "example.com",
            transport=RecordingTransport(),
            probes=["/"],
            clock=lambda: True,
        ).run()
        self.assertTrue(result.fallback)
        self.assertIn("clock_error", result.reason)


class CalibrationGateIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def make_gate(self, policy=None):
        return RiskGate(
            gate_policy=policy,
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.root / "gate-audit.jsonl"),
            approval_ledger_path=str(self.root / "approvals.jsonl"),
            mandate=fixture_mandate(),
            mandate_key=FIXTURE_KEY,
            quick_approval_prompt=lambda request: True,
        )

    def test_gate_policy_loads_default_and_custom_calibration(self):
        policy = load_gate_policy()
        self.assertEqual(policy.calibration.max_duration_seconds, 300.0)
        self.assertEqual(policy.calibration.rate_limit, 1.0)
        self.assertEqual(
            policy.calibration.request_timeout_seconds,
            10.0,
        )

        raw = json.loads(
            (
                Path(__file__).resolve().parents[2]
                / "config"
                / "gate_policy.json"
            ).read_text()
        )
        raw["calibration"] = {
            "max_duration_seconds": 42,
            "rate_limit": 0.5,
            "request_timeout_seconds": 3,
        }
        custom_path = self.root / "gate_policy.json"
        custom_path.write_text(json.dumps(raw))
        custom = load_gate_policy(str(custom_path))
        self.assertEqual(custom.calibration.max_duration_seconds, 42.0)
        self.assertEqual(custom.calibration.rate_limit, 0.5)
        self.assertNotEqual(compute_policy_hash(custom), compute_policy_hash(policy))

        raw["calibration"] = {"max_duration_seconds": 0}
        custom_path.write_text(json.dumps(raw))
        with self.assertRaises(CalibrationConfigError):
            load_gate_policy(str(custom_path))

    def test_failed_or_missing_calibration_caps_gate_profile_to_one(self):
        gate = self.make_gate()
        initial_epoch = gate.epoch
        free = gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(free.status, GateStatus.ALLOW)
        self.assertGreater(free.profile.concurrency, 1)
        self.assertGreater(free.profile.rate_limit, 1.0)

        status = gate.apply_calibration(fallback_result())
        self.assertTrue(status["fallback"])
        self.assertEqual(status["rate_limit"], 1.0)
        self.assertEqual(status["concurrency"], 1)
        self.assertEqual(status["state"], "failed")
        self.assertGreater(gate.epoch, initial_epoch)
        self.assertEqual(gate.calibration_status()["fallback"], True)

        constrained = gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(constrained.status, GateStatus.ALLOW)
        self.assertEqual(constrained.profile.concurrency, 1)
        self.assertLessEqual(constrained.profile.rate_limit, 1.0)
        self.assertIn(
            "calibration fallback: 1 request/second, concurrency 1",
            constrained.profile.notes,
        )
        audit_rows = [
            json.loads(line)
            for line in (self.root / "gate-audit.jsonl").read_text().splitlines()
            if line.strip()
        ]
        self.assertTrue(any(row.get("type") == "calibration" for row in audit_rows))

        for invalid in (
            None,
            {"state": "completed", "fallback": False, "completed": True},
            {"state": "failed", "fallback": False},
        ):
            with self.subTest(invalid=invalid):
                gate.apply_calibration(invalid)
                self.assertTrue(gate.calibration_status()["fallback"])
                self.assertEqual(gate.calibration_status()["rate_limit"], 1.0)
                self.assertEqual(gate.calibration_status()["concurrency"], 1)

    def test_successful_calibration_clears_fallback_caps(self):
        gate = self.make_gate()
        gate.apply_calibration(fallback_result())
        limited = gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(limited.profile.concurrency, 1)
        self.assertLessEqual(limited.profile.rate_limit, 1.0)

        status = gate.apply_calibration(completed_result())
        self.assertFalse(status["fallback"])
        self.assertEqual(status["state"], "completed")
        self.assertIsNone(status["rate_limit"])
        self.assertIsNone(status["concurrency"])
        cleared = gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(cleared.status, GateStatus.ALLOW)
        self.assertGreater(cleared.profile.concurrency, 1)
        self.assertGreater(cleared.profile.rate_limit, 1.0)
        self.assertNotIn(
            "calibration fallback: 1 request/second, concurrency 1",
            cleared.profile.notes,
        )


if __name__ == "__main__":
    unittest.main()
