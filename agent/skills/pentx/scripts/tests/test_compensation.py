#!/usr/bin/env python3
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_journal import (
    ActionJournal,
    COMPENSATED,
    COMPENSATION_FAILED,
    SIMULATED,
)
from compensation import (
    CompensationBranchBlocked,
    CompensationController,
    CompensationError,
    CompensationExecutionError,
    CompensationPlan,
    CompensationPlanInvalid,
    CompensationPlanRequired,
    CompensationResult,
    CompensationRuntimeError,
    CompensationSession,
    CompensationTimeoutError,
    CompensationUnavailable,
    CompensationVerificationError,
    CompensatedExecution,
    MAX_TIMEOUT_SECONDS,
    NOT_RESTORABLE,
    NoOpCompensationAdapter,
    SnapshotState,
    _call_with_timeout,
    _capture_state,
    _failure_code,
    _parse_restore,
    _parse_verification,
    _profile_for,
    _validate_profile,
    coerce_compensation_plan,
    effective_authorization_tier,
    require_compensation_plan,
    validate_compensation_plan,
)
from compensation_runner import (
    EXECUTION_MODE_IN_PROCESS,
    EXECUTION_MODE_SUBPROCESS,
    CompensationFailed as RunnerFailure,
    CompensationOperationResult,
    CompensationRunnerCancelled,
    CompensationRunnerProtocolError,
    CompensationRunnerTimeout,
    CompensationRunnerUnavailable,
    RunnerCapabilities,
    SubprocessSpawnRunner,
)
from destruction_policy import default_destruction_policy


def make_profile(action_id="EXPLOIT_OTHER", tier=2, required=True, available=True):
    return SimpleNamespace(
        action_id=action_id,
        authorization_tier=tier,
        compensation_required=required,
        compensation_available=available,
    )


def make_plan(action_id="EXPLOIT_OTHER", possible=True, **overrides):
    values = {
        "compensation_id": "comp-1",
        "action_id": action_id,
        "strategy": "rollback",
        "snapshot_ref": "snapshot://1",
        "restore_ref": "restore://1",
        "verify_ref": "verify://1",
        "timeout_seconds": 1.0,
        "expected_state_hash": "a" * 64,
        "possible": possible,
        "notes": "test plan",
    }
    if not possible:
        values.update(
            {
                "strategy": "none",
                "snapshot_ref": "",
                "restore_ref": "",
                "verify_ref": "",
                "expected_state_hash": "",
            }
        )
    values.update(overrides)
    return CompensationPlan(**values)


class FakeAdapter:
    def __init__(
        self,
        capture_result=None,
        restore_result=None,
        verify_result=None,
    ):
        self.capture_result = (
            {
                "snapshot_ref": "snapshot://1",
                "state_hash": "a" * 64,
            }
            if capture_result is None
            else capture_result
        )
        self.restore_result = (
            {"restored": True, "restore_ref": "restore://1"}
            if restore_result is None
            else restore_result
        )
        self.verify_result = (
            {"verified": True, "state_hash": "a" * 64}
            if verify_result is None
            else verify_result
        )
        self.calls = []

    def capture(self, plan, target):
        self.calls.append(("capture", plan.compensation_id, target))
        if isinstance(self.capture_result, BaseException):
            raise self.capture_result
        return self.capture_result

    def restore(self, plan, snapshot, target):
        self.calls.append(("restore", plan.compensation_id, target, snapshot))
        if isinstance(self.restore_result, BaseException):
            raise self.restore_result
        return self.restore_result

    def verify(self, plan, target, expected_state_hash):
        self.calls.append(
            ("verify", plan.compensation_id, target, expected_state_hash)
        )
        if isinstance(self.verify_result, BaseException):
            raise self.verify_result
        return self.verify_result


class StubRunner:
    execution_mode = EXECUTION_MODE_SUBPROCESS

    def __init__(self):
        self.calls = []
        self.errors = {}

    def _result(self, operation, payload, adapter, timeout_seconds):
        return CompensationOperationResult(
            operation=operation,
            adapter=str(adapter or "stub"),
            payload=payload,
            execution_mode=self.execution_mode,
            explicit_opt_in=False,
            timeout_seconds=float(timeout_seconds or 1.0),
            elapsed_seconds=0.01,
            reaped=True,
        )

    def _begin(self, operation, adapter):
        self.calls.append((operation, adapter))
        error = self.errors.get(operation)
        if error is not None:
            raise error

    def capture(
        self, plan, target, *, adapter=None, timeout_seconds=None, cancel_event=None
    ):
        self._begin("capture", adapter)
        return self._result(
            "capture",
            {
                "snapshot_ref": plan.snapshot_ref,
                "state_hash": plan.expected_state_hash,
            },
            adapter,
            timeout_seconds,
        )

    def restore(
        self,
        plan,
        snapshot,
        target,
        *,
        adapter=None,
        timeout_seconds=None,
        cancel_event=None,
    ):
        self._begin("restore", adapter)
        return self._result(
            "restore",
            {"restored": True, "restore_ref": plan.restore_ref},
            adapter,
            timeout_seconds,
        )

    def verify(
        self,
        plan,
        target,
        expected_state_hash,
        *,
        adapter=None,
        timeout_seconds=None,
        cancel_event=None,
    ):
        self._begin("verify", adapter)
        return self._result(
            "verify",
            {"verified": True, "state_hash": expected_state_hash},
            adapter,
            timeout_seconds,
        )


class RecordingJournal:
    def __init__(self, fail_phase=None):
        self.events = []
        self.fail_phase = fail_phase
        self.fail = False

    def record_compensation(self, **kwargs):
        if self.fail or self.fail_phase == kwargs.get("phase"):
            raise RuntimeError("journal unavailable")
        event = {"event_id": f"event-{len(self.events) + 1}"}
        event.update(kwargs)
        self.events.append(event)
        return event


class FakeBreaker:
    def __init__(self, state="armed", suspend_raises=False):
        self.state = state
        self.suspend_raises = suspend_raises
        self.calls = []

    def status(self):
        return {"state": self.state}

    def suspend(self, **kwargs):
        self.calls.append(kwargs)
        if self.suspend_raises:
            raise RuntimeError("breaker unavailable")
        self.state = "suspended"
        return {"state": self.state}


class AttrBreaker:
    def __init__(self, state):
        self.state = state


class RaisingBreaker:
    def status(self):
        raise RuntimeError("broken breaker")


class BlockingCaptureAdapter(FakeAdapter):
    def __init__(self):
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def capture(self, plan, target):
        self.started.set()
        self.release.wait(2)
        return super().capture(plan, target)


class BlockingRestoreAdapter(FakeAdapter):
    def __init__(self):
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def restore(self, plan, snapshot, target):
        self.started.set()
        self.release.wait(2)
        return super().restore(plan, snapshot, target)


class CompensationPlanTest(unittest.TestCase):
    def test_plan_round_trip_and_hash(self):
        plan = make_plan()
        self.assertTrue(plan.is_restorable)
        payload = plan.to_dict()
        self.assertEqual(CompensationPlan.from_mapping(payload), plan)
        self.assertEqual(CompensationPlan.from_dict(payload), plan)
        self.assertEqual(CompensationPlan.from_mapping(plan), plan)
        self.assertEqual(coerce_compensation_plan(payload), plan)
        self.assertEqual(coerce_compensation_plan(plan), plan)
        self.assertEqual(plan.plan_hash, make_plan().plan_hash)
        self.assertNotEqual(plan.plan_hash, make_plan(notes="other").plan_hash)
        self.assertTrue(plan.plan_hash.startswith("sha256:"))

        non_restorable = make_plan(possible=False)
        self.assertFalse(non_restorable.is_restorable)
        self.assertFalse(non_restorable.possible)

    def test_plan_validation_rejects_invalid_values(self):
        cases = {
            "non_string_notes": {"notes": 123},
            "empty_compensation_id": {"compensation_id": ""},
            "unsafe_compensation_id": {"compensation_id": "bad id"},
            "long_compensation_id": {"compensation_id": "x" * 129},
            "control_compensation_id": {"compensation_id": "comp\x00"},
            "lower_action_id": {"action_id": "exploit.other"},
            "bad_strategy": {"strategy": "bad strategy"},
            "non_bool_possible": {"possible": "yes"},
            "bool_timeout": {"timeout_seconds": True},
            "string_timeout": {"timeout_seconds": "1"},
            "nan_timeout": {"timeout_seconds": float("nan")},
            "inf_timeout": {"timeout_seconds": float("inf")},
            "zero_timeout": {"timeout_seconds": 0},
            "negative_timeout": {"timeout_seconds": -1},
            "too_long_timeout": {"timeout_seconds": MAX_TIMEOUT_SECONDS + 1},
            "long_snapshot_ref": {"snapshot_ref": "x" * 513},
            "control_snapshot_ref": {"snapshot_ref": "snap\x00"},
            "control_expected_hash": {"expected_state_hash": "a" * 63 + "\x00"},
            "long_expected_hash": {"expected_state_hash": "a" * 129},
            "possible_nonrestorable_strategy": {"strategy": "none"},
            "possible_missing_snapshot": {"snapshot_ref": ""},
            "possible_missing_restore": {"restore_ref": ""},
            "possible_missing_verify": {"verify_ref": ""},
            "possible_missing_hash": {"expected_state_hash": ""},
        }
        for name, override in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(CompensationPlanInvalid):
                    make_plan(**override)

        for name, override in {
            "nonrestorable_restorable_strategy": {"strategy": "rollback"},
            "nonrestorable_snapshot": {"snapshot_ref": "snap"},
            "nonrestorable_restore": {"restore_ref": "restore"},
            "nonrestorable_verify": {"verify_ref": "verify"},
            "nonrestorable_hash": {"expected_state_hash": "a" * 64},
        }.items():
            with self.subTest(name=name):
                with self.assertRaises(CompensationPlanInvalid):
                    make_plan(possible=False, **override)

    def test_plan_mapping_validation(self):
        base = make_plan().to_dict()
        missing = dict(base)
        missing.pop("expected_state_hash")
        with self.assertRaises(CompensationPlanInvalid):
            CompensationPlan.from_mapping(missing)
        unknown = dict(base, extra=True)
        with self.assertRaises(CompensationPlanInvalid):
            CompensationPlan.from_mapping(unknown)
        with self.assertRaises(CompensationPlanInvalid):
            CompensationPlan.from_mapping("not-a-mapping")
        with self.assertRaises(CompensationPlanRequired):
            coerce_compensation_plan(None)
        with self.assertRaises(CompensationPlanInvalid):
            coerce_compensation_plan("not-a-plan")

    def test_profile_validation(self):
        valid = make_profile()
        self.assertIs(_validate_profile(valid, "EXPLOIT_OTHER"), valid)

        invalid = {
            "missing_fields": SimpleNamespace(action_id="EXPLOIT_OTHER"),
            "empty_action": make_profile(action_id=" "),
            "bad_action_type": make_profile(action_id=123),
            "bool_tier": make_profile(tier=True),
            "bad_tier": make_profile(tier=4),
            "bad_required": make_profile(required="yes"),
            "bad_available": make_profile(available=1),
            "tier2_not_required": make_profile(tier=2, required=False),
            "tier2_not_available": make_profile(tier=2, available=False),
            "tier1_required": make_profile(
                action_id="SCAN", tier=1, required=True, available=False
            ),
            "tier1_available": make_profile(
                action_id="SCAN", tier=1, required=False, available=True
            ),
        }
        for name, profile in invalid.items():
            with self.subTest(name=name):
                with self.assertRaises(CompensationPlanInvalid):
                    _validate_profile(profile, getattr(profile, "action_id", None))

        with self.assertRaises(CompensationPlanInvalid):
            _validate_profile(valid, "DATA_ACCESS")

    def test_profile_resolution_uses_policy_and_fails_closed(self):
        policy = default_destruction_policy()
        resolved = _profile_for("EXPLOIT_OTHER", None, policy)
        self.assertEqual(resolved.action_id, "EXPLOIT_OTHER")
        self.assertEqual(resolved.authorization_tier, 2)
        self.assertIsNone(_profile_for(None, None, policy))
        with self.assertRaises(CompensationPlanInvalid):
            _profile_for("UNKNOWN_ACTION", None, policy)
        with self.assertRaises(CompensationPlanInvalid):
            _profile_for("EXPLOIT_OTHER", None, object())
        plan = make_plan()
        self.assertEqual(
            require_compensation_plan(
                plan, action_id="EXPLOIT_OTHER", policy=policy
            ),
            plan,
        )

    def test_require_and_validate_plan_contract(self):
        plan = make_plan()
        profile = make_profile()
        self.assertEqual(
            validate_compensation_plan(
                plan, action_id="EXPLOIT_OTHER", profile=profile
            ),
            plan,
        )
        self.assertEqual(
            require_compensation_plan(
                plan, action_id="EXPLOIT_OTHER", profile=profile
            ),
            plan,
        )
        self.assertEqual(require_compensation_plan(plan), plan)
        self.assertIsNone(require_compensation_plan(None))
        self.assertIsNone(
            require_compensation_plan(
                None,
                action_id="SCAN",
                profile=make_profile(
                    action_id="SCAN", tier=1, required=False, available=False
                ),
            )
        )
        with self.assertRaises(CompensationPlanRequired):
            validate_compensation_plan(None)
        with self.assertRaises(CompensationPlanRequired):
            require_compensation_plan(
                None, action_id="EXPLOIT_OTHER", profile=profile
            )
        with self.assertRaises(CompensationPlanInvalid):
            require_compensation_plan(
                make_plan(action_id="DATA_ACCESS"),
                action_id="EXPLOIT_OTHER",
                profile=profile,
            )
        with self.assertRaises(CompensationUnavailable):
            require_compensation_plan(
                make_plan(action_id="PERSISTENCE"),
                action_id="PERSISTENCE",
                profile=make_profile(
                    action_id="PERSISTENCE", tier=3, required=True, available=False
                ),
            )
        with self.assertRaises(CompensationPlanInvalid):
            require_compensation_plan(
                make_plan(possible=False),
                action_id="EXPLOIT_OTHER",
                profile=profile,
            )
        with self.assertRaises(CompensationPlanInvalid):
            require_compensation_plan(
                make_plan(possible=False, action_id="SCAN"),
                action_id="SCAN",
                profile=make_profile(
                    action_id="SCAN", tier=1, required=False, available=False
                ),
            )
        non_restorable = make_plan(possible=False, action_id="PERSISTENCE")
        self.assertEqual(
            require_compensation_plan(
                non_restorable,
                action_id="PERSISTENCE",
                profile=make_profile(
                    action_id="PERSISTENCE", tier=3, required=True, available=True
                ),
            ),
            non_restorable,
        )

    def test_effective_authorization_tier(self):
        tier2 = make_profile()
        tier3 = make_profile(
            action_id="PERSISTENCE", tier=3, required=True, available=True
        )
        tier1 = make_profile(
            action_id="SCAN", tier=1, required=False, available=False
        )
        restorable = make_plan()
        non_restorable = make_plan(possible=False, action_id="PERSISTENCE")
        self.assertEqual(effective_authorization_tier(tier2, restorable), 2)
        self.assertEqual(effective_authorization_tier(tier3, non_restorable), 3)
        self.assertEqual(effective_authorization_tier(tier1, None), 1)
        self.assertEqual(effective_authorization_tier(None, non_restorable), 3)
        self.assertEqual(effective_authorization_tier(None, restorable), 0)
        self.assertEqual(effective_authorization_tier(None, None), 0)
        with self.assertRaises(CompensationPlanInvalid):
            effective_authorization_tier(SimpleNamespace(authorization_tier=2), None)


class ParsingTest(unittest.TestCase):
    def test_capture_state_is_strict(self):
        plan = make_plan()
        expected = SnapshotState("snap", "a" * 64)
        self.assertEqual(_capture_state(expected, plan), expected)
        self.assertEqual(
            _capture_state(
                {"snapshot_ref": "snap", "state_hash": "a" * 64}, plan
            ),
            expected,
        )
        self.assertEqual(
            _capture_state(
                SimpleNamespace(snapshot_ref="snap", state_hash="a" * 64), plan
            ),
            expected,
        )
        invalid = [
            None,
            "snapshot",
            {},
            {"snapshot_ref": "snap"},
            {"state_hash": "a" * 64},
            {"snapshot_ref": 1, "state_hash": "a" * 64},
            {"snapshot_ref": "snap", "state_hash": 1},
            {"snapshot_ref": "", "state_hash": "a" * 64},
            {"snapshot_ref": "x" * 513, "state_hash": "a" * 64},
            {"snapshot_ref": "bad\x00", "state_hash": "a" * 64},
            {"snapshot_ref": "snap", "state_hash": "bad\x00"},
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(CompensationExecutionError):
                    _capture_state(value, plan)
        with self.assertRaises(CompensationVerificationError) as ctx:
            _capture_state({"snapshot_ref": "snap", "state_hash": "b" * 64}, plan)
        self.assertEqual(ctx.exception.reason_code, "snapshot_mismatch")
        with self.assertRaises(CompensationVerificationError) as ctx:
            _capture_state({"snapshot_ref": "snap", "state_hash": ""}, plan)
        self.assertEqual(ctx.exception.reason_code, "snapshot_hash_missing")
        with self.assertRaises(CompensationVerificationError) as ctx:
            _capture_state(
                {"snapshot_ref": "snap", "state_hash": "a" * 64 + "b" * 500},
                plan,
            )
        self.assertEqual(ctx.exception.reason_code, "snapshot_hash_missing")

    def test_parse_restore_is_strict(self):
        plan = make_plan()
        self.assertEqual(_parse_restore(True, plan), (True, ""))
        self.assertEqual(_parse_restore(False, plan), (False, ""))
        self.assertEqual(
            _parse_restore(
                {"restored": True, "restore_ref": plan.restore_ref}, plan
            ),
            (True, plan.restore_ref),
        )
        self.assertEqual(
            _parse_restore(
                SimpleNamespace(restored=True, restore_ref=plan.restore_ref), plan
            ),
            (True, plan.restore_ref),
        )
        self.assertEqual(
            _parse_restore({"restored": False, "restore_ref": "other"}, plan),
            (False, "other"),
        )
        self.assertEqual(
            _parse_restore({"restored": False, "restore_ref": None}, plan),
            (False, ""),
        )
        invalid = [
            None,
            "yes",
            [],
            {},
            {"restored": "yes", "restore_ref": plan.restore_ref},
            {"restored": True},
            {"restored": True, "restore_ref": None},
            {"restored": True, "restore_ref": "wrong"},
            {"restored": False, "restore_ref": 123},
            {"restored": False, "restore_ref": "x" * 513},
            {"restored": False, "restore_ref": "bad\x00"},
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(CompensationExecutionError):
                    _parse_restore(value, plan)

    def test_parse_verification_is_strict(self):
        expected = "a" * 64
        ok = _parse_verification(expected, expected)
        self.assertTrue(ok.verified)
        self.assertEqual(ok.state_hash, expected)
        self.assertTrue(_parse_verification({"verified": True, "state_hash": expected}, expected).verified)
        self.assertTrue(_parse_verification({"verified": True, "hash": expected}, expected).verified)
        self.assertTrue(_parse_verification(SimpleNamespace(verified=True, state_hash=expected), expected).verified)
        for value, reason in (
            (False, "verification_failed"),
            (True, "verification_invalid"),
            ("", "verification_invalid"),
            ("b" * 64, "verification_hash_mismatch"),
            (None, "verification_invalid"),
            (123, "verification_invalid"),
            ({"verified": "yes", "state_hash": expected}, "verification_invalid"),
            ({"verified": True}, "verification_invalid"),
            ({"verified": True, "state_hash": 123}, "verification_invalid"),
            ({"verified": True, "state_hash": ""}, "verification_invalid"),
            ({"verified": True, "state_hash": "b" * 64}, "verification_hash_mismatch"),
            ({"verified": False, "state_hash": expected}, "verification_failed"),
            ({"verified": True, "state_hash": "bad\x00"}, "verification_invalid"),
            ({"verified": True, "state_hash": "a" * 513}, "verification_invalid"),
        ):
            with self.subTest(value=value):
                outcome = _parse_verification(value, expected)
                self.assertFalse(outcome.verified)
                self.assertEqual(outcome.reason_code, reason)

    def test_failure_code_mapping(self):
        self.assertEqual(_failure_code(CompensationTimeoutError("slow")), "timeout")
        self.assertEqual(
            _failure_code(
                CompensationVerificationError("bad", reason_code="verify_bad")
            ),
            "verify_bad",
        )
        self.assertEqual(
            _failure_code(
                CompensationExecutionError("bad", reason_code="exec_bad")
            ),
            "exec_bad",
        )
        self.assertEqual(_failure_code(RuntimeError("bad"), "fallback"), "fallback")
        self.assertEqual(_failure_code(RuntimeError("bad")), "compensation_failed")

    def test_call_with_timeout(self):
        now = time.monotonic
        self.assertEqual(
            _call_with_timeout(
                lambda: 7,
                deadline=now() + 1,
                monotonic=now,
                label="test",
                timeout_seconds=1,
            ),
            7,
        )
        with self.assertRaises(CompensationExecutionError) as ctx:
            _call_with_timeout(
                lambda: (_ for _ in ()).throw(RuntimeError("boom")),
                deadline=now() + 1,
                monotonic=now,
                label="test",
                timeout_seconds=1,
            )
        self.assertEqual(ctx.exception.reason_code, "adapter_error")

        def custom_error():
            raise CompensationExecutionError("bad", reason_code="custom")

        with self.assertRaises(CompensationExecutionError) as ctx:
            _call_with_timeout(
                custom_error,
                deadline=now() + 1,
                monotonic=now,
                label="test",
                timeout_seconds=1,
            )
        self.assertEqual(ctx.exception.reason_code, "custom")

        with self.assertRaises(CompensationTimeoutError):
            _call_with_timeout(
                lambda: 1,
                deadline=now() - 1,
                monotonic=now,
                label="test",
                timeout_seconds=1,
            )
        with self.assertRaises(CompensationTimeoutError):
            _call_with_timeout(
                lambda: time.sleep(0.2),
                deadline=now() + 0.02,
                monotonic=now,
                label="test",
                timeout_seconds=0.02,
            )
        times = iter([0.0, 10.0])
        with self.assertRaises(CompensationTimeoutError):
            _call_with_timeout(
                lambda: 1,
                deadline=5.0,
                monotonic=lambda: next(times),
                label="test",
                timeout_seconds=5,
            )


class CompensationControllerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "mission" / "actions.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def test_init_configuration_and_timeout_cap(self):
        for bad in (True, "x", 0, -1, float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(CompensationPlanInvalid):
                    CompensationController(max_timeout_seconds=bad)
        controller = CompensationController(max_timeout_seconds=0.5)
        self.assertEqual(controller.max_timeout_seconds, 0.5)
        self.assertEqual(controller._timeout_for(make_plan(timeout_seconds=100)), 0.5)
        self.assertEqual(
            controller._timeout_for(make_plan(timeout_seconds=0.25)), 0.25
        )
        adapter = FakeAdapter()
        journal = RecordingJournal()
        breaker = FakeBreaker()
        notifier = []
        controller.set_adapter(adapter)
        controller.set_journal(journal)
        controller.set_circuit_breaker(breaker)
        controller.set_notifier(notifier)
        self.assertIs(controller.adapter, adapter)
        self.assertIs(controller.journal, journal)
        self.assertIs(controller.circuit_breaker, breaker)
        self.assertIs(controller.notifier, notifier)

    def test_successful_execution_and_journal_chain(self):
        journal = ActionJournal(self.path, mission_id="mission-1")
        adapter = FakeAdapter()
        controller = CompensationController(adapter, journal=journal)
        called = []

        def action():
            called.append(True)
            return {"ok": True}

        execution = controller.execute(
            make_plan(),
            "https://user:pass@example.com/a?token=1",
            action,
            action_id="EXPLOIT_OTHER",
            expected_action_id="EXPLOIT_OTHER",
            profile=make_profile(),
        )
        self.assertTrue(execution.ok)
        self.assertEqual(called, [True])
        self.assertEqual(execution.action_result, {"ok": True})
        compensation = execution.compensation
        self.assertEqual(compensation.status, COMPENSATED)
        self.assertTrue(compensation.possible)
        self.assertTrue(compensation.compensated)
        self.assertTrue(compensation.verified)
        self.assertFalse(compensation.simulation)
        self.assertEqual(compensation.execution_mode, EXECUTION_MODE_IN_PROCESS)
        self.assertTrue(compensation.explicit_opt_in)
        self.assertFalse(compensation.fallback_used)
        self.assertFalse(compensation.idempotent)
        self.assertFalse(compensation.branch_blocked)
        self.assertFalse(compensation.branch_suspended)
        self.assertFalse(compensation.notified)
        self.assertIsNone(compensation.notification)
        self.assertEqual(compensation.target, "https://example.com/a")
        self.assertEqual(compensation.action_id, "EXPLOIT_OTHER")
        self.assertEqual(compensation.plan_hash, make_plan().plan_hash)
        self.assertEqual(compensation.reason_code, "compensation_verified")
        self.assertIn("rollback", compensation.reason)
        self.assertTrue(compensation.journal_before_event_id)
        self.assertTrue(compensation.journal_event_id)
        self.assertFalse(compensation.journal_error)
        self.assertEqual(
            adapter.calls,
            [
                ("capture", "comp-1", "https://example.com/a"),
                (
                    "restore",
                    "comp-1",
                    "https://example.com/a",
                    SnapshotState("snapshot://1", "a" * 64),
                ),
                ("verify", "comp-1", "https://example.com/a", "a" * 64),
            ],
        )
        events = ActionJournal(self.path, mission_id="mission-1").replay()
        self.assertEqual(len(events), 2)
        self.assertEqual([event["phase"] for event in events], ["before", "after"])
        self.assertEqual(events[0]["status"], "pending")
        self.assertEqual(events[1]["status"], COMPENSATED)
        self.assertEqual(events[1]["compensation_id"], "comp-1")
        self.assertEqual(events[1]["compensation_plan_hash"], make_plan().plan_hash)
        self.assertEqual(events[1]["tier"], "2")
        self.assertTrue(events[1]["details"]["verified"])
        self.assertEqual(
            events[1]["details"]["execution_mode"], EXECUTION_MODE_IN_PROCESS
        )
        self.assertTrue(events[1]["details"]["explicit_opt_in"])
        self.assertFalse(events[1]["details"]["fallback_used"])
        self.assertEqual(events[1]["prev_hash"], events[0]["hash"])
        self.assertEqual(
            compensation.journal_before_event_id, events[0]["event_id"]
        )
        self.assertEqual(compensation.journal_event_id, events[1]["event_id"])

        payload = execution.to_dict()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["action_result"], {"ok": True})
        self.assertEqual(payload["compensation"]["status"], COMPENSATED)
        self.assertEqual(
            compensation.to_dict()["notification_error"], ""
        )

    def test_execute_simulation_skips_action_and_real_adapter(self):
        journal = RecordingJournal()
        adapter = FakeAdapter(capture_result=RuntimeError("must not be used"))
        controller = CompensationController(adapter, journal=journal)
        called = []
        execution = controller.execute(
            make_plan(timeout_seconds=10.0),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
            simulation=True,
        )
        self.assertTrue(execution.ok)
        self.assertEqual(called, [])
        self.assertIsNone(execution.action_result)
        compensation = execution.compensation
        self.assertEqual(compensation.status, SIMULATED)
        self.assertTrue(compensation.simulation)
        self.assertFalse(compensation.compensated)
        self.assertTrue(compensation.verified)
        self.assertFalse(compensation.branch_blocked)
        self.assertEqual(compensation.reason_code, "simulation_noop")
        self.assertEqual(adapter.calls, [])
        self.assertEqual([event["phase"] for event in journal.events], ["before", "after"])
        self.assertEqual(journal.events[1]["status"], SIMULATED)
        self.assertTrue(journal.events[1]["simulation"])

    def test_execute_action_exception_still_compensates(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter)

        def action():
            raise ValueError("action failed")

        execution = controller.execute(
            make_plan(),
            "example.com",
            action,
            profile=make_profile(),
        )
        self.assertFalse(execution.ok)
        self.assertIsNone(execution.action_result)
        self.assertEqual(execution.action_error, "ValueError: action failed")
        self.assertEqual(execution.compensation.status, COMPENSATED)
        self.assertTrue(execution.compensation.verified)
        self.assertEqual(len(adapter.calls), 3)

    def test_non_restorable_execution_and_simulation(self):
        plan = make_plan(action_id="PERSISTENCE", possible=False)
        tier3 = make_profile(
            action_id="PERSISTENCE", tier=3, required=True, available=True
        )
        received = []

        class Notifier:
            def notify(self, payload):
                received.append(payload)

        journal = RecordingJournal()
        controller = CompensationController(
            FakeAdapter(), journal=journal, notifier=Notifier()
        )
        called = []
        execution = controller.execute(
            plan,
            "example.com",
            lambda: called.append(True),
            profile=tier3,
        )
        self.assertTrue(execution.ok)
        self.assertEqual(called, [True])
        compensation = execution.compensation
        self.assertEqual(compensation.status, NOT_RESTORABLE)
        self.assertFalse(compensation.possible)
        self.assertFalse(compensation.compensated)
        self.assertFalse(compensation.verified)
        self.assertTrue(compensation.notified)
        self.assertFalse(compensation.branch_blocked)
        self.assertEqual(compensation.reason_code, "compensation_not_restorable")
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["type"], "compensation_not_restorable")
        self.assertEqual(len(journal.events), 2)
        self.assertEqual(journal.events[1]["status"], NOT_RESTORABLE)
        self.assertEqual(compensation.notification, received[0])

        simulation_controller = CompensationController(FakeAdapter())
        sim_called = []
        simulation = simulation_controller.execute(
            plan,
            "example.com",
            lambda: sim_called.append(True),
            profile=tier3,
            simulation=True,
        )
        self.assertTrue(simulation.ok)
        self.assertEqual(sim_called, [])
        self.assertEqual(simulation.compensation.status, SIMULATED)
        self.assertFalse(simulation.compensation.notification is not None)
        self.assertEqual(simulation.compensation.reason_code, "simulation_noop")

    def test_callable_notifier_is_used(self):
        received = []
        controller = CompensationController(
            notifier=lambda payload: received.append(payload)
        )
        execution = controller.execute(
            make_plan(action_id="PERSISTENCE", possible=False),
            "example.com",
            lambda: None,
            profile=make_profile(
                action_id="PERSISTENCE", tier=3, required=True, available=True
            ),
        )
        self.assertTrue(execution.compensation.notified)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["type"], "compensation_not_restorable")

    def test_failure_blocks_and_suspends_branch(self):
        breaker = FakeBreaker()
        journal = RecordingJournal()
        adapter = FakeAdapter(
            restore_result={"restored": True, "restore_ref": "wrong"}
        )
        controller = CompensationController(
            adapter, journal=journal, circuit_breaker=breaker
        )
        execution = controller.execute(
            make_plan(), "example.com", lambda: "result", profile=make_profile()
        )
        self.assertFalse(execution.ok)
        self.assertEqual(execution.action_result, "result")
        compensation = execution.compensation
        self.assertEqual(compensation.status, COMPENSATION_FAILED)
        self.assertEqual(compensation.reason_code, "restore_ref_mismatch")
        self.assertTrue(compensation.branch_blocked)
        self.assertTrue(compensation.branch_suspended)
        self.assertTrue(compensation.notified)
        self.assertEqual(compensation.notification["type"], "compensation_failed")
        self.assertTrue(compensation.notification["requires_operator_action"])
        self.assertEqual(breaker.calls[0]["reason_code"], "compensation_failed")
        self.assertEqual(breaker.calls[0]["action"], "EXPLOIT_OTHER")
        self.assertEqual(breaker.state, "suspended")
        self.assertEqual(controller.blocked_reason, compensation.reason)
        self.assertEqual(len(journal.events), 2)
        self.assertEqual(journal.events[1]["status"], COMPENSATION_FAILED)
        self.assertTrue(journal.events[1]["details"]["branch_suspended"])
        with self.assertRaises(CompensationBranchBlocked):
            controller.execute(
                make_plan(compensation_id="comp-2"),
                "example.com",
                lambda: None,
                profile=make_profile(),
            )

    def test_verification_failure_and_adapter_exception(self):
        verify_adapter = FakeAdapter(
            verify_result={"verified": False, "state_hash": "a" * 64}
        )
        verification = CompensationController(verify_adapter).execute(
            make_plan(), "example.com", lambda: None, profile=make_profile()
        )
        self.assertEqual(verification.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(
            verification.compensation.reason_code, "verification_failed"
        )
        self.assertTrue(verification.compensation.branch_blocked)
        self.assertFalse(verification.compensation.branch_suspended)

        raising = CompensationController(
            FakeAdapter(capture_result=RuntimeError("capture boom"))
        )
        raised = raising.execute(
            make_plan(compensation_id="comp-2"),
            "example.com",
            lambda: None,
            profile=make_profile(),
        )
        self.assertEqual(raised.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(raised.compensation.reason_code, "adapter_error")
        self.assertIn("capture boom", raised.compensation.reason)
        self.assertEqual(raised.action_error, raised.compensation.reason)

        mapped = CompensationController(
            FakeAdapter(verify_result=RuntimeError("verify boom"))
        ).execute(
            make_plan(compensation_id="comp-3"),
            "example.com",
            lambda: None,
            profile=make_profile(),
        )
        self.assertEqual(mapped.compensation.reason_code, "adapter_error")
        self.assertIn("verify boom", mapped.compensation.reason)

    def test_timeout_in_capture_and_restore(self):
        plan = make_plan(timeout_seconds=0.02)
        started = []

        class SlowCaptureAdapter(FakeAdapter):
            def capture(self, plan_arg, target):
                started.append(target)
                time.sleep(0.15)
                return super().capture(plan_arg, target)

        controller = CompensationController(SlowCaptureAdapter())
        execution = controller.execute(
            plan,
            "example.com",
            lambda: started.append("action"),
            profile=make_profile(),
        )
        self.assertEqual(execution.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(execution.compensation.reason_code, "timeout")
        self.assertEqual(started, ["example.com"])
        self.assertIsNone(execution.action_result)

        class SlowRestoreAdapter(FakeAdapter):
            def restore(self, plan_arg, snapshot, target):
                time.sleep(0.15)
                return super().restore(plan_arg, snapshot, target)

        slow_restore = SlowRestoreAdapter()
        controller2 = CompensationController(
            slow_restore, max_timeout_seconds=0.02
        )
        session = controller2.begin(
            make_plan(compensation_id="comp-timeout", timeout_seconds=100),
            target="example.com",
            profile=make_profile(),
        )
        result = controller2.compensate(session)
        self.assertEqual(result.status, COMPENSATION_FAILED)
        self.assertEqual(result.reason_code, "timeout")
        self.assertEqual(result.action_id, "EXPLOIT_OTHER")

    def test_adapter_must_implement_all_methods(self):
        incomplete = [
            None,
            SimpleNamespace(capture=lambda plan, target: {}),
            SimpleNamespace(
                capture=lambda plan, target: {},
                restore=lambda plan, snapshot, target: {},
                verify=None,
            ),
        ]
        for adapter in incomplete:
            with self.subTest(adapter=adapter):
                called = []
                controller = CompensationController(adapter)
                execution = controller.execute(
                    make_plan(),
                    "example.com",
                    lambda: called.append(True),
                    profile=make_profile(),
                )
                self.assertFalse(execution.ok)
                self.assertEqual(called, [])
                self.assertEqual(
                    execution.compensation.reason_code, "adapter_missing"
                )
                self.assertFalse(execution.compensation.journal_error)
                with self.assertRaises(CompensationBranchBlocked):
                    controller.begin(
                        make_plan(compensation_id="comp-next-1"),
                        target="example.com",
                        profile=make_profile(),
                    )
                controller._blocked_reason = ""

        controller = CompensationController(FakeAdapter())
        session = controller.begin(
            make_plan(compensation_id="comp-missing-restore"),
            target="example.com",
            profile=make_profile(),
        )
        controller.set_adapter(None)
        result = controller.compensate(session)
        self.assertEqual(result.status, COMPENSATION_FAILED)
        self.assertEqual(result.reason_code, "adapter_missing")

        controller2 = CompensationController(FakeAdapter())
        session2 = controller2.begin(
            make_plan(compensation_id="comp-missing-verify"),
            target="example.com",
            profile=make_profile(),
        )
        controller2.set_adapter(
            SimpleNamespace(
                restore=lambda plan, snapshot, target: {
                    "restored": True,
                    "restore_ref": plan.restore_ref,
                }
            )
        )
        result2 = controller2.compensate(session2)
        self.assertEqual(result2.reason_code, "adapter_missing")
        self.assertIn("verify", result2.reason)

    def test_missing_snapshot_fails_closed(self):
        controller = CompensationController(FakeAdapter())
        session = controller.begin(
            make_plan(), target="example.com", profile=make_profile()
        )
        result = controller.compensate(replace(session, snapshot=None))
        self.assertEqual(result.status, COMPENSATION_FAILED)
        self.assertEqual(result.reason_code, "snapshot_missing")
        self.assertTrue(result.branch_blocked)

    def test_compensate_sanitizes_manual_session(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter)
        plan = make_plan()
        session = CompensationSession(
            plan=plan,
            action_id="EXPLOIT_OTHER",
            target="https://user:pass@example.com/a?token=1",
            snapshot=SnapshotState(plan.snapshot_ref, plan.expected_state_hash),
        )
        result = controller.compensate(session)
        self.assertEqual(result.status, COMPENSATED)
        self.assertEqual(result.target, "https://example.com/a")
        self.assertEqual(adapter.calls[1][2], "https://example.com/a")
        with self.assertRaises(CompensationPlanInvalid):
            controller.compensate(replace(session, target=None))

    def test_journal_failures(self):
        journal = RecordingJournal(fail_phase="before")
        controller = CompensationController(FakeAdapter(), journal=journal)
        called = []
        execution = controller.execute(
            make_plan(),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
        )
        self.assertFalse(execution.ok)
        self.assertEqual(called, [])
        self.assertIsNone(execution.action_result)
        self.assertEqual(execution.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(
            execution.compensation.reason_code, "journal_before_failed"
        )
        self.assertTrue(execution.compensation.journal_error)
        self.assertTrue(execution.compensation.branch_blocked)
        self.assertEqual(execution.action_error, execution.compensation.reason)

        journal_after = RecordingJournal(fail_phase="after")
        controller_after = CompensationController(
            FakeAdapter(), journal=journal_after
        )
        after = controller_after.execute(
            make_plan(),
            "example.com",
            lambda: "ok",
            profile=make_profile(),
        )
        self.assertEqual(after.action_result, "ok")
        self.assertEqual(after.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(after.compensation.reason_code, "journal_after_failed")
        self.assertTrue(after.compensation.journal_error)
        self.assertTrue(after.compensation.branch_blocked)
        self.assertEqual(len(journal_after.events), 1)

        journal_not_restorable = RecordingJournal(fail_phase="after")
        non_restorable = CompensationController(
            journal=journal_not_restorable
        ).execute(
            make_plan(action_id="PERSISTENCE", possible=False),
            "example.com",
            lambda: None,
            profile=make_profile(
                action_id="PERSISTENCE", tier=3, required=True, available=True
            ),
        )
        self.assertEqual(non_restorable.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(
            non_restorable.compensation.reason_code, "journal_after_failed"
        )
        self.assertTrue(non_restorable.compensation.journal_error)

        journal_not_restorable_before = RecordingJournal(fail_phase="before")
        non_restorable_before = CompensationController(
            journal=journal_not_restorable_before
        ).execute(
            make_plan(action_id="PERSISTENCE", possible=False),
            "example.com",
            lambda: (_ for _ in ()).throw(AssertionError("action must not run")),
            profile=make_profile(
                action_id="PERSISTENCE", tier=3, required=True, available=True
            ),
        )
        self.assertEqual(
            non_restorable_before.compensation.reason_code,
            "journal_before_failed",
        )
        self.assertTrue(non_restorable_before.compensation.journal_error)
        self.assertTrue(non_restorable_before.compensation.branch_blocked)

        failing_after = RecordingJournal(fail_phase="after")
        failure_after = CompensationController(
            FakeAdapter(restore_result={"restored": False}),
            journal=failing_after,
        ).execute(
            make_plan(compensation_id="comp-after-failure"),
            "example.com",
            lambda: None,
            profile=make_profile(),
        )
        self.assertEqual(failure_after.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(failure_after.compensation.reason_code, "restore_failed")
        self.assertTrue(failure_after.compensation.journal_error)
        self.assertEqual(len(failing_after.events), 1)

    def test_simulation_journal_failure_does_not_block_branch(self):
        journal = RecordingJournal(fail_phase="before")
        controller = CompensationController(journal=journal)
        called = []
        execution = controller.execute(
            make_plan(),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
            simulation=True,
        )
        self.assertFalse(execution.ok)
        self.assertEqual(called, [])
        self.assertEqual(execution.compensation.status, COMPENSATION_FAILED)
        self.assertFalse(execution.compensation.branch_blocked)
        self.assertIsNone(execution.compensation.notification)
        self.assertTrue(execution.compensation.journal_error)

    def test_notifier_failures_are_reported(self):
        def bad_notifier(payload):
            raise RuntimeError("notifier down")

        controller = CompensationController(
            FakeAdapter(restore_result={"restored": False}),
            notifier=bad_notifier,
        )
        execution = controller.execute(
            make_plan(), "example.com", lambda: None, profile=make_profile()
        )
        self.assertEqual(execution.compensation.status, COMPENSATION_FAILED)
        self.assertFalse(execution.compensation.notified)
        self.assertIn("notifier down", execution.compensation.notification_error)
        self.assertTrue(execution.compensation.branch_blocked)
        self.assertEqual(len(controller.notifications), 1)

        controller2 = CompensationController(
            FakeAdapter(restore_result={"restored": False}),
            notifier=SimpleNamespace(),
        )
        execution2 = controller2.execute(
            make_plan(compensation_id="comp-2"),
            "example.com",
            lambda: None,
            profile=make_profile(),
        )
        self.assertFalse(execution2.compensation.notified)
        self.assertIn(
            "no callable", execution2.compensation.notification_error
        )

    def test_breaker_states_block_begin_and_suspend_errors_are_tolerated(self):
        for state in ("suspended", "stopped"):
            with self.subTest(state=state):
                controller = CompensationController(
                    FakeAdapter(), circuit_breaker=FakeBreaker(state=state)
                )
                with self.assertRaises(CompensationBranchBlocked):
                    controller.begin(
                        make_plan(), target="example.com", profile=make_profile()
                    )
        suspicious = CompensationController(
            FakeAdapter(), circuit_breaker=FakeBreaker(state="integrity_error")
        )
        with self.assertRaises(CompensationError) as ctx:
            suspicious.begin(
                make_plan(), target="example.com", profile=make_profile()
            )
        self.assertEqual(ctx.exception.reason_code, "integrity_error")
        for breaker in (RaisingBreaker(),):
            controller = CompensationController(FakeAdapter(), circuit_breaker=breaker)
            with self.assertRaises(CompensationError) as ctx:
                controller.begin(
                    make_plan(), target="example.com", profile=make_profile()
                )
            self.assertEqual(ctx.exception.reason_code, "integrity_error")

        controller = CompensationController(
            FakeAdapter(), circuit_breaker=AttrBreaker("suspended")
        )
        with self.assertRaises(CompensationBranchBlocked):
            controller.begin(
                make_plan(), target="example.com", profile=make_profile()
            )

        suspend_raises = FakeBreaker(suspend_raises=True)
        controller = CompensationController(
            FakeAdapter(restore_result={"restored": False}),
            circuit_breaker=suspend_raises,
        )
        execution = controller.execute(
            make_plan(), "example.com", lambda: None, profile=make_profile()
        )
        self.assertTrue(execution.compensation.branch_blocked)
        self.assertFalse(execution.compensation.branch_suspended)
        self.assertEqual(len(suspend_raises.calls), 1)
        self.assertTrue(execution.compensation.notified)

    def test_idempotent_results_and_conflicts(self):
        journal = RecordingJournal()
        adapter = FakeAdapter()
        controller = CompensationController(adapter, journal=journal)
        plan = make_plan()
        first = controller.execute(
            plan, "example.com", lambda: "first", profile=make_profile()
        )
        self.assertEqual(first.compensation.status, COMPENSATED)
        calls = len(adapter.calls)
        second = controller.execute(
            plan,
            "example.com",
            lambda: (_ for _ in ()).throw(AssertionError("must not run")),
            profile=make_profile(),
        )
        self.assertTrue(second.ok)
        self.assertIsNone(second.action_result)
        self.assertTrue(second.compensation.idempotent)
        self.assertEqual(len(adapter.calls), calls)
        self.assertEqual(len(journal.events), 2)

        with self.assertRaises(CompensationRuntimeError) as ctx:
            controller.begin(plan, target="example.com", profile=make_profile())
        self.assertTrue(ctx.exception.result.idempotent)
        self.assertEqual(ctx.exception.result.status, COMPENSATED)

        manual_session = CompensationSession(
            plan=plan, action_id="EXPLOIT_OTHER", target="example.com"
        )
        cached = controller.compensate(manual_session)
        self.assertTrue(cached.idempotent)
        self.assertEqual(cached.status, COMPENSATED)

        with self.assertRaises(CompensationError) as ctx:
            controller.begin(
                plan, target="other.example", profile=make_profile()
            )
        self.assertEqual(ctx.exception.reason_code, "compensation_id_conflict")
        with self.assertRaises(CompensationError):
            controller.execute(
                make_plan(notes="different plan"),
                "example.com",
                lambda: "never",
                profile=make_profile(),
            )
        with self.assertRaises(CompensationError):
            controller.execute(
                plan,
                "example.com",
                lambda: "never",
                action_id="other",
                expected_action_id="EXPLOIT_OTHER",
                profile=make_profile(),
            )

        failed_controller = CompensationController(
            FakeAdapter(restore_result={"restored": False}),
            journal=RecordingJournal(),
        )
        failed_first = failed_controller.execute(
            make_plan(compensation_id="comp-failure"),
            "example.com",
            lambda: None,
            profile=make_profile(),
        )
        self.assertEqual(failed_first.compensation.status, COMPENSATION_FAILED)
        failed_second = failed_controller.execute(
            make_plan(compensation_id="comp-failure"),
            "example.com",
            lambda: (_ for _ in ()).throw(AssertionError("must not run")),
            profile=make_profile(),
        )
        self.assertFalse(failed_second.ok)
        self.assertIsNone(failed_second.action_result)
        self.assertTrue(failed_second.compensation.idempotent)
        self.assertEqual(failed_second.compensation.status, COMPENSATION_FAILED)

    def test_concurrent_begin_and_compensate_are_rejected(self):
        capture_adapter = BlockingCaptureAdapter()
        controller = CompensationController(capture_adapter)
        results = []

        def run_begin():
            try:
                results.append(
                    (
                        "ok",
                        controller.begin(
                            make_plan(),
                            target="example.com",
                            profile=make_profile(),
                        ),
                    )
                )
            except Exception as exc:
                results.append(("error", exc))

        worker = threading.Thread(target=run_begin)
        worker.start()
        self.assertTrue(capture_adapter.started.wait(2))
        with self.assertRaises(CompensationError) as ctx:
            controller.begin(
                make_plan(), target="example.com", profile=make_profile()
            )
        self.assertEqual(ctx.exception.reason_code, "compensation_in_progress")
        capture_adapter.release.set()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results[0][0], "ok")
        session = results[0][1]

        restore_adapter = BlockingRestoreAdapter()
        controller.set_adapter(restore_adapter)
        compensate_results = []

        def run_compensate():
            try:
                compensate_results.append(("ok", controller.compensate(session)))
            except Exception as exc:
                compensate_results.append(("error", exc))

        worker = threading.Thread(target=run_compensate)
        worker.start()
        self.assertTrue(restore_adapter.started.wait(2))
        with self.assertRaises(CompensationError) as ctx:
            controller.compensate(session)
        self.assertEqual(ctx.exception.reason_code, "compensation_in_progress")
        restore_adapter.release.set()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(compensate_results[0][0], "ok")
        self.assertEqual(
            compensate_results[0][1].status, COMPENSATED
        )

    def test_target_action_and_simulation_validation(self):
        controller = CompensationController(FakeAdapter())
        plan = make_plan()
        profile = make_profile()
        for target in (None, "", "   ", "bad\x00target", "x" * 2049):
            with self.subTest(target=target):
                with self.assertRaises(CompensationPlanInvalid):
                    controller.begin(plan, target=target, profile=profile)
        with self.assertRaises(CompensationPlanInvalid):
            controller.begin(
                plan, target="example.com", profile=profile, simulation="yes"
            )
        with self.assertRaises(CompensationPlanInvalid):
            controller.begin(
                plan,
                target="example.com",
                profile=profile,
                action_id="   ",
            )
        with self.assertRaises(CompensationPlanRequired):
            controller.begin(None, target="example.com", profile=profile)
        with self.assertRaises(CompensationPlanRequired):
            controller.begin(
                None,
                target="example.com",
                profile=make_profile(
                    action_id="SCAN", tier=1, required=False, available=False
                ),
            )
        with self.assertRaises(CompensationPlanInvalid):
            controller.begin(
                plan,
                target="example.com",
                profile=profile,
                action_id="   ",
                expected_action_id="EXPLOIT_OTHER",
            )

        session = controller.begin(
            plan,
            target="https://user:pass@example.com/path?token=1",
            action_id="exploit.validate",
            expected_action_id="EXPLOIT_OTHER",
            profile=profile,
        )
        self.assertEqual(session.target, "https://example.com/path")
        self.assertEqual(session.action_id, "exploit.validate")
        self.assertEqual(session.tier, 2)
        self.assertEqual(session.plan, plan)
        self.assertFalse(session.simulation)

        with self.assertRaises(CompensationPlanInvalid):
            controller.execute(
                plan,
                "example.com",
                lambda: None,
                profile=profile,
                simulation="yes",
            )
        with self.assertRaises(TypeError):
            controller.execute(plan, "example.com", 123, profile=profile)
        with self.assertRaises(CompensationPlanRequired):
            controller.execute(
                None, "example.com", lambda: None, profile=profile
            )
        with self.assertRaises(CompensationPlanRequired):
            controller.execute(
                None,
                "example.com",
                lambda: None,
                profile=make_profile(
                    action_id="SCAN", tier=1, required=False, available=False
                ),
            )
        with self.assertRaises(CompensationPlanInvalid):
            controller.execute(
                plan,
                "example.com",
                lambda: None,
                profile=profile,
                action_id="   ",
                expected_action_id="EXPLOIT_OTHER",
            )

    def test_execution_result_helpers(self):
        result = CompensationResult(
            status=SIMULATED,
            compensation_id="comp-1",
            action_id="EXPLOIT_OTHER",
            target="example.com",
            possible=True,
            simulation=True,
            verified=True,
            reason_code="simulation_noop",
            reason="ok",
            plan_hash="sha256:x",
        )
        self.assertFalse(result.failed)
        self.assertDictEqual(
            CompensationResult(
                status=COMPENSATION_FAILED,
                compensation_id="comp-2",
                action_id="EXPLOIT_OTHER",
                target="example.com",
                possible=True,
            ).to_dict(),
            {
                "status": COMPENSATION_FAILED,
                "compensation_id": "comp-2",
                "action_id": "EXPLOIT_OTHER",
                "target": "example.com",
                "possible": True,
                "compensated": False,
                "verified": False,
                "simulation": False,
                "idempotent": False,
                "branch_blocked": False,
                "branch_suspended": False,
                "notified": False,
                "notification": None,
                "notification_error": "",
                "journal_event_id": "",
                "journal_before_event_id": "",
                "journal_error": False,
                "reason_code": "",
                "reason": "",
                "plan_hash": "",
                "occurred_at": "",
                "execution_mode": "",
                "explicit_opt_in": False,
                "fallback_used": False,
            },
        )

        class ActionResult:
            def to_dict(self):
                return {"finding": "x"}

        execution = CompensatedExecution(
            action_result=ActionResult(), compensation=result
        )
        payload = execution.to_dict()
        self.assertTrue(execution.ok)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["action_result"], {"finding": "x"})
        self.assertEqual(payload["compensation"]["status"], SIMULATED)
        self.assertEqual(payload["action_error"], "")
        self.assertIsNone(
            CompensatedExecution(
                action_result=None, compensation=result
            ).to_dict()["action_result"]
        )
        self.assertFalse(
            CompensatedExecution(
                action_result=None, compensation=result, action_error="boom"
            ).ok
        )

    def test_noop_adapter_contract(self):
        plan = make_plan()
        adapter = NoOpCompensationAdapter()
        snapshot = adapter.capture(plan, "example.com")
        self.assertEqual(snapshot["snapshot_ref"], plan.snapshot_ref)
        self.assertEqual(snapshot["state_hash"], plan.expected_state_hash)
        restored = adapter.restore(plan, snapshot, "example.com")
        self.assertTrue(restored["restored"])
        self.assertEqual(restored["restore_ref"], plan.restore_ref)
        verified = adapter.verify(plan, "example.com", plan.expected_state_hash)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["state_hash"], plan.expected_state_hash)


class CompensationRunnerWiringTest(unittest.TestCase):
    def test_runner_configuration_is_explicit_and_fail_closed(self):
        with self.assertRaises(CompensationPlanInvalid):
            CompensationController(adapter_name="   ")
        with self.assertRaises(CompensationPlanInvalid):
            CompensationController(FakeAdapter(), runner=StubRunner())
        with self.assertRaises(CompensationError) as caught:
            CompensationController(adapter_allowlist={"bad": "not valid"})
        self.assertEqual(caught.exception.reason_code, "invalid_config")
        with self.assertRaises(CompensationError) as caught:
            CompensationController(runner_mode=EXECUTION_MODE_IN_PROCESS)
        self.assertEqual(caught.exception.reason_code, "in_process_not_opted_in")

        explicit = CompensationController(
            adapter_name="noop",
            runner_mode=EXECUTION_MODE_IN_PROCESS,
            allow_in_process=True,
        )
        execution = explicit.execute(
            make_plan(compensation_id="runner-explicit-in-process"),
            "example.com",
            lambda: None,
            profile=make_profile(),
            simulation=True,
        )
        self.assertTrue(execution.ok)
        compensation = execution.compensation
        self.assertEqual(compensation.execution_mode, EXECUTION_MODE_IN_PROCESS)
        self.assertTrue(compensation.explicit_opt_in)
        self.assertFalse(compensation.fallback_used)

    def test_default_simulation_uses_subprocess_noop_and_traces_without_payload(self):
        journal = RecordingJournal()
        adapter = FakeAdapter(capture_result=RuntimeError("must not be used"))
        controller = CompensationController(adapter, journal=journal)
        self.assertIsInstance(controller.runner, SubprocessSpawnRunner)
        called = []
        execution = controller.execute(
            make_plan(
                compensation_id="runner-sim-subprocess",
                notes="private-note-value",
                timeout_seconds=10.0,
            ),
            "https://example.com/x",
            lambda: called.append(True),
            profile=make_profile(),
            simulation=True,
        )
        self.assertTrue(execution.ok)
        self.assertEqual(called, [])
        self.assertIsNone(execution.action_result)
        compensation = execution.compensation
        self.assertEqual(compensation.status, SIMULATED)
        self.assertEqual(compensation.reason_code, "simulation_noop")
        self.assertEqual(compensation.execution_mode, EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(compensation.explicit_opt_in)
        self.assertFalse(compensation.fallback_used)
        self.assertEqual(adapter.calls, [])
        self.assertEqual(len(journal.events), 2)
        details = journal.events[-1]["details"]
        self.assertEqual(details["execution_mode"], EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(details["explicit_opt_in"])
        self.assertFalse(details["fallback_used"])
        self.assertNotIn("private-note-value", repr(details))
        self.assertNotIn("snapshot://1", repr(details))
        payload = compensation.to_dict()
        self.assertEqual(payload["execution_mode"], EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(payload["explicit_opt_in"])
        self.assertFalse(payload["fallback_used"])

    def test_simulation_selects_noop_even_when_real_adapter_is_configured(self):
        runner = StubRunner()
        controller = CompensationController(runner=runner, adapter_name="runtime")
        called = []
        execution = controller.execute(
            make_plan(compensation_id="runner-sim-select-noop"),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
            simulation=True,
        )
        self.assertTrue(execution.ok)
        self.assertEqual(called, [])
        self.assertEqual(
            runner.calls,
            [("capture", "noop"), ("restore", "noop"), ("verify", "noop")],
        )
        compensation = execution.compensation
        self.assertEqual(compensation.status, SIMULATED)
        self.assertEqual(compensation.execution_mode, EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(compensation.explicit_opt_in)
        self.assertFalse(compensation.fallback_used)

    def test_configured_allowlist_runs_real_adapter_and_rejects_unlisted(self):
        tests_dir = Path(__file__).resolve().parent
        journal = RecordingJournal()
        controller = CompensationController(
            adapter_name="runtime",
            adapter_allowlist={
                "runtime": "compensation_runner_fakes:RoundTripAdapter"
            },
            adapter_import_paths=[tests_dir],
            journal=journal,
        )
        called = []
        execution = controller.execute(
            make_plan(
                compensation_id="runner-real-allowlisted",
                timeout_seconds=10.0,
            ),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
        )
        self.assertTrue(execution.ok)
        self.assertEqual(called, [True])
        compensation = execution.compensation
        self.assertEqual(compensation.status, COMPENSATED)
        self.assertTrue(compensation.verified)
        self.assertEqual(compensation.execution_mode, EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(compensation.explicit_opt_in)
        self.assertFalse(compensation.fallback_used)
        self.assertEqual(
            journal.events[-1]["details"]["execution_mode"],
            EXECUTION_MODE_SUBPROCESS,
        )

        breaker = FakeBreaker()
        blocked = []
        unlisted = CompensationController(
            adapter_name="not-listed",
            adapter_allowlist={
                "runtime": "compensation_runner_fakes:RoundTripAdapter"
            },
            adapter_import_paths=[tests_dir],
            circuit_breaker=breaker,
        )
        rejected = unlisted.execute(
            make_plan(compensation_id="runner-unlisted"),
            "example.com",
            lambda: blocked.append(True),
            profile=make_profile(),
        )
        self.assertFalse(rejected.ok)
        self.assertEqual(blocked, [])
        self.assertEqual(rejected.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(rejected.compensation.reason_code, "adapter_not_allowed")
        self.assertTrue(rejected.compensation.branch_blocked)
        self.assertTrue(rejected.compensation.branch_suspended)
        self.assertEqual(
            rejected.compensation.execution_mode, EXECUTION_MODE_SUBPROCESS
        )
        self.assertFalse(rejected.compensation.fallback_used)
        self.assertEqual(breaker.state, "suspended")

    def test_unavailable_runner_blocks_branch_and_simulation_does_not_fallback(self):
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
        breaker = FakeBreaker()
        called = []
        controller = CompensationController(
            adapter_name="noop", runner=runner, circuit_breaker=breaker
        )
        execution = controller.execute(
            make_plan(compensation_id="runner-unavailable"),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
        )
        self.assertFalse(execution.ok)
        self.assertEqual(called, [])
        self.assertEqual(execution.compensation.status, COMPENSATION_FAILED)
        self.assertEqual(
            execution.compensation.reason_code, "runner_unavailable"
        )
        self.assertTrue(execution.compensation.branch_blocked)
        self.assertTrue(execution.compensation.branch_suspended)
        self.assertEqual(
            execution.compensation.execution_mode, EXECUTION_MODE_SUBPROCESS
        )
        self.assertFalse(execution.compensation.explicit_opt_in)
        self.assertFalse(execution.compensation.fallback_used)
        self.assertEqual(breaker.state, "suspended")

        sim_controller = CompensationController(runner=runner)
        fallback_adapter = FakeAdapter()
        sim_controller.set_adapter(fallback_adapter)
        sim_called = []
        sim_execution = sim_controller.execute(
            make_plan(compensation_id="runner-unavailable-sim"),
            "example.com",
            lambda: sim_called.append(True),
            profile=make_profile(),
            simulation=True,
        )
        self.assertFalse(sim_execution.ok)
        self.assertEqual(sim_called, [])
        self.assertEqual(fallback_adapter.calls, [])
        self.assertEqual(
            sim_execution.compensation.status, COMPENSATION_FAILED
        )
        self.assertEqual(
            sim_execution.compensation.reason_code, "runner_unavailable"
        )
        self.assertFalse(sim_execution.compensation.branch_blocked)
        self.assertEqual(
            sim_execution.compensation.execution_mode, EXECUTION_MODE_SUBPROCESS
        )
        self.assertFalse(sim_execution.compensation.fallback_used)

    def test_runner_errors_map_to_compensation_failures(self):
        cases = (
            (
                "timeout",
                lambda: CompensationRunnerTimeout("slow"),
                "timeout",
            ),
            (
                "cancelled",
                lambda: CompensationRunnerCancelled("stop"),
                "cancelled",
            ),
            (
                "unavailable",
                lambda: CompensationRunnerUnavailable("no spawn"),
                "runner_unavailable",
            ),
            (
                "protocol",
                lambda: CompensationRunnerProtocolError(
                    "bad response", reason_code="invalid_response"
                ),
                "invalid_response",
            ),
            (
                "worker",
                lambda: RunnerFailure(
                    "worker crashed", reason_code="worker_crashed"
                ),
                "worker_crashed",
            ),
        )
        for name, factory, expected in cases:
            with self.subTest(name=name):
                runner = StubRunner()
                runner.errors["capture"] = factory()
                controller = CompensationController(
                    adapter_name="fake", runner=runner
                )
                called = []
                execution = controller.execute(
                    make_plan(compensation_id=f"runner-error-{name}"),
                    "example.com",
                    lambda: called.append(True),
                    profile=make_profile(),
                )
                self.assertFalse(execution.ok)
                self.assertEqual(called, [])
                compensation = execution.compensation
                self.assertEqual(compensation.status, COMPENSATION_FAILED)
                self.assertEqual(compensation.reason_code, expected)
                self.assertTrue(compensation.branch_blocked)
                self.assertEqual(
                    compensation.execution_mode, EXECUTION_MODE_SUBPROCESS
                )
                self.assertFalse(compensation.explicit_opt_in)
                self.assertFalse(compensation.fallback_used)
                self.assertEqual(runner.calls, [("capture", "fake")])

    def test_pre_cancel_event_fails_closed_without_spawning(self):
        breaker = FakeBreaker()
        controller = CompensationController(
            adapter_name="noop", circuit_breaker=breaker
        )
        cancel_event = threading.Event()
        cancel_event.set()
        called = []
        execution = controller.execute(
            make_plan(
                compensation_id="runner-pre-cancel", timeout_seconds=5.0
            ),
            "example.com",
            lambda: called.append(True),
            profile=make_profile(),
            cancel_event=cancel_event,
        )
        self.assertFalse(execution.ok)
        self.assertEqual(called, [])
        compensation = execution.compensation
        self.assertEqual(compensation.status, COMPENSATION_FAILED)
        self.assertEqual(compensation.reason_code, "cancelled")
        self.assertTrue(compensation.branch_blocked)
        self.assertTrue(compensation.branch_suspended)
        self.assertEqual(compensation.execution_mode, EXECUTION_MODE_SUBPROCESS)
        self.assertFalse(compensation.fallback_used)
        self.assertEqual(breaker.state, "suspended")


if __name__ == "__main__":
    unittest.main()
