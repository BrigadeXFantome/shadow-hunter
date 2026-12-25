#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from action_executor import ActionResult
from action_registry import ActionRegistry
from circuit_breaker import (
    CIRCUIT_SCHEMA_VERSION,
    BranchCircuitBreaker,
    CircuitBreakerConfigError,
    CircuitBreakerPolicy,
    CircuitBreakerStateError,
    CircuitState,
)
from mission import MissionController, MissionState
from mission_report import build_summary
from planner import Planner
from risk_budget import (
    BudgetExceeded,
    BudgetLimits,
    RiskBudget,
)
from risk_engine import RiskManager
from risk_gate import (
    ExecutionFeedback,
    GateAudit,
    GateStatus,
    OperatorGrant,
    RiskGate,
    load_gate_policy,
)


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)
        return self.now


def finding(cvss=0.0, host="example.com"):
    return {
        "key": f"{host}:443:sqli:SQLi",
        "host": host,
        "port": 443,
        "category": "sqli",
        "name": "SQLi",
        "severity": "High",
        "status": "Confirmed",
        "evidence": {},
        "cvss": cvss,
    }


class EmptyExecutor:
    def __init__(self):
        self.out_dir = None
        self.calls = []

    def set_registry(self, registry):
        self.registry = registry

    def set_technique_actions(self, action_ids):
        self.technique_actions = set(action_ids or ())

    def findings(self):
        return []

    def execute(self, spec):
        self.calls.append(spec.action_id)
        return ActionResult(action_id=spec.action_id, status="completed")


class CircuitBreakerPolicyTests(unittest.TestCase):
    def test_policy_round_trip_and_defaults(self):
        policy = CircuitBreakerPolicy()
        self.assertEqual(policy.version, "1.0")
        self.assertEqual(policy.cooldown_seconds, 60.0)
        self.assertEqual(policy.sustained_status_codes, (429, 503))
        self.assertEqual(policy.sustained_threshold, 2)
        self.assertEqual(policy.suspension_ratio, 0.8)
        self.assertEqual(policy.stop_ratio, 1.0)
        self.assertEqual(CircuitBreakerPolicy.from_mapping(None), policy)
        restored = CircuitBreakerPolicy.from_mapping(policy.to_dict())
        self.assertEqual(restored, policy)
        self.assertIs(CircuitBreakerPolicy.from_mapping(policy), policy)
        custom = CircuitBreakerPolicy.from_mapping(
            {
                "version": "2.0",
                "cooldown_seconds": 5,
                "sustained_status_codes": [429, 429, 503],
                "sustained_threshold": 3,
                "suspension_ratio": 0.75,
                "stop_ratio": 0.95,
            }
        )
        self.assertEqual(custom.version, "2.0")
        self.assertEqual(custom.cooldown_seconds, 5.0)
        self.assertEqual(custom.sustained_status_codes, (429, 503))

    def test_policy_rejects_invalid_configuration(self):
        invalid = [
            {"unknown": 1},
            {"version": ""},
            {"version": "v" * 65},
            {"cooldown_seconds": -1},
            {"cooldown_seconds": True},
            {"cooldown_seconds": float("nan")},
            {"sustained_status_codes": []},
            {"sustained_status_codes": "429"},
            {"sustained_status_codes": [200]},
            {"sustained_status_codes": [399]},
            {"sustained_status_codes": [600]},
            {"sustained_status_codes": [True]},
            {"sustained_threshold": 0},
            {"sustained_threshold": 1.5},
            {"suspension_ratio": 0.0},
            {"suspension_ratio": 1.0},
            {"stop_ratio": 0.8},
            {"stop_ratio": 1.1},
        ]
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaises(CircuitBreakerConfigError):
                    CircuitBreakerPolicy.from_mapping(payload)

    def test_gate_policy_loads_and_validates_circuit_breaker_section(self):
        policy = load_gate_policy()
        self.assertEqual(policy.circuit_breaker.version, "1.0")
        self.assertEqual(policy.circuit_breaker.cooldown_seconds, 60.0)
        raw = json.loads(
            (
                Path(__file__).resolve().parents[2] / "config" / "gate_policy.json"
            ).read_text()
        )
        self.assertIn("circuit_breaker", raw)
        raw["circuit_breaker"] = {"cooldown_seconds": -5}
        custom = Path(tempfile.mkdtemp()) / "gate_policy.json"
        custom.write_text(json.dumps(raw), encoding="utf-8")
        try:
            with self.assertRaises(CircuitBreakerConfigError):
                load_gate_policy(str(custom))
        finally:
            custom.unlink(missing_ok=True)
            custom.parent.rmdir()


class BranchCircuitBreakerTests(unittest.TestCase):
    def make_breaker(self, path=None, clock=None, policy=None, branch_id="main"):
        return BranchCircuitBreaker(
            policy or CircuitBreakerPolicy(cooldown_seconds=10.0),
            branch_id=branch_id,
            clock=clock or Clock(),
            state_path=path,
        )

    def test_detection_ceiling_opens_and_enforces_cooldown_without_blind_retry(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock)
        denied = breaker.guard(
            detection_score=0.9,
            detection_ceiling=0.5,
            now=clock(),
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")
        self.assertEqual(breaker.state, CircuitState.OPEN)
        self.assertEqual(breaker.trip_count, 1)
        self.assertIn("detection score", denied.reason)

        clock.advance(9.5)
        still_open = breaker.guard(
            detection_score=0.9,
            detection_ceiling=0.5,
            now=clock(),
        )
        self.assertFalse(still_open.allowed)
        self.assertEqual(still_open.reason_code, "budget_exceeded")
        self.assertGreater(still_open.cooldown_remaining_seconds, 0.0)
        self.assertEqual(breaker.trip_count, 1)
        self.assertFalse(breaker.probe_in_flight)

    def test_half_open_allows_single_probe_and_success_closes(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock)
        breaker.guard(detection_score=0.9, detection_ceiling=0.5)
        self.assertEqual(breaker.state, CircuitState.OPEN)

        clock.advance(10)
        probe = breaker.guard(detection_score=0.9, detection_ceiling=0.5)
        self.assertTrue(probe.allowed)
        self.assertTrue(probe.probe)
        self.assertEqual(breaker.state, CircuitState.HALF_OPEN)
        self.assertTrue(breaker.probe_in_flight)

        concurrent = breaker.guard(detection_score=0.9, detection_ceiling=0.5)
        self.assertFalse(concurrent.allowed)
        self.assertEqual(concurrent.reason_code, "circuit_probe_in_flight")
        self.assertEqual(breaker.trip_count, 1)

        recovered = breaker.observe_feedback(
            success=True,
            status_code=200,
            detection_score=0.1,
            detection_ceiling=0.5,
            now=clock(),
        )
        self.assertEqual(recovered["state"], "closed")
        self.assertEqual(recovered["reason_code"], "recovered")
        self.assertFalse(recovered["probe_in_flight"])
        self.assertEqual(recovered["trip_count"], 1)
        ready = breaker.guard(detection_score=0.1, detection_ceiling=0.5)
        self.assertTrue(ready.allowed)
        self.assertFalse(ready.probe)

    def test_half_open_failed_probe_reopens_with_new_cooldown(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock)
        breaker.guard(detection_score=0.9, detection_ceiling=0.5)
        clock.advance(10)
        self.assertTrue(breaker.guard(detection_score=0.9, detection_ceiling=0.5).probe)

        failed = breaker.observe_feedback(
            success=False,
            status_code=503,
            detection_score=0.9,
            detection_ceiling=0.5,
            now=clock(),
        )
        self.assertEqual(failed["state"], "open")
        self.assertEqual(failed["trip_count"], 2)
        self.assertEqual(failed["reason_code"], "detection_ceiling")
        self.assertFalse(failed["probe_in_flight"])
        guard = breaker.guard(detection_score=0.9, detection_ceiling=0.5)
        self.assertFalse(guard.allowed)
        self.assertGreater(guard.cooldown_remaining_seconds, 0.0)

    def test_sustained_429_503_trips_after_threshold_and_resets_on_normal(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock, policy=CircuitBreakerPolicy())
        first = breaker.observe_feedback(
            success=False,
            status_code=429,
            detection_score=0.5,
            detection_ceiling=1.0,
            now=clock(),
        )
        self.assertEqual(first["state"], "closed")
        self.assertEqual(first["sustained_count"], 1)
        normal = breaker.observe_feedback(
            success=True,
            status_code=200,
            detection_score=0.5,
            detection_ceiling=1.0,
            now=clock(),
        )
        self.assertEqual(normal["sustained_count"], 0)
        breaker.observe_feedback(
            success=False,
            status_code=429,
            detection_score=0.5,
            detection_ceiling=1.0,
            now=clock(),
        )
        tripped = breaker.observe_feedback(
            success=False,
            status_code=503,
            detection_score=0.5,
            detection_ceiling=1.0,
            now=clock(),
        )
        self.assertEqual(tripped["state"], "open")
        self.assertEqual(tripped["reason_code"], "sustained_429_503")
        self.assertEqual(tripped["trip_count"], 1)
        denied = breaker.guard(detection_score=0.5, detection_ceiling=1.0)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "circuit_open")

    def test_copilot_suspends_at_80_and_stops_at_100_with_resume(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock)
        forty = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 2, "requests_remaining": 3},
            autonomy_mode="assistant",
            now=clock(),
        )
        self.assertEqual(forty["state"], "closed")
        eighty = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 4, "requests_remaining": 1},
            autonomy_mode="assistant",
            now=clock(),
        )
        self.assertEqual(eighty["state"], "suspended")
        self.assertEqual(eighty["reason_code"], "budget_suspended_80")
        suspended = breaker.guard(autonomy_mode="assistant")
        self.assertFalse(suspended.allowed)
        self.assertEqual(suspended.reason_code, "branch_suspended")
        self.assertEqual(suspended.status, "approval_required")

        resumed = breaker.resume("alice", "reviewed budget", now=clock())
        self.assertEqual(resumed["state"], "closed")
        self.assertEqual(resumed["reason_code"], "operator_resumed")
        self.assertTrue(resumed["suspension_acknowledged"])
        after_resume = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 4, "requests_remaining": 1},
            autonomy_mode="assistant",
            now=clock(),
        )
        self.assertEqual(after_resume["state"], "closed")

        stopped = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 5, "requests_remaining": 0},
            autonomy_mode="assistant",
            now=clock(),
        )
        self.assertEqual(stopped["state"], "stopped")
        self.assertEqual(stopped["reason_code"], "budget_exhausted_100")
        denied = breaker.guard(autonomy_mode="assistant")
        self.assertEqual(denied.reason_code, "budget_exceeded")
        self.assertEqual(denied.state, "stopped")
        with self.assertRaises(CircuitBreakerStateError):
            breaker.resume("alice", "cannot override stop", now=clock())

    def test_autopilot_continues_at_80_and_stops_at_100(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock)
        eighty = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 4, "requests_remaining": 1},
            autonomy_mode="auto_pilot",
            now=clock(),
        )
        self.assertEqual(eighty["state"], "closed")
        self.assertTrue(eighty["auto_pilot_continuing"])
        self.assertTrue(
            breaker.guard(autonomy_mode="auto_pilot").allowed
        )
        stopped = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 5, "requests_remaining": 0},
            autonomy_mode="auto_pilot",
            now=clock(),
        )
        self.assertEqual(stopped["state"], "stopped")
        self.assertEqual(
            breaker.guard(autonomy_mode="auto_pilot").reason_code,
            "budget_exceeded",
        )

    def test_legacy_full_alias_cannot_activate_autopilot_at_80(self):
        clock = Clock()
        breaker = self.make_breaker(clock=clock)
        eighty = breaker.sync_budget(
            {"requests_limit": 5, "requests_committed": 4, "requests_remaining": 1},
            autonomy_mode="full",
            now=clock(),
        )
        self.assertEqual(eighty["state"], "suspended")
        self.assertEqual(eighty["reason_code"], "budget_suspended_80")
        self.assertFalse(eighty["auto_pilot_continuing"])

    def test_state_persists_atomically_and_half_open_probe_survives_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "breaker.json"
            clock = Clock()
            breaker = self.make_breaker(path=path, clock=clock)
            breaker.guard(detection_score=0.9, detection_ceiling=0.5)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            restored = self.make_breaker(path=path, clock=clock)
            self.assertEqual(restored.state, CircuitState.OPEN)
            self.assertEqual(restored.trip_count, 1)
            clock.advance(10)
            self.assertTrue(
                restored.guard(detection_score=0.9, detection_ceiling=0.5).probe
            )
            reloaded = self.make_breaker(path=path, clock=clock)
            self.assertEqual(reloaded.state, CircuitState.HALF_OPEN)
            self.assertTrue(reloaded.probe_in_flight)
            denied = reloaded.guard(detection_score=0.9, detection_ceiling=0.5)
            self.assertFalse(denied.allowed)
            self.assertEqual(denied.reason_code, "circuit_probe_in_flight")

    def test_corrupt_or_mismatched_durable_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "breaker.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(CircuitBreakerStateError):
                self.make_breaker(path=path)

            payload = {
                "schema_version": CIRCUIT_SCHEMA_VERSION,
                "branch_id": "main",
                "circuit_policy_version": "1.0",
                "state": "open",
                "cooldown_until": None,
                "trip_count": 1,
                "sustained_count": 0,
                "epoch": 0,
                "probe_in_flight": False,
                "suspension_acknowledged": False,
                "auto_pilot_continuing": False,
                "reason_code": "detection_ceiling",
                "reason": "test",
                "trip_reason_code": "detection_ceiling",
                "opened_at": "2026-12-18T12:00:00Z",
                "tripped_at": "2026-12-18T12:00:00Z",
                "detection_score": 0.9,
                "detection_ceiling": 0.5,
                "budget_ratio": 0.0,
                "budget_remaining": 0,
                "budget_committed": 0,
                "budget_limit": 0,
                "policy_version": "1.0",
                "mission_id": "",
            }
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(CircuitBreakerStateError):
                self.make_breaker(path=path)

            payload["cooldown_until"] = "2026-12-18T12:01:00Z"
            path.write_text(json.dumps(payload), encoding="utf-8")
            restored = self.make_breaker(path=path)
            self.assertEqual(restored.state, CircuitState.OPEN)

            payload["probe_in_flight"] = True
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(CircuitBreakerStateError):
                self.make_breaker(path=path)

            payload["probe_in_flight"] = False
            payload["branch_id"] = "other"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(CircuitBreakerStateError):
                self.make_breaker(path=path)


class CircuitBreakerGateTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.manager = RiskManager()

    def budget(self, branch_id="main", path=None, **limits):
        values = {
            "requests": 20,
            "concurrency": 2,
            "detection_score_max": 0.5,
            "destructive_potential": 1.0,
        }
        values.update(limits)
        return RiskBudget(
            mission_id="msn_test_fixture",
            branch_id=branch_id,
            limits=BudgetLimits(**values),
            path=path or self.root / "risk-budget.jsonl",
            policy_version="0.1.0",
            clock=self.clock,
            mandate_id="mnd_test_fixture",
        )

    def make_gate(
        self,
        *,
        budget=None,
        autonomy="assisted",
        branch_id="main",
        mandate=None,
        audit_path=None,
    ):
        return RiskGate(
            manager=self.manager,
            operator_grant=OperatorGrant(autonomy=autonomy),
            audit=GateAudit(audit_path or self.root / "gate-audit.jsonl"),
            approval_ledger_path=str(self.root / "mission" / "approvals.jsonl"),
            mandate=mandate or fixture_mandate(),
            mandate_key=FIXTURE_KEY,
            risk_budget=budget or self.budget(branch_id=branch_id),
            branch_id=branch_id,
            clock=self.clock,
            quick_approval_prompt=lambda request: True,
        )

    def test_detection_ceiling_denies_and_recovery_probe_bypasses_ceiling_only(self):
        gate = self.make_gate()
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        feedback = gate.record_feedback(
            first,
            ExecutionFeedback(success=False, status_code=403, waf_detected=True),
        )
        self.assertGreaterEqual(feedback["detection_score"], 0.8)
        self.assertEqual(feedback["circuit_breaker"]["state"], "open")
        self.assertEqual(
            feedback["circuit_breaker"]["reason_code"], "detection_ceiling"
        )
        self.assertEqual(gate.budget_status()["requests_used"], 1)

        blocked = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.status, GateStatus.DENY)
        self.assertEqual(blocked.reason_code, "budget_exceeded")
        self.assertIn("detection score", " ".join(blocked.reasons))
        self.assertEqual(gate.budget_status()["requests_used"], 1)

        self.clock.advance(60)
        probe = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(probe.allowed)
        self.assertEqual(probe.circuit_breaker["state"], "half_open")
        self.assertTrue(probe.circuit_breaker["probe_in_flight"])
        self.assertEqual(gate.budget_status()["requests_used"], 2)

        in_flight = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(in_flight.allowed)
        self.assertEqual(in_flight.reason_code, "circuit_probe_in_flight")
        self.assertEqual(gate.budget_status()["requests_used"], 2)

        gate.record_feedback(
            probe,
            ExecutionFeedback(success=True, status_code=200),
        )
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "half_open")
        self.assertFalse(status["probe_in_flight"])
        self.assertEqual(status["reason_code"], "waiting_recovery")

        gate.record_feedback(
            probe,
            ExecutionFeedback(success=True, status_code=429),
        )
        self.assertEqual(gate.circuit_breaker_status()["state"], "open")
        self.assertEqual(
            gate.circuit_breaker_status()["reason_code"], "detection_ceiling"
        )

    def test_explicit_detection_score_estimate_trips_breaker_before_budget(self):
        gate = self.make_gate()
        denied = gate.evaluate(
            "PASSIVE",
            "RECON",
            target="example.com",
            detection_score=0.75,
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")
        self.assertEqual(gate.circuit_breaker_status()["state"], "open")
        self.assertEqual(gate.budget_status()["requests_used"], 0)

    def test_sustained_status_trip_cools_down_and_recovery_closes(self):
        gate = self.make_gate(budget=self.budget(detection_score_max=1.0))
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        gate.record_feedback(
            first,
            ExecutionFeedback(success=False, status_code=429),
        )
        self.assertEqual(gate.circuit_breaker_status()["state"], "closed")
        gate.record_feedback(
            first,
            ExecutionFeedback(success=False, status_code=503),
        )
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "open")
        self.assertEqual(status["reason_code"], "sustained_429_503")

        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "circuit_open")

        self.clock.advance(60)
        recovered = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(recovered.allowed)
        self.assertEqual(recovered.circuit_breaker["state"], "half_open")
        gate.record_feedback(
            recovered,
            ExecutionFeedback(success=True, status_code=200),
        )
        self.assertEqual(gate.circuit_breaker_status()["state"], "closed")

    def test_open_breaker_bypasses_cached_allow_decision(self):
        gate = self.make_gate()
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        cached = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(cached.cache_hit)
        gate.circuit_breaker.guard(
            detection_score=0.9,
            detection_ceiling=0.5,
            now=self.clock(),
        )
        denied = gate.evaluate(
            "PASSIVE",
            "RECON",
            target="example.com",
            detection_score=0.9,
        )
        self.assertFalse(denied.allowed)
        self.assertFalse(denied.cache_hit)
        self.assertEqual(denied.reason_code, "budget_exceeded")

    def test_copilot_suspension_resume_and_stop_across_gate(self):
        gate = self.make_gate(budget=self.budget(requests=5, detection_score_max=1.0))
        decisions = [
            gate.evaluate("PASSIVE", "RECON", target="example.com")
            for _ in range(4)
        ]
        self.assertTrue(all(item.allowed for item in decisions))
        self.assertEqual(gate.circuit_breaker_status()["state"], "suspended")
        blocked = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(blocked.reason_code, "branch_suspended")
        self.assertEqual(blocked.approval_status, "suspended")
        self.assertEqual(gate.budget_status()["requests_used"], 4)

        resumed = gate.resume_branch("alice", "reviewed remaining work")
        self.assertEqual(resumed["state"], "closed")
        final_action = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(final_action.allowed)
        self.assertEqual(gate.circuit_breaker_status()["state"], "stopped")
        stopped = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(stopped.allowed)
        self.assertEqual(stopped.reason_code, "budget_exceeded")
        self.assertEqual(stopped.authorization_source, "budget_exceeded")

        with self.assertRaises(CircuitBreakerStateError):
            gate.resume_branch("alice", "cannot restart exhausted budget")

    def test_autopilot_continues_at_80_and_requires_reset_after_stop(self):
        from _gate_fixtures import write_fixture_key, write_fixture_mandate
        from autonomy_mode import ModeController

        mission_dir = self.root / "mission"
        mission_dir.mkdir(parents=True, exist_ok=True)
        (mission_dir / "state.json").write_text(
            json.dumps(
                {
                    "mission_id": "msn_test_fixture",
                    "target": "https://example.com",
                    "goal": "RECON",
                    "status": "running",
                    "mandate_id": "mnd_test_fixture",
                    "branch_id": "main",
                }
            ),
            encoding="utf-8",
        )
        mandate_path = self.root / "mandate.json"
        key_path = write_fixture_key(self.root / "mandate.key")
        write_fixture_mandate(
            mandate_path, autonomy={"mode": "auto_pilot"}
        )
        mode = ModeController(
            mission_dir,
            mandate_path=mandate_path,
            mandate_key_path=key_path,
        )
        proposal = mode.prepare(
            "auto_pilot", actor="operator", reason="test auto switch"
        )
        mode.commit(
            proposal["proposal_hash"],
            confirm=proposal["proposal_hash"],
            actor="operator",
        )
        gate = self.make_gate(
            budget=self.budget(requests=5, detection_score_max=1.0),
            autonomy="auto_pilot",
            mandate=fixture_mandate(autonomy={"mode": "auto_pilot"}),
        )
        decisions = [
            gate.evaluate("PASSIVE", "RECON", target="example.com")
            for _ in range(5)
        ]
        self.assertTrue(all(item.allowed for item in decisions))
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "stopped")
        self.assertTrue(status["auto_pilot_continuing"])
        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")

        gate.reset_budget()
        self.assertEqual(gate.circuit_breaker_status()["state"], "closed")
        self.assertEqual(gate.budget_status()["requests_used"], 0)
        again = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(again.allowed)

    def test_branch_isolation_allows_other_branch_to_continue(self):
        audit_path = self.root / "gate-audit.jsonl"
        budget_path = self.root / "risk-budget.jsonl"
        branch_a = self.make_gate(
            budget=self.budget(branch_id="branch-a", path=budget_path),
            branch_id="branch-a",
            audit_path=audit_path,
        )
        branch_b = self.make_gate(
            budget=self.budget(branch_id="branch-b", path=budget_path),
            branch_id="branch-b",
            audit_path=audit_path,
        )
        first = branch_a.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        branch_a.record_feedback(
            first,
            ExecutionFeedback(success=False, status_code=403, waf_detected=True),
        )
        self.assertEqual(branch_a.circuit_breaker_status()["state"], "open")
        self.assertTrue(
            (self.root / "circuit-breaker-branch-a.json").exists()
        )
        self.assertFalse(
            (self.root / "circuit-breaker-branch-b.json").exists()
        )
        self.assertEqual(branch_b.circuit_breaker_status()["state"], "closed")
        other = branch_b.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(other.allowed)
        self.assertEqual(
            branch_b.budget_status()["requests_used"],
            1,
        )
        self.assertFalse(branch_a.evaluate("PASSIVE", "RECON", target="example.com").allowed)

    def test_gate_fails_closed_on_corrupt_breaker_state(self):
        state_path = self.root / "circuit-breaker-main.json"
        state_path.write_text("corrupt", encoding="utf-8")
        gate = self.make_gate()
        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.reason_code, "integrity_error")
        self.assertIn("Integrity-Error", " ".join(denied.reasons))
        self.assertEqual(gate.circuit_breaker_status()["state"], "integrity_error")
        self.assertEqual(gate.budget_status()["requests_used"], 0)
        with self.assertRaises(CircuitBreakerStateError):
            gate.resume_branch("alice", "corrupt state cannot resume")


class CircuitBreakerBudgetTests(unittest.TestCase):
    def test_detection_recovery_reservation_is_marked_and_replays(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "risk-budget.jsonl"
            budget = RiskBudget(
                mission_id="msn",
                branch_id="main",
                limits=BudgetLimits(
                    requests=10,
                    concurrency=2,
                    detection_score_max=0.5,
                    destructive_potential=1.0,
                ),
                path=path,
                policy_version="0.1.0",
                mandate_id="mnd",
            )
            budget.update_detection_score(0.8, reason="test")
            with self.assertRaises(BudgetExceeded):
                budget.check(requests=1, concurrency=1, detection_score=0.8)
            self.assertTrue(
                budget.can_reserve(
                    requests=1,
                    concurrency=1,
                    detection_score=0.8,
                    allow_detection_recovery=True,
                )
            )
            reservation = budget.reserve(
                requests=1,
                concurrency=1,
                detection_score=0.8,
                allow_detection_recovery=True,
                action="recovery.probe",
            )
            budget.release(reservation.reservation_id, reason="test_done")

            reloaded = RiskBudget(
                mission_id="msn",
                branch_id="main",
                limits=BudgetLimits(
                    requests=10,
                    concurrency=2,
                    detection_score_max=0.5,
                    destructive_potential=1.0,
                ),
                path=path,
                policy_version="0.1.0",
                mandate_id="mnd",
            )
            self.assertEqual(reloaded.status()["state"], "ok")
            self.assertEqual(reloaded.status()["requests_reserved"], 0)
            self.assertTrue(
                reloaded.can_reserve(
                    requests=1,
                    concurrency=1,
                    detection_score=0.8,
                    allow_detection_recovery=True,
                )
            )
            self.assertFalse(
                reloaded.can_reserve(
                    requests=1,
                    concurrency=1,
                    detection_score=0.8,
                )
            )

    def test_recovery_flag_rejects_non_boolean_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            budget = RiskBudget(
                mission_id="msn",
                branch_id="main",
                limits=BudgetLimits(requests=5, concurrency=1),
                path=Path(tmp) / "risk-budget.jsonl",
            )
            for operation in (budget.check, budget.reserve, budget.consume):
                with self.assertRaises(Exception):
                    operation(requests=1, allow_detection_recovery="yes")


class CircuitBreakerMissionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.clock.now = datetime.now(timezone.utc)

    def make_gate(self):
        budget = RiskBudget(
            mission_id="msn_test_fixture",
            branch_id="main",
            limits=BudgetLimits(
                requests=5,
                concurrency=2,
                detection_score_max=1.0,
                destructive_potential=1.0,
            ),
            path=self.root / "mission" / "risk-budget.jsonl",
            policy_version="0.1.0",
            clock=self.clock,
            mandate_id="mnd_test_fixture",
        )
        return RiskGate(
            manager=RiskManager(),
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.root / "mission" / "gate-audit.jsonl"),
            approval_ledger_path=str(self.root / "mission" / "approvals.jsonl"),
            mandate=fixture_mandate(),
            mandate_key=FIXTURE_KEY,
            risk_budget=budget,
            clock=self.clock,
            quick_approval_prompt=lambda request: True,
        )

    def controller(self, gate):
        return MissionController(
            target="https://example.com",
            out_dir=self.root,
            goal="RECON",
            gate=gate,
            planner=Planner(ActionRegistry()),
            executor=EmptyExecutor(),
            interactive=False,
            max_iterations=3,
            approve_plan=True,
        )

    def test_mission_sync_suspends_reports_and_resumes_closed_branch(self):
        gate = self.make_gate()
        controller = self.controller(gate)
        gate.circuit_breaker.sync_budget(
            {
                "requests_limit": 5,
                "requests_committed": 4,
                "requests_remaining": 1,
            },
            autonomy_mode="co_pilot",
            now=self.clock(),
        )
        state = controller._load_state()
        self.assertFalse(controller._sync_circuit_state(state))
        self.assertEqual(state.status, "suspended")
        self.assertEqual(state.branch_state, "suspended")
        self.assertEqual(state.suspension["reason_code"], "budget_suspended_80")
        self.assertTrue(
            any(
                item.get("reason_code") == "branch_suspended"
                for item in state.operator_notices
            )
        )
        summary = build_summary(state)
        self.assertIn("## Circuit Breaker & Suspension", summary)
        self.assertIn("budget_suspended_80", summary)
        self.assertIn("4/5", summary)
        self.assertIn("1", summary)
        controller._save_state(state)
        blocked = controller.run()
        self.assertEqual(blocked.status, "suspended")
        self.assertEqual(blocked.branch_state, "suspended")
        self.assertEqual(controller.executor.calls, [])

        gate.resume_branch("alice", "reviewed budget")
        self.assertEqual(state.status, "suspended")
        resumed = controller.run()
        self.assertEqual(resumed.status, "done")
        self.assertEqual(resumed.branch_state, "active")
        self.assertIsNone(resumed.suspension)

    def test_resume_branch_clears_operator_blockers_and_pending_approval(self):
        gate = self.make_gate()
        controller = self.controller(gate)
        gate.circuit_breaker.sync_budget(
            {
                "requests_limit": 5,
                "requests_committed": 4,
                "requests_remaining": 1,
            },
            autonomy_mode="co_pilot",
            now=self.clock(),
        )
        state = controller._load_state()
        controller._sync_circuit_state(state)
        state.pending_approval_id = "approval-1"
        state.pending_action = "SCAN"
        state.stop_reason = "suspended"
        controller._save_state(state)

        resumed = controller.resume_branch(
            "alice",
            "reviewed 80% budget",
            state=state,
        )
        self.assertEqual(resumed.status, "running")
        self.assertEqual(resumed.branch_state, "active")
        self.assertIsNone(resumed.suspension)
        self.assertEqual(resumed.pending_approval_id, "")
        self.assertEqual(resumed.pending_action, "")
        self.assertEqual(resumed.stop_reason, "")
        self.assertEqual(
            gate.circuit_breaker_status()["reason_code"],
            "operator_resumed",
        )
        self.assertTrue(controller._sync_circuit_state(resumed))
        self.assertEqual(resumed.branch_state, "active")

    def test_budget_exhaustion_maps_to_stopped_mission_status(self):
        gate = self.make_gate()
        controller = self.controller(gate)
        gate.circuit_breaker.sync_budget(
            {
                "requests_limit": 5,
                "requests_committed": 5,
                "requests_remaining": 0,
            },
            autonomy_mode="co_pilot",
            now=self.clock(),
        )
        state = controller._load_state()
        self.assertFalse(controller._sync_circuit_state(state))
        self.assertEqual(state.status, "budget_exhausted")
        self.assertEqual(state.branch_state, "stopped")
        self.assertEqual(state.suspension["reason_code"], "budget_exhausted_100")
        summary = build_summary(state)
        self.assertIn("budget_exhausted_100", summary)
        self.assertIn("5/5", summary)

    def test_feedback_integrity_error_halts_before_terminal_action_completes(self):
        gate = self.make_gate()
        controller = self.controller(gate)
        gate_ref = gate

        class CorruptOnTerminalExecutor(EmptyExecutor):
            def execute(self, spec):
                result = super().execute(spec)
                if spec.terminal:
                    gate_ref.circuit_breaker_status = lambda: {
                        "branch_id": "main",
                        "state": "integrity_error",
                        "integrity_error": "corrupt circuit state",
                    }
                return result

        controller.executor = CorruptOnTerminalExecutor()
        state = controller.run()
        self.assertEqual(
            controller.executor.calls,
            [
                "recon.surface",
                "scan.discovery",
                "vuln.assess",
                "report.generate",
            ],
        )
        self.assertEqual(state.status, "halted")
        self.assertEqual(state.branch_state, "integrity_error")
        self.assertTrue(state.safe_mode)
        self.assertIn("Integrity-Error", state.stop_reason)
        self.assertIsNotNone(state.finished_at)

    def test_mission_report_sanitizes_breaker_reason_table_cells(self):
        state = MissionState(
            mission_id="msn",
            target="example.com",
            out_dir=str(self.root),
            goal="RECON",
            circuit_breaker={
                "state": "open",
                "reason": "line1\n| injected | " + "x" * 50,
                "reason_code": "detection_ceiling",
                "budget_remaining": 2,
                "budget_committed": 4,
                "budget_limit": 6,
            },
        )
        summary = build_summary(state)
        self.assertNotIn("line1\n|", summary)
        self.assertIn("line1 \\| injected \\|", summary)
        self.assertIn("detection_ceiling", summary)


if __name__ == "__main__":
    unittest.main()
