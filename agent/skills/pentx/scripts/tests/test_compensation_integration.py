#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from action_executor import ActionExecutor
from action_journal import (
    ActionJournal,
    COMPENSATED,
    COMPENSATION_FAILED,
    COMPENSATION_EVENT,
    DECISION_EVENT,
    DENIED,
    SETTLEMENT_EVENT,
    SIMULATED,
)
from action_registry import ActionRegistry
from compensation import (
    ENGAGEMENT_MODES,
    CompensationController,
    CompensationPlan,
    CompensationPlanInvalid,
    CompensationPlanRequired,
    normalize_engagement_mode,
)
from destruction_policy import default_destruction_policy
from execution_policy import AdaptiveDirective, ExecutionMode, ImpactClass
from risk_gate import (
    ExecutionProfile,
    GateDecision,
    GateStatus,
    validate_compensation_decision,
)
from run_context import PhaseAuthorization
from test_compensation import FakeAdapter, FakeBreaker


def make_plan(**overrides):
    values = {
        "compensation_id": "comp-exec-1",
        "action_id": "EXPLOIT_OTHER",
        "strategy": "rollback",
        "snapshot_ref": "snapshot://1",
        "restore_ref": "restore://1",
        "verify_ref": "verify://1",
        "timeout_seconds": 1.0,
        "expected_state_hash": "a" * 64,
        "possible": True,
        "notes": "integration test",
    }
    values.update(overrides)
    return CompensationPlan(**values)


class FakeContext:
    def __init__(self, decision):
        self.decision = decision
        self.goal = "ASSESS"
        self.directive = None
        self.scope = ["https://example.com"]
        self._metadata = {}
        self._intrusive = None

    def set_execution_metadata(self, **kwargs):
        self._metadata.update(kwargs)
        if kwargs.get("scope"):
            self.scope = list(kwargs["scope"])

    def execution_metadata(self):
        return dict(self._metadata)

    def grant_intrusive_authorization(self, **kwargs):
        self._intrusive = {"granted": True, **kwargs}

    def clear_intrusive_authorization(self):
        self._intrusive = None

    def intrusive_authorization(self):
        return dict(self._intrusive) if self._intrusive else None

    def for_phase(self, phase):
        return self

    def authorize_phase(self, action, label=None, *, phase=None, **kwargs):
        return PhaseAuthorization(True, decision=self.decision)

    def set_directive(self, directive):
        self.directive = directive

    def runtime_directive(self):
        return self.directive

    def runtime_profile(self):
        if self.directive is None:
            return None
        if (self.directive.constraints or {}).get("apply_profile"):
            return self.directive.profile
        return None


class CompensationExecutorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)
        self.spec = ActionRegistry().get("exploit.validate")
        self.profile = ExecutionProfile(
            level=6.0,
            tier="Medium",
            concurrency=1,
            rate_limit=2.0,
            timeout=20,
            payload_depth="standard",
            validation_level="poc",
            reporting_level="detailed",
        )
        self.destruction_profile = default_destruction_policy().profile_for(
            "EXPLOIT_OTHER"
        )
        self.journal = ActionJournal(
            self.out / "mission" / "actions.jsonl",
            mission_id="comp-exec-test",
        )

    def _executor(
        self, *, dry_run=False, plans=None, controller=None, engagement_mode=None
    ):
        directive = AdaptiveDirective(
            mode=ExecutionMode.EXECUTE,
            profile=self.profile,
            impact_class=ImpactClass.DEGRADING,
            retry_budget=0,
            constraints={"apply_profile": True, "dry_run": dry_run},
        )
        decision = SimpleNamespace(
            profile=self.profile,
            directive=directive,
            mode=ExecutionMode.EXECUTE,
            impact_class=ImpactClass.DEGRADING,
            operator_notice="",
            status=SimpleNamespace(value="allow"),
            canonical_tier="High",
            authorization_tier=2,
            destruction_profile=self.destruction_profile,
        )
        context = FakeContext(decision)
        executor = ActionExecutor(
            "https://example.com",
            self.out,
            "https://example.com",
            context,
            compensation_controller=controller,
            compensation_plans=plans,
            engagement_mode=engagement_mode,
        )
        executor.set_journal(self.journal)
        return executor

    def test_compensated_execution_runs_capture_action_restore_verify(self):
        events = []

        class OrderedAdapter(FakeAdapter):
            def capture(self, plan, target):
                events.append("capture")
                return super().capture(plan, target)

            def restore(self, plan, snapshot, target):
                events.append("restore")
                return super().restore(plan, snapshot, target)

            def verify(self, plan, target, expected_hash):
                events.append("verify")
                return super().verify(plan, target, expected_hash)

        adapter = OrderedAdapter()
        controller = CompensationController(adapter, journal=self.journal)
        executor = self._executor(
            plans={"EXPLOIT_OTHER": make_plan()}, controller=controller
        )
        executor._run_phase = lambda spec: events.append("action")

        result = executor.execute(self.spec)

        self.assertEqual(events, ["capture", "action", "restore", "verify"])
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.to_dict()["outcome"], COMPENSATED)
        self.assertIsNotNone(result.compensation)
        self.assertEqual(result.compensation.status, COMPENSATED)
        self.assertTrue(result.compensation.verified)
        self.assertFalse(result.blocked)
        replayed = self.journal.replay()
        self.assertEqual(replayed[-1]["event_type"], SETTLEMENT_EVENT)
        self.assertEqual(replayed[-1]["status"], COMPENSATED)
        self.assertEqual(
            replayed[-1]["details"]["compensation_status"], COMPENSATED
        )
        self.assertEqual(
            replayed[-1]["details"]["compensation_plan_hash"],
            make_plan().plan_hash,
        )
        comp_events = [
            e for e in replayed if e["event_type"] == COMPENSATION_EVENT
        ]
        self.assertEqual([e["phase"] for e in comp_events], ["before", "after"])

    def test_missing_plan_refuses_before_execution(self):
        controller = CompensationController(FakeAdapter())
        executor = self._executor(plans={}, controller=controller)
        called = []
        executor._run_phase = lambda spec: called.append(spec)

        result = executor.execute(self.spec)

        self.assertEqual(called, [])
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.to_dict()["outcome"], DENIED)
        self.assertTrue(result.blocked)
        self.assertEqual(result.reason_code, "compensation_plan_required")
        replayed = self.journal.replay()
        self.assertEqual(replayed[-1]["status"], DENIED)
        self.assertEqual(
            replayed[-1]["details"]["reason_code"], "compensation_plan_required"
        )

    def test_invalid_plan_refuses_before_execution(self):
        controller = CompensationController(FakeAdapter())
        executor = self._executor(
            plans={"EXPLOIT_OTHER": make_plan(action_id="DATA_ACCESS")},
            controller=controller,
        )
        called = []
        executor._run_phase = lambda spec: called.append(spec)

        result = executor.execute(self.spec)

        self.assertEqual(called, [])
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.reason_code, "compensation_invalid")

    def test_simulation_skips_action_but_completes_contract(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter)
        executor = self._executor(
            dry_run=True,
            plans={"EXPLOIT_OTHER": make_plan(timeout_seconds=10.0)},
            controller=controller,
        )
        called = []
        executor._run_phase = lambda spec: called.append(spec)

        result = executor.execute(self.spec)

        self.assertEqual(called, [])
        self.assertEqual(adapter.calls, [])
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.to_dict()["outcome"], SIMULATED)
        self.assertEqual(result.attempts, 0)
        self.assertEqual(result.compensation.status, SIMULATED)
        replayed = self.journal.replay()
        self.assertEqual(replayed[-1]["status"], SIMULATED)
        self.assertEqual(replayed[-1]["details"]["compensation_status"], SIMULATED)

    def test_compensation_failure_marks_result_and_suspends_branch(self):
        adapter = FakeAdapter(restore_result={"restored": False})
        breaker = FakeBreaker()
        controller = CompensationController(adapter, circuit_breaker=breaker)
        executor = self._executor(
            plans={"EXPLOIT_OTHER": make_plan()}, controller=controller
        )
        executor._run_phase = lambda spec: None

        result = executor.execute(self.spec)

        self.assertEqual(result.status, COMPENSATION_FAILED)
        self.assertEqual(result.to_dict()["outcome"], COMPENSATION_FAILED)
        self.assertTrue(result.blocked)
        self.assertEqual(result.reason_code, "restore_failed")
        self.assertTrue(result.compensation.failed)
        self.assertEqual(breaker.state, "suspended")
        self.assertTrue(breaker.calls)
        replayed = self.journal.replay()
        self.assertEqual(replayed[-1]["status"], COMPENSATION_FAILED)
        self.assertEqual(
            replayed[-1]["details"]["compensation_status"],
            COMPENSATION_FAILED,
        )

    def test_capture_failure_refuses_action_and_marks_compensation_failed(self):
        adapter = FakeAdapter(capture_result={"snapshot_ref": "", "state_hash": ""})
        controller = CompensationController(adapter)
        executor = self._executor(
            plans={"EXPLOIT_OTHER": make_plan()}, controller=controller
        )
        called = []
        executor._run_phase = lambda spec: called.append(spec)

        result = executor.execute(self.spec)

        self.assertEqual(called, [])
        self.assertEqual(result.status, COMPENSATION_FAILED)
        self.assertTrue(result.blocked)
        self.assertFalse(result.compensation.verified)
        self.assertEqual(
            self.journal.replay()[-1]["status"], COMPENSATION_FAILED
        )

    def test_action_error_is_preserved_while_compensation_runs(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter)
        executor = self._executor(
            plans={"EXPLOIT_OTHER": make_plan()}, controller=controller
        )

        def fail(spec):
            raise RuntimeError("action exploded")

        executor._run_phase = fail
        result = executor.execute(self.spec)

        self.assertEqual(result.status, "error")
        self.assertIn("action exploded", result.error)
        self.assertIsNotNone(result.compensation)
        self.assertEqual(result.compensation.status, COMPENSATED)
        self.assertEqual(len(adapter.calls), 3)
        self.assertEqual(self.journal.replay()[-1]["status"], "Failed")


    def test_lab_engagement_mode_bypasses_plan_and_audits_intrusive_grant(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter, journal=self.journal)
        executor = self._executor(
            plans={}, controller=controller, engagement_mode="lab"
        )
        seen = []
        executor._run_phase = lambda spec: seen.append(
            executor.context.intrusive_authorization()
        )

        result = executor.execute(self.spec)

        self.assertEqual(result.status, "completed")
        self.assertFalse(result.blocked)
        self.assertEqual(adapter.calls, [])
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0]["granted"])
        self.assertEqual(seen[0]["mode"], "engagement_mode")
        self.assertEqual(seen[0]["engagement_mode"], "lab")
        self.assertEqual(seen[0]["scope"], ["https://example.com"])
        self.assertIsNone(executor.context.intrusive_authorization())
        events = self.journal.replay()
        decision = events[0]
        self.assertEqual(decision["details"]["engagement_mode"], "lab")
        self.assertEqual(
            decision["details"]["authorization_mode"], "engagement_mode"
        )
        self.assertEqual(decision["details"]["mission_id"], "comp-exec-test")
        self.assertEqual(decision["details"]["action_id"], self.spec.action_id)
        self.assertEqual(
            decision["details"]["scope"], ["https://example.com"]
        )
        settlement = events[-1]
        self.assertEqual(settlement["details"]["engagement_mode"], "lab")
        self.assertEqual(
            settlement["details"]["authorization_mode"], "engagement_mode"
        )

    def test_client_engagement_mode_without_plan_refuses_with_audit(self):
        controller = CompensationController(FakeAdapter())
        executor = self._executor(
            plans={}, controller=controller, engagement_mode="client"
        )
        called = []
        executor._run_phase = lambda spec: called.append(spec)

        result = executor.execute(self.spec)

        self.assertEqual(called, [])
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.reason_code, "compensation_plan_required")
        details = self.journal.replay()[-1]["details"]
        self.assertEqual(details["engagement_mode"], "client")
        self.assertEqual(details["mission_id"], "comp-exec-test")
        self.assertEqual(details["action_id"], self.spec.action_id)
        self.assertNotIn("authorization_mode", details)

    def test_invalid_engagement_mode_refuses_before_execution(self):
        executor = self._executor(plans={}, engagement_mode="bogus")
        called = []
        executor._run_phase = lambda spec: called.append(spec)

        result = executor.execute(self.spec)

        self.assertEqual(called, [])
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.reason_code, "engagement_mode_invalid")

    def test_engagement_mode_vocabulary_is_client_lab_ctf(self):
        self.assertEqual(ENGAGEMENT_MODES, ("client", "lab", "ctf"))
        self.assertEqual(normalize_engagement_mode(" LAB "), "lab")
        for removed in ("internal", "adhoc", "bogus"):
            with self.subTest(mode=removed):
                with self.assertRaises(CompensationPlanInvalid):
                    normalize_engagement_mode(removed)

    def test_uppercase_engagement_mode_is_normalized_in_audit_and_grant(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter, journal=self.journal)
        executor = self._executor(
            plans={}, controller=controller, engagement_mode=" LAB "
        )
        seen = []
        executor._run_phase = lambda spec: seen.append(
            executor.context.intrusive_authorization()
        )

        result = executor.execute(self.spec)

        self.assertEqual(result.status, "completed")
        self.assertEqual(seen[0]["engagement_mode"], "lab")
        self.assertEqual(
            executor.context.execution_metadata()["engagement_mode"], "lab"
        )
        self.assertEqual(
            self.journal.replay()[0]["details"]["engagement_mode"], "lab"
        )

    def test_plan_with_engagement_mode_audits_and_grants_intrusive(self):
        adapter = FakeAdapter()
        controller = CompensationController(adapter, journal=self.journal)
        executor = self._executor(
            plans={"EXPLOIT_OTHER": make_plan()},
            controller=controller,
            engagement_mode="client",
        )
        seen = []
        executor._run_phase = lambda spec: seen.append(
            executor.context.intrusive_authorization()
        )

        result = executor.execute(self.spec)

        self.assertEqual(result.status, "completed")
        self.assertEqual(len(adapter.calls), 3)
        self.assertEqual(seen[0]["mode"], "compensation_plan")
        self.assertEqual(seen[0]["engagement_mode"], "client")
        self.assertIsNone(executor.context.intrusive_authorization())
        details = self.journal.replay()[0]["details"]
        self.assertEqual(details["engagement_mode"], "client")
        self.assertEqual(details["authorization_mode"], "compensation_plan")


class GateCompensationBindingTests(unittest.TestCase):
    def setUp(self):
        self.profile = default_destruction_policy().profile_for("EXPLOIT_OTHER")

    def _decision(self):
        return GateDecision(
            status=GateStatus.ALLOW,
            verdict=SimpleNamespace(
                action="EXPLOIT_OTHER",
                goal="ASSESS",
                composite=1.0,
                intensity=1.0,
                applied_tier=SimpleNamespace(value="High"),
            ),
            profile=ExecutionProfile(
                level=6.0,
                tier="Medium",
                concurrency=1,
                rate_limit=2.0,
                timeout=20,
                payload_depth="standard",
                validation_level="poc",
                reporting_level="detailed",
            ),
            level=0.0,
            authorization_source="test",
            reasons=[],
            audit_id="audit-1",
            operator_grant={},
            destruction_profile=self.profile,
            compensation_possible=True,
        )

    def test_gate_decision_binds_plan_hash_and_verifies_tier(self):
        decision = self._decision()
        with self.assertRaises(CompensationPlanRequired):
            validate_compensation_decision(decision, None)
        plan = make_plan()
        resolved = validate_compensation_decision(decision, plan)
        self.assertEqual(resolved.plan_hash, plan.plan_hash)
        self.assertEqual(decision.compensation_plan_hash, plan.plan_hash)
        self.assertTrue(decision.compensation_possible)
        payload = decision.to_dict()
        self.assertEqual(payload["compensation_plan_hash"], plan.plan_hash)
        self.assertTrue(payload["compensation_possible"])


if __name__ == "__main__":
    unittest.main()


from test_destructive_gate import GateFixture, tier2_actions


class DestructiveGateCompensationPlanTests(GateFixture):
    def test_request_and_evaluation_bind_plan_hash(self):
        plan = make_plan(
            compensation_id="comp-batch-1", action_id="CONFIG_CHANGE"
        )
        gate = self.make_gate(compensation_plans={"CONFIG_CHANGE": plan})
        request = self.make_request(gate=gate)
        gate.request_batch(request, now=self.now)
        pending = gate.evaluate_batch(request, now=self.now)
        self.assertEqual(pending.status, "suspended")
        self.assertEqual(
            pending.compensation_plan_hashes,
            {"CONFIG_CHANGE": plan.plan_hash},
        )
        self.assertEqual(
            pending.actions[0].compensation_plan_hash, plan.plan_hash
        )
        self.assertEqual(
            pending.to_dict()["compensation_plan_hashes"],
            {"CONFIG_CHANGE": plan.plan_hash},
        )
        self.assertEqual(
            pending.to_dict()["actions"][0]["compensation_plan_hash"],
            plan.plan_hash,
        )

    def test_missing_required_plan_is_rejected_before_approval(self):
        gate = self.make_gate(compensation_plans={})
        with self.assertRaises(CompensationPlanRequired):
            self.make_request(gate=gate)

    def test_invalid_mapping_plan_is_rejected_on_request_batch(self):
        plan = make_plan(
            compensation_id="comp-batch-2", action_id="DATA_ACCESS"
        )
        gate = self.make_gate(compensation_plans={"CONFIG_CHANGE": plan})
        payload = self.make_request().to_dict()
        with self.assertRaises(CompensationPlanInvalid):
            gate.request_batch(payload, now=self.now)

    def test_resolver_is_used_for_plan_lookup(self):
        plan = make_plan(
            compensation_id="comp-batch-3", action_id="CONFIG_CHANGE"
        )
        seen = []

        def resolver(action_id):
            seen.append(action_id)
            return {"CONFIG_CHANGE": plan}.get(action_id)

        gate = self.make_gate(compensation_plans=resolver)
        request = self.make_request(gate=gate)
        self.assertIn("CONFIG_CHANGE", seen)
        gate.request_batch(request, now=self.now)
        pending = gate.evaluate_batch(request, now=self.now)
        self.assertEqual(pending.compensation_plan_hashes["CONFIG_CHANGE"], plan.plan_hash)
