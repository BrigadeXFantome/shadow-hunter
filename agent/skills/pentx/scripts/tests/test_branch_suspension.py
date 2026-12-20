#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import (
    FIXTURE_KEY,
    fixture_mandate,
    write_fixture_key,
    write_fixture_mandate,
)
from action_executor import ActionResult
from action_registry import ActionRegistry
from circuit_breaker import (
    BranchCircuitBreaker,
    CircuitBreakerStateError,
    SuspensionReason,
)
from compensation import CompensationController
from destructive_window import create_destructive_window
from mandate import load_mandate, verify_mandate
from mandate_evolution import (
    apply_amendment,
    authorize_amendment,
    propose_budget_adjustment,
    propose_scope_exclusion,
    propose_scope_extension,
    propose_tier_escalation,
)
from mission import MissionController
from mission_report import build_summary
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate
from test_compensation import FakeAdapter, make_plan, make_profile


LAB_THEME = "authorized-lab-validation"
AUTONOMY_ON = {
    "mode": "auto_pilot",
    "auto_approval": {
        "scope_extension_within_root": True,
        "tier_escalation_within_max": True,
        "budget_adjustment_within_20_percent": True,
    },
}


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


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


class BranchSuspensionFixture(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.key_path = write_fixture_key(self.root / "mandate.key")
        self.mandate_path = self.root / "mandate.json"

    def make_gate(self, *, branch_id="main", mandate_path=None, **overrides):
        values = {
            "manager": RiskManager(),
            "operator_grant": OperatorGrant(),
            "audit": GateAudit(self.root / f"gate-audit-{branch_id}.jsonl"),
            "approval_ledger_path": str(
                self.root / "mission" / f"approvals-{branch_id}.jsonl"
            ),
            "branch_id": branch_id,
            "clock": self.clock,
            "quick_approval_prompt": lambda request: True,
            "risk_budget_path": str(self.root / f"risk-budget-{branch_id}.json"),
        }
        if mandate_path is not None:
            values["mandate_path"] = mandate_path
            values["mandate_key_path"] = self.key_path
        else:
            values["mandate"] = fixture_mandate()
            values["mandate_key"] = FIXTURE_KEY
        values.update(overrides)
        return RiskGate(**values)

    def controller(self, gate=None):
        return MissionController(
            target="https://example.com",
            out_dir=self.root / "out",
            goal="RECON",
            gate=gate,
            planner=Planner(ActionRegistry()),
            executor=EmptyExecutor(),
            interactive=False,
            max_iterations=1,
            approve_plan=True,
        )

    def apply(self, raw, proposal, *, decided_by="operator"):
        approved = authorize_amendment(
            raw,
            proposal,
            decided_by=decided_by,
            reason="test approval",
            now=self.clock.now,
        )
        return apply_amendment(
            raw,
            approved,
            key_path=self.key_path,
            persist_path=self.mandate_path,
            now=self.clock.now,
        )

    def audit_events(self, gate):
        path = gate.audit.path
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]


class BranchSuspensionLifecycleTests(BranchSuspensionFixture):
    def test_scope_extension_suspends_locally_and_resume_requires_fresh_gate(self):
        write_fixture_mandate(self.mandate_path)
        gate = self.make_gate(
            branch_id="scope-branch", mandate_path=self.mandate_path
        )
        self.assertTrue(
            gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        raw = load_mandate(self.mandate_path)
        proposal = propose_scope_extension(
            raw,
            "api.example.com",
            justification="discovered during recon",
            now=self.clock.now,
        )
        changed = self.apply(raw, proposal)
        self.assertIn(
            "api.example.com",
            [item["value"] for item in changed["scope_roots"]],
        )

        gate.refresh_mandate()
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "suspended")
        self.assertEqual(status["reason_code"], "scope_extension")
        self.assertEqual(status["scope"], "branch:scope-branch")
        self.assertIsNotNone(status["suspended_at"])
        self.assertIn("fresh gate evaluation", status["action_required"])
        self.assertTrue(status["suspended"])

        blocked = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(blocked.reason_code, "branch_suspended")
        self.assertEqual(blocked.approval_status, "suspended")

        suspended_events = [
            item
            for item in self.audit_events(gate)
            if item.get("event") == "branch_suspended"
        ]
        self.assertEqual(len(suspended_events), 1)
        event = suspended_events[0]
        self.assertEqual(event["branch_id"], "scope-branch")
        self.assertEqual(event["reason_code"], "scope_extension")
        self.assertEqual(event["scope"], "branch:scope-branch")
        self.assertEqual(event["suspended_at"], status["suspended_at"])
        self.assertEqual(event["action_required"], status["action_required"])
        self.assertEqual(event["suspension_reason"], "scope_extension")

        resumed = gate.resume_branch("alice", "reviewed scope extension")
        self.assertEqual(resumed["state"], "closed")
        self.assertEqual(resumed["reason_code"], "operator_resumed")
        allowed = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(allowed.allowed)

    def test_tier_escalation_and_scope_exclusion_use_typed_reasons(self):
        write_fixture_mandate(self.mandate_path, tier_limits={"max_tier": 1})
        gate = self.make_gate(
            branch_id="tier-branch", mandate_path=self.mandate_path
        )
        self.assertTrue(
            gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        raw = load_mandate(self.mandate_path)
        tier = propose_tier_escalation(
            raw, 3, justification="pivot to tier 3", now=self.clock.now
        )
        self.apply(raw, tier)
        gate.refresh_mandate()
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "suspended")
        self.assertEqual(status["reason_code"], "tier_escalation")
        self.assertEqual(status["scope"], "branch:tier-branch")
        blocked = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertEqual(blocked.reason_code, "branch_suspended")

        write_fixture_mandate(self.mandate_path)
        exclusion_gate = self.make_gate(
            branch_id="exclusion-branch", mandate_path=self.mandate_path
        )
        self.assertTrue(
            exclusion_gate.evaluate(
                "PASSIVE", "RECON", target="example.com"
            ).allowed
        )
        raw = load_mandate(self.mandate_path)
        exclusion = propose_scope_exclusion(
            raw,
            "other.test",
            reason="operator quarantine",
            now=self.clock.now,
        )
        self.apply(raw, exclusion)
        exclusion_gate.refresh_mandate()
        exclusion_status = exclusion_gate.circuit_breaker_status()
        self.assertEqual(exclusion_status["state"], "suspended")
        self.assertEqual(exclusion_status["reason_code"], "scope_changed")
        self.assertIn("exclusions", exclusion_status["reason"])

    def test_mandate_change_during_evaluation_denies_and_suspends(self):
        write_fixture_mandate(self.mandate_path)
        gate = self.make_gate(
            branch_id="live-mandate", mandate_path=self.mandate_path
        )
        self.assertTrue(
            gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        raw = load_mandate(self.mandate_path)
        proposal = propose_scope_extension(
            raw,
            "extra.example.com",
            justification="scope changed during mission",
            now=self.clock.now,
        )
        self.apply(raw, proposal, decided_by="operator")
        blocked = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason_code, "branch_suspended")
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "suspended")
        self.assertEqual(status["reason_code"], "scope_extension")

    def test_generic_mandate_change_and_policy_change_suspend(self):
        write_fixture_mandate(self.mandate_path)
        gate = self.make_gate(
            branch_id="mandate-branch", mandate_path=self.mandate_path
        )
        self.assertTrue(
            gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        raw = load_mandate(self.mandate_path)
        budget = propose_budget_adjustment(
            raw,
            requests=110000,
            justification="larger discovered surface",
            now=self.clock.now,
        )
        self.apply(raw, budget)
        gate.refresh_mandate()
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "suspended")
        self.assertEqual(status["reason_code"], "mandate_changed")
        self.assertIn("nonce", status["reason"])
        self.assertEqual(status["scope"], "branch:mandate-branch")

        policy_gate = self.make_gate(branch_id="policy-branch")
        self.assertTrue(
            policy_gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        policy_gate.manager.require_attestation = True
        denied = policy_gate.evaluate(
            "PASSIVE", "RECON", target="example.com"
        )
        self.assertFalse(denied.allowed)
        policy_status = policy_gate.circuit_breaker_status()
        self.assertEqual(policy_status["state"], "suspended")
        self.assertEqual(policy_status["reason_code"], "policy_changed")
        self.assertEqual(policy_status["scope"], "branch:policy-branch")
        with self.assertRaises(CircuitBreakerStateError):
            policy_gate.resume_branch("alice", "policy needs new mandate")

    def test_auto_pilot_within_root_scope_change_stays_active_but_tier_change_suspends(self):
        write_fixture_mandate(
            self.mandate_path,
            tier_limits={"max_tier": 2},
            autonomy=AUTONOMY_ON,
        )
        gate = self.make_gate(
            branch_id="auto-branch", mandate_path=self.mandate_path
        )
        self.assertTrue(
            gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        raw = load_mandate(self.mandate_path)
        extension = propose_scope_extension(
            raw,
            "api.example.com",
            justification="within existing root",
            now=self.clock.now,
        )
        changed = self.apply(raw, extension, decided_by="auto")
        gate.refresh_mandate()
        self.assertEqual(gate.circuit_breaker_status()["state"], "closed")
        self.assertIn(
            "api.example.com",
            [item["value"] for item in changed["scope_roots"]],
        )

        raw = load_mandate(self.mandate_path)
        tier = propose_tier_escalation(
            raw, 3, justification="auto-approved tier ceiling", now=self.clock.now
        )
        self.apply(raw, tier, decided_by="auto")
        gate.refresh_mandate()
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "suspended")
        self.assertEqual(status["reason_code"], "tier_escalation")

    def test_branches_are_isolated_and_suspension_persists_after_restart(self):
        gate_a = self.make_gate(branch_id="branch-a")
        gate_b = self.make_gate(branch_id="branch-b")
        gate_a.suspend_branch(
            SuspensionReason.SCOPE_EXTENSION,
            "scope extension requires review",
            scope="branch:branch-a target:new.test",
        )
        a_status = gate_a.circuit_breaker_status()
        self.assertEqual(a_status["state"], "suspended")
        self.assertEqual(a_status["reason_code"], "scope_extension")
        self.assertEqual(
            a_status["scope"], "branch:branch-a target:new.test"
        )
        self.assertFalse(
            gate_a.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        allowed_b = gate_b.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(allowed_b.allowed)
        self.assertEqual(gate_b.circuit_breaker_status()["state"], "closed")
        self.assertFalse(
            (self.root / "circuit-breaker-branch-b.json").exists()
        )

        reloaded_a = self.make_gate(branch_id="branch-a")
        restored = reloaded_a.circuit_breaker_status()
        self.assertEqual(restored["state"], "suspended")
        self.assertEqual(restored["reason_code"], "scope_extension")
        self.assertEqual(restored["scope"], a_status["scope"])
        self.assertEqual(restored["suspended_at"], a_status["suspended_at"])
        self.assertEqual(
            restored["action_required"], a_status["action_required"]
        )
        self.assertFalse(
            reloaded_a.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )
        self.assertEqual(
            self.make_gate(branch_id="branch-b").circuit_breaker_status()["state"],
            "closed",
        )
        reloaded_a.resume_branch("alice", "reviewed extension")
        self.assertTrue(
            reloaded_a.evaluate(
                "PASSIVE", "RECON", target="example.com"
            ).allowed
        )

    def test_resume_is_refused_without_gate_or_with_invalid_mandate_or_ledger(self):
        with self.assertRaisesRegex(ValueError, "risk gate"):
            self.controller(gate=None).resume_branch("alice", "no gate")

        missing = self.root / "missing-mandate.json"
        missing_gate = self.make_gate(
            branch_id="missing-gate",
            mandate_path=missing,
            mandate_key_path=self.key_path,
        )
        with self.assertRaises(CircuitBreakerStateError):
            missing_gate.resume_branch("alice", "missing mandate")

        ledger = self.root / "mission" / "approvals-bad-ledger.jsonl"
        ledger.parent.mkdir(parents=True, exist_ok=True)
        ledger.write_text("not-json\n", encoding="utf-8")
        bad_ledger_gate = self.make_gate(
            branch_id="bad-ledger",
            approval_ledger_path=str(ledger),
        )
        with self.assertRaises(CircuitBreakerStateError):
            bad_ledger_gate.resume_branch("alice", "cannot trust ledger")

    def test_corrupt_breaker_state_fails_closed_for_eval_resume_and_trigger(self):
        state_path = self.root / "circuit-breaker-corrupt-branch.json"
        state_path.write_text("corrupt", encoding="utf-8")
        gate = self.make_gate(
            branch_id="corrupt-branch",
            window_store_path=str(self.root / "corrupt-windows.jsonl"),
        )
        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.reason_code, "integrity_error")
        with self.assertRaises(CircuitBreakerStateError):
            gate.resume_branch("alice", "cannot resume corrupt state")
        with self.assertRaises(CircuitBreakerStateError):
            gate.evaluate(
                "DATA_DESTRUCTION",
                "IMPACT",
                target="example.com",
                window_id="win_missing",
                theme=LAB_THEME,
            )


class BranchSuspensionTriggerTests(BranchSuspensionFixture):
    def test_signed_window_missing_and_invalid_trigger_typed_suspension(self):
        window_path = self.root / "windows.jsonl"
        gate = self.make_gate(
            branch_id="missing-window",
            window_store_path=str(window_path),
        )
        missing = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window_id="win_missing",
            theme=LAB_THEME,
        )
        self.assertFalse(missing.allowed)
        self.assertEqual(missing.authorization_source, "signed_window_denied")
        self.assertEqual(missing.reason_code, "window_not_found")
        missing_status = gate.circuit_breaker_status()
        self.assertEqual(missing_status["state"], "suspended")
        self.assertEqual(missing_status["reason_code"], "signed_window_missing")
        self.assertEqual(
            missing_status["scope"],
            "branch:missing-window target:example.com action:DATA_DESTRUCTION",
        )
        self.assertIsNotNone(missing_status["suspended_at"])
        self.assertIn("valid signed window", missing_status["action_required"])
        blocked = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason_code, "branch_suspended")

        invalid_gate = self.make_gate(
            branch_id="invalid-window",
            window_store_path=str(self.root / "invalid-windows.jsonl"),
        )
        window = create_destructive_window(
            invalid_gate.mandate,
            key=FIXTURE_KEY,
            theme=LAB_THEME,
            targets=["example.com"],
            actions=["DATA_DESTRUCTION"],
            now=self.clock.now,
            ttl_seconds=300,
        )
        tampered = dict(window)
        tampered["signature"] = tampered["signature"][:-1] + (
            "0" if tampered["signature"][-1] != "0" else "1"
        )
        invalid = invalid_gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=tampered,
            theme=LAB_THEME,
        )
        self.assertFalse(invalid.allowed)
        self.assertEqual(invalid.reason_code, "window_signature_invalid")
        invalid_status = invalid_gate.circuit_breaker_status()
        self.assertEqual(invalid_status["state"], "suspended")
        self.assertEqual(invalid_status["reason_code"], "signed_window_invalid")
        self.assertEqual(
            invalid_status["scope"],
            "branch:invalid-window target:example.com action:DATA_DESTRUCTION",
        )

        plain_gate = self.make_gate(branch_id="plain-window")
        hard_denied = plain_gate.evaluate(
            "DATA_DESTRUCTION", "IMPACT", target="example.com"
        )
        self.assertFalse(hard_denied.allowed)
        self.assertEqual(hard_denied.authorization_source, "hard_deny")
        self.assertEqual(hard_denied.reason_code, "hard_deny")
        self.assertEqual(
            plain_gate.circuit_breaker_status()["state"], "closed"
        )

    def test_compensation_failure_suspends_real_breaker_with_scope(self):
        breaker = BranchCircuitBreaker(
            branch_id="branch-a",
            clock=self.clock,
            state_path=self.root / "compensation-breaker.json",
        )
        controller = CompensationController(
            FakeAdapter(
                restore_result={"restored": True, "restore_ref": "wrong"}
            ),
            circuit_breaker=breaker,
        )
        execution = controller.execute(
            make_plan(),
            "example.com",
            lambda: "result",
            profile=make_profile(),
        )
        self.assertTrue(execution.compensation.branch_suspended)
        self.assertEqual(breaker.status()["state"], "suspended")
        self.assertEqual(breaker.status()["reason_code"], "compensation_failed")
        self.assertEqual(
            breaker.status()["scope"],
            "branch:branch-a target:example.com action:EXPLOIT_OTHER",
        )
        self.assertIsNotNone(breaker.status()["suspended_at"])
        self.assertIn(
            "failed compensation", breaker.status()["action_required"]
        )
        reloaded = BranchCircuitBreaker(
            branch_id="branch-a",
            clock=self.clock,
            state_path=self.root / "compensation-breaker.json",
        )
        self.assertEqual(reloaded.status()["state"], "suspended")
        self.assertEqual(reloaded.status()["reason_code"], "compensation_failed")

    def test_budget_suspension_populates_mission_notice_and_report_fields(self):
        gate = self.make_gate(branch_id="budget-branch")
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
        status = gate.circuit_breaker_status()
        self.assertEqual(status["state"], "suspended")
        self.assertEqual(status["reason_code"], "budget_suspended_80")
        self.assertEqual(status["scope"], "branch:budget-branch")
        self.assertIsNotNone(status["suspended_at"])
        self.assertTrue(status["action_required"])

        state = controller._load_state()
        self.assertFalse(controller._sync_circuit_state(state))
        self.assertEqual(state.status, "suspended")
        self.assertEqual(state.branch_state, "suspended")
        suspension = state.suspension
        self.assertEqual(suspension["reason_code"], "budget_suspended_80")
        self.assertEqual(suspension["scope"], status["scope"])
        self.assertEqual(
            suspension["suspended_at"], status["suspended_at"]
        )
        self.assertEqual(
            suspension["action_required"], status["action_required"]
        )
        notice = [
            item
            for item in state.operator_notices
            if item.get("reason_code") == "branch_suspended"
        ][-1]
        self.assertEqual(notice["suspension_reason_code"], "budget_suspended_80")
        self.assertEqual(notice["scope"], status["scope"])
        self.assertEqual(
            notice["suspended_at"], status["suspended_at"]
        )
        self.assertEqual(
            notice["action_required"], status["action_required"]
        )

        summary = build_summary(state)
        self.assertIn("## Circuit Breaker & Suspension", summary)
        self.assertIn("| Scope | branch:budget-branch |", summary)
        self.assertIn(f"| Suspended at | {status['suspended_at']} |", summary)
        self.assertIn(
            f"| Action required | {status['action_required']} |", summary
        )
        self.assertIn("budget_suspended_80", summary)

    def test_legacy_persisted_suspension_aliases_and_defaults_are_restored(self):
        state_path = self.root / "circuit-breaker-legacy.json"
        state_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "branch_id": "legacy",
                    "circuit_policy_version": "1.0",
                    "state": "suspended",
                    "reason_code": "budget_suspended",
                    "reason": "legacy budget suspension",
                    "opened_at": "2026-12-20T12:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        breaker = BranchCircuitBreaker(
            branch_id="legacy", clock=self.clock, state_path=state_path
        )
        status = breaker.status()
        self.assertEqual(status["reason_code"], "budget_suspended_80")
        self.assertEqual(status["scope"], "branch:legacy")
        self.assertEqual(status["suspended_at"], "2026-12-20T12:00:00Z")
        self.assertIn("budget consumption", status["action_required"])
        self.assertEqual(status["state"], "suspended")


if __name__ == "__main__":
    unittest.main()
