#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from risk_engine import RiskManager
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate
from run_context import RunContext
from scope_versions import (
    ScopeConflict,
    ScopeIntegrityError,
    ScopeValidationError,
    ScopeVersionStore,
)


class Clock:
    def __init__(self):
        self.now = datetime(2026, 1, 1, 1, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


def digest(char="a"):
    return "sha256:" + char * 64


class ScopeVersionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.mandate = fixture_mandate(
            scope_roots=[
                {"value": "example.com", "mode": "active", "ephemeral": False},
                {"value": "other.test", "mode": "active", "ephemeral": False},
            ]
        )
        self.store = ScopeVersionStore(
            self.root / "scope_versions.jsonl",
            clock=self.clock,
        )
        self.store.initialize(
            self.mandate,
            key=FIXTURE_KEY,
            now=self.clock.now,
        )

    def test_initialize_is_immutable_and_idempotent_for_same_mandate(self):
        first = self.store.current_version()
        self.assertEqual(first.version, 1)
        self.assertEqual(first.source, "initial_mandate")
        again = self.store.initialize(
            self.mandate,
            key=FIXTURE_KEY,
            now=self.clock.now,
        )
        self.assertEqual(first.content_hash, again.content_hash)
        self.assertEqual(len(self.store.list_versions()), 1)

    def test_proposal_is_pending_and_does_not_change_active_version(self):
        before = self.store.current_version()
        proposal = self.store.propose(
            ["203.0.113.10"],
            "observed service with evidence",
            digest(),
            actor="agent:mission",
            now=self.clock.now,
        )
        self.assertEqual(proposal.status, "pending")
        self.assertTrue(proposal.requires_approval)
        self.assertFalse(proposal.auto_eligible)
        self.assertFalse(proposal.activated_version)
        self.assertEqual(self.store.current_version().content_hash, before.content_hash)

    def test_proposal_requires_evidence_and_justification(self):
        with self.assertRaises(ScopeValidationError):
            self.store.propose(
                ["203.0.113.10"],
                "because",
                None,
                now=self.clock.now,
            )
        with self.assertRaises(ScopeValidationError):
            self.store.propose(
                ["203.0.113.10"],
                "",
                digest(),
                now=self.clock.now,
            )

    def test_operator_approval_binds_proposal_and_hash(self):
        proposal = self.store.propose(
            ["203.0.113.10"],
            "observed service with evidence",
            digest(),
            now=self.clock.now,
        )
        with self.assertRaises(ScopeConflict):
            self.store.approve(
                proposal.proposal_id,
                actor="operator:alice",
                reason="approve",
                expected_version_hash=digest("b"),
                now=self.clock.now,
            )
        approved = self.store.approve(
            proposal.proposal_id,
            actor="operator:alice",
            reason="approve",
            expected_version_hash=proposal.requested_version_hash,
            expected_proposal_hash=proposal.proposal_hash,
            now=self.clock.now,
        )
        self.assertEqual(approved.status, "approved")
        active = self.store.current_version()
        self.assertEqual(active.version, 2)
        self.assertEqual(active.source, "operator_approval")
        self.assertIn("203.0.113.10", [item["value"] for item in active.scope_roots])
        with self.assertRaises(ScopeConflict):
            self.store.approve(
                proposal.proposal_id,
                actor="operator:alice",
                reason="again",
                now=self.clock.now,
            )

    def test_stale_approval_is_rejected_without_mutation(self):
        first = self.store.propose(
            ["203.0.113.10"],
            "first expansion",
            digest(),
            now=self.clock.now,
        )
        second = self.store.propose(
            ["203.0.113.11"],
            "second expansion",
            digest(),
            now=self.clock.now,
        )
        self.store.approve(
            first.proposal_id,
            actor="operator:alice",
            reason="first",
            now=self.clock.now,
        )
        active = self.store.current_version()
        with self.assertRaises(ScopeConflict):
            self.store.approve(
                second.proposal_id,
                actor="operator:alice",
                reason="stale",
                now=self.clock.now,
            )
        self.assertEqual(self.store.current_version().content_hash, active.content_hash)
        self.assertEqual(self.store.get_proposal(second.proposal_id).status, "pending")

    def test_auto_include_requires_policy_and_creates_new_immutable_version(self):
        auto_store = ScopeVersionStore(
            self.root / "auto.jsonl",
            clock=self.clock,
            policy={"auto_include": True},
        )
        auto_store.initialize(
            self.mandate,
            key=FIXTURE_KEY,
            now=self.clock.now,
        )
        proposal = auto_store.propose(
            ["other.test"],
            "already within signed mandate",
            digest(),
            auto_include=True,
            now=self.clock.now,
        )
        self.assertTrue(proposal.auto_eligible)
        self.assertFalse(proposal.requires_approval)
        self.assertEqual(proposal.status, "approved")
        active = auto_store.current_version()
        self.assertEqual(active.version, 2)
        self.assertEqual(active.source, "initial_mandate")
        self.assertEqual(active.parent_version, 1)

        with self.assertRaises(ScopeConflict):
            auto_store.propose(
                ["other.test"],
                "disable policy attempt",
                digest(),
                policy={"auto_include": False},
                now=self.clock.now,
            )
        outside = auto_store.propose(
            ["203.0.113.10"],
            "outside signed mandate",
            digest(),
            auto_include=True,
            now=self.clock.now,
        )
        self.assertFalse(outside.auto_eligible)
        self.assertTrue(outside.requires_approval)
        self.assertEqual(outside.status, "pending")

    def test_proposal_cannot_override_active_policy(self):
        with self.assertRaises(ScopeConflict):
            self.store.propose(
                ["other.test"],
                "policy override attempt",
                digest(),
                policy={"auto_include": True},
                auto_include=True,
                now=self.clock.now,
            )

    def test_denylist_and_forbidden_zone_are_rejected(self):
        with self.assertRaises(ScopeValidationError):
            self.store.propose(
                ["169.254.169.254"],
                "metadata endpoint",
                digest(),
                now=self.clock.now,
            )
        deny_store = ScopeVersionStore(
            self.root / "deny.jsonl",
            clock=self.clock,
            policy={"excluded": ["other.test"]},
        )
        deny_store.initialize(self.mandate, key=FIXTURE_KEY, now=self.clock.now)
        with self.assertRaises(ScopeValidationError):
            deny_store.propose(
                ["other.test"],
                "denied target",
                digest(),
                now=self.clock.now,
            )

    def test_rollback_creates_new_version_and_preserves_history(self):
        proposal = self.store.propose(
            ["203.0.113.10"],
            "observed service with evidence",
            digest(),
            now=self.clock.now,
        )
        self.store.approve(
            proposal.proposal_id,
            actor="operator:alice",
            reason="approve",
            now=self.clock.now,
        )
        rolled = self.store.rollback(
            version=1,
            actor="operator:alice",
            reason="restore initial scope",
            now=self.clock.now,
        )
        self.assertEqual(rolled.version, 3)
        self.assertEqual(rolled.source, "rollback")
        self.assertEqual(
            [item["value"] for item in rolled.scope_roots],
            ["example.com", "other.test"],
        )
        self.assertEqual([item.version for item in self.store.list_versions()], [1, 2, 3])
        self.assertEqual(self.store.verify_chain(), [])

    def test_corruption_fails_closed(self):
        path = self.root / "scope_versions.jsonl"
        lines = path.read_text().splitlines()
        record = json.loads(lines[0])
        record["payload"]["version"]["scope_roots"][0]["value"] = "evil.test"
        lines[0] = json.dumps(record, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        errors = self.store.verify_chain()
        self.assertTrue(errors)
        with self.assertRaises(ScopeIntegrityError):
            self.store.current_version()

    def test_gate_uses_active_version_and_reports_integrity_errors(self):
        gate = RiskGate(
            manager=RiskManager(),
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.root / "audit.jsonl"),
            approval_ledger_path=str(self.root / "approvals.jsonl"),
            mandate=self.mandate,
            mandate_key=FIXTURE_KEY,
            scope_version_store=self.store,
            clock=self.clock,
        )
        first = gate.evaluate("SCAN", "RECON", target="example.com", interactive=False)
        self.assertEqual(first.status, GateStatus.ALLOW)
        self.assertEqual(first.scope_version, 1)
        self.assertEqual(first.scope_version_hash, self.store.current_version().content_hash)

        denied = gate.evaluate("SCAN", "RECON", target="203.0.113.10", interactive=False)
        self.assertEqual(denied.reason_code, "scope_denied")

        proposal = self.store.propose(
            ["203.0.113.10"],
            "observed service with evidence",
            digest(),
            now=self.clock.now,
        )
        self.store.approve(
            proposal.proposal_id,
            actor="operator:alice",
            reason="approve",
            now=self.clock.now,
        )
        allowed = gate.evaluate("SCAN", "RECON", target="203.0.113.10", interactive=False)
        self.assertEqual(allowed.status, GateStatus.ALLOW)
        self.assertEqual(allowed.scope_version, 2)
        self.assertEqual(allowed.scope_version_hash, self.store.current_version().content_hash)

        path = self.root / "scope_versions.jsonl"
        path.write_text(path.read_text().replace("203.0.113.10", "203.0.113.99", 1))
        error = gate.evaluate("SCAN", "RECON", target="example.com", interactive=False)
        self.assertEqual(error.reason_code, "integrity_error")
        self.assertIn("Integrity-Error", "; ".join(error.reasons))
        context = RunContext.create("https://example.com", self.root / "out", gate=gate)
        self.assertFalse(context.allows_host("example.com"))

    def test_mission_initializes_default_scope_store_and_halts_on_integrity(self):
        from action_registry import ActionRegistry
        from mission import MissionController
        from planner import Planner

        gate = RiskGate(
            manager=RiskManager(),
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.root / "audit.jsonl"),
            approval_ledger_path=str(self.root / "approvals.jsonl"),
            mandate=self.mandate,
            mandate_key=FIXTURE_KEY,
            clock=self.clock,
        )
        controller = MissionController(
            target="https://example.com",
            out_dir=self.root / "out",
            goal="RECON",
            gate=gate,
            planner=Planner(ActionRegistry()),
            interactive=False,
            max_iterations=1,
            approve_plan=True,
        )
        state = controller._load_state()
        self.assertTrue(controller._ensure_mandate(state))
        self.assertTrue((controller.mission_dir / "scope_versions.jsonl").exists())
        self.assertEqual(state.scope_version, 1)
        self.assertEqual(
            state.scope_version_hash,
            controller.scope_version_store.current_version().content_hash,
        )
        path = controller.mission_dir / "scope_versions.jsonl"
        path.write_text(path.read_text().replace("example.com", "evil.test", 1))
        self.assertFalse(controller._ensure_mandate(state))
        self.assertEqual(state.status, "halted")
        self.assertIn("Integrity-Error", state.stop_reason)

    def test_run_context_and_action_fingerprint_follow_scope_version(self):
        from action_executor import ActionExecutor
        from action_registry import ActionSpec

        gate = RiskGate(
            manager=RiskManager(),
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.root / "audit.jsonl"),
            approval_ledger_path=str(self.root / "approvals.jsonl"),
            mandate=self.mandate,
            mandate_key=FIXTURE_KEY,
            scope_version_store=self.store,
            clock=self.clock,
        )
        context = RunContext.create("https://example.com", self.root / "out", gate=gate)
        self.assertTrue(context.allows_host("example.com"))
        self.assertFalse(context.allows_host("203.0.113.10"))
        executor = ActionExecutor(
            target="example.com",
            out_dir=self.root / "out",
            base_url="https://example.com",
            context=context,
            gate=gate,
        )
        spec = ActionSpec("recon.surface", 1, "RECON", "recon")
        first_fingerprint = executor._action_fingerprint(spec)
        proposal = self.store.propose(
            ["203.0.113.10"],
            "observed service with evidence",
            digest(),
            now=self.clock.now,
        )
        self.store.approve(
            proposal.proposal_id,
            actor="operator:alice",
            reason="approve",
            now=self.clock.now,
        )
        self.assertTrue(context.allows_host("203.0.113.10"))
        self.assertNotEqual(executor._action_fingerprint(spec), first_fingerprint)
        metadata = context.execution_metadata()
        self.assertEqual(metadata["scope_version"], 2)
        self.assertEqual(metadata["scope_version_hash"], self.store.current_version().content_hash)


if __name__ == "__main__":
    unittest.main()
