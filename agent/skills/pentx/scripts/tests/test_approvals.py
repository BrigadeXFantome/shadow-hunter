#!/usr/bin/env python3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from approvals import (
    ApprovalBindingError,
    ApprovalConflict,
    ApprovalLedger,
    ApprovalRequest,
    ApprovalStatus,
    LocalApprovalChannel,
)


def at(seconds=0):
    return datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)


class Clock:
    def __init__(self, value=None):
        self.value = value or at()

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += timedelta(seconds=seconds)


class ApprovalModelTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.ledger = ApprovalLedger(self.root / "approvals.jsonl", clock=self.clock)

    def request(self, **overrides):
        values = {
            "mission_id": "mission-1",
            "goal": "RECON",
            "tier": "Low",
            "expires_at": at(60),
            "now": self.clock(),
            "kind": "action",
            "targets": ["example.com"],
            "actions": ["EXPLOIT_OTHER"],
        }
        values.update(overrides)
        return ApprovalRequest.create(
            values.pop("action", "EXPLOIT_OTHER"),
            values.pop("target", "example.com"),
            **values,
        )

    def approved(self, **overrides):
        request = self.ledger.create(self.request(**overrides))
        return self.ledger.decide(
            request.approval_id,
            "approve",
            actor="operator",
            source="test",
            reason="approved",
        )

    def test_request_round_trip_and_pending_expiry(self):
        request = self.request()
        restored = ApprovalRequest.from_dict(request.to_dict())

        self.assertEqual(restored.approval_id, request.approval_id)
        self.assertEqual(restored.target, "example.com")
        self.assertEqual(restored.effective_status(self.clock()), "pending")

        self.clock.advance(61)
        self.assertEqual(restored.effective_status(self.clock()), "expired")

    def test_approved_request_survives_expiry(self):
        request = self.approved()
        self.clock.advance(3600)

        restored = self.ledger.get(request.approval_id)
        self.assertEqual(restored.effective_status(self.clock()), "approved")
        self.assertEqual(restored.status, "approved")

    def test_expired_pending_request_can_still_be_approved(self):
        request = self.ledger.create(self.request())
        self.clock.advance(61)
        self.assertEqual(
            self.ledger.get(request.approval_id).effective_status(self.clock()),
            "expired",
        )
        approved = self.ledger.decide(
            request.approval_id, "approve", actor="operator", source="test"
        )
        self.assertEqual(approved.status, "approved")
        self.assertEqual(approved.effective_status(self.clock()), "approved")

    def test_consumption_is_audit_only(self):
        request = self.approved()

        first = self.ledger.consume(
            request.approval_id,
            action="EXPLOIT_OTHER",
            target="https://example.com/path",
            mission_id="mission-1",
            goal="RECON",
        )
        second = self.ledger.consume(
            request.approval_id,
            action="EXPLOIT_OTHER",
            target="example.com",
            mission_id="mission-1",
            goal="RECON",
        )

        self.assertEqual(first.status, ApprovalStatus.APPROVED.value)
        self.assertEqual(second.status, ApprovalStatus.APPROVED.value)
        self.assertEqual(second.use_count, 2)
        self.assertTrue(second.last_used_at)

    def test_consumption_counts_are_atomic(self):
        request = self.approved()

        def consume():
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )
            return True

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: consume(), range(8)))

        self.assertEqual(results.count(True), 8)
        self.assertEqual(self.ledger.get(request.approval_id).use_count, 8)

    def test_binding_mismatch_does_not_consume(self):
        request = self.approved()

        with self.assertRaises(ApprovalBindingError):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="other.test",
                mission_id="mission-1",
                goal="RECON",
            )

        self.assertEqual(self.ledger.get(request.approval_id).use_count, 0)
        consumed = self.ledger.consume(
            request.approval_id,
            action="EXPLOIT_OTHER",
            target="example.com",
            mission_id="mission-1",
            goal="RECON",
        )
        self.assertEqual(consumed.use_count, 1)

    def test_revoked_approval_is_reported_as_revoked(self):
        request = self.approved()
        self.ledger.revoke(request.approval_id, actor="operator", reason="stop")

        restored = self.ledger.get(request.approval_id)
        self.assertEqual(restored.effective_status(self.clock()), "revoked")
        with self.assertRaises(ApprovalConflict):
            self.ledger.decide(request.approval_id, "approve", actor="operator")

    def test_plan_scope_accepts_subdomains_but_action_scope_does_not(self):
        plan = ApprovalRequest.create(
            "PLAN",
            "example.com",
            mission_id="mission-1",
            goal="RECON",
            kind="plan",
            authorization_scope="mission",
            targets=["example.com"],
        )
        self.assertTrue(
            plan.matches(
                action="EXPLOIT_RCE",
                target="api.example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        )
        self.assertFalse(
            plan.matches(target="other.test", mission_id="mission-1", goal="RECON")
        )

        action = self.request()
        self.assertFalse(
            action.matches(
                action="EXPLOIT_OTHER",
                target="api.example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        )

    def test_local_channel_reuses_pending_request(self):
        channel = LocalApprovalChannel(self.ledger)

        first = channel.request(self.request())
        second = channel.request(self.request())

        self.assertEqual(first.approval_id, second.approval_id)

    def test_list_filters_and_exposes_effective_status(self):
        first = self.approved()
        second = self.ledger.create(
            self.request(action="SCAN", actions=["SCAN"], target="other.test", targets=["other.test"])
        )
        self.clock.advance(3600)

        approved = self.ledger.list(status="approved", mission_id="mission-1")
        self.assertEqual([item.approval_id for item in approved], [first.approval_id])
        expired = self.ledger.list(status="expired")
        self.assertEqual([item.approval_id for item in expired], [second.approval_id])
        actions = self.ledger.list(kind="action")
        self.assertEqual(len(actions), 2)

    def test_find_plan_is_bound_to_mission_and_goal(self):
        plan = self.approved(
            action="PLAN",
            kind="plan",
            authorization_scope="mission",
            actions=[],
            goal="RECON",
        )
        found = self.ledger.find_plan("mission-1", target="example.com", goal="RECON")
        self.assertIsNotNone(found)
        self.assertEqual(found.approval_id, plan.approval_id)
        self.assertIsNone(self.ledger.find_plan("mission-2", target="example.com"))
        self.assertIsNone(self.ledger.find_plan("mission-1", target="example.com", goal="PERSISTENCE"))

    def test_hash_chain_detects_tampering_but_does_not_block_writes(self):
        self.approved()
        self.assertEqual(self.ledger.verify_chain(), [])

        path = self.root / "approvals.jsonl"
        rows = path.read_text().splitlines()
        rows[0] = rows[0].replace('"tier":"Low"', '"tier":"High"')
        path.write_text("\n".join(rows) + "\n")

        errors = self.ledger.verify_chain()
        self.assertTrue(errors)
        self.assertIn("hash mismatch", " ".join(errors))

        path.write_text(path.read_text() + "not-json\n")
        errors = self.ledger.verify_chain()
        self.assertIn("invalid JSON", " ".join(errors))

        request = self.ledger.create(self.request(action="SCAN", actions=["SCAN"]))
        self.assertIsNotNone(self.ledger.get(request.approval_id))


if __name__ == "__main__":
    unittest.main()
