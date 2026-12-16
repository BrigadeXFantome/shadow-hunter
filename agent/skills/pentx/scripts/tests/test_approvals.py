#!/usr/bin/env python3
import json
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
    ApprovalExpired,
    ApprovalIntegrityError,
    ApprovalLedger,
    ApprovalRequest,
    ApprovalStatus,
    LocalApprovalChannel,
    compute_action_fingerprint,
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

    def test_approved_request_expires_when_ttl_elapses(self):
        request = self.approved()
        self.clock.advance(61)

        restored = self.ledger.get(request.approval_id)
        self.assertEqual(restored.effective_status(self.clock()), "expired")
        self.assertEqual(restored.status, "expired")
        with self.assertRaises(ApprovalExpired):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        with self.assertRaises(ApprovalExpired):
            self.ledger.decide(request.approval_id, "approve", actor="operator")
        self.assertEqual(self.ledger.verify_chain(), [])

    def test_expired_pending_request_cannot_be_approved(self):
        request = self.ledger.create(self.request())
        self.clock.advance(61)
        self.assertEqual(
            self.ledger.get(request.approval_id).effective_status(self.clock()),
            "expired",
        )
        with self.assertRaises(ApprovalExpired):
            self.ledger.decide(
                request.approval_id, "approve", actor="operator", source="test"
            )
        self.assertEqual(
            self.ledger.get(request.approval_id).effective_status(self.clock()),
            "expired",
        )

    def test_single_use_consumption_is_terminal_and_replay_refused(self):
        request = self.approved()

        first = self.ledger.consume(
            request.approval_id,
            action="EXPLOIT_OTHER",
            target="https://example.com/path",
            mission_id="mission-1",
            goal="RECON",
        )
        self.assertEqual(first.status, ApprovalStatus.CONSUMED.value)
        self.assertEqual(first.use_count, 1)
        self.assertTrue(first.last_used_at)

        with self.assertRaises(ApprovalConflict):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )

        replay = self.ledger.get(request.approval_id)
        self.assertEqual(replay.effective_status(self.clock()), "consumed")
        self.assertEqual(replay.use_count, 1)
        self.assertEqual(self.ledger.verify_chain(), [])

    def test_consumption_counts_are_atomic(self):
        request = self.approved()

        def consume():
            try:
                self.ledger.consume(
                    request.approval_id,
                    action="EXPLOIT_OTHER",
                    target="example.com",
                    mission_id="mission-1",
                    goal="RECON",
                )
            except ApprovalConflict:
                return False
            return True

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: consume(), range(8)))

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 7)
        stored = self.ledger.get(request.approval_id)
        self.assertEqual(stored.use_count, 1)
        self.assertEqual(stored.effective_status(self.clock()), "consumed")

    def test_multi_use_approval_honors_use_limit(self):
        request = self.approved(max_uses=2)

        first = self.ledger.consume(
            request.approval_id,
            action="EXPLOIT_OTHER",
            target="example.com",
            mission_id="mission-1",
            goal="RECON",
        )
        self.assertEqual(first.status, ApprovalStatus.APPROVED.value)
        self.assertEqual(first.effective_status(self.clock()), "approved")
        second = self.ledger.consume(
            request.approval_id,
            action="EXPLOIT_OTHER",
            target="example.com",
            mission_id="mission-1",
            goal="RECON",
        )
        self.assertEqual(second.status, ApprovalStatus.CONSUMED.value)
        self.assertEqual(second.use_count, 2)
        with self.assertRaises(ApprovalConflict):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        self.assertEqual(self.ledger.verify_chain(), [])

    def test_plan_approval_is_mission_scoped_and_records_each_use(self):
        plan = self.approved(
            action="PLAN",
            kind="plan",
            authorization_scope="mission",
            actions=[],
            max_uses=0,
        )

        first = self.ledger.consume(
            plan.approval_id,
            action="PERSISTENCE",
            target="api.example.com",
            mission_id="mission-1",
            goal="RECON",
        )
        second = self.ledger.consume(
            plan.approval_id,
            action="EXPLOIT_OTHER",
            target="example.com",
            mission_id="mission-1",
            goal="RECON",
        )

        self.assertEqual(first.status, ApprovalStatus.APPROVED.value)
        self.assertEqual(second.status, ApprovalStatus.APPROVED.value)
        self.assertEqual(second.use_count, 2)
        self.assertEqual(second.effective_status(self.clock()), "approved")
        self.assertEqual(self.ledger.verify_chain(), [])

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
        with self.assertRaises(ApprovalBindingError):
            self.ledger.consume(
                request.approval_id,
                action="PERSISTENCE",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        with self.assertRaises(ApprovalBindingError):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="IMPACT",
            )
        with self.assertRaises(ApprovalBindingError):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
                action_fingerprint="0" * 64,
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

    def test_mandate_and_action_fingerprint_mismatches_are_refused(self):
        request = self.approved(mandate_id="mnd-1")

        for kwargs in (
            {},
            {"mandate_id": "mnd-other"},
            {"mandate_id": ""},
        ):
            with self.assertRaises(ApprovalBindingError):
                self.ledger.consume(
                    request.approval_id,
                    action="EXPLOIT_OTHER",
                    target="example.com",
                    mission_id="mission-1",
                    goal="RECON",
                    **kwargs,
                )
        with self.assertRaises(ApprovalBindingError):
            ApprovalRequest.from_dict(request.to_dict()).verify_binding(
                action="EXPLOIT_OTHER",
                target="example.com",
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
            mandate_id="mnd-1",
        )
        self.assertEqual(consumed.status, ApprovalStatus.CONSUMED.value)

        wrong_fingerprint = compute_action_fingerprint(
            "EXPLOIT_OTHER",
            "example.com",
            mission_id="mission-1",
            goal="RECON",
            kind="action",
        )
        tampered = self.approved(
            action="SCAN",
            actions=["SCAN"],
            target="other.test",
            targets=["other.test"],
            action_fingerprint=wrong_fingerprint,
        )
        self.ledger.assert_integrity()
        with self.assertRaises(ApprovalBindingError):
            self.ledger.consume(
                tampered.approval_id,
                action="SCAN",
                target="other.test",
                mission_id="mission-1",
                goal="RECON",
            )
        self.assertEqual(self.ledger.get(tampered.approval_id).use_count, 0)

    def test_action_fingerprint_canonicalizes_input_and_changes_with_context(self):
        base = compute_action_fingerprint(
            " exploit_other ",
            "https://Example.COM/path",
            mission_id="mission-1",
            goal="recon",
            kind="Action",
        )
        same = compute_action_fingerprint(
            "EXPLOIT_OTHER",
            "example.com",
            mission_id="mission-1",
            goal="RECON",
            kind="action",
        )
        self.assertEqual(base, same)
        variants = [
            ("DOS", "example.com", "mission-1", "RECON", "action"),
            ("EXPLOIT_OTHER", "other.test", "mission-1", "RECON", "action"),
            ("EXPLOIT_OTHER", "example.com", "mission-2", "RECON", "action"),
            ("EXPLOIT_OTHER", "example.com", "mission-1", "IMPACT", "action"),
            ("EXPLOIT_OTHER", "example.com", "mission-1", "RECON", "plan"),
        ]
        for variant in variants:
            self.assertNotEqual(
                base,
                compute_action_fingerprint(
                    variant[0],
                    variant[1],
                    mission_id=variant[2],
                    goal=variant[3],
                    kind=variant[4],
                ),
            )

    def test_revoked_approval_is_reported_as_revoked(self):
        request = self.approved()
        self.ledger.revoke(request.approval_id, actor="operator", reason="stop")

        restored = self.ledger.get(request.approval_id)
        self.assertEqual(restored.effective_status(self.clock()), "revoked")
        with self.assertRaises(ApprovalConflict):
            self.ledger.decide(request.approval_id, "approve", actor="operator")
        with self.assertRaises(ApprovalConflict):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )

    def test_denied_approval_is_terminal(self):
        request = self.ledger.create(
            self.request(action="SCAN", actions=["SCAN"])
        )
        denied = self.ledger.decide(
            request.approval_id,
            "deny",
            actor="operator",
            source="test",
        )
        self.assertEqual(denied.status, ApprovalStatus.DENIED.value)
        with self.assertRaises(ApprovalConflict):
            self.ledger.decide(request.approval_id, "approve", actor="operator")
        with self.assertRaises(ApprovalConflict):
            self.ledger.revoke(request.approval_id, actor="operator")
        with self.assertRaises(ApprovalConflict):
            self.ledger.consume(
                request.approval_id,
                action="SCAN",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        self.assertEqual(self.ledger.verify_chain(), [])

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

    def test_local_channel_does_not_reuse_request_for_different_mandate(self):
        channel = LocalApprovalChannel(self.ledger)

        first = channel.request(self.request(mandate_id="mnd-1"))
        second = channel.request(self.request(mandate_id="mnd-2"))

        self.assertNotEqual(first.approval_id, second.approval_id)
        self.assertEqual(
            channel.request(self.request(mandate_id="mnd-1")).approval_id,
            first.approval_id,
        )
        self.assertEqual(
            channel.request(self.request(mandate_id="mnd-2")).approval_id,
            second.approval_id,
        )

    def test_ledger_accepts_valid_record_without_trailing_newline(self):
        request = self.ledger.create(self.request())
        path = self.root / "approvals.jsonl"
        path.write_text(path.read_text().rstrip("\n"))
        self.assertEqual(self.ledger.verify_chain(), [])

        decided = self.ledger.decide(
            request.approval_id, "approve", actor="operator", source="test"
        )
        self.assertEqual(decided.effective_status(self.clock()), "approved")
        self.assertEqual(self.ledger.verify_chain(), [])

    def test_list_filters_and_exposes_effective_status(self):
        first = self.approved(expires_at=at(7200))
        second = self.ledger.create(
            self.request(
                action="SCAN",
                actions=["SCAN"],
                target="other.test",
                targets=["other.test"],
            )
        )
        self.clock.advance(120)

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

    def test_tampering_fails_closed_and_blocks_reads_and_writes(self):
        request = self.approved()
        self.assertEqual(self.ledger.verify_chain(), [])

        path = self.root / "approvals.jsonl"
        rows = path.read_text().splitlines()
        rows[0] = rows[0].replace('"tier":"Low"', '"tier":"High"')
        path.write_text("\n".join(rows) + "\n")

        errors = self.ledger.verify_chain()
        self.assertTrue(errors)
        self.assertIn("hash mismatch", " ".join(errors))
        with self.assertRaises(ApprovalIntegrityError) as caught:
            self.ledger.assert_integrity()
        self.assertIn("Integrity-Error", str(caught.exception))
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.get(request.approval_id)
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.list()
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.create(self.request(action="SCAN", actions=["SCAN"]))
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.decide(request.approval_id, "revoke", actor="operator")
        self.assertIn('"tier":"High"', path.read_text())

        path.write_text("\n".join(rows) + "\nnot-json\n")
        errors = self.ledger.verify_chain()
        self.assertIn("invalid JSON", " ".join(errors))
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.assert_integrity()

    def test_ledger_schema_version_is_enforced(self):
        self.approved()
        path = self.root / "approvals.jsonl"
        original = path.read_text()
        rows = original.splitlines()
        first = json.loads(rows[0])
        self.assertEqual(first["schema_version"], 1)
        first["schema_version"] = 99
        rows[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        path.write_text("\n".join(rows) + "\n")
        errors = self.ledger.verify_chain()
        self.assertTrue(any("unsupported schema version: 99" in item for item in errors))
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.assert_integrity()

        path.write_text(original)
        rows = original.splitlines()
        first = json.loads(rows[0])
        first.pop("schema_version")
        rows[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        path.write_text("\n".join(rows) + "\n")
        errors = self.ledger.verify_chain()
        self.assertTrue(
            any("unsupported schema version: None" in item for item in errors)
        )
        with self.assertRaises(ApprovalIntegrityError):
            self.ledger.assert_integrity()

    def test_local_channel_integrity_failure_is_fail_closed(self):
        channel = LocalApprovalChannel(self.ledger)
        request = channel.request(self.request())
        channel.decide(request.approval_id, "approve", actor="operator")

        path = self.root / "approvals.jsonl"
        rows = path.read_text().splitlines()
        rows[0] = rows[0].replace('"tier":"Low"', '"tier":"High"')
        path.write_text("\n".join(rows) + "\n")

        with self.assertRaises(ApprovalIntegrityError):
            channel.assert_integrity()
        with self.assertRaises(ApprovalIntegrityError):
            channel.get(request.approval_id)
        with self.assertRaises(ApprovalIntegrityError):
            channel.request(self.request(action="SCAN", actions=["SCAN"]))
        with self.assertRaises(ApprovalIntegrityError):
            channel.consume(
                request.approval_id,
                action="EXPLOIT_OTHER",
                target="example.com",
                mission_id="mission-1",
                goal="RECON",
            )


if __name__ == "__main__":
    unittest.main()
