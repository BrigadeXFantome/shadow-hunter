#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from approvals import (
    ApprovalExpired,
    ApprovalIntegrityError,
    ApprovalRequest,
)
from risk_engine import RiskManager
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from risk_gate import (
    ExecutionFeedback,
    GateAudit,
    GateBlocked,
    GateStatus,
    InvalidOperatorGrant,
    OperatorGrant,
    RiskGate,
)


def finding(cvss=0.0, host="example.com", status="Confirmed", category="sqli", name="SQLi"):
    return {
        "key": f"{host}:443:{category}:{name}",
        "host": host,
        "port": 443,
        "category": category,
        "name": name,
        "severity": "High",
        "status": status,
        "evidence": {},
        "cvss": cvss,
    }


class RiskGateTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.audit_path = self.root / "gate-audit.jsonl"
        self.ledger_path = self.root / "mission" / "approvals.jsonl"
        self.manager = RiskManager()

    def make_gate(self, grant=None, **kwargs):
        if grant is None:
            grant = OperatorGrant()
        kwargs.setdefault("quick_approval_prompt", lambda request: True)
        kwargs.setdefault("approval_ledger_path", str(self.ledger_path))
        mission_id = kwargs.get("mission_id") or "msn_test_fixture"
        mandate_id = kwargs.get("mandate_id") or "mnd_test_fixture"
        kwargs.setdefault(
            "mandate",
            fixture_mandate(mission_id=mission_id, mandate_id=mandate_id),
        )
        kwargs.setdefault("mandate_key", FIXTURE_KEY)
        return RiskGate(
            manager=self.manager,
            operator_grant=grant,
            audit=GateAudit(self.audit_path),
            **kwargs,
        )

    def audit_records(self):
        if not self.audit_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.audit_path.read_text().splitlines()
            if line.strip()
        ]

    def critical_findings(self):
        return [finding(9.8)]

    def test_low_risk_executes_and_audits_canonical_verdict(self):
        decision = self.make_gate().evaluate("PASSIVE", "RECON", target="example.com")

        self.assertEqual(decision.status, GateStatus.ALLOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.authorization_source, "auto")
        self.assertEqual(decision.canonical_tier, "Low")
        self.assertAlmostEqual(decision.level, 3.0, places=4)
        self.assertEqual(decision.profile.tier, "Low")
        self.assertEqual(decision.profile.concurrency, 6)

        record = self.audit_records()[-1]
        self.assertEqual(record["status"], "allow")
        self.assertEqual(record["tier"], "Low")
        self.assertEqual(record["authorization_source"], "auto")

    def test_high_risk_allows_with_log_and_stricter_profile(self):
        decision = self.make_gate().evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            [finding(8.2)],
            target="example.com",
        )

        self.assertEqual(decision.status, GateStatus.ALLOW_LOG)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.authorization_source, "auto")
        self.assertEqual(decision.canonical_tier, "High")
        self.assertAlmostEqual(decision.level, 7.0, places=4)
        self.assertEqual(decision.profile.tier, "High")
        self.assertEqual(decision.profile.concurrency, 2)
        self.assertEqual(decision.profile.rate_limit, 2.0)
        self.assertIn("high-risk action allowed with logging", decision.reasons)

    def test_plan_approval_covers_non_hard_deny_subdomains(self):
        # ADR-0004: plan approval still covers non-hard-deny Tier 2 actions
        # across subdomains; Tier 3 is tested separately below.
        gate = self.make_gate()
        decision = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )
        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)
        self.assertFalse(decision.allowed)

        payload = gate.approve_plan(
            "example.com", "DATA_READ", source="test", reason="lab"
        )
        self.assertEqual(payload["status"], "approved")
        self.assertEqual(gate.human_authorization.scope, "mission")
        self.assertTrue(
            gate.human_covers("EXPLOIT_SQLI", "example.com", "DATA_READ")
        )

        allowed = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            self.critical_findings(),
            target="api.example.com",
            interactive=False,
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.authorization_source, "human")
        self.assertTrue(allowed.human_authority)
        self.assertEqual(allowed.approval_id, payload["approval_id"])

    def test_action_approval_is_action_and_target_bound(self):
        gate = self.make_gate()
        payload = gate.approve_action(
            "EXPLOIT_RCE",
            "example.com",
            goal="DATA_EXFIL",
            source="test",
        )
        self.assertEqual(payload["status"], "approved")
        self.assertTrue(gate.human_covers("EXPLOIT_RCE", "example.com", "DATA_EXFIL"))
        self.assertFalse(gate.human_covers("PERSISTENCE", "example.com", "DATA_EXFIL"))

        allowed = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.authorization_source, "human")

    def test_safe_mode_now_requests_a_human_instead_of_refusing(self):
        gate = self.make_gate(safe_mode=True)
        scan = gate.evaluate("SCAN", "RECON", target="example.com")
        blocked = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            [finding(8.2)],
            target="example.com",
            interactive=False,
        )

        self.assertEqual(scan.status, GateStatus.ALLOW)
        self.assertEqual(blocked.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(blocked.authorization_source, "approval_required")
        self.assertTrue(blocked.approval_id)
        self.assertIn("safe mode", " ".join(blocked.reasons).lower())

    def test_scope_is_fail_closed_and_denies_out_of_scope_target(self):
        # ADR-0002: an explicit operator scope is enforced before risk or
        # human authorization can allow the target.
        gate = self.make_gate(grant=OperatorGrant(scope=["example.com"]))
        decision = gate.evaluate("PASSIVE", "RECON", target="other.test")

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "scope_denied")
        self.assertIn("scope denied", " ".join(decision.reasons))
        scope_records = [
            record
            for record in self.audit_records()
            if record.get("type") == "scope_decision"
        ]
        self.assertEqual(len(scope_records), 1)
        scope = scope_records[0]["scope"]
        self.assertFalse(scope["allowed"])
        self.assertEqual(scope["mode"], "active")
        self.assertEqual(scope["policy_version"], "gate-policy-1.0")
        self.assertIn("epoch", scope)
        self.assertIn("pinned_ips", scope)

    def test_hard_deny_cannot_be_authorized_by_plan_action_or_override(self):
        # ADR-0004: hard-deny classes require the signed-window or two-signal
        # ephemeral path; plan approval and manual overrides cannot authorize
        # them or consume a pending approval for them.
        overrides = {
            action: {"reason": "isolated lab", "acknowledged": True}
            for action in ("DOS", "DATA_DESTRUCTION", "SUPPLY_CHAIN")
        }
        gate = self.make_gate(grant=OperatorGrant(manual_overrides=overrides))
        plan = gate.approve_plan(
            "example.com", "IMPACT", source="test", reason="lab"
        )
        approvals = {}
        for action in ("DOS", "DATA_DESTRUCTION", "SUPPLY_CHAIN"):
            approvals[action] = gate.approve_action(
                action,
                "example.com",
                goal="IMPACT",
                source="test",
                reason="lab",
            )
            self.assertFalse(gate.human_covers(action, "example.com", "IMPACT"))

        for action, approval in approvals.items():
            with self.subTest(action=action):
                decision = gate.evaluate(action, "IMPACT", target="example.com")
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.status, GateStatus.DENY)
                self.assertEqual(decision.authorization_source, "hard_deny")
                self.assertFalse(decision.human_authority)
                self.assertIsNone(decision.override)
                self.assertIsNone(decision.approval_id)
                self.assertIn("ADR-0004", " ".join(decision.reasons))
                stored = gate.approval_channel.get(approval["approval_id"])
                self.assertEqual(stored.use_count, 0)
                self.assertEqual(stored.effective_status(gate.clock()), "approved")
        self.assertEqual(
            gate.approval_channel.get(plan["approval_id"]).use_count, 0
        )
        with self.assertRaises(GateBlocked) as captured:
            gate.require("DOS", "IMPACT", target="example.com")
        self.assertEqual(
            captured.exception.decision.authorization_source, "hard_deny"
        )

    def test_expired_plan_approval_cannot_authorize_non_hard_deny_action(self):
        # ADR-0001: expiry is blocking; a human authorization cannot outlive
        # its approval TTL.
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        current = {"now": now}

        def clock():
            return current["now"]

        gate = self.make_gate(clock=clock, approval_ttl_seconds=30)
        payload = gate.approve_plan(
            "example.com", "DATA_READ", source="test", reason="lab"
        )
        current["now"] = now + timedelta(seconds=31)
        decision = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "approval_expired")
        self.assertEqual(decision.approval_id, payload["approval_id"])
        self.assertEqual(
            gate.approval_channel.get(payload["approval_id"]).use_count, 0
        )

    def test_scope_denial_precedes_override_for_hard_deny_action(self):
        # ADR-0002/ADR-0004: scope is checked before hard-deny and override.
        gate = self.make_gate(
            grant=OperatorGrant(
                scope=["example.com"],
                manual_overrides={
                    "DOS": {"reason": "lab", "acknowledged": True}
                },
            )
        )
        gate.approve_plan("other.test", "IMPACT", source="test", reason="lab")
        decision = gate.evaluate("DOS", "IMPACT", target="other.test")

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "scope_denied")
        self.assertIn("scope denied", " ".join(decision.reasons))

    def test_invalid_and_expired_grants_are_rejected_at_construction(self):
        with self.assertRaises(InvalidOperatorGrant):
            self.make_gate(grant=OperatorGrant(cap="Medium", floor="High"))

        with self.assertRaises(InvalidOperatorGrant):
            self.make_gate(
                grant=OperatorGrant(expires_at="2000-01-01T00:00:00Z")
            )

        with self.assertRaises(InvalidOperatorGrant):
            self.make_gate(grant=OperatorGrant(expires_at="not-a-date"))

    def test_grant_expiring_mid_run_requests_human(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        current = {"now": now}

        def clock():
            return current["now"]

        gate = self.make_gate(
            grant=OperatorGrant(
                expires_at=(now + timedelta(minutes=5)).isoformat()
            ),
            clock=clock,
        )
        current["now"] = now + timedelta(hours=1)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)
        self.assertTrue(decision.approval_id)
        self.assertIn("grant", " ".join(decision.reasons).lower())

    def test_critical_non_interactive_creates_pending_human_request(self):
        def prompt(request):
            self.fail("quick approval must not prompt in non-interactive mode")

        gate = self.make_gate(
            grant=OperatorGrant(quick_approval=True),
            quick_approval_prompt=prompt,
        )
        decision = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )

        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(decision.authorization_source, "approval_required")
        self.assertEqual(decision.canonical_tier, "Critical")
        self.assertTrue(decision.approval_id)
        request = gate.approval_channel.get(decision.approval_id)
        self.assertIsNotNone(request)
        self.assertEqual(request.kind, "action")

    def test_quick_approval_accepts_critical_action(self):
        requests = []

        def prompt(request):
            requests.append(request)
            return True

        gate = self.make_gate(
            grant=OperatorGrant(quick_approval=True),
            quick_approval_prompt=prompt,
        )
        decision = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=True,
        )

        self.assertEqual(decision.status, GateStatus.ALLOW_LOG)
        self.assertEqual(decision.authorization_source, "human")
        self.assertTrue(decision.allowed)
        self.assertEqual(len(requests), 1)
        summary = requests[0].summary()
        self.assertIn("Goal: DATA_EXFIL", summary)
        self.assertIn("Action: EXPLOIT_RCE", summary)
        stored = gate.approval_channel.get(decision.approval_id)
        self.assertEqual(stored.effective_status(gate.clock()), "consumed")
        self.assertEqual(stored.use_count, 1)
        replay = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=True,
        )
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.authorization_source, "approval_replayed")

    def test_quick_approval_decline_denies(self):
        gate = self.make_gate(
            grant=OperatorGrant(quick_approval=True),
            quick_approval_prompt=lambda request: False,
        )
        decision = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=True,
        )

        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "human_denied")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.approval_status, "denied")

    def test_revoke_plan_removes_human_authority(self):
        gate = self.make_gate()
        payload = gate.approve_plan("example.com", "DATA_READ", source="test")
        self.assertTrue(
            gate.human_covers("EXPLOIT_SQLI", "example.com", "DATA_READ")
        )
        gate.approval_channel.revoke(
            payload["approval_id"], actor="operator", reason="stop"
        )
        self.assertFalse(
            gate.human_covers("EXPLOIT_SQLI", "example.com", "DATA_READ")
        )
        decision = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )
        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)

    def test_expired_action_approval_is_refused(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        current = {"now": now}

        def clock():
            return current["now"]

        gate = self.make_gate(clock=clock)
        with self.assertRaises(ApprovalExpired):
            gate.approve_action(
                "EXPLOIT_RCE",
                "example.com",
                goal="DATA_EXFIL",
                expires_at=now - timedelta(seconds=1),
                source="test",
            )

        payload = gate.approve_action(
            "EXPLOIT_RCE",
            "example.com",
            goal="DATA_EXFIL",
            expires_at=now + timedelta(seconds=30),
            source="test",
        )
        self.assertEqual(payload["status"], "approved")
        current["now"] = now + timedelta(seconds=31)
        decision = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "approval_expired")
        self.assertEqual(decision.approval_status, "expired")
        self.assertEqual(decision.approval_id, payload["approval_id"])
        self.assertEqual(
            gate.approval_channel.get(payload["approval_id"]).use_count, 0
        )

    def test_action_approval_is_single_use_and_replay_is_denied(self):
        gate = self.make_gate()
        payload = gate.approve_action(
            "EXPLOIT_RCE",
            "example.com",
            goal="DATA_EXFIL",
            source="test",
        )
        first = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertTrue(first.allowed)
        self.assertEqual(first.authorization_source, "human")
        self.assertEqual(first.approval_id, payload["approval_id"])
        stored = gate.approval_channel.get(payload["approval_id"])
        self.assertEqual(stored.effective_status(gate.clock()), "consumed")
        self.assertEqual(stored.use_count, 1)

        replay = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.status, GateStatus.DENY)
        self.assertEqual(replay.authorization_source, "approval_replayed")
        self.assertEqual(replay.approval_status, "consumed")
        self.assertEqual(replay.approval_id, payload["approval_id"])
        self.assertEqual(
            gate.approval_channel.get(payload["approval_id"]).use_count, 1
        )

    def test_multi_use_action_approval_consumes_until_limit(self):
        gate = self.make_gate()
        payload = gate.approve_action(
            "EXPLOIT_RCE",
            "example.com",
            goal="DATA_EXFIL",
            max_uses=2,
            source="test",
        )
        for expected_uses, expected_status in ((1, "approved"), (2, "consumed")):
            decision = gate.evaluate(
                "EXPLOIT_RCE",
                "DATA_EXFIL",
                self.critical_findings(),
                target="example.com",
                interactive=False,
            )
            self.assertTrue(decision.allowed)
            self.assertEqual(decision.authorization_source, "human")
            stored = gate.approval_channel.get(payload["approval_id"])
            self.assertEqual(stored.use_count, expected_uses)
            self.assertEqual(stored.effective_status(gate.clock()), expected_status)
        replay = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.authorization_source, "approval_replayed")

    def test_action_approval_does_not_authorize_other_action_or_target(self):
        gate = self.make_gate()
        payload = gate.approve_action(
            "EXPLOIT_RCE",
            "example.com",
            goal="DATA_EXFIL",
            source="test",
        )
        other_target = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            [finding(9.8, host="other.test")],
            target="other.test",
            interactive=False,
        )
        self.assertFalse(other_target.allowed)
        self.assertEqual(other_target.status, GateStatus.APPROVAL_REQUIRED)

        other_action = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )
        self.assertFalse(other_action.allowed)
        self.assertEqual(other_action.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(
            gate.approval_channel.get(payload["approval_id"]).use_count, 0
        )

        allowed = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.authorization_source, "human")

    def test_mandate_mismatch_is_refused_by_gate(self):
        first = self.make_gate(mission_id="mission-1", mandate_id="mnd-1")
        payload = first.approve_action(
            "EXPLOIT_RCE",
            "example.com",
            goal="DATA_EXFIL",
            source="test",
        )
        self.assertEqual(payload["status"], "approved")

        wrong = self.make_gate(mission_id="mission-1", mandate_id="mnd-2")
        denied = wrong.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.authorization_source, "mandate_mismatch")
        self.assertEqual(denied.approval_status, "approved")
        self.assertEqual(denied.approval_id, payload["approval_id"])

        unscoped = self.make_gate(mission_id="mission-1")
        denied_unscoped = unscoped.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertFalse(denied_unscoped.allowed)
        self.assertEqual(denied_unscoped.authorization_source, "mandate_mismatch")
        self.assertEqual(
            first.approval_channel.get(payload["approval_id"]).use_count, 0
        )

        allowed = first.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.authorization_source, "human")

    def test_action_fingerprint_mismatch_is_refused_by_gate(self):
        gate = self.make_gate(mission_id="mission-1")
        ledger = gate.approval_channel.ledger
        request = ApprovalRequest.create(
            "EXPLOIT_RCE",
            "example.com",
            mission_id="mission-1",
            goal="DATA_EXFIL",
            kind="action",
            authorization_scope="action",
            targets=["example.com"],
            actions=["EXPLOIT_RCE"],
            mandate_id="mnd_test_fixture",
        )
        raw = request.to_dict()
        raw["action_fingerprint"] = "0" * 64
        tampered_request = ApprovalRequest.from_dict(raw)
        ledger.create(tampered_request)
        ledger.decide(
            tampered_request.approval_id,
            "approve",
            actor="operator",
            source="test",
        )
        gate.set_human_authorization(
            {
                "approval_id": tampered_request.approval_id,
                "operator": "operator",
                "targets": ["example.com"],
                "goal": "DATA_EXFIL",
                "scope": "action",
                "actions": ["EXPLOIT_RCE"],
                "mission_id": "mission-1",
            }
        )
        decision = gate.evaluate(
            "EXPLOIT_RCE",
            "DATA_EXFIL",
            self.critical_findings(),
            target="example.com",
            stealth=8,
            interactive=False,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "approval_binding_error")
        self.assertEqual(decision.approval_id, tampered_request.approval_id)
        self.assertEqual(
            ledger.get(tampered_request.approval_id).use_count, 0
        )

    def test_revoked_cached_approval_denies_evaluate(self):
        gate = self.make_gate()
        payload = gate.approve_plan("example.com", "DATA_READ", source="test")
        gate.approval_channel.revoke(
            payload["approval_id"], actor="operator", reason="stop"
        )
        decision = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            self.critical_findings(),
            target="example.com",
            interactive=False,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "approval_revoked")
        self.assertEqual(decision.approval_status, "revoked")
        self.assertEqual(decision.approval_id, payload["approval_id"])

    def test_tampered_ledger_denies_and_override_cannot_bypass(self):
        grant = OperatorGrant(
            manual_overrides={
                "DOS": {"reason": "lab", "acknowledged": True},
            }
        )
        gate = self.make_gate(grant=grant)
        payload = gate.approve_plan("example.com", "IMPACT", source="test")
        path = Path(gate.approval_channel.ledger.path)
        rows = path.read_text().splitlines()
        first = json.loads(rows[0])
        first["request"]["tier"] = "Critical"
        rows[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        path.write_text("\n".join(rows) + "\n")

        self.assertTrue(payload["approval_id"])
        self.assertFalse(gate.human_covers("DOS", "example.com", "IMPACT"))
        decision = gate.evaluate("DOS", "IMPACT", target="example.com")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "integrity_error")
        self.assertEqual(decision.approval_status, "integrity_error")
        self.assertIn("Integrity-Error", " ".join(decision.reasons))
        self.assertTrue(gate.approval_channel.ledger.verify_chain())

        with self.assertRaises(ApprovalIntegrityError):
            gate.request_plan_approval("example.com", "IMPACT", interactive=False)
        with self.assertRaises(ApprovalIntegrityError):
            gate.approve_plan("example.com", "IMPACT", source="test")
        with self.assertRaises(ApprovalIntegrityError):
            gate.approve_action(
                "EXPLOIT_RCE", "example.com", goal="DATA_EXFIL", source="test"
            )
        self.assertIn('"tier":"Critical"', path.read_text())

    def test_require_raises_for_pending_human_decision(self):
        gate = self.make_gate()

        with self.assertRaises(GateBlocked) as captured:
            gate.require(
                "EXPLOIT_SQLI",
                "DATA_READ",
                self.critical_findings(),
                target="example.com",
                interactive=False,
            )

        decision = captured.exception.decision
        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(decision.canonical_tier, "Critical")
        self.assertFalse(decision.verdict.denied)

    def test_invalid_override_does_not_defer_hard_deny(self):
        # ADR-0004: hard-deny is decided before overrides; malformed override
        # fields are never consulted and do not turn refusal into approval.
        grant = OperatorGrant(
            manual_overrides={
                "DOS": {
                    "reason": "lab",
                    "expires_at": "not-a-date",
                    "acknowledged": True,
                }
            }
        )
        decision = self.make_gate(grant=grant).evaluate(
            "DOS", "IMPACT", target="example.com"
        )

        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "hard_deny")

    def test_persistence_requires_human_approval_not_hard_deny(self):
        decision = self.make_gate().evaluate(
            "PERSISTENCE", "PERSISTENCE", target="example.com"
        )

        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "tier_denied")
        self.assertEqual(decision.canonical_tier, "Critical")
        self.assertFalse(decision.verdict.denied)

    def test_operator_cap_limits_profile_but_not_canonical_risk(self):
        gate = self.make_gate(grant=OperatorGrant(cap="Low", floor="Low"))
        decision = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            [finding(8.2)],
            target="example.com",
        )

        self.assertEqual(decision.status, GateStatus.ALLOW_LOG)
        self.assertEqual(decision.canonical_tier, "High")
        self.assertAlmostEqual(decision.level, 2.9, places=4)
        self.assertEqual(decision.profile.tier, "Low")

    def test_operator_floor_raises_profile_but_not_authorization(self):
        gate = self.make_gate(grant=OperatorGrant(cap="Critical", floor="High"))
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertEqual(decision.status, GateStatus.ALLOW)
        self.assertEqual(decision.canonical_tier, "Low")
        self.assertAlmostEqual(decision.level, 5.5, places=4)
        self.assertEqual(decision.profile.tier, "Medium")

    def test_resistance_feedback_reduces_profile(self):
        gate = self.make_gate()
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        result = gate.record_feedback(
            decision, ExecutionFeedback(success=False, status_code=403, waf_detected=True)
        )
        next_decision = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertTrue(result["applied"])
        self.assertAlmostEqual(result["factor"], 0.5, places=4)
        self.assertAlmostEqual(next_decision.profile.autonomous_factor, 0.5, places=4)
        self.assertEqual(next_decision.profile.concurrency, 3)
        self.assertEqual(next_decision.profile.rate_limit, 5.0)

    def test_adaptive_grant_is_normalized_to_co_pilot(self):
        gate = self.make_gate(grant=OperatorGrant(autonomy="adaptive"))
        self.assertEqual(gate.grant.autonomy, "co_pilot")
        self.assertTrue(gate.grant.autonomy_legacy)
        self.assertEqual(gate._autonomy_mode(), "co_pilot")

    def test_auto_pilot_requires_confirmed_ledger_and_downgrades_on_safety(self):
        import autonomy_mode
        from _gate_fixtures import write_fixture_key, write_fixture_mandate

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
        auto_mandate = fixture_mandate(autonomy={"mode": "auto_pilot"})
        write_fixture_mandate(
            mandate_path,
            autonomy={"mode": "auto_pilot"},
        )
        fallback_gate = self.make_gate(
            grant=OperatorGrant(autonomy="auto_pilot"),
            mandate=auto_mandate,
        )
        fallback = fallback_gate.evaluate(
            "PASSIVE", "RECON", target="example.com"
        )
        self.assertEqual(fallback.autonomy_mode, "co_pilot")
        self.assertIn("confirmed operator switch", fallback.autonomy_warning)
        self.assertIn("AutonomyFallback", fallback.labels)

        mode = autonomy_mode.ModeController(
            mission_dir,
            mandate_path=mandate_path,
            mandate_key_path=key_path,
        )
        proposal = mode.prepare("auto_pilot", actor="operator", reason="test")
        mode.commit(
            proposal["proposal_hash"],
            confirm=proposal["proposal_hash"],
            actor="operator",
        )
        gate = self.make_gate(
            grant=OperatorGrant(autonomy="auto_pilot"),
            mandate=auto_mandate,
        )
        allowed = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertEqual(allowed.autonomy_mode, "auto_pilot")
        self.assertEqual(allowed.autonomy_source, "mode-ledger")

        store = autonomy_mode.ModeStore.for_mission_dir(
            mission_dir, mission_id="msn_test_fixture"
        )
        store.record_safety_downgrade(
            "budget_exhausted", "budget exhausted", action="main"
        )
        downgraded = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertEqual(downgraded.autonomy_mode, "co_pilot")
        self.assertEqual(downgraded.autonomy_source, "mode-ledger")

    def test_approve_plan_with_specific_approval_id(self):
        gate = self.make_gate()
        decision = gate.request_plan_approval(
            "example.com", "RECON", interactive=False
        )
        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)
        gate.approval_channel.decide(
            decision.approval_id, "approve", actor="operator", source="test"
        )
        payload = gate.approve_plan(
            "example.com",
            "RECON",
            approval_id=decision.approval_id,
            source="test",
        )
        self.assertEqual(payload["approval_id"], decision.approval_id)
        self.assertTrue(gate.human_covers("EXPLOIT_OTHER", "example.com", "RECON"))


if __name__ == "__main__":
    unittest.main()
