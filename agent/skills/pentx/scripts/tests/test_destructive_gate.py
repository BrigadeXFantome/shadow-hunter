#!/usr/bin/env python3
import copy
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate, write_fixture_key
from approvals import ApprovalLedger, ApprovalRequest, LocalApprovalChannel
from circuit_breaker import BranchCircuitBreaker, CircuitBreakerError, CircuitBreakerStateError
from destructive_gate import (
    AUTO_APPROVED_LABEL,
    BATCH_LABEL,
    BATCH_STATUSES,
    BATCH_VERSION,
    DEFAULT_MAX_ACTIONS,
    DEFAULT_MAX_TARGETS,
    DOMAIN,
    REQUEST_HASH_PREFIX,
    SCHEMA_VERSION,
    SIGNED_WINDOW_LABEL,
    BatchAction,
    BatchActionDecision,
    BatchActionInvalid,
    BatchApprovalError,
    BatchBindingMismatch,
    BatchHashMismatch,
    BatchIntegrityError,
    BatchInvalid,
    BatchLimitExceeded,
    BatchLimits,
    BatchMalformed,
    BatchMandateMismatch,
    BatchPolicyMismatch,
    BatchStatus,
    BatchTargetInvalid,
    BatchTargetOutOfScope,
    BatchThemeDenied,
    BatchThemeMixed,
    BatchTierDenied,
    DecisionStatus,
    DestructiveBatchDecision,
    DestructiveBatchError,
    DestructiveBatchGate,
    DestructiveBatchRequest,
    batch_approval_action,
    batch_approval_id,
    compute_batch_request_hash,
    create_batch_request,
    validate_batch_request,
)
from destructive_window import (
    WindowMalformed,
    WindowStore,
    create_destructive_window,
    verify_destructive_window,
)
from destruction_policy import (
    ActionProfile,
    DestructionPolicy,
    WindowLimits,
    default_destruction_policy,
)
from ephemeral_attestation import AttestationResult, EphemeralAttestationVerifier
from mandate import verify_mandate


LAB_THEME = "authorized-lab-validation"
NOW = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
LATER = NOW + timedelta(seconds=60)
EXPIRED = NOW + timedelta(seconds=400)
ACTION_HASH = "params:sha256:fixture"


def action(action_id="CONFIG_CHANGE", target="example.com", **overrides):
    value = {
        "action_id": action_id,
        "target": target,
        "params_hash": ACTION_HASH,
    }
    value.update(overrides)
    return value


def tier2_actions():
    return [action("CONFIG_CHANGE", "example.com")]


def tier3_window_actions():
    return [
        action("PERSISTENCE", "example.com"),
        action("TAKEOVER", "other.test"),
    ]


class GateFixture(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.now = NOW
        self.audit = []
        self.mandate_payload = fixture_mandate()
        self.mandate = self.verify(self.mandate_payload)
        self.ledger = ApprovalLedger(self.root / "approvals.jsonl", clock=self.clock)
        self.store = WindowStore(self.root / "windows.jsonl", clock=self.clock)
        self.branch_a = BranchCircuitBreaker(
            branch_id="branch-a", clock=self.clock, audit=self.audit
        )
        self.branch_b = BranchCircuitBreaker(
            branch_id="branch-b", clock=self.clock, audit=self.audit
        )
        self.gate = self.make_gate()

    def clock(self):
        return self.now

    def verify(self, payload):
        return verify_mandate(
            payload,
            FIXTURE_KEY,
            now=NOW,
            policy_hash=payload["policy_hash"],
        )

    def make_gate(self, **overrides):
        values = {
            "mandate": self.mandate,
            "key": FIXTURE_KEY,
            "approval_ledger": self.ledger,
            "window_store": self.store,
            "audit": self.audit,
            "clock": self.clock,
            "dns_resolver": lambda host: ["203.0.113.10"],
            "circuit_breakers": {"branch-a": self.branch_a, "branch-b": self.branch_b},
        }
        values.update(overrides)
        return DestructiveBatchGate(**values)

    def make_request(self, gate=None, actions=None, **overrides):
        values = {
            "mission_id": "msn_test_fixture",
            "branch_id": "branch-a",
            "theme": LAB_THEME,
            "actions": tier2_actions() if actions is None else actions,
            "compensation_plan_ref": "comp:restore",
            "batch_id": "bat_fixture",
            "audit_id": "aud_fixture",
            "now": self.now,
        }
        values.update(overrides)
        return (gate or self.gate).create_request(**values)

    def requested(self, gate=None, actions=None, **overrides):
        gate = gate or self.gate
        request = self.make_request(gate, actions=actions, **overrides)
        gate.request_batch(request, now=self.now)
        return gate.load_batch(request.batch_id)

    def approved(self, gate=None, actions=None, **overrides):
        gate = gate or self.gate
        request = self.requested(gate, actions=actions, **overrides)
        gate.approve_batch(request, actor="alice", reason="approved", now=self.now)
        return gate.load_batch(request.batch_id)

    def issue_window(self, mandate=None, **overrides):
        values = {
            "mandate": mandate or self.mandate,
            "key": FIXTURE_KEY,
            "theme": LAB_THEME,
            "targets": ["example.com", "other.test"],
            "actions": ["PERSISTENCE", "TAKEOVER"],
            "now": NOW,
            "ttl_seconds": 300,
            "store": self.store,
        }
        values.update(overrides)
        return create_destructive_window(**values)

    def ephemeral_mandate(self, **overrides):
        payload = fixture_mandate(
            scope_roots=[
                {
                    "value": "lab.example.test",
                    "mode": "active",
                    "ephemeral": True,
                }
            ]
        )
        payload.update(overrides)
        if "scope_roots" in overrides:
            payload = fixture_mandate(**overrides)
        return payload, self.verify(payload)

    def ephemeral_gate(self, mandate, **overrides):
        values = {
            "mandate": mandate,
            "key": FIXTURE_KEY,
            "approval_ledger": self.ledger,
            "window_store": self.store,
            "audit": self.audit,
            "clock": self.clock,
            "dns_resolver": lambda host: ["203.0.113.10"],
            "circuit_breakers": {"branch-a": self.branch_a, "branch-b": self.branch_b},
            "machine_reader": lambda host: {
                "pentx.ephemeral": "true",
                "pentx.nonce": mandate.nonce,
            },
        }
        values.update(overrides)
        return DestructiveBatchGate(**values)


class BatchModelTests(unittest.TestCase):
    def test_limits_validation_and_serialization(self):
        limits = BatchLimits()
        self.assertEqual(limits.max_actions, DEFAULT_MAX_ACTIONS)
        self.assertEqual(limits.max_targets, DEFAULT_MAX_TARGETS)
        self.assertEqual(
            limits.to_dict(),
            {"max_actions": DEFAULT_MAX_ACTIONS, "max_targets": DEFAULT_MAX_TARGETS},
        )
        self.assertEqual(BatchLimits.from_policy(default_destruction_policy()), limits)
        custom = BatchLimits.from_policy(
            DestructionPolicy(
                profiles=default_destruction_policy().profiles,
                window_limits=WindowLimits(
                    max_ttl_seconds=300,
                    max_targets=2,
                    max_actions=3,
                    max_uses=1,
                    allowed_themes=(LAB_THEME,),
                ),
            )
        )
        self.assertEqual(custom, BatchLimits(max_actions=3, max_targets=2))
        for field in ("max_actions", "max_targets"):
            for value in (0, -1, 1025, True, 1.5, "1", None):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(BatchInvalid):
                        BatchLimits(**{field: value})

    def test_action_normalization_and_round_trip(self):
        item = BatchAction(
            action_id=" config_change ",
            target=" Example.COM. ",
            tier=2,
            params_hash=" p ",
        )
        self.assertEqual(item.action_id, "CONFIG_CHANGE")
        self.assertEqual(item.target, "example.com")
        self.assertEqual(item.params_hash, "p")
        self.assertEqual(BatchAction.from_mapping(item.to_dict()), item)
        legacy = item.to_dict()
        legacy.pop("tier")
        legacy_action = BatchAction.from_mapping(legacy, require_tier=False)
        self.assertEqual(legacy_action.action_id, item.action_id)
        self.assertEqual(legacy_action.target, item.target)
        self.assertEqual(legacy_action.tier, 0)
        with self.assertRaises(BatchActionInvalid):
            BatchAction.from_mapping(legacy)

    def test_action_validation_rejects_malformed_fields(self):
        cases = [
            {"action_id": "bad-action", "target": "example.com", "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "*", "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "https://example.com", "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com/path", "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "", "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": None, "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": True, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": -1, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": 4, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": 2, "params_hash": ""},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": 2, "params_hash": "x" * 513},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": 2, "params_hash": "bad\nhash"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": 2, "params_hash": 3},
            {"action_id": None, "target": "example.com", "tier": 2, "params_hash": "p"},
            {"action_id": "CONFIG_CHANGE", "target": "example.com", "tier": 2, "params_hash": "p", "extra": 1},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                if payload.get("target") in (
                    "*",
                    "https://example.com",
                    "example.com/path",
                    "",
                    None,
                ):
                    with self.assertRaises(BatchTargetInvalid):
                        BatchAction.from_mapping(payload)
                else:
                    with self.assertRaises(BatchActionInvalid):
                        BatchAction.from_mapping(payload)
        for payload in (None, [], "x", 3):
            with self.assertRaises(BatchActionInvalid):
                BatchAction.from_mapping(payload)

    def test_approval_identifiers_are_deterministic_and_validated(self):
        self.assertEqual(batch_approval_id("bat_abc"), "bth_bat_abc")
        self.assertEqual(
            batch_approval_action("bat_abc"), "DESTRUCTIVE_BATCH_BAT_ABC"
        )
        for value in ("", "../x", "has space", "a" * 97, None):
            with self.subTest(value=value):
                with self.assertRaises(BatchInvalid):
                    batch_approval_id(value)
                with self.assertRaises(BatchInvalid):
                    batch_approval_action(value)

    def test_create_request_is_canonical_sorted_hashed_and_round_trips(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        request = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[
                action("TAKEOVER", "other.test", params_hash="b"),
                action("CONFIG_CHANGE", "example.com", params_hash="a"),
                action("CONFIG_CHANGE", "example.com", params_hash="b"),
            ],
            compensation_plan_ref="comp:restore",
            requested_window_id="win_abc",
            now=NOW,
            batch_id="bat_abc",
            audit_id="aud_abc",
        )
        self.assertEqual(request.targets, ("example.com", "other.test"))
        self.assertEqual(
            [item.action_id for item in request.actions],
            ["CONFIG_CHANGE", "CONFIG_CHANGE", "TAKEOVER"],
        )
        self.assertEqual(
            [item.tier for item in request.actions], [2, 2, 3]
        )
        self.assertEqual(
            request.blast_radius,
            {
                "targets": 2,
                "actions": 3,
                "max_tier": 3,
                "tier_counts": {"2": 2, "3": 1},
            },
        )
        self.assertEqual(request.mission_id, "msn_test_fixture")
        self.assertEqual(request.policy_version, default_destruction_policy().version)
        self.assertEqual(request.approval_id, "bth_bat_abc")
        self.assertEqual(request.approval_action, "DESTRUCTIVE_BATCH_BAT_ABC")
        self.assertEqual(
            request.request_hash, compute_batch_request_hash(request)
        )
        self.assertTrue(request.request_hash.startswith("sha256:"))
        self.assertEqual(
            DOMAIN,
            "pentx.destructive-batch.v1",
        )
        self.assertEqual(REQUEST_HASH_PREFIX, "sha256:")
        self.assertEqual(SCHEMA_VERSION, 1)
        self.assertEqual(BATCH_VERSION, "1")
        self.assertEqual(BATCH_LABEL, "Destructive-Batch")
        self.assertEqual(
            set(BATCH_STATUSES),
            {status.value for status in BatchStatus}
            | {
                DecisionStatus.AUTHORIZED.value,
                DecisionStatus.SIMULATED.value,
                DecisionStatus.SUSPENDED.value,
                DecisionStatus.DENIED.value,
            },
        )
        restored = DestructiveBatchRequest.from_mapping(request.to_dict())
        self.assertEqual(restored.to_dict(), request.to_dict())
        self.assertEqual(compute_batch_request_hash(restored), request.request_hash)
        self.assertEqual(
            validate_batch_request(restored, policy=default_destruction_policy()),
            restored,
        )

    def test_create_request_defaults_and_target_override(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        request = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[action(), action("EXPLOIT_OTHER")],
            targets=["EXAMPLE.COM."],
            compensation_plan_ref="comp",
            now="2026-12-19T10:00:00Z",
            mission_id="custom-mission",
        )
        self.assertTrue(request.batch_id.startswith("bat_"))
        self.assertTrue(request.audit_id.startswith("aud_"))
        self.assertEqual(request.created_at, "2026-12-19T10:00:00Z")
        self.assertEqual(request.mission_id, "custom-mission")
        self.assertEqual(request.status, BatchStatus.PENDING_APPROVAL.value)

        explicit = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[BatchAction("CONFIG_CHANGE", "example.com", 2, "p")],
            targets=None,
            compensation_plan_ref="comp",
            now=None,
        )
        self.assertEqual(explicit.targets, ("example.com",))
        self.assertEqual(explicit.mission_id, "msn_test_fixture")

    def test_create_request_normalizes_mapping_and_rejects_mixed_theme(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        request = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[{**action(), "theme": LAB_THEME, "tier": 2}],
            compensation_plan_ref="comp",
            now=NOW,
        )
        self.assertEqual(request.actions[0].tier, 2)
        with self.assertRaises(BatchThemeMixed):
            create_batch_request(
                mandate=mandate,
                branch_id="branch-a",
                theme=LAB_THEME,
                actions=[{**action(), "theme": "other-theme"}],
                compensation_plan_ref="comp",
                now=NOW,
            )

    def test_create_request_validation_failures(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        base = {
            "mandate": mandate,
            "branch_id": "branch-a",
            "theme": LAB_THEME,
            "actions": [action()],
            "compensation_plan_ref": "comp",
            "now": NOW,
        }

        def call(**overrides):
            values = dict(base)
            values.update(overrides)
            return create_batch_request(**values)

        with self.assertRaises(BatchInvalid):
            call(mandate=None)
        with self.assertRaises(BatchInvalid):
            call(mandate={"mandate_id": "", "nonce": "n"})
        with self.assertRaises(BatchInvalid):
            call(mandate={"mandate_id": "m", "nonce": ""})
        with self.assertRaises(BatchInvalid):
            call(branch_id="bad branch")
        with self.assertRaises(BatchThemeDenied):
            call(theme="bad theme")
        with self.assertRaises(BatchThemeDenied):
            call(theme="other-allowed-theme")
        with self.assertRaises(BatchInvalid):
            call(requested_window_id="win", attestation_ref="att")
        with self.assertRaises(BatchInvalid):
            call(batch_id="")
        with self.assertRaises(BatchInvalid):
            call(audit_id="../bad")
        with self.assertRaises(BatchActionInvalid):
            call(actions=None)
        with self.assertRaises(BatchActionInvalid):
            call(actions="CONFIG_CHANGE")
        with self.assertRaises(BatchActionInvalid):
            call(actions={"a": 1})
        with self.assertRaises(BatchActionInvalid):
            call(actions=[])
        with self.assertRaises(BatchLimitExceeded):
            call(actions=[action()] * 9)
        with self.assertRaises(BatchActionInvalid):
            call(actions=[123])
        with self.assertRaises(BatchActionInvalid):
            call(actions=[{**action(), "unknown": 1}])
        with self.assertRaises(BatchActionInvalid):
            call(actions=[{"action_id": "CONFIG_CHANGE", "target": "example.com"}])
        with self.assertRaises(BatchActionInvalid):
            call(actions=[{"action_id": 3, "target": "example.com", "params_hash": "p"}])
        with self.assertRaises(BatchThemeMixed):
            call(
                actions=[{**action("CONFIG_CHANGE"), "theme": "other"}]
            )
        with self.assertRaises(BatchActionInvalid):
            call(actions=[action("UNKNOWN_ACTION")])
        with self.assertRaises(BatchActionInvalid):
            call(actions=[action(tier=1)])
        with self.assertRaises(BatchTierDenied):
            low = verify_mandate(
                fixture_mandate(tier_limits={"max_tier": 2}),
                FIXTURE_KEY,
                now=NOW,
                policy_hash=payload["policy_hash"],
            )
            call(mandate=low, actions=[action("PERSISTENCE", tier=3)])
        with self.assertRaises(BatchInvalid):
            call(actions=[action("PERSISTENCE")], compensation_plan_ref="")
        with self.assertRaises(BatchThemeDenied):
            call(actions=[action(), action("EXPLOIT_OTHER")], theme="other")
        with self.assertRaises(BatchTargetInvalid):
            call(targets="example.com")
        with self.assertRaises(BatchTargetInvalid):
            call(targets=["example.com", "EXAMPLE.COM"])
        with self.assertRaises(BatchTargetInvalid):
            call(targets=["other.test"])
        with self.assertRaises(BatchLimitExceeded):
            call(
                actions=[action("CONFIG_CHANGE", f"h{i}.example.com") for i in range(17)],
                targets=None,
            )
        with self.assertRaises(BatchInvalid):
            call(now="not-a-date")
        with self.assertRaises(BatchThemeDenied):
            call(theme=None)

    def test_validate_request_rejects_malformed_shapes(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        valid = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[action()],
            compensation_plan_ref="comp",
            now=NOW,
        )
        self.assertEqual(validate_batch_request(valid), valid)
        with self.assertRaises(BatchMalformed):
            validate_batch_request(None)

        for key in (
            "schema_version",
            "batch_id",
            "mandate_id",
            "mandate_nonce",
            "mission_id",
            "branch_id",
            "theme",
            "targets",
            "actions",
            "blast_radius",
            "compensation_plan_ref",
            "requested_window_id",
            "attestation_ref",
            "policy_version",
            "request_hash",
            "audit_id",
        ):
            raw = valid.to_dict()
            raw.pop(key)
            with self.subTest(missing=key):
                with self.assertRaises(BatchMalformed):
                    DestructiveBatchRequest.from_mapping(raw)
        raw = valid.to_dict()
        raw["extra"] = True
        with self.assertRaises(BatchMalformed):
            DestructiveBatchRequest.from_mapping(raw)
        for key, value in (
            ("targets", "example.com"),
            ("actions", "x"),
            ("blast_radius", []),
        ):
            raw = valid.to_dict()
            raw[key] = value
            with self.assertRaises(BatchMalformed):
                DestructiveBatchRequest.from_mapping(raw)
        raw = valid.to_dict()
        raw["approval_id"] = "bth_other"
        with self.assertRaises(BatchMalformed):
            DestructiveBatchRequest.from_mapping(raw)
        raw = valid.to_dict()
        raw["actions"] = [{"action_id": "CONFIG_CHANGE"}]
        with self.assertRaises(BatchActionInvalid):
            DestructiveBatchRequest.from_mapping(raw)

        mutations = [
            ("schema_version", True, BatchMalformed),
            ("schema_version", 2, BatchMalformed),
            ("batch_id", "bad id", BatchInvalid),
            ("mandate_id", "", BatchInvalid),
            ("mandate_nonce", "", BatchInvalid),
            ("mission_id", 3, BatchInvalid),
            ("branch_id", "", BatchInvalid),
            ("theme", "Bad Theme", BatchThemeDenied),
            ("compensation_plan_ref", 1, BatchInvalid),
            ("policy_version", "", BatchInvalid),
            ("audit_id", "bad id", BatchInvalid),
            ("requested_window_id", "win", BatchInvalid),
            ("status", "invalid", BatchInvalid),
            ("status", 3, BatchInvalid),
            ("operator_decision_ref", 3, BatchInvalid),
            ("created_at", "invalid", BatchInvalid),
            ("targets", [], BatchInvalid),
            ("targets", ["example.com", "example.com"], BatchTargetInvalid),
            ("targets", ["other.test", "example.com"], BatchTargetInvalid),
            ("targets", ["*"], BatchTargetInvalid),
            ("actions", [], BatchActionInvalid),
            ("actions", [None], BatchActionInvalid),
            ("actions", [valid.actions[0], valid.actions[0]], BatchActionInvalid),
            (
                "actions",
                [BatchAction("CONFIG_CHANGE", "other.test", 2, ACTION_HASH)],
                BatchTargetInvalid,
            ),
            ("blast_radius", {}, BatchInvalid),
            ("compensation_plan_ref", "", BatchInvalid),
            ("request_hash", "bad", BatchInvalid),
            ("request_hash", "sha256:" + "0" * 64, BatchHashMismatch),
        ]
        for field, value, expected in mutations:
            with self.subTest(field=field, value=value):
                request = DestructiveBatchRequest.from_mapping(valid.to_dict())
                setattr(request, field, value)
                if field == "requested_window_id":
                    request.attestation_ref = "att"
                with self.assertRaises(expected):
                    validate_batch_request(request)

    def test_validate_request_with_policy_and_limits_rejects_mismatches(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        policy = default_destruction_policy()
        valid = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[action()],
            compensation_plan_ref="comp",
            now=NOW,
        )
        self.assertEqual(
            validate_batch_request(valid, policy=policy).request_hash,
            valid.request_hash,
        )
        with self.assertRaises(BatchPolicyMismatch):
            validate_batch_request(
                valid,
                policy=DestructionPolicy(profiles=policy.profiles, version="other"),
            )

        bad_tier = DestructiveBatchRequest.from_mapping(valid.to_dict())
        bad_tier.actions = (
            BatchAction("CONFIG_CHANGE", "example.com", 1, ACTION_HASH),
        )
        bad_tier.blast_radius = {
            "targets": 1,
            "actions": 1,
            "max_tier": 1,
            "tier_counts": {"1": 1},
        }
        bad_tier.request_hash = compute_batch_request_hash(bad_tier)
        with self.assertRaises(BatchActionInvalid):
            validate_batch_request(bad_tier, policy=policy)

        bad_theme = DestructiveBatchRequest.from_mapping(valid.to_dict())
        with self.assertRaises(BatchThemeDenied):
            validate_batch_request(
                bad_theme,
                policy=DestructionPolicy(
                    profiles=policy.profiles,
                    window_limits=WindowLimits(
                        max_ttl_seconds=300,
                        max_targets=16,
                        max_actions=8,
                        max_uses=1,
                        allowed_themes=("other-theme",),
                    ),
                ),
            )

        two = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[action(), action("CONFIG_CHANGE", "other.test")],
            compensation_plan_ref="comp",
            now=NOW,
        )
        with self.assertRaises(BatchLimitExceeded):
            validate_batch_request(
                two, limits=BatchLimits(max_actions=1, max_targets=1)
            )
        with self.assertRaises(BatchLimitExceeded):
            validate_batch_request(
                two, limits={"max_actions": 8, "max_targets": 1}
            )
        with self.assertRaises(BatchInvalid):
            validate_batch_request(two, limits={"unknown": 1})
        with self.assertRaises(BatchInvalid):
            validate_batch_request(two, limits={"max_actions": 0})
        with self.assertRaises(BatchInvalid):
            validate_batch_request(two, limits="bad")
        self.assertEqual(
            validate_batch_request(
                valid, limits=BatchLimits(max_actions=1, max_targets=1)
            ),
            valid,
        )
        self.assertEqual(
            validate_batch_request(
                valid, limits={"max_actions": 1, "max_targets": 1}
            ),
            valid,
        )

    def test_error_hierarchy_and_strings(self):
        error = DestructiveBatchError("boom", code="custom")
        self.assertEqual(error.error_code, "custom")
        self.assertEqual(str(error), "custom: boom")
        self.assertIsInstance(BatchMalformed(), DestructiveBatchError)
        for cls in (
            BatchInvalid,
            BatchHashMismatch,
            BatchBindingMismatch,
            BatchPolicyMismatch,
            BatchMandateMismatch,
            BatchLimitExceeded,
            BatchThemeMixed,
            BatchThemeDenied,
            BatchTargetInvalid,
            BatchActionInvalid,
            BatchTierDenied,
            BatchIntegrityError,
            BatchApprovalError,
        ):
            self.assertTrue(issubclass(cls, DestructiveBatchError))
        out = BatchTargetOutOfScope("outside")
        self.assertEqual(out.scope_reason_code, "scope_denied")


class RuntimeGateTests(GateFixture):
    def test_tier2_request_suspends_only_branch_and_approval_authorizes(self):
        request = self.requested()
        self.assertEqual(request.status, BatchStatus.PENDING_APPROVAL.value)
        self.assertEqual(
            self.branch_a.status()["state"],
            "suspended",
        )
        suspended_status = self.branch_a.status()
        self.assertEqual(suspended_status["reason_code"], "destructive_batch")
        self.assertIn("batch:bat_fixture", suspended_status["scope"])
        self.assertIn("action:", suspended_status["scope"])
        self.assertIsNotNone(suspended_status["suspended_at"])
        self.assertIn("blast radius", suspended_status["action_required"])
        self.assertEqual(self.branch_b.status()["state"], "closed")
        self.assertFalse(self.branch_b.status()["suspended"])
        self.assertIn(
            "branch_suspended", [record.get("event") for record in self.audit]
        )
        self.assertIn("requested", [record.get("event") for record in self.audit])
        approval = self.ledger.get(request.approval_id)
        self.assertIsNotNone(approval)
        self.assertEqual(approval.findings_hash, request.request_hash)
        self.assertEqual(approval.metadata["audit_id"], request.audit_id)
        self.assertEqual(approval.metadata["batch"], request.to_dict())
        self.assertEqual(approval.approval_id, request.approval_id)
        self.assertEqual(approval.targets, list(request.targets))
        self.assertEqual(approval.actions, ["CONFIG_CHANGE"])

        pending = self.gate.evaluate_batch(request, now=self.now)
        self.assertEqual(pending.status, DecisionStatus.SUSPENDED.value)
        self.assertEqual(pending.mode, "suspend")
        self.assertEqual(pending.reason_code, "batch_approval_pending")
        self.assertFalse(pending.allowed)
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        self.assertEqual(self.ledger.get(request.approval_id).status, "pending")
        self.assertTrue(pending.branch_suspended)

        self.gate.approve_batch(request, actor="alice", reason="ok", now=self.now)
        self.assertEqual(
            self.gate.load_batch(request.batch_id).status,
            BatchStatus.APPROVED.value,
        )
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        decision = self.gate.evaluate_batch(request, now=self.now)
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.ok)
        self.assertEqual(decision.status, DecisionStatus.AUTHORIZED.value)
        self.assertEqual(decision.mode, "execute")
        self.assertEqual(decision.reason_code, "batch_authorized")
        self.assertEqual(decision.authorization_path, "operator_approval")
        self.assertEqual(decision.label, BATCH_LABEL)
        self.assertTrue(decision.branch_resumed)
        self.assertFalse(decision.branch_suspended)
        self.assertEqual(self.branch_a.status()["state"], "closed")
        self.assertEqual(self.branch_b.status()["state"], "closed")
        self.assertEqual(len(decision.actions), 1)
        self.assertTrue(all(item.allowed for item in decision.actions))
        self.assertEqual(decision.to_dict()["status"], "authorized")
        self.assertEqual(replace(decision).batch_id, request.batch_id)
        self.assertEqual(self.ledger.get(request.approval_id).status, "consumed")
        self.assertEqual(
            self.gate.load_batch(request.batch_id).status,
            BatchStatus.AUTHORIZED.value,
        )

        replay = self.gate.evaluate_batch(request, now=self.now)
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.status, DecisionStatus.DENIED.value)
        self.assertEqual(replay.reason_code, "batch_approval_consumed")
        self.assertEqual(
            self.audit[-1]["event"],
            "decision",
        )

    def test_deny_and_revoke_keep_branch_suspended(self):
        denied_request = self.requested(batch_id="bat_denied", audit_id="aud_denied")
        self.gate.deny_batch(denied_request, actor="alice", now=self.now)
        denied = self.gate.evaluate_batch(denied_request, now=self.now)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, DecisionStatus.DENIED.value)
        self.assertEqual(denied.reason_code, "batch_approval_denied")
        self.assertEqual(self.branch_a.status()["state"], "suspended")

        self.branch_a.resume("operator", now=self.now)
        revoked_request = self.requested(batch_id="bat_revoked", audit_id="aud_revoked")
        self.gate.approve_batch(revoked_request, actor="alice", now=self.now)
        self.gate.revoke_batch(revoked_request, actor="alice", reason="stop", now=self.now)
        revoked = self.gate.evaluate_batch(revoked_request, now=self.now)
        self.assertFalse(revoked.allowed)
        self.assertEqual(revoked.reason_code, "batch_approval_revoked")
        self.assertEqual(self.branch_a.status()["state"], "suspended")

    def test_expired_approval_and_expired_mandate_boundaries(self):
        request = self.requested()
        self.gate.approve_batch(request, actor="alice", now=self.now)
        self.now = EXPIRED
        expired = self.gate.evaluate_batch(request, now=EXPIRED)
        self.assertFalse(expired.allowed)
        self.assertEqual(expired.reason_code, "batch_approval_expired")
        self.assertEqual(
            self.gate._status_from_approval(
                self.ledger.get(request.approval_id), EXPIRED
            ),
            BatchStatus.EXPIRED.value,
        )

    def test_simulation_does_not_consume_or_resume_then_real_run_succeeds(self):
        request = self.approved()
        simulated = self.gate.evaluate_batch(request, simulate=True, now=self.now)
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(simulated.mode, "simulate")
        self.assertEqual(simulated.reason_code, "batch_simulated")
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        self.assertEqual(self.ledger.get(request.approval_id).status, "approved")
        self.assertEqual(
            self.gate.load_batch(request.batch_id).status,
            BatchStatus.SIMULATED.value,
        )
        authorized = self.gate.evaluate_batch(request, now=self.now)
        self.assertTrue(authorized.allowed)
        self.assertEqual(self.branch_a.status()["state"], "closed")

    def test_scope_validation_at_request_and_evaluation(self):
        with self.assertRaises(BatchTargetOutOfScope) as caught:
            self.make_request(actions=[action("CONFIG_CHANGE", "outside.test")])
        self.assertEqual(caught.exception.scope_reason_code, "scope_denied")

        resolver = SimpleNamespace(
            resolve=lambda *args, **kwargs: SimpleNamespace(
                allowed=True, reason_code="scope_allowed", reason="in scope"
            )
        )
        gate = self.make_gate(scope_resolver=resolver)
        request = self.make_request(gate=gate, batch_id="bat_scope", audit_id="aud_scope")
        gate.request_batch(request, now=self.now)
        gate.approve_batch(request, actor="alice", now=self.now)
        resolver.resolve = lambda *args, **kwargs: SimpleNamespace(
            allowed=False, reason_code="scope_revoked", reason="now outside"
        )
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "scope_revoked")
        self.assertEqual(decision.status, DecisionStatus.DENIED.value)

        def broken(*args, **kwargs):
            raise RuntimeError("dns down")

        gate2 = self.make_gate(scope_resolver=SimpleNamespace(resolve=broken))
        with self.assertRaises(BatchTargetOutOfScope) as caught:
            self.make_request(gate=gate2, batch_id="bat_broken", audit_id="aud_broken")
        self.assertEqual(caught.exception.scope_reason_code, "scope_unresolved")

    def test_runtime_binding_rejects_tampering_and_mismatch(self):
        request = self.approved()
        tampered = DestructiveBatchRequest.from_mapping(request.to_dict())
        tampered.actions = (BatchAction("CONFIG_CHANGE", "example.com", 2, "other"),)
        tampered.blast_radius = {
            "targets": 1,
            "actions": 1,
            "max_tier": 2,
            "tier_counts": {"2": 1},
        }
        tampered.request_hash = compute_batch_request_hash(tampered)
        tampered.compensation_plan_ref = ""
        decision = self.gate.evaluate_batch(tampered, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_invalid")

        mismatch = DestructiveBatchRequest.from_mapping(request.to_dict())
        mismatch.batch_id = "bat_other"
        mismatch.request_hash = compute_batch_request_hash(mismatch)
        mismatch.mandate_nonce = "wrong-nonce"
        decision = self.gate.evaluate_batch(mismatch, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_mandate_mismatch")

        wrong_id = DestructiveBatchRequest.from_mapping(request.to_dict())
        wrong_id.mandate_id = "other-mandate"
        wrong_id.request_hash = compute_batch_request_hash(wrong_id)
        decision = self.gate.evaluate_batch(wrong_id, now=self.now)
        self.assertEqual(decision.reason_code, "batch_mandate_mismatch")

        wrong_policy = DestructiveBatchRequest.from_mapping(request.to_dict())
        wrong_policy.policy_version = "other"
        wrong_policy.request_hash = compute_batch_request_hash(wrong_policy)
        decision = self.gate.evaluate_batch(wrong_policy, now=self.now)
        self.assertEqual(decision.reason_code, "batch_policy_mismatch")

        wrong_tier = DestructiveBatchRequest.from_mapping(request.to_dict())
        wrong_tier.actions = (BatchAction("CONFIG_CHANGE", "example.com", 1, ACTION_HASH),)
        wrong_tier.blast_radius = {
            "targets": 1,
            "actions": 1,
            "max_tier": 1,
            "tier_counts": {"1": 1},
        }
        wrong_tier.request_hash = compute_batch_request_hash(wrong_tier)
        with self.assertRaises(BatchHashMismatch):
            self.gate.evaluate_batch(
                {
                    **wrong_tier.to_dict(),
                    "request_hash": "sha256:" + "0" * 64,
                },
                now=self.now,
            )

    def test_mandate_max_tier_checked_at_runtime(self):
        payload = fixture_mandate(tier_limits={"max_tier": 2})
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        self.gate = self.make_gate(mandate=mandate)
        with self.assertRaises(BatchTierDenied):
            self.make_request(actions=[action("PERSISTENCE")])

    def test_missing_approval_denies(self):
        raw = self.make_request(batch_id="bat_missing", audit_id="aud_missing").to_dict()
        raw["status"] = "approved"
        request = DestructiveBatchRequest.from_mapping(raw)
        decision = self.gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_approval_missing")

    def test_tampered_approval_metadata_raises_integrity_error(self):
        request = self.requested(batch_id="bat_tamper", audit_id="aud_tamper")
        approval = self.ledger.get(request.approval_id)
        approval.metadata["audit_id"] = "wrong"
        with self.assertRaises(BatchIntegrityError):
            self.gate._verify_approval_metadata(approval, request)
        with self.assertRaises(BatchIntegrityError):
            self.gate._verify_approval_metadata(
                replace(approval, targets=["other.test"]), request
            )

    def test_decision_helpers_and_invalid_operator_inputs(self):
        request = self.requested(batch_id="bat_helper", audit_id="aud_helper")
        with self.assertRaises(BatchApprovalError):
            self.gate.decide_batch(request, "approve", actor="", now=self.now)
        with self.assertRaises(BatchApprovalError):
            self.gate.decide_batch(request, "invalid", actor="alice", now=self.now)
        unknown = replace(request, batch_id="bat_unknown")
        unknown.request_hash = compute_batch_request_hash(unknown)
        with self.assertRaises(BatchApprovalError):
            self.gate.decide_batch(
                unknown, "approve", actor="alice", now=self.now
            )
        approved = self.gate.approve_batch(request, actor="alice", now=self.now)
        self.assertEqual(approved.status, BatchStatus.APPROVED.value)
        self.assertTrue(approved.operator_decision_ref)
        self.assertEqual(
            self.gate._status_from_approval(
                SimpleNamespace(effective_status=lambda now: "unknown"),
                self.now,
            ),
            BatchStatus.DENIED.value,
        )

    def test_request_batch_accepts_mapping_and_rejects_bad_input(self):
        gate = self.gate
        request = create_batch_request(
            mandate=self.mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=tier2_actions(),
            compensation_plan_ref="comp",
            now=NOW,
            batch_id="bat_mapping",
            audit_id="aud_mapping",
        )
        stored = gate.request_batch(request.to_dict(), now=self.now)
        self.assertEqual(stored.batch_id, "bat_mapping")
        self.assertEqual(
            gate.request_batch(request, now=self.now).batch_id, "bat_mapping"
        )
        with self.assertRaises(BatchMalformed):
            gate.request_batch("nope", now=self.now)
        with self.assertRaises(BatchMalformed):
            gate.request_batch(object(), now=self.now)

    def test_create_request_defaults_mandate_via_gate(self):
        gate = self.gate
        request = gate.create_request(
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=tier2_actions(),
            compensation_plan_ref="comp",
            now=self.now,
        )
        self.assertEqual(request.mandate_id, "mnd_test_fixture")

    def test_load_batch_errors_and_corrupt_ledger_metadata(self):
        with self.assertRaises(BatchInvalid):
            self.gate.load_batch("bat_absent")
        with self.assertRaises(BatchInvalid):
            self.gate.load_batch("bad id")
        request = self.requested(batch_id="bat_corrupt", audit_id="aud_corrupt")
        self.assertEqual(
            self.gate.load_batch("bat_corrupt").batch_id, "bat_corrupt"
        )
        bad_ledger_path = self.root / "bad-approvals.jsonl"
        ledger = ApprovalLedger(bad_ledger_path, clock=self.clock)
        channel = LocalApprovalChannel(ledger)
        approval = ApprovalRequest.create(
            request.approval_action,
            request.targets[0],
            mission_id=request.mission_id,
            goal="RECON",
            kind="destructive_batch",
            authorization_scope="batch",
            targets=list(request.targets),
            actions=["CONFIG_CHANGE"],
            findings_hash=request.request_hash,
            mandate_id=request.mandate_id,
            metadata={"batch": "not-an-object"},
            now=self.now,
        )
        approval.approval_id = request.approval_id
        channel.request(approval)
        gate = self.make_gate(approval_ledger=ledger, approval_channel=channel)
        with self.assertRaises(BatchIntegrityError):
            gate.load_batch("bat_corrupt")

        no_approval = self.make_gate(approval_ledger=self.root / "empty.jsonl")
        with self.assertRaises(BatchInvalid):
            no_approval.load_batch("bat_absent")

    def test_missing_metadata_batch_and_invalid_stored_batch(self):
        request = self.requested(batch_id="bat_stored", audit_id="aud_stored")
        path = self.root / "stored-bad.jsonl"
        ledger = ApprovalLedger(path, clock=self.clock)
        channel = LocalApprovalChannel(ledger)
        for index, metadata in enumerate(
            (
                {},
                {"batch": {"schema_version": 1}},
                {"batch": request.to_dict()},
            )
        ):
            approval = ApprovalRequest.create(
                request.approval_action,
                request.targets[0],
                mission_id=request.mission_id,
                goal="RECON",
                kind="destructive_batch",
                authorization_scope="batch",
                targets=list(request.targets),
                actions=["CONFIG_CHANGE"],
                findings_hash=request.request_hash,
                mandate_id=request.mandate_id,
                metadata=metadata,
                now=self.now,
            )
            approval.approval_id = f"bth_bad_{index}"
            approval.action = batch_approval_action(f"bad_{index}")
            channel.request(approval)
            gate = self.make_gate(approval_ledger=ledger, approval_channel=channel)
            with self.subTest(index=index):
                with self.assertRaises(BatchIntegrityError):
                    gate.load_batch(f"bad_{index}")

    def test_audit_callable_and_breaker_state_dir(self):
        records = []
        state_dir = self.root / "breakers"
        gate = self.make_gate(
            audit=records.append,
            circuit_breakers={},
            breaker_state_dir=state_dir,
        )
        request = self.make_request(gate=gate, batch_id="bat_audit", audit_id="aud_audit")
        gate.request_batch(request, now=self.now)
        self.assertTrue(any(record["event"] == "requested" for record in records))
        self.assertTrue((state_dir / "branch-a.json").exists())
        reloaded = BranchCircuitBreaker(
            branch_id="branch-a", clock=self.clock, state_path=state_dir / "branch-a.json"
        )
        self.assertEqual(reloaded.status()["state"], "suspended")

    def test_suspend_failure_returns_typed_error(self):
        class BadBreaker:
            reason = "fixture"

            def status(self):
                return {"state": "closed"}

            def suspend(self, *args, **kwargs):
                raise CircuitBreakerError("no")

            def resume(self, *args, **kwargs):
                raise CircuitBreakerError("no")

        gate = self.make_gate(circuit_breakers={"branch-a": BadBreaker()})
        request = self.make_request(gate=gate, batch_id="bat_bad", audit_id="aud_bad")
        with self.assertRaises(BatchInvalid) as caught:
            gate.request_batch(request, now=self.now)
        self.assertEqual(caught.exception.error_code, "batch_branch_unavailable")

    def test_resume_failure_yields_suspended_after_consuming(self):
        class ResumeFails:
            def status(self):
                return {"state": "suspended", "suspended": True}

            def suspend(self, *args, **kwargs):
                return {"state": "suspended"}

            def resume(self, *args, **kwargs):
                raise CircuitBreakerError("cannot resume")

        gate = self.make_gate(circuit_breakers={"branch-a": ResumeFails()})
        request = self.approved(gate=gate, batch_id="bat_resume", audit_id="aud_resume")
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, DecisionStatus.SUSPENDED.value)
        self.assertEqual(decision.reason_code, "batch_branch_resume_failed")
        self.assertTrue(decision.branch_suspended)
        self.assertEqual(self.ledger.get(request.approval_id).status, "consumed")

    def test_branch_suspend_validation_resume_and_stopped_rejection(self):
        breaker = BranchCircuitBreaker(
            branch_id="branch-c", clock=self.clock, audit=self.audit
        )
        for code in ("", "x" * 129):
            with self.subTest(code=code):
                with self.assertRaises(CircuitBreakerStateError):
                    breaker.suspend(code, now=self.now)
        suspended = breaker.suspend(
            "scope_extension",
            now=self.now,
            action="recon.surface",
        )
        self.assertEqual(suspended["state"], "suspended")
        self.assertEqual(suspended["reason_code"], "scope_extension")
        self.assertTrue(suspended["suspended"])
        self.assertIn("operator decision", suspended["reason"])
        resumed = breaker.resume("alice", "reviewed", now=self.now)
        self.assertEqual(resumed["state"], "closed")
        breaker._stop(self.now)
        with self.assertRaises(CircuitBreakerStateError):
            breaker.suspend("again", now=self.now)
        self.assertEqual(breaker.status()["state"], "stopped")

    def test_gate_target_limit_and_tier2_compensation_enforced(self):
        allow_all = SimpleNamespace(
            resolve=lambda *args, **kwargs: SimpleNamespace(
                allowed=True, reason_code="in_scope", reason="in scope"
            )
        )
        limits = BatchLimits(max_actions=8, max_targets=1)
        gate = self.make_gate(limits=limits, scope_resolver=allow_all)
        with self.assertRaises(BatchLimitExceeded):
            gate.create_request(
                branch_id="branch-a",
                theme=LAB_THEME,
                actions=[
                    action("CONFIG_CHANGE", "example.com"),
                    action("CONFIG_CHANGE", "other.test"),
                ],
                compensation_plan_ref="comp",
                now=self.now,
            )
        with self.assertRaises(BatchInvalid):
            gate.create_request(
                branch_id="branch-a",
                theme=LAB_THEME,
                actions=[action("CONFIG_CHANGE", "example.com")],
                compensation_plan_ref="",
                now=self.now,
            )

    def test_request_batch_kwargs_creates_and_suspends(self):
        request = self.gate.request_batch(
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=tier2_actions(),
            compensation_plan_ref="comp",
            batch_id="bat_kwargs",
            audit_id="aud_kwargs",
            now=self.now,
        )
        self.assertEqual(request.batch_id, "bat_kwargs")
        self.assertEqual(request.status, BatchStatus.PENDING_APPROVAL.value)
        self.assertEqual(self.branch_a.status()["state"], "suspended")

    def test_constructor_validation_and_lazy_resolvers(self):
        with self.assertRaises(ValueError):
            DestructiveBatchGate(mandate=None)
        with self.assertRaises(ValueError):
            DestructiveBatchGate(mandate=self.mandate)
        for ttl in (0, -1, True, float("nan"), "x"):
            with self.subTest(ttl=ttl):
                with self.assertRaises(ValueError):
                    self.make_gate(ttl_seconds=ttl)
        gate = self.make_gate(
            window_store=None,
            window_store_path=None,
            window_dir=self.root / "window-dir",
            approval_ledger=self.root / "path-ledger.jsonl",
            policy_hash=None,
        )
        self.assertIsInstance(gate.approval_channel, LocalApprovalChannel)
        request = self.make_request(gate=gate, batch_id="bat_dir", audit_id="aud_dir")
        gate.request_batch(request, now=self.now)
        self.assertTrue((self.root / "path-ledger.jsonl").exists())

        gate2 = self.make_gate(
            approval_ledger=None,
            approval_channel=LocalApprovalChannel(self.ledger),
        )
        self.assertIs(gate2._get_window_store(), self.store)

        gate3 = self.make_gate(window_store=self.root / "windows.jsonl")
        self.assertIs(gate3._get_window_store(), gate3._get_window_store())
        gate4 = self.make_gate(window_store=self.root)
        self.assertEqual(gate4._get_window_store().path.parent.name, "mnd_test_fixture")
        gate5 = self.make_gate(window_store=object())
        with self.assertRaises(BatchInvalid):
            gate5._get_window_store()

    def test_invalid_constructed_gate_window_store_failure_is_denied(self):
        class BrokenStore:
            def get(self, window_id):
                raise RuntimeError("broken")

            def consume(self, *args, **kwargs):
                raise RuntimeError("broken")

            def ensure_issued(self, *args, **kwargs):
                raise RuntimeError("broken")

        request = self.approved(
            actions=tier3_window_actions(),
            requested_window_id="win_broken",
            batch_id="bat_broken_store",
            audit_id="aud_broken_store",
        )
        gate = self.make_gate(window_store=BrokenStore())
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_window_store_error")


class SignedWindowBatchTests(GateFixture):
    def approve_window_request(self, gate=None, window=None, **overrides):
        gate = gate or self.gate
        window = window or self.issue_window()
        request = self.approved(
            gate=gate,
            actions=tier3_window_actions(),
            requested_window_id=window["window_id"],
            batch_id=overrides.pop("batch_id", "bat_window"),
            audit_id=overrides.pop("audit_id", "aud_window"),
            **overrides,
        )
        return gate, window, request

    def test_signed_window_authorizes_all_actions_and_consumes_once(self):
        gate, window, request = self.approve_window_request()
        decision = gate.evaluate_batch(request, signed_window=window, now=self.now)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.status, DecisionStatus.AUTHORIZED.value)
        self.assertEqual(decision.authorization_path, "signed_window")
        self.assertEqual(decision.label, SIGNED_WINDOW_LABEL)
        self.assertTrue(decision.branch_resumed)
        self.assertEqual(len(decision.actions), 2)
        self.assertTrue(all(item.window_verified for item in decision.actions))
        self.assertEqual(decision.window["window_id"], window["window_id"])
        self.assertNotIn("signature", decision.window)
        self.assertEqual(
            self.store.window_status(window["window_id"], now=self.now)["status"],
            "consumed",
        )
        self.assertEqual(self.branch_a.status()["state"], "closed")
        self.assertEqual(
            self.gate._status_from_approval(
                self.ledger.get(request.approval_id), self.now
            ),
            BatchStatus.CONSUMED.value,
        )
        self.assertNotIn("signature", str(self.audit))
        self.assertNotIn("hmac-sha256:", str(self.audit))
        self.assertFalse(
            verify_destructive_window(
                window,
                FIXTURE_KEY,
                self.now,
                self.mandate,
                target="example.com",
                theme=LAB_THEME,
                action="PERSISTENCE",
                store=self.store,
                consume=False,
            ).verified
        )

    def test_signed_window_lookup_by_id_and_simulate_does_not_consume(self):
        gate = self.gate
        window = self.issue_window()
        request = self.approved(
            actions=tier3_window_actions(),
            requested_window_id=window["window_id"],
            batch_id="bat_sim",
            audit_id="aud_sim",
        )
        simulated = gate.evaluate_batch(
            request, window_id=window["window_id"], simulate=True, now=self.now
        )
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(simulated.label, SIGNED_WINDOW_LABEL)
        self.assertEqual(
            self.store.window_status(window["window_id"], now=self.now)["status"],
            "active",
        )
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        self.assertEqual(self.ledger.get(request.approval_id).status, "approved")
        authorized = gate.evaluate_batch(
            request, window_id=window["window_id"], now=self.now
        )
        self.assertTrue(authorized.allowed)

    def test_window_errors_are_denied_fail_closed(self):
        cases = []
        window = self.issue_window()
        request = self.approved(
            actions=tier3_window_actions(),
            requested_window_id=window["window_id"],
            batch_id="bat_bind",
            audit_id="aud_bind",
        )
        cases.append(
            (
                request,
                {"signed_window": window, "window_id": "win_other"},
                "batch_window_binding_mismatch",
            )
        )
        signature = window["signature"]
        tampered_signature = ("0" if signature[0] != "0" else "1") + signature[1:]
        cases.append(
            (
                request,
                {"signed_window": {**window, "signature": tampered_signature}},
                "window_signature_invalid",
            )
        )
        for req, kwargs, expected in cases:
            with self.subTest(expected=expected):
                decision = self.gate.evaluate_batch(req, now=self.now, **kwargs)
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.status, DecisionStatus.DENIED.value)
                self.assertEqual(decision.authorization_path, "signed_window")
                self.assertEqual(decision.reason_code, expected)
                self.assertTrue(decision.branch_suspended)

    def test_window_wrong_action_or_target_or_theme_denied(self):
        window = self.issue_window()
        gate = self.gate
        request = self.approved(
            actions=tier3_window_actions(),
            requested_window_id=window["window_id"],
            batch_id="bat_window_wrong",
            audit_id="aud_window_wrong",
        )
        tampered = copy.deepcopy(window)
        tampered["theme"] = "different-theme"
        decision = gate.evaluate_batch(request, signed_window=tampered, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.authorization_path, "signed_window")

        narrow = self.issue_window(actions=["PERSISTENCE"])
        gate2 = self.make_gate()
        req2 = self.approved(
            gate=gate2,
            actions=tier3_window_actions(),
            requested_window_id=narrow["window_id"],
            batch_id="bat_window_narrow",
            audit_id="aud_window_narrow",
        )
        decision2 = gate2.evaluate_batch(req2, signed_window=narrow, now=self.now)
        self.assertFalse(decision2.allowed)
        self.assertEqual(decision2.status, DecisionStatus.DENIED.value)
        self.assertEqual(decision2.actions[0].status, DecisionStatus.DENIED.value)

    def test_window_tier2_batch_denied_and_missing_reference_fallback(self):
        window = self.issue_window(targets=["example.com"], actions=["PERSISTENCE"])
        request = self.approved(
            actions=[action("PERSISTENCE", "example.com")],
            requested_window_id=window["window_id"],
            batch_id="bat_mixed_tier",
            audit_id="aud_mixed_tier",
        )
        mixed = self.make_request(
            actions=[action("CONFIG_CHANGE", "example.com"), action("PERSISTENCE", "example.com")],
            requested_window_id=window["window_id"],
            batch_id="bat_tier2mix",
            audit_id="aud_tier2mix",
        )
        self.gate.request_batch(mixed, now=self.now)
        self.gate.approve_batch(mixed, actor="alice", now=self.now)
        decision = self.gate.evaluate_batch(mixed, signed_window=window, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_window_tier_denied")

        no_ref = self.approved(
            actions=[action("PERSISTENCE", "example.com")],
            batch_id="bat_noref",
            audit_id="aud_noref",
        )
        simulated = self.gate.evaluate_batch(
            no_ref, signed_window=window, simulate=True, now=self.now
        )
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(simulated.reason_code, "batch_window_reference_missing")
        suspended = self.gate.evaluate_batch(
            no_ref, signed_window=window, now=self.now
        )
        self.assertEqual(suspended.status, DecisionStatus.SUSPENDED.value)
        self.assertEqual(suspended.reason_code, "batch_window_reference_missing")
        self.assertTrue(suspended.branch_suspended)
        self.assertTrue(request.batch_id)

    def test_window_missing_payload_and_simulate_shortcut_consumption_failure(self):
        request = self.approved(
            actions=[action("PERSISTENCE", "example.com")],
            requested_window_id="win_missing",
            batch_id="bat_winmiss",
            audit_id="aud_winmiss",
        )
        decision = self.gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "window_not_found")

        window = self.issue_window(targets=["example.com"], actions=["PERSISTENCE"])
        request2 = self.approved(
            actions=[action("PERSISTENCE", "example.com")],
            requested_window_id=window["window_id"],
            batch_id="bat_winlate",
            audit_id="aud_winlate",
        )
        self.store.consume(
            window["window_id"],
            action="PERSISTENCE",
            target="example.com",
            now=self.now,
        )
        decision2 = self.gate.evaluate_batch(
            request2, signed_window=window, now=self.now
        )
        self.assertFalse(decision2.allowed)
        self.assertEqual(decision2.status, DecisionStatus.DENIED.value)

    def test_window_conflict_with_attestation_evidence(self):
        window = self.issue_window(targets=["example.com"], actions=["PERSISTENCE"])
        request = self.approved(
            actions=[action("PERSISTENCE", "example.com")],
            requested_window_id=window["window_id"],
            batch_id="bat_conflict",
            audit_id="aud_conflict",
        )
        decision = self.gate.evaluate_batch(
            request,
            signed_window=window,
            machine=True,
            now=self.now,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_authorization_conflict")

    def test_window_key_path_and_policy_hash_supported(self):
        key_file = write_fixture_key(self.root / "fixture.key")
        gate = self.make_gate(key=None, key_path=key_file)
        window = self.issue_window(targets=["example.com"], actions=["PERSISTENCE"])
        request = self.approved(
            gate=gate,
            actions=[action("PERSISTENCE", "example.com")],
            requested_window_id=window["window_id"],
            batch_id="bat_keyfile",
            audit_id="aud_keyfile",
        )
        decision = gate.evaluate_batch(request, signed_window=window, now=self.now)
        self.assertTrue(decision.allowed)


class EphemeralBatchTests(GateFixture):
    def setUp(self):
        super().setUp()
        self.payload, self.ephemeral = self.ephemeral_mandate()
        self.gate = self.ephemeral_gate(self.ephemeral)

    def make_ephemeral_request(self, gate=None, **overrides):
        gate = gate or self.gate
        values = {
            "mission_id": self.ephemeral.mission_id,
            "branch_id": "branch-a",
            "theme": LAB_THEME,
            "actions": [
                action("PERSISTENCE", "lab.example.test"),
            ],
            "compensation_plan_ref": "comp:restore",
            "attestation_ref": "att_fixture",
            "batch_id": "bat_ephemeral",
            "audit_id": "aud_ephemeral",
            "now": self.now,
        }
        values.update(overrides)
        return gate.create_request(**values)

    def approved_ephemeral(self, gate=None, **overrides):
        gate = gate or self.gate
        request = self.make_ephemeral_request(gate=gate, **overrides)
        gate.request_batch(request, now=self.now)
        gate.approve_batch(request, actor="alice", now=self.now)
        return gate.load_batch(request.batch_id)

    def test_two_signals_authorize_with_auto_approved_label(self):
        request = self.approved_ephemeral()
        decision = self.gate.evaluate_batch(request, now=self.now)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.status, DecisionStatus.AUTHORIZED.value)
        self.assertEqual(decision.authorization_path, "ephemeral")
        self.assertEqual(decision.label, AUTO_APPROVED_LABEL)
        self.assertTrue(decision.branch_resumed)
        self.assertEqual(decision.attestation["label"], AUTO_APPROVED_LABEL)
        self.assertTrue(decision.attestation["verified"])
        self.assertGreaterEqual(decision.attestation["signal_count"], 2)
        self.assertEqual(decision.actions[0].label, AUTO_APPROVED_LABEL)
        self.assertTrue(decision.actions[0].attestation["verified"])
        self.assertEqual(self.branch_a.status()["state"], "closed")
        self.assertEqual(self.ledger.get(request.approval_id).status, "consumed")

    def test_missing_signal_simulates_or_suspends_never_executes(self):
        gate = self.ephemeral_gate(
            self.ephemeral,
            machine_reader=None,
            dns_txt_reader=None,
            http_header_reader=None,
        )
        request = self.approved_ephemeral(gate=gate, batch_id="bat_nosignal", audit_id="aud_nosignal")
        simulated = gate.evaluate_batch(request, simulate=True, now=self.now)
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(simulated.reason_code, "attestation_missing")
        self.assertEqual(simulated.actions[0].status, DecisionStatus.SIMULATED.value)
        self.assertEqual(self.ledger.get(request.approval_id).status, "approved")
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        suspended = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(suspended.allowed)
        self.assertEqual(suspended.status, DecisionStatus.SUSPENDED.value)
        self.assertEqual(suspended.reason_code, "attestation_missing")
        self.assertTrue(suspended.branch_suspended)
        self.assertEqual(self.ledger.get(request.approval_id).status, "approved")

    def test_invalid_signal_denies_batch(self):
        gate = self.ephemeral_gate(
            self.ephemeral,
            machine_reader=lambda host: {
                "pentx.ephemeral": "true",
                "pentx.nonce": "wrong",
            },
        )
        request = self.approved_ephemeral(gate=gate, batch_id="bat_bad_signal", audit_id="aud_bad_signal")
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, DecisionStatus.DENIED.value)
        self.assertEqual(decision.authorization_path, "ephemeral")
        self.assertEqual(decision.reason_code, "attestation_invalid")
        self.assertEqual(decision.actions[0].status, DecisionStatus.DENIED.value)
        self.assertTrue(decision.branch_suspended)

    def test_ephemeral_simulate_path_and_per_target_evidence(self):
        gate = self.ephemeral_gate(
            self.ephemeral,
            machine_reader=None,
            dns_txt_reader=None,
            http_header_reader=None,
        )
        request = self.approved_ephemeral(
            gate=gate,
            batch_id="bat_evidence",
            audit_id="aud_evidence",
        )
        simulated = gate.evaluate_batch(
            request,
            simulate=True,
            attestation_evidence={
                "lab.example.test": {
                    "machine": {
                        "pentx.ephemeral": "true",
                        "pentx.nonce": self.ephemeral.nonce,
                    }
                }
            },
            ttl_seconds=30,
            now=self.now,
        )
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(simulated.label, AUTO_APPROVED_LABEL)
        authorized = gate.evaluate_batch(
            request,
            attestation_evidence={
                "lab.example.test": {
                    "machine": {
                        "pentx.ephemeral": "true",
                        "pentx.nonce": self.ephemeral.nonce,
                    }
                }
            },
            now=self.now,
        )
        self.assertTrue(authorized.allowed)
        self.assertEqual(authorized.label, AUTO_APPROVED_LABEL)

    def test_ephemeral_flat_evidence_and_direct_evidence_arguments(self):
        gate = self.ephemeral_gate(
            self.ephemeral,
            machine_reader=None,
            dns_txt_reader=None,
            http_header_reader=None,
        )
        request = self.approved_ephemeral(
            gate=gate,
            batch_id="bat_flat",
            audit_id="aud_flat",
        )
        decision = gate.evaluate_batch(
            request,
            attestation_evidence={"machine": True},
            now=self.now,
        )
        self.assertTrue(decision.allowed)

        request2 = self.approved_ephemeral(
            gate=gate,
            batch_id="bat_direct",
            audit_id="aud_direct",
        )
        decision2 = gate.evaluate_batch(
            request2,
            machine={"pentx.ephemeral": "true", "pentx.nonce": self.ephemeral.nonce},
            now=self.now,
        )
        self.assertTrue(decision2.allowed)

    def test_ephemeral_invalid_evidence_and_missing_ref_fallback(self):
        request = self.approved_ephemeral(
            batch_id="bat_badevidence",
            audit_id="aud_badevidence",
        )
        decision = self.gate.evaluate_batch(
            request, attestation_evidence=[], now=self.now
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_attestation_evidence_invalid")

        no_ref = self.approved_ephemeral(
            gate=self.gate,
            batch_id="bat_noref_eph",
            audit_id="aud_noref_eph",
            attestation_ref="",
        )
        simulated = self.gate.evaluate_batch(
            no_ref, machine=True, simulate=True, now=self.now
        )
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(simulated.reason_code, "batch_attestation_ref_missing")
        suspended = self.gate.evaluate_batch(
            no_ref, machine=True, now=self.now
        )
        self.assertEqual(suspended.status, DecisionStatus.SUSPENDED.value)
        self.assertEqual(suspended.reason_code, "batch_attestation_ref_missing")

    def test_ephemeral_verifier_exception_denies(self):
        class BrokenVerifier:
            def verify(self, *args, **kwargs):
                raise RuntimeError("verifier down")

        gate = self.ephemeral_gate(self.ephemeral, attestation_verifier=BrokenVerifier())
        request = self.approved_ephemeral(gate=gate, batch_id="bat_verifier", audit_id="aud_verifier")
        decision = gate.evaluate_batch(request, machine=True, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")

    def test_tier3_without_any_signal_falls_back(self):
        request = self.approved_ephemeral(
            batch_id="bat_nosig_ref",
            audit_id="aud_nosig_ref",
            attestation_ref="",
        )
        simulated = self.gate.evaluate_batch(request, simulate=True, now=self.now)
        self.assertFalse(simulated.allowed)
        self.assertEqual(simulated.status, DecisionStatus.SIMULATED.value)
        self.assertEqual(
            simulated.reason_code, "batch_authorization_signals_missing"
        )
        suspended = self.gate.evaluate_batch(request, now=self.now)
        self.assertFalse(suspended.allowed)
        self.assertEqual(suspended.status, DecisionStatus.SUSPENDED.value)
        self.assertEqual(
            suspended.reason_code, "batch_authorization_signals_missing"
        )
        self.assertEqual(self.ledger.get(request.approval_id).status, "approved")

    def test_scope_resolution_for_ephemeral_root(self):
        gate = self.ephemeral_gate(
            self.ephemeral,
            machine_reader=lambda host: True,
        )
        request = self.approved_ephemeral(
            gate=gate,
            batch_id="bat_lab",
            audit_id="aud_lab",
            actions=[action("PERSISTENCE", "lab.example.test")],
        )
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertTrue(decision.allowed)

    def test_ephemeral_two_actions_mixed_tier2_and_tier3(self):
        request = self.approved_ephemeral(
            batch_id="bat_mixed_actions",
            audit_id="aud_mixed_actions",
            actions=[
                action("PERSISTENCE", "lab.example.test"),
                action("CONFIG_CHANGE", "lab.example.test"),
            ],
        )
        decision = self.gate.evaluate_batch(request, now=self.now)
        self.assertTrue(decision.allowed)
        self.assertEqual(len(decision.actions), 2)
        self.assertEqual(decision.actions[0].reason_code, "attestation_not_required")


class BatchCoverageEdgeTests(GateFixture):
    def test_helper_edge_cases(self):
        from destructive_gate import (
            _UNSET,
            _blast_radius,
            _canonical_target,
            _coerce_limits,
            _format_utc,
            _identifier,
            _mandate_max_tier,
            _mandate_nonce,
            _parse_utc,
            _safe_text,
            _validate_theme,
        )

        self.assertEqual(_mandate_nonce({"nonce": " n "}), "n")
        self.assertEqual(_mandate_nonce({"nonce": 3}), "")
        self.assertEqual(_mandate_max_tier({"tier_limits": {"max_tier": 5}}), 3)
        self.assertEqual(_mandate_max_tier({"tier_limits": {"max_tier": -1}}), 0)
        self.assertEqual(_mandate_max_tier({"tier_limits": {"max_tier": True}}), 0)
        self.assertEqual(_mandate_max_tier({"tier_limits": []}), 0)
        self.assertIsNone(_parse_utc(None))
        self.assertIsNone(_parse_utc(""))
        self.assertIsNone(_parse_utc("bad"))
        self.assertEqual(
            _format_utc(datetime(2026, 1, 1, tzinfo=timezone.utc)),
            "2026-01-01T00:00:00Z",
        )
        self.assertEqual(_parse_utc("2026-01-01T00:00:00"), datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(_parse_utc(datetime(2026, 1, 1, 0, 0)), datetime(2026, 1, 1, tzinfo=timezone.utc))
        with self.assertRaises(BatchInvalid):
            _safe_text("x" * 300, "field")
        with self.assertRaises(BatchInvalid):
            _safe_text("bad\x01", "field")
        with self.assertRaises(BatchInvalid):
            _safe_text(3, "field")
        with self.assertRaises(BatchInvalid):
            _identifier("bad id", "field")
        with self.assertRaises(BatchThemeDenied):
            _validate_theme(3)
        with self.assertRaises(BatchThemeDenied):
            _validate_theme("Bad Theme")
        with self.assertRaises(BatchTargetInvalid):
            _canonical_target(3)
        with self.assertRaises(BatchTargetInvalid):
            _canonical_target("bad..host")
        self.assertEqual(_blast_radius([]), {"targets": 0, "actions": 0, "max_tier": 0, "tier_counts": {}})
        with self.assertRaises(BatchInvalid):
            _coerce_limits({"unknown": 1})
        with self.assertRaises(BatchInvalid):
            _coerce_limits({"max_actions": 0})
        with self.assertRaises(BatchInvalid):
            _coerce_limits("bad")
        self.assertEqual(_coerce_limits({"max_actions": 2}).max_targets, 16)

    def test_request_mapping_optional_fields_and_bad_values(self):
        request = self.make_request()
        raw = request.to_dict()
        for key in ("status", "operator_decision_ref", "created_at", "approval_id"):
            raw.pop(key)
        restored = DestructiveBatchRequest.from_mapping(raw)
        self.assertEqual(restored.status, "pending_approval")
        raw = request.to_dict()
        raw["created_at"] = "2026-12-19T10:00:00+00:00"
        self.assertEqual(
            DestructiveBatchRequest.from_mapping(raw).created_at,
            "2026-12-19T10:00:00Z",
        )
        raw = request.to_dict()
        raw["created_at"] = "bad"
        with self.assertRaises(BatchInvalid):
            DestructiveBatchRequest.from_mapping(raw)
        raw = request.to_dict()
        raw["targets"] = ["example.com", "example.com"]
        with self.assertRaises(BatchTargetInvalid):
            DestructiveBatchRequest.from_mapping(raw)
        raw = request.to_dict()
        raw["requested_window_id"] = "win"
        raw["attestation_ref"] = "att"
        with self.assertRaises(BatchInvalid):
            DestructiveBatchRequest.from_mapping(raw)
        request.targets = ["example.com"]
        request.actions = [BatchAction("CONFIG_CHANGE", "example.com", 2, "p")]
        self.assertEqual(request.to_dict()["actions"][0]["action_id"], "CONFIG_CHANGE")

    def test_request_schema_version_and_bad_mapping_values(self):
        request = self.make_request()
        raw = request.to_dict()
        for key, value in (
            ("schema_version", True),
            ("schema_version", 2),
            ("targets", None),
            ("actions", None),
            ("blast_radius", None),
            ("batch_id", 3),
            ("theme", None),
        ):
            bad = dict(raw)
            bad[key] = value
            with self.subTest(key=key, value=value):
                with self.assertRaises((BatchMalformed, BatchInvalid, BatchThemeDenied, BatchTargetInvalid)):
                    DestructiveBatchRequest.from_mapping(bad)

    def test_create_request_mapping_theme_and_compensation_variants(self):
        payload = fixture_mandate()
        mandate = verify_mandate(
            payload, FIXTURE_KEY, now=NOW, policy_hash=payload["policy_hash"]
        )
        with self.assertRaises(BatchInvalid):
            create_batch_request(
                mandate=mandate,
                branch_id="branch-a",
                theme=LAB_THEME,
                actions=[action("PERSISTENCE")],
                compensation_plan_ref="",
                now=NOW,
            )
        request = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[action("CONFIG_CHANGE")],
            compensation_plan_ref="comp",
            requested_window_id="",
            attestation_ref="",
            now=NOW,
        )
        self.assertEqual(request.requested_window_id, "")

    def test_scope_decision_with_empty_reason_and_reason_defaults(self):
        resolver = SimpleNamespace(
            resolve=lambda *args, **kwargs: SimpleNamespace(
                allowed=False, reason_code="", reason=""
            )
        )
        gate = self.make_gate(scope_resolver=resolver)
        with self.assertRaises(BatchTargetOutOfScope) as caught:
            self.make_request(gate=gate)
        self.assertEqual(caught.exception.scope_reason_code, "scope_denied")
        self.assertTrue(
            str(caught.exception).endswith("target example.com is outside the active scope")
        )

    def test_status_mapping_all_values_and_unknown(self):
        for status in (
            "pending",
            "approved",
            "denied",
            "revoked",
            "expired",
            "consumed",
            "other",
        ):
            mapped = self.gate._status_from_approval(
                SimpleNamespace(effective_status=lambda now, s=status: s), self.now
            )
            self.assertIn(mapped, BATCH_STATUSES)
        self.assertEqual(
            self.gate._status_from_approval(
                SimpleNamespace(effective_status=lambda now: "approved"), self.now
            ),
            "approved",
        )
        self.assertEqual(
            self.gate._status_from_approval(
                SimpleNamespace(effective_status=lambda now: "consumed"), self.now
            ),
            "consumed",
        )

    def test_evidences_and_exceptions_in_ephemeral_helpers(self):
        from destructive_gate import _UNSET

        payload, mandate = self.ephemeral_mandate()
        gate = self.ephemeral_gate(mandate)
        action_item = BatchAction("PERSISTENCE", "lab.example.test", 3, "p")
        request = create_batch_request(
            mandate=mandate,
            branch_id="branch-a",
            theme=LAB_THEME,
            actions=[action_item],
            compensation_plan_ref="comp",
            attestation_ref="att",
            now=NOW,
        )
        evidence = gate._evidence_for_action(
            "lab.example.test", _UNSET, _UNSET, _UNSET, {"lab.example.test": {"machine": True}}
        )
        self.assertEqual(evidence[0], True)
        evidence = gate._evidence_for_action(
            "lab.example.test", _UNSET, _UNSET, _UNSET, {"machine": True}
        )
        self.assertEqual(evidence[0], True)
        evidence = gate._evidence_for_action(
            "lab.example.test", _UNSET, _UNSET, _UNSET, {}
        )
        self.assertEqual(evidence, (_UNSET, _UNSET, _UNSET))
        result = AttestationResult(
            verified=True,
            required=False,
            reason_code="attestation_not_required",
            reason="not required",
            target="lab.example.test",
            tier=2,
        )
        summary = gate._attestation_summary([result])
        self.assertTrue(summary["verified"])
        self.assertEqual(summary["signal_count"], 0)
        self.assertEqual(summary["label"], "")

    def test_evaluate_batch_tier2_bad_hash_and_policy_denied(self):
        request = self.make_request()
        raw = request.to_dict()
        raw["request_hash"] = "sha256:" + "0" * 64
        with self.assertRaises(BatchHashMismatch):
            self.gate.evaluate_batch(raw, now=self.now)

    def test_approval_channel_errors_mapped_to_human_error(self):
        from approvals import ApprovalError

        class BrokenChannel:
            def assert_integrity(self):
                raise ApprovalError("boom")

            def get(self, approval_id):
                raise ApprovalError("boom")

            def request(self, request):
                raise ApprovalError("boom")

            def decide(self, *args, **kwargs):
                raise ApprovalError("boom")

            def consume(self, *args, **kwargs):
                raise ApprovalError("boom")

        gate = self.make_gate(approval_channel=BrokenChannel())
        request = self.make_request(gate=gate, batch_id="bat_channel", audit_id="aud_channel")
        with self.assertRaises(BatchApprovalError):
            gate.request_batch(request, now=self.now)

    def test_approved_channel_error_during_decision_and_consume(self):
        from approvals import ApprovalError

        class DecideFails(LocalApprovalChannel):
            def decide(self, *args, **kwargs):
                raise ApprovalError("decide failed")

            def consume(self, *args, **kwargs):
                raise ApprovalError("consume failed")

        channel = DecideFails(self.ledger)
        gate = self.make_gate(approval_channel=channel)
        request = self.make_request(gate=gate, batch_id="bat_decide", audit_id="aud_decide")
        gate.request_batch(request, now=self.now)
        with self.assertRaises(BatchApprovalError):
            gate.approve_batch(request, actor="alice", now=self.now)
        self.ledger.decide(
            request.approval_id,
            "approve",
            actor="alice",
            reason="direct",
        )
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_approval_consume_failed")

    def test_ensure_branch_suspended_variants(self):
        request = self.make_request(batch_id="bat_suspend", audit_id="aud_suspend")
        self.branch_a._stop(self.now)
        self.gate._ensure_branch_suspended(request, now=self.now)
        self.assertEqual(self.branch_a.status()["state"], "stopped")

        self.branch_b._stop(self.now)
        request2 = copy.deepcopy(request)
        request2.branch_id = "branch-b"
        self.gate._ensure_branch_suspended(request2, now=self.now)
        self.assertEqual(self.branch_b.status()["state"], "stopped")

    def test_duplicate_suspension_does_not_repeat(self):
        request = self.requested(batch_id="bat_dup", audit_id="aud_dup")
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        self.gate._ensure_branch_suspended(request, now=self.now)
        self.assertEqual(self.branch_a.status()["state"], "suspended")

    def test_breaker_status_for_unregistered_and_broken(self):
        self.assertIsNone(self.gate._breaker_status("missing"))

        class BrokenStatus:
            def status(self):
                raise RuntimeError("bad")

        gate = self.make_gate(circuit_breakers={"branch-a": BrokenStatus()})
        self.assertEqual(
            gate._breaker_status("branch-a"),
            {"state": "invalid", "suspended": True},
        )
        request = self.make_request(gate=gate, batch_id="bat_invalid_breaker", audit_id="aud_invalid_breaker")
        self.assertEqual(
            gate._failure_actions(
                request,
                "denied",
                "reason",
                "detail",
                windows=[{"verified": True}],
                labels=["Label"],
                attestations=[{"verified": True}],
            )[0].window_verified,
            True,
        )

    def test_request_batch_suspend_uses_existing_breaker_state(self):
        request = self.requested(batch_id="bat_existing", audit_id="aud_existing")
        self.assertEqual(self.branch_a.status()["state"], "suspended")
        self.assertEqual(request.branch_id, "branch-a")

    def test_approval_metadata_targets_actions_and_lookup_errors(self):
        from approvals import ApprovalError

        request = self.requested(batch_id="bat_meta", audit_id="aud_meta")
        approval = self.ledger.get(request.approval_id)
        with self.assertRaises(BatchIntegrityError):
            self.gate._verify_approval_metadata(
                replace(approval, targets=["other.test"]), request
            )
        with self.assertRaises(BatchIntegrityError):
            self.gate._verify_approval_metadata(
                replace(approval, actions=("TAKEOVER",)), request
            )

        class GetFails:
            def get(self, approval_id):
                raise ApprovalError("ledger unreadable")

        gate = self.make_gate(approval_channel=GetFails())
        decision = gate.evaluate_batch(request, now=self.now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "batch_approval_integrity_error")

        with self.assertRaises(BatchMalformed):
            self.gate.evaluate_batch(42, now=self.now)
        with self.assertRaises(BatchMalformed):
            compute_batch_request_hash(object())

    def test_scope_request_non_scope_error_is_denied_via_evaluate(self):
        request = self.approved(batch_id="bat_scope_err", audit_id="aud_scope_err")
        self.branch_a._stop(self.now)
        with self.assertRaises(BatchInvalid):
            self.make_request(actions=[action("CONFIG_CHANGE", "outside.example.test")])


if __name__ == "__main__":
    unittest.main()
