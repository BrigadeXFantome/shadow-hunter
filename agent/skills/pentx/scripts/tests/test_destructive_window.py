#!/usr/bin/env python3
import hashlib
import hmac
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import (
    FIXTURE_KEY,
    fixture_mandate,
    write_fixture_key,
    write_fixture_mandate,
)
from destructive_window import (
    DOMAIN,
    SIGNATURE_PREFIX,
    SIGNED_WINDOW_LABEL,
    DestructiveWindow,
    WindowActionDenied,
    WindowAlreadyExists,
    WindowBindingMismatch,
    WindowConsumptionLimit,
    WindowIntegrityError,
    WindowInvalid,
    WindowKeyUnavailable,
    WindowMalformed,
    WindowMandateDenied,
    WindowNotFound,
    WindowPolicyMismatch,
    WindowReplay,
    WindowRevoked,
    WindowSignatureInvalid,
    WindowStore,
    WindowTargetDenied,
    WindowThemeDenied,
    WindowTierDenied,
    compute_record_hash,
    compute_window_signature,
    create_destructive_window,
    create_window,
    default_window_root,
    issue_destructive_window,
    issue_window,
    parse_window,
    resolve_window_store_path,
    sign_window,
    validate_window_payload,
    verify_destructive_window,
    verify_signed_window,
    verify_window,
    verify_window_or_raise,
    verify_window_signature,
)
from destruction_policy import (
    DestructionPolicy,
    default_destruction_policy,
    WindowLimits,
)
from mandate import canonical_json, verify_mandate
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate


LAB_THEME = "authorized-lab-validation"
NOW = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
NOW_TEXT = "2026-12-19T10:00:00Z"
LATER = NOW + timedelta(seconds=60)
EXPIRES = NOW + timedelta(seconds=300)


class DestructiveWindowFixture(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.mandate_payload = fixture_mandate()
        self.mandate = verify_mandate(
            self.mandate_payload,
            FIXTURE_KEY,
            now=NOW,
            policy_hash=self.mandate_payload["policy_hash"],
        )
        self.store = WindowStore(self.root / "windows.jsonl", clock=lambda: NOW)

    def issue(self, **overrides):
        values = {
            "mandate": self.mandate,
            "key": FIXTURE_KEY,
            "theme": LAB_THEME,
            "targets": ["example.com"],
            "actions": ["DATA_DESTRUCTION"],
            "now": NOW,
            "ttl_seconds": 300,
            "store": self.store,
        }
        values.update(overrides)
        return create_destructive_window(**values)

    def verify(self, window, **overrides):
        values = {
            "key": FIXTURE_KEY,
            "now": LATER,
            "mandate": self.mandate,
            "target": "example.com",
            "theme": LAB_THEME,
            "action": "DATA_DESTRUCTION",
            "store": self.store,
            "consume": False,
        }
        values.update(overrides)
        return verify_destructive_window(window, **values)


class SignatureAndBindingTests(DestructiveWindowFixture):
    def test_canonical_domain_separated_signature(self):
        window = self.issue()
        self.assertEqual(window["schema_version"], 1)
        self.assertEqual(window["tier"], 3)
        self.assertTrue(window["signature"].startswith(SIGNATURE_PREFIX))
        self.assertEqual(
            window["signature"],
            compute_window_signature(window, FIXTURE_KEY),
        )
        unsigned = {key: value for key, value in window.items() if key != "signature"}
        raw_hmac = hmac.new(
            FIXTURE_KEY.encode("utf-8"),
            canonical_json(unsigned),
            hashlib.sha256,
        ).hexdigest()
        self.assertNotEqual(window["signature"], SIGNATURE_PREFIX + raw_hmac)
        self.assertTrue(verify_window_signature(window, FIXTURE_KEY))
        self.assertIn(DOMAIN, DOMAIN)
        self.assertTrue(validate_window_payload(window, verify_signature=True, key=FIXTURE_KEY))
        self.assertEqual(parse_window(json.dumps(window)), window)

    def test_tampered_signature_and_wrong_key_are_denied(self):
        window = self.issue()
        self.assertTrue(self.verify(window).verified)
        tampered = dict(window)
        tampered["signature"] = window["signature"][:-1] + (
            "0" if window["signature"][-1] != "0" else "1"
        )
        result = self.verify(tampered)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_signature_invalid")
        self.assertEqual(result.label, "")
        wrong_key = sign_window(
            {key: value for key, value in window.items() if key != "signature"},
            "different-key-material",
        )
        self.assertFalse(self.verify(wrong_key).verified)
        with self.assertRaises(WindowSignatureInvalid):
            validate_window_payload(
                tampered, verify_signature=True, key=FIXTURE_KEY
            )

    def test_payload_tampering_after_signing_is_denied(self):
        window = self.issue()
        for field, value in (
            ("targets", ["other.test"]),
            ("actions", ["PERSISTENCE"]),
            ("theme", "different-theme"),
            ("use_limit", 2),
            ("expires_at", "2026-12-19T10:30:00Z"),
        ):
            with self.subTest(field=field):
                altered = dict(window)
                altered[field] = value
                result = self.verify(altered)
                self.assertFalse(result.verified)
                self.assertEqual(result.reason_code, "window_signature_invalid")

    def test_wrong_mandate_nonce_and_policy_are_denied(self):
        window = self.issue()
        other = fixture_mandate(mandate_id="mnd_other_fixture")
        other_verified = verify_mandate(
            other, FIXTURE_KEY, now=NOW, policy_hash=other["policy_hash"]
        )
        result = self.verify(window, mandate=other_verified)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_mandate_mismatch")

        same_id = fixture_mandate()
        same_verified = verify_mandate(
            same_id, FIXTURE_KEY, now=NOW, policy_hash=same_id["policy_hash"]
        )
        if same_verified.nonce != self.mandate.nonce:
            result = self.verify(window, mandate=same_verified)
            self.assertFalse(result.verified)
            self.assertEqual(result.reason_code, "window_nonce_mismatch")

        result = self.verify(
            window,
            mandate=self.mandate,
            policy_hash="sha256:" + "0" * 64,
        )
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_policy_mismatch")

        result = self.verify(window, expected_nonce="different-nonce-value")
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_nonce_mismatch")

        result = self.verify(window, expected_window_id="win_different")
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_binding_mismatch")

    def test_policy_version_mismatch_is_denied(self):
        window = self.issue()
        base = default_destruction_policy()
        conflicting = DestructionPolicy(
            profiles={key: item for key, item in base.profiles.items()},
            version="9.9.9",
            window_limits=base.window_limits,
        )
        result = self.verify(window, policy=conflicting)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_policy_mismatch")

    def test_mandate_max_tier_and_constraints_are_enforced(self):
        with self.assertRaises(WindowTierDenied):
            self.issue(
                mandate=fixture_mandate(tier_limits={"max_tier": 2}),
                store=None,
            )

        disabled_payload = fixture_mandate(
            tier_limits={
                "max_tier": 3,
                "destructive_window": {"enabled": False},
            }
        )
        disabled = verify_mandate(
            disabled_payload,
            FIXTURE_KEY,
            now=NOW,
            policy_hash=disabled_payload["policy_hash"],
        )
        with self.assertRaises(WindowMandateDenied):
            self.issue(mandate=disabled, store=None)

        limited_payload = fixture_mandate(
            tier_limits={
                "max_tier": 3,
                "destructive_window": {
                    "max_uses": 1,
                    "max_targets": 1,
                    "max_actions": 1,
                    "max_ttl_seconds": 60,
                    "allowed_themes": [LAB_THEME],
                },
            }
        )
        limited = verify_mandate(
            limited_payload,
            FIXTURE_KEY,
            now=NOW,
            policy_hash=limited_payload["policy_hash"],
        )
        with self.assertRaises(WindowMandateDenied):
            self.issue(mandate=limited, store=None, ttl_seconds=61)
        window = self.issue(mandate=limited, ttl_seconds=60)
        self.assertTrue(
            self.verify(
                window,
                mandate=limited,
                now=NOW + timedelta(seconds=30),
            ).verified
        )

    def test_mandate_non_finite_payload_is_rejected(self):
        with self.assertRaises(WindowMalformed):
            create_destructive_window(
                self.mandate,
                key=FIXTURE_KEY,
                theme=LAB_THEME,
                targets=["example.com"],
                actions=["DATA_DESTRUCTION"],
                now=NOW,
                ttl_seconds=float("nan"),
            )


class WindowScopeTimeAndPolicyTests(DestructiveWindowFixture):
    def test_target_theme_action_and_tier_outside_window_are_denied(self):
        window = self.issue()
        cases = (
            ({"target": "other.test"}, "window_target_denied"),
            ({"theme": "some-other-theme"}, "window_theme_denied"),
            ({"action": "PERSISTENCE"}, "window_action_denied"),
            ({"tier": 2}, "window_tier_denied"),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                result = self.verify(window, **overrides)
                self.assertFalse(result.verified)
                self.assertEqual(result.reason_code, expected)

    def test_window_time_bounds(self):
        window = self.issue()
        early = self.verify(window, now=NOW - timedelta(seconds=1))
        self.assertFalse(early.verified)
        self.assertEqual(early.reason_code, "window_not_yet_valid")
        at_expiry = self.verify(window, now=EXPIRES)
        self.assertFalse(at_expiry.verified)
        self.assertEqual(at_expiry.reason_code, "window_expired")
        self.assertTrue(self.verify(window, now=EXPIRES - timedelta(seconds=1)).verified)

    def test_consumption_requires_explicit_target_and_action(self):
        window = self.issue()
        result = self.verify(window, target=None, consume=True)
        self.assertFalse(result.verified)
        result = self.verify(window, action=None, consume=True)
        self.assertFalse(result.verified)

    def test_policy_limits_on_creation(self):
        with self.assertRaises(WindowMalformed):
            self.issue(ttl_seconds=901)
        with self.assertRaises(WindowMalformed):
            self.issue(targets=[f"host-{index}.example.test" for index in range(17)], store=None)
        with self.assertRaises(WindowMalformed):
            self.issue(
                actions=[f"ACTION_{index}" for index in range(9)],
                store=None,
            )
        with self.assertRaises(WindowMalformed):
            self.issue(use_limit=2, store=None)
        with self.assertRaises(WindowThemeDenied):
            self.issue(theme="wildcard-theme", store=None)
        with self.assertRaises(WindowMalformed):
            self.issue(targets=["example.com", "EXAMPLE.COM"], store=None)
        with self.assertRaises(WindowMalformed):
            self.issue(actions=["DATA_DESTRUCTION", "DATA_DESTRUCTION"], store=None)

    def test_use_limit_two_allows_two_consumptions_then_denies(self):
        base = default_destruction_policy()
        limits = WindowLimits(
            max_ttl_seconds=base.window_limits.max_ttl_seconds,
            max_targets=base.window_limits.max_targets,
            max_actions=base.window_limits.max_actions,
            max_uses=2,
            allowed_themes=base.window_limits.allowed_themes,
        )
        policy = DestructionPolicy(
            profiles={key: item for key, item in base.profiles.items()},
            version=base.version,
            window_limits=limits,
        )
        window = self.issue(use_limit=2, destruction_policy=policy)
        first = self.verify(window, consume=True, policy=policy)
        self.assertTrue(first.verified)
        self.assertEqual(first.used_count, 1)
        second = self.verify(window, consume=True, policy=policy)
        self.assertTrue(second.verified)
        self.assertEqual(second.used_count, 2)
        third = self.verify(window, consume=True, policy=policy)
        self.assertFalse(third.verified)
        self.assertEqual(third.reason_code, "window_consumption_limit")
        self.assertEqual(third.used_count, 2)


class WindowStoreTests(DestructiveWindowFixture):
    def test_issue_store_permissions_status_and_chain(self):
        window = self.issue()
        self.assertEqual(stat.S_IMODE(self.store.path.stat().st_mode), 0o600)
        self.assertEqual(self.store.verify_chain(), [])
        self.store.assert_integrity()
        self.assertEqual(self.store.get(window["window_id"]), window)
        status = self.store.window_status(window["window_id"], now=NOW)
        self.assertEqual(status["status"], "active")
        self.assertEqual(status["used_count"], 0)
        self.assertEqual(status["use_limit"], 1)
        self.assertEqual(len(self.store.list_windows(now=NOW)), 1)
        self.assertEqual(len(self.store.events()), 1)
        self.assertEqual(self.store.status(), self.store.list_windows())
        self.assertEqual(self.store.ensure_issued(window), window)
        self.assertEqual(len(self.store.events()), 1)

    def test_duplicate_issue_and_conflicting_ensure_are_rejected(self):
        window = self.issue()
        with self.assertRaises(WindowAlreadyExists):
            self.store.issue(window)
        other = dict(window)
        other_targets = ["other.test"]
        altered = sign_window(
            {**{k: v for k, v in window.items() if k != "signature"}, "targets": other_targets},
            FIXTURE_KEY,
        )
        with self.assertRaises(WindowIntegrityError):
            self.store.ensure_issued(altered)

    def test_consume_replay_and_status(self):
        window = self.issue()
        first = self.verify(window, consume=True)
        self.assertTrue(first.verified)
        self.assertEqual(first.status, "consumed")
        self.assertEqual(first.used_count, 1)
        replay = self.verify(window, consume=True)
        self.assertFalse(replay.verified)
        self.assertEqual(replay.reason_code, "window_replayed")
        with self.assertRaises(WindowReplay):
            self.store.consume(
                window["window_id"],
                action="DATA_DESTRUCTION",
                target="example.com",
            )
        status = self.store.window_status(window["window_id"], now=LATER)
        self.assertEqual(status["status"], "consumed")
        self.assertEqual(status["used_count"], 1)
        self.assertEqual(self.store.verify_chain(), [])

    def test_direct_store_consume_requires_action_and_target_and_checks_them(self):
        window = self.issue()
        with self.assertRaises(Exception):
            self.store.consume(window["window_id"], action="", target="example.com")
        with self.assertRaises(Exception):
            self.store.consume(window["window_id"], action="DATA_DESTRUCTION", target="")
        with self.assertRaises(Exception):
            self.store.consume(window["window_id"], action="PERSISTENCE", target="example.com")
        with self.assertRaises(Exception):
            self.store.consume(window["window_id"], action="DATA_DESTRUCTION", target="other.test")
        consumed = self.store.consume(
            window["window_id"],
            action="data_destruction",
            target="EXAMPLE.COM",
            mission_id="msn_test_fixture",
        )
        self.assertEqual(consumed["use_count"], 1)
        self.assertEqual(consumed["status"], "consumed")
        self.assertNotIn("signature", consumed)

    def test_revoke_is_idempotent_and_denies_consumption(self):
        window = self.issue()
        revoked = self.store.revoke(
            window["window_id"], actor="operator", reason="lab closed"
        )
        self.assertEqual(revoked["status"], "revoked")
        self.assertEqual(revoked["revocation_reason"], "lab closed")
        events_before = len(self.store.events())
        again = self.store.revoke(window["window_id"], reason="again")
        self.assertEqual(again["status"], "revoked")
        self.assertEqual(len(self.store.events()), events_before)
        result = self.verify(window, consume=True)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_revoked")
        self.assertEqual(result.status, "revoked")
        self.assertEqual(result.used_count, 0)

    def test_store_corruption_and_permissions_fail_closed(self):
        window = self.issue()
        raw = self.store.path.read_text(encoding="utf-8")
        self.store.path.write_text(raw.replace('"DATA_DESTRUCTION"', '"PERSISTENCE"'), encoding="utf-8")
        result = self.verify(window)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_integrity_error")
        self.assertNotEqual(self.store.verify_chain(), [])
        with self.assertRaises(WindowIntegrityError):
            self.store.window_status(window["window_id"], now=NOW)

        fresh = WindowStore(self.root / "fresh.jsonl", clock=lambda: NOW)
        window2 = self.issue(store=fresh)
        os.chmod(fresh.path, stat.S_IMODE(fresh.path.stat().st_mode) | stat.S_IRGRP)
        result = self.verify(window2, store=fresh)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_integrity_error")
        os.chmod(fresh.path, 0o600)
        self.assertTrue(self.verify(window2, store=fresh).verified)

    def test_corrupted_hash_chain_is_rejected(self):
        window = self.issue()
        lines = self.store.path.read_text(encoding="utf-8").splitlines()
        event = json.loads(lines[0])
        event["actor"] = "tampered"
        lines[0] = json.dumps(event, separators=(",", ":"), sort_keys=True)
        self.store.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertNotEqual(self.store.verify_chain(), [])
        result = self.verify(window)
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "window_integrity_error")
        with self.assertRaises(WindowIntegrityError):
            self.store.revoke(window["window_id"])

    def test_hash_chain_computation_is_stable(self):
        event = {"type": "issue", "actor": "operator", "at": NOW_TEXT}
        first = compute_record_hash(event, "")
        second = compute_record_hash({**event, "extra": 1}, "")
        self.assertNotEqual(first, second)
        self.assertEqual(len(first), 64)

    def test_concurrent_consumption_allows_single_winner(self):
        window = self.issue()

        def consume_once(index):
            result = verify_destructive_window(
                window,
                FIXTURE_KEY,
                LATER,
                self.mandate,
                target="example.com",
                theme=LAB_THEME,
                action="DATA_DESTRUCTION",
                store=self.store,
                consume=True,
                mission_id=f"msn_race_{index}",
            )
            return result.verified, result.reason_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(consume_once, range(8)))
        winners = [item for item in results if item[0]]
        self.assertEqual(len(winners), 1)
        for verified, code in results:
            if not verified:
                self.assertEqual(code, "window_replayed")
        status = self.store.window_status(window["window_id"], now=LATER)
        self.assertEqual(status["used_count"], 1)
        self.assertEqual(self.store.verify_chain(), [])

    def test_verify_window_or_raise(self):
        window = self.issue()
        result = verify_window_or_raise(
            window,
            FIXTURE_KEY,
            LATER,
            self.mandate,
            target="example.com",
            theme=LAB_THEME,
            action="DATA_DESTRUCTION",
            store=self.store,
        )
        self.assertTrue(result.verified)
        with self.assertRaises(Exception):
            verify_window_or_raise(
                window,
                FIXTURE_KEY,
                LATER,
                self.mandate,
                target="wrong.test",
                store=self.store,
            )


class GateSignedWindowIntegrationTests(DestructiveWindowFixture):
    def make_gate(self, **overrides):
        self._gate_counter = getattr(self, "_gate_counter", 0) + 1
        values = {
            "mandate": self.mandate_payload,
            "mandate_key": FIXTURE_KEY,
            "audit": GateAudit(self.root / "gate-audit.jsonl"),
            "approval_ledger_path": str(self.root / "approvals.jsonl"),
            "risk_budget_path": str(
                self.root / f"risk-budget-{self._gate_counter}.json"
            ),
            "clock": lambda: LATER,
            "window_store_path": str(self.store.path),
            "operator_grant": OperatorGrant(),
        }
        values.update(overrides)
        return RiskGate(**values)

    def audit_records(self):
        path = self.root / "gate-audit.jsonl"
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_signed_window_allows_hard_denied_action_and_audits_without_signature(self):
        window = self.issue()
        gate = self.make_gate()
        decision = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=window,
            theme=LAB_THEME,
        )
        self.assertEqual(decision.status, GateStatus.ALLOW_LOG)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.authorization_source, "signed_window")
        self.assertEqual(decision.reason_code, "signed_window_verified")
        self.assertIn(SIGNED_WINDOW_LABEL, decision.labels)
        self.assertEqual(decision.authorization_tier, 3)
        self.assertEqual(decision.window_id, window["window_id"])
        self.assertTrue(decision.window_verified)
        self.assertIsNotNone(decision.window)
        self.assertNotIn("signature", decision.window)
        self.assertNotIn("signature", decision.to_dict()["window"])
        self.assertFalse(decision.ephemeral)

        audit_text = (self.root / "gate-audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(window["signature"], audit_text)
        self.assertNotIn("hmac-sha256:", audit_text)
        record = self.audit_records()[-1]
        self.assertEqual(record["authorization_source"], "signed_window")
        self.assertIn(SIGNED_WINDOW_LABEL, record["labels"])
        self.assertEqual(record["window"]["window_id"], window["window_id"])

    def test_replay_revocation_expiry_and_wrong_binding_denied(self):
        window = self.issue()
        gate = self.make_gate()
        first = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=window,
            theme=LAB_THEME,
        )
        self.assertTrue(first.allowed)
        replay = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=window,
            theme=LAB_THEME,
        )
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.authorization_source, "signed_window_denied")
        self.assertEqual(replay.reason_code, "window_replayed")

        revoked_window = self.issue()
        self.store.revoke(revoked_window["window_id"], reason="test")
        revoked = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=revoked_window,
            theme=LAB_THEME,
        )
        self.assertFalse(revoked.allowed)
        self.assertEqual(revoked.reason_code, "window_revoked")

        wrong_theme = self.issue()
        wrong = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=wrong_theme,
            theme="different-theme",
        )
        self.assertFalse(wrong.allowed)
        self.assertEqual(wrong.reason_code, "window_theme_denied")

        wrong_action = self.issue()
        wrong_a = gate.evaluate(
            "PERSISTENCE",
            "IMPACT",
            target="example.com",
            window=wrong_action,
            theme=LAB_THEME,
        )
        self.assertFalse(wrong_a.allowed)
        self.assertEqual(wrong_a.reason_code, "window_action_denied")

    def test_out_of_scope_target_is_denied_even_with_signed_window(self):
        window = self.issue(targets=["outside.example.test"])
        gate = self.make_gate()
        decision = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="outside.example.test",
            window=window,
        )
        self.assertFalse(decision.allowed)
        self.assertIn(decision.reason_code, ("scope_denied", "tier_denied"))

    def test_window_id_lookup_and_signed_window_alias(self):
        window = self.issue()
        gate = self.make_gate(window_store=self.store)
        decision = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window_id=window["window_id"],
            theme=LAB_THEME,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.authorization_source, "signed_window")

        second = self.issue()
        gate2 = self.make_gate(window_store=self.store)
        decision2 = gate2.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            signed_window=second,
            theme=LAB_THEME,
        )
        self.assertTrue(decision2.allowed)

    def test_no_window_hard_deny_behavior_is_preserved(self):
        gate = self.make_gate()
        decision = gate.evaluate("DATA_DESTRUCTION", "IMPACT", target="example.com")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.authorization_source, "hard_deny")
        self.assertEqual(decision.reason_code, "hard_deny")
        self.assertFalse(decision.window_verified)

    def test_invalid_signature_window_is_not_used_to_authorize(self):
        window = dict(self.issue())
        window["signature"] = window["signature"][:-1] + (
            "0" if window["signature"][-1] != "0" else "1"
        )
        gate = self.make_gate()
        decision = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=window,
            theme=LAB_THEME,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.authorization_source, "signed_window_denied")
        self.assertEqual(decision.reason_code, "window_signature_invalid")

    def test_gate_without_prior_issue_registers_atomic_window_on_consume(self):
        window = self.issue(store=None)
        gate = self.make_gate(window_store_path=str(self.root / "auto.jsonl"))
        decision = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=window,
            theme=LAB_THEME,
        )
        self.assertTrue(decision.allowed)
        self.assertIn("signature", window)
        store = WindowStore(self.root / "auto.jsonl", clock=lambda: LATER)
        self.assertEqual(
            store.window_status(window["window_id"], now=LATER)["status"],
            "consumed",
        )
        replay = gate.evaluate(
            "DATA_DESTRUCTION",
            "IMPACT",
            target="example.com",
            window=window,
            theme=LAB_THEME,
        )
        self.assertFalse(replay.allowed)


class MandateWindowCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.key_path = write_fixture_key(self.root / "mandate.key")
        self.mandate_path = self.root / "mandate.json"
        write_fixture_mandate(self.mandate_path)
        self.store_path = self.root / "windows.jsonl"

    def run_cli(self, argv):
        import pentx

        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = pentx.run_mandate_cli(argv)
        return status, out.getvalue(), err.getvalue()

    def issue_cli(self, *extra):
        return self.run_cli(
            [
                "window",
                "issue",
                "--mandate-file",
                str(self.mandate_path),
                "--key-file",
                str(self.key_path),
                "--store",
                str(self.store_path),
                "--target",
                "example.com",
                "--action",
                "DATA_DESTRUCTION",
                "--not-before",
                (
                    datetime.now(timezone.utc) - timedelta(seconds=60)
                ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "--ttl",
                "300",
                "--json",
                *extra,
            ]
        )

    def test_cli_issue_status_revoke_round_trip(self):
        status, stdout, stderr = self.issue_cli()
        self.assertEqual(status, 0, stderr)
        issued = json.loads(stdout)
        self.assertEqual(issued["status"], "issued")
        self.assertEqual(issued["window_id"], issued["window"]["window_id"])
        self.assertTrue(issued["signature"].startswith(SIGNATURE_PREFIX))
        self.assertEqual(issued["store_path"], str(self.store_path))
        window_id = issued["window_id"]

        status, stdout, stderr = self.run_cli(
            ["window", "status", window_id, "--store", str(self.store_path), "--json"]
        )
        self.assertEqual(status, 0, stderr)
        summary = json.loads(stdout)
        self.assertEqual(summary["window_id"], window_id)
        self.assertEqual(summary["status"], "active")

        status, stdout, stderr = self.run_cli(
            [
                "window",
                "revoke",
                window_id,
                "--store",
                str(self.store_path),
                "--reason",
                "operator test",
                "--json",
            ]
        )
        self.assertEqual(status, 0, stderr)
        revoked = json.loads(stdout)
        self.assertEqual(revoked["status"], "revoked")
        self.assertEqual(revoked["revocation_reason"], "operator test")

        status, stdout, stderr = self.run_cli(
            ["window", "status", "--store", str(self.store_path), "--json"]
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(json.loads(stdout)[0]["status"], "revoked")

    def test_cli_issue_rejects_missing_target_and_lists_status(self):
        status, stdout, stderr = self.issue_cli()
        self.assertEqual(status, 0, stderr)
        missing = self.run_cli(
            [
                "window",
                "issue",
                "--mandate-file",
                str(self.mandate_path),
                "--key-file",
                str(self.key_path),
                "--store",
                str(self.store_path),
                "--action",
                "DATA_DESTRUCTION",
            ]
        )
        self.assertEqual(missing[0], 1)
        self.assertIn("pentx mandate:", missing[2])
        listed = self.run_cli(
            ["window", "status", "--store", str(self.store_path), "--json"]
        )
        self.assertEqual(listed[0], 0)
        self.assertEqual(len(json.loads(listed[1])), 1)


class WindowValidationCoverageTests(DestructiveWindowFixture):
    def test_dataclass_view_and_parse_errors(self):
        window = self.issue()
        view = DestructiveWindow.from_mapping(window)
        self.assertEqual(view.to_dict(), window)
        self.assertTrue(view.signature.startswith(SIGNATURE_PREFIX))
        self.assertEqual(view.use_limit, 1)
        self.assertEqual(view.expires_at, "2026-12-19T10:05:00Z")
        self.assertTrue(self.verify(view).verified)

        with self.assertRaises(WindowMalformed):
            parse_window(None)
        with self.assertRaises(WindowMalformed):
            parse_window(123)
        with self.assertRaises(WindowMalformed):
            parse_window(b"\xff")
        with self.assertRaises(WindowMalformed):
            parse_window(b"[]")
        with self.assertRaises(WindowMalformed):
            parse_window("  ")
        with self.assertRaises(WindowMalformed):
            parse_window('{"a":1,"a":2}')
        with self.assertRaises(WindowMalformed):
            parse_window('{"x": NaN}')
        with self.assertRaises(WindowMalformed):
            parse_window('not json')
        with self.assertRaises(WindowMalformed):
            parse_window({1: "a"})
        with self.assertRaises(WindowMalformed):
            parse_window({"value": object()})

    def test_now_and_time_parsing_edge_cases(self):
        window = self.issue()
        naive = NOW.replace(tzinfo=None)
        self.assertTrue(self.verify(window, now=naive).verified)
        self.assertTrue(self.verify(window, now=NOW.timestamp()).verified)
        for bad_now in (True, float("nan"), float("inf"), "bad", object(), 10 ** 30):
            with self.subTest(now=bad_now):
                self.assertFalse(self.verify(window, now=bad_now).verified)
        for bad_time in ("bad", "2026-12-19T10:00:00+01:00", 123):
            with self.subTest(time=bad_time):
                mutated = self.resigned(window, not_before=bad_time)
                self.assertFalse(self.verify(mutated).verified)

    def test_structure_validation_rejects_malformed_fields(self):
        window = self.issue()
        raw = dict(window)
        self.assertTrue(validate_window_payload(window)["window_id"])
        with self.assertRaises(WindowMalformed):
            validate_window_payload(123)
        with self.assertRaises(WindowSignatureInvalid):
            validate_window_payload({**raw, "signature": "not-a-signature"})

        missing = dict(raw)
        missing.pop("window_id")
        with self.assertRaises(WindowMalformed):
            validate_window_payload(missing)

        cases = {
            "unknown": {**raw, "extra": 1},
            "schema": {**raw, "schema_version": 2},
            "schema_bool": {**raw, "schema_version": True},
            "window_id": {**raw, "window_id": "bad id"},
            "window_id_long": {**raw, "window_id": "w" * 300},
            "mandate_empty": {**raw, "mandate_id": ""},
            "mandate_space": {**raw, "mandate_id": " bad id"},
            "mandate_long": {**raw, "mandate_id": "m" * 300},
            "mandate_control": {**raw, "mandate_id": "bad\x01"},
            "nonce_short": {**raw, "mandate_nonce": "short"},
            "nonce_control": {**raw, "mandate_nonce": "bad\x01" + "0" * 20},
            "policy_hash": {**raw, "policy_hash": "bad"},
            "theme": {**raw, "theme": "Bad Theme"},
            "targets_empty": {**raw, "targets": []},
            "targets_duplicate": {**raw, "targets": ["Example.com", "example.com"]},
            "targets_wildcard": {**raw, "targets": ["*"]},
            "targets_network": {**raw, "targets": ["192.168.1.0/24"]},
            "targets_type": {**raw, "targets": [123]},
            "targets_host": {**raw, "targets": ["bad..host"]},
            "actions_empty": {**raw, "actions": []},
            "actions_case": {**raw, "actions": ["data_destruction"]},
            "actions_duplicate": {**raw, "actions": ["DATA_DESTRUCTION", "DATA_DESTRUCTION"]},
            "actions_type": {**raw, "actions": [123]},
            "tier": {**raw, "tier": 2},
            "expires_before": {**raw, "expires_at": NOW_TEXT},
            "use_limit": {**raw, "use_limit": 0},
            "use_limit_bool": {**raw, "use_limit": True},
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                with self.assertRaises((WindowMalformed, WindowTierDenied)):
                    validate_window_payload(payload)

    def test_verify_signature_helpers_and_key_material(self):
        window = self.issue()
        raw = self.unsigned(window)
        self.assertTrue(verify_window_signature(window, FIXTURE_KEY))
        self.assertTrue(verify_window_signature(window, FIXTURE_KEY.encode("utf-8")))
        self.assertFalse(verify_window_signature(window, "0" * 64))
        self.assertFalse(verify_window_signature(None, FIXTURE_KEY))
        self.assertFalse(verify_window_signature({}, FIXTURE_KEY))

        expected = compute_window_signature(raw, FIXTURE_KEY)
        key_path = write_fixture_key(self.root / "mandate.key")
        self.assertEqual(compute_window_signature(raw, key_path=key_path), expected)
        self.assertEqual(compute_window_signature(raw, key=FIXTURE_KEY), expected)
        self.assertEqual(compute_window_signature(raw, key=FIXTURE_KEY.encode()), expected)
        home = self.root / "home"
        write_fixture_key(home / ".pentx" / "mandate.key")
        with patch.dict(os.environ, {"HOME": str(home)}):
            self.assertEqual(compute_window_signature(raw), expected)
        for key in ("", b"", 123):
            with self.subTest(key=key):
                with self.assertRaises(WindowKeyUnavailable):
                    compute_window_signature(raw, key=key)
        missing = self.root / "missing.key"
        with self.assertRaises(WindowKeyUnavailable):
            compute_window_signature(raw, key=missing)
        with self.assertRaises(WindowKeyUnavailable):
            compute_window_signature(raw, key_path=missing)
        bad_mode = self.root / "badmode.key"
        bad_mode.write_text(FIXTURE_KEY, encoding="utf-8")
        os.chmod(bad_mode, stat.S_IMODE(bad_mode.stat().st_mode) | stat.S_IRGRP)
        with self.assertRaises(WindowKeyUnavailable):
            compute_window_signature(raw, key=bad_mode)
        with self.assertRaises(WindowKeyUnavailable):
            compute_window_signature({**raw, "targets": {1, 2}}, FIXTURE_KEY)
        with self.assertRaises(WindowMalformed):
            sign_window(123, FIXTURE_KEY)
        with self.assertRaises(WindowMalformed):
            compute_window_signature(123, FIXTURE_KEY)

    def test_policy_validation_edge_cases(self):
        raw = self.unsigned(self.issue())
        policy = default_destruction_policy()
        unknown = sign_window({**raw, "actions": ["UNKNOWN_ACTION"]}, FIXTURE_KEY)
        with self.assertRaises(WindowActionDenied):
            validate_window_payload(unknown, policy=policy)
        low_tier = sign_window({**raw, "actions": ["PASSIVE"]}, FIXTURE_KEY)
        with self.assertRaises(WindowActionDenied):
            validate_window_payload(low_tier, policy=policy)

        profile = policy.profile_for("DATA_DESTRUCTION")
        limits = WindowLimits(
            max_ttl_seconds=900,
            max_targets=16,
            max_actions=8,
            max_uses=1,
            allowed_themes=("other-theme",),
        )
        custom = DestructionPolicy(
            version=policy.version,
            profiles={"DATA_DESTRUCTION": profile},
            window_limits=limits,
        )
        themed = sign_window({**raw, "theme": "other-theme"}, FIXTURE_KEY)
        with self.assertRaises(WindowThemeDenied):
            validate_window_payload(themed, policy=custom)
        with self.assertRaises(WindowSignatureInvalid):
            validate_window_payload(self.issue(), verify_signature=True, key="0" * 64)

    def test_creation_aliases_and_argument_boundaries(self):
        issued = issue_window(
            self.mandate,
            theme=LAB_THEME,
            targets="example.com",
            actions="DATA_DESTRUCTION",
            now=NOW,
            key=FIXTURE_KEY,
        )
        self.assertEqual(issued["targets"], ["example.com"])
        self.assertEqual(issued["actions"], ["DATA_DESTRUCTION"])
        self.assertEqual(issued["expires_at"], "2026-12-19T10:05:00Z")
        self.assertEqual(issued["use_limit"], 1)
        aliased = issue_destructive_window(
            mandate=self.mandate,
            theme=LAB_THEME,
            targets=["example.com"],
            actions=["DATA_DESTRUCTION"],
            now=NOW,
            key_path=write_fixture_key(self.root / "alias.key"),
            expires_at=NOW + timedelta(seconds=100),
            window_id="win_custom_alias",
        )
        self.assertEqual(aliased["window_id"], "win_custom_alias")
        self.assertEqual(aliased["expires_at"], "2026-12-19T10:01:40Z")
        defaulted = create_destructive_window(
            self.mandate,
            theme=LAB_THEME,
            targets=["example.com"],
            actions=["DATA_DESTRUCTION"],
            now=NOW,
            key=FIXTURE_KEY,
            use_limit=None,
        )
        self.assertEqual(defaulted["use_limit"], 1)
        self.assertEqual(defaulted["expires_at"], "2026-12-19T10:05:00Z")

        with self.assertRaises(WindowMalformed):
            create_destructive_window(
                self.mandate, theme=LAB_THEME, targets=None,
                actions=["DATA_DESTRUCTION"], now=NOW, key=FIXTURE_KEY,
            )
        with self.assertRaises(WindowMalformed):
            create_destructive_window(
                self.mandate, theme=LAB_THEME, targets=["example.com"],
                actions=None, now=NOW, key=FIXTURE_KEY,
            )
        with self.assertRaises(WindowMalformed):
            create_destructive_window(
                self.mandate, theme=LAB_THEME, targets=["example.com"],
                actions=["bad action!"], now=NOW, key=FIXTURE_KEY,
            )
        with self.assertRaises(WindowMalformed):
            create_destructive_window(
                self.mandate, theme=LAB_THEME, targets=["example.com"],
                actions=["DATA_DESTRUCTION"], now=NOW, key=FIXTURE_KEY,
                expires_at=NOW,
            )
        with self.assertRaises(WindowBindingMismatch):
            create_destructive_window(
                replace(self.mandate, expires_at="2026-12-19T10:01:40Z"),
                theme=LAB_THEME, targets=["example.com"],
                actions=["DATA_DESTRUCTION"], now=NOW, key=FIXTURE_KEY,
            )
        with self.assertRaises(WindowThemeDenied):
            create_destructive_window(
                self.mandate, theme="Bad Theme", targets=["example.com"],
                actions=["DATA_DESTRUCTION"], now=NOW, key=FIXTURE_KEY,
            )
        with self.assertRaises(WindowMalformed):
            create_destructive_window(
                self.mandate, theme=LAB_THEME, targets=["example.com"],
                actions=["DATA_DESTRUCTION"], now=NOW, key=FIXTURE_KEY,
                use_limit=0,
            )
        with self.assertRaises(WindowPolicyMismatch):
            create_destructive_window(
                self.mandate, theme=LAB_THEME, targets=["example.com"],
                actions=["DATA_DESTRUCTION"], now=NOW, key=FIXTURE_KEY,
                policy_hash="sha256:" + "0" * 64,
            )

    def test_mandate_window_constraint_failures(self):
        def mandate_with(**window_limits):
            limits = {"max_ttl_seconds": 900, "max_targets": 16, "max_actions": 8,
                      "max_uses": 1, "allowed_themes": [LAB_THEME]}
            limits.update(window_limits)
            raw = fixture_mandate(
                tier_limits={"max_tier": 3, "destructive_window": limits}
            )
            return verify_mandate(raw, FIXTURE_KEY, now=NOW, policy_hash=raw["policy_hash"])

        cases = [
            ("max_targets", mandate_with(max_targets=1), {}, ["a.example.com", "b.example.com"], ["DATA_DESTRUCTION"], 300),
            ("max_actions", mandate_with(max_actions=1), {}, ["example.com"], ["DATA_DESTRUCTION", "TAKEOVER"], 300),
            ("max_ttl", mandate_with(max_ttl_seconds=60), {}, ["example.com"], ["DATA_DESTRUCTION"], 61),
            ("start", mandate_with(start="2026-12-19T11:00:00Z"), {}, ["example.com"], ["DATA_DESTRUCTION"], 300),
            ("end", mandate_with(end="2026-12-19T10:02:00Z"), {}, ["example.com"], ["DATA_DESTRUCTION"], 300),
            ("theme", mandate_with(), {"theme": "other-theme"}, ["example.com"], ["DATA_DESTRUCTION"], 300),
        ]
        for name, mandate, overrides, targets, actions, ttl in cases:
            with self.subTest(case=name):
                policy = default_destruction_policy()
                if name == "theme":
                    profile = policy.profile_for("DATA_DESTRUCTION")
                    policy = DestructionPolicy(
                        version=policy.version,
                        profiles={"DATA_DESTRUCTION": replace(profile, allowed_themes=("other-theme",))},
                        window_limits=replace(
                            WindowLimits.default(), allowed_themes=("other-theme",)
                        ),
                    )
                with self.assertRaises((WindowMandateDenied, WindowThemeDenied)):
                    create_destructive_window(
                        mandate,
                        theme=overrides.get("theme", LAB_THEME),
                        targets=targets,
                        actions=actions,
                        ttl_seconds=ttl,
                        now=NOW,
                        key=FIXTURE_KEY,
                        policy=policy,
                    )

        profile = default_destruction_policy().profile_for("DATA_DESTRUCTION")
        use_policy = DestructionPolicy(
            version=default_destruction_policy().version,
            profiles={"DATA_DESTRUCTION": profile},
            window_limits=replace(WindowLimits.default(), max_uses=2),
        )
        with self.assertRaises(WindowMandateDenied):
            create_destructive_window(
                mandate_with(max_uses=1),
                theme=LAB_THEME,
                targets=["example.com"],
                actions=["DATA_DESTRUCTION"],
                ttl_seconds=300,
                now=NOW,
                key=FIXTURE_KEY,
                use_limit=2,
                policy=use_policy,
            )

    def test_verify_binding_errors_and_mandate_inputs(self):
        window = self.issue()
        raw_mandate = dict(self.mandate_payload)
        raw_mandate["goal"] = "tampered"
        self.assertFalse(self.verify(window, mandate=raw_mandate).verified)
        unsigned_mandate = dict(self.mandate_payload)
        unsigned_mandate.pop("signature")
        self.assertFalse(self.verify(window, mandate=unsigned_mandate).verified)
        self.assertFalse(self.verify(
            window,
            mandate=replace(self.mandate, policy_hash="sha256:" + "0" * 64),
        ).verified)
        self.assertFalse(self.verify(
            window,
            mandate=replace(self.mandate, expires_at="2026-12-19T10:03:20Z"),
        ).verified)
        self.assertFalse(self.verify(
            window,
            mandate=replace(self.mandate, expires_at="2026-12-19T10:00:01Z"),
            now=LATER,
        ).verified)
        self.assertFalse(self.verify(window, expected_mandate_id="mnd_other").verified)
        self.assertFalse(self.verify(window, tier="not-an-int").verified)
        self.assertFalse(self.verify(window, target=object()).verified)
        self.assertFalse(self.verify(window, store=self.store, now=LATER, consume=True, actor=" ").verified)
        self.assertFalse(verify_destructive_window(None, FIXTURE_KEY, LATER, self.mandate).verified)
        unsigned = {key: value for key, value in window.items() if key != "signature"}
        self.assertFalse(self.verify(unsigned).verified)
        missing_id = dict(window)
        missing_id.pop("window_id")
        self.assertFalse(self.verify(sign_window(missing_id, FIXTURE_KEY)).verified)
        limited = replace(
            self.mandate,
            tier_limits={**self.mandate.tier_limits, "destructive_window": {"max_ttl_seconds": 100}},
        )
        denied = self.verify(window, mandate=limited)
        self.assertFalse(denied.verified)
        self.assertEqual(denied.reason_code, "window_mandate_denied")

    def test_verify_store_failure_branches(self):
        window = self.issue()

        class MissingStore:
            path = self.root / "missing-store"

            def ensure_issued(self, *args, **kwargs):
                return None

            def consume(self, *args, **kwargs):
                raise WindowNotFound("missing")

        class IntegrityStore:
            path = self.root / "broken-store"

            def ensure_issued(self, *args, **kwargs):
                return None

            def consume(self, *args, **kwargs):
                raise WindowIntegrityError("broken")

        class ExplodingStore:
            path = self.root / "exploding-store"

            def window_status(self, *args, **kwargs):
                raise RuntimeError("boom")

        class LimitStore:
            path = self.root / "limit-store"

            def ensure_issued(self, *args, **kwargs):
                return None

            def consume(self, *args, **kwargs):
                raise WindowConsumptionLimit("limit")

        class ReplayStore:
            path = self.root / "replay-store"

            def ensure_issued(self, *args, **kwargs):
                return None

            def consume(self, *args, **kwargs):
                raise WindowReplay("replay")

        for store, enabled in ((MissingStore(), True), (IntegrityStore(), True)):
            with self.subTest(store=type(store).__name__):
                result = self.verify(window, store=store, consume=enabled)
                self.assertFalse(result.verified)
                self.assertTrue(result.reason_code.startswith("window_"))
        self.assertFalse(self.verify(window, store=ExplodingStore()).verified)
        self.assertEqual(
            self.verify(window, store=LimitStore(), consume=True).reason_code,
            "window_consumption_limit",
        )
        self.assertEqual(
            self.verify(window, store=ReplayStore(), consume=True).reason_code,
            "window_replayed",
        )

    def test_default_store_consume_and_verify_aliases(self):
        window = self.issue()
        self.assertTrue(verify_window(window, FIXTURE_KEY, LATER, self.mandate).verified)
        self.assertTrue(verify_signed_window(window, FIXTURE_KEY, LATER, self.mandate).verified)
        bad = self.resigned(window, nonce="!" * 32)
        with self.assertRaises(WindowInvalid):
            verify_window_or_raise(bad, FIXTURE_KEY, LATER, self.mandate)
        env_dir = self.root / "env-windows"
        with patch.dict(os.environ, {"PENTX_WINDOW_DIR": str(env_dir)}):
            env_window = self.issue(store=None)
            result = self.verify(env_window, store=None, now=LATER, consume=True)
            self.assertTrue(result.verified)
            expected = env_dir / env_window["mandate_id"] / "windows.jsonl"
            self.assertTrue(expected.exists())

    def unsigned(self, window):
        return {key: value for key, value in window.items() if key != "signature"}

    def resigned(self, window, **changes):
        raw = {**self.unsigned(window), **changes}
        return sign_window(raw, FIXTURE_KEY)


class WindowStoreCoverageTests(DestructiveWindowFixture):
    def test_store_paths_defaults_and_resolution(self):
        with self.assertRaises(WindowMalformed):
            WindowStore()
        env_one = self.root / "env-one"
        env_two = self.root / "env-two"
        with patch.dict(os.environ, {"PENTX_WINDOW_DIR": str(env_one), "PENTX_WINDOWS_DIR": str(env_two)}):
            self.assertEqual(default_window_root(), env_one)
        with patch.dict(os.environ, {"PENTX_WINDOWS_DIR": str(env_two)}):
            os.environ.pop("PENTX_WINDOW_DIR", None)
            self.assertEqual(default_window_root(), env_two)
        home = self.root / "home"
        os.environ.pop("PENTX_WINDOW_DIR", None)
        os.environ.pop("PENTX_WINDOWS_DIR", None)
        with patch.dict(os.environ, {"HOME": str(home)}):
            self.assertEqual(default_window_root(), home / ".pentx" / "windows")
        for bad in ("", ".", "..", "a/b", "bad id", None):
            with self.subTest(mandate_id=bad):
                with self.assertRaises(WindowMalformed):
                    resolve_window_store_path(bad, base_dir=self.root)

        self.assertEqual(
            resolve_window_store_path("mnd_x", base_dir=self.root),
            (self.root / "mnd_x" / "windows.jsonl").resolve(),
        )
        existing_dir = self.root / "existing"
        existing_dir.mkdir()
        self.assertEqual(WindowStore(existing_dir).path, (existing_dir / "windows.jsonl").resolve())
        self.assertEqual(
            WindowStore(existing_dir, mandate_id="mnd_x").path,
            (existing_dir / "mnd_x" / "windows.jsonl").resolve(),
        )
        self.assertEqual(
            WindowStore(self.root / "windows", mandate_id="mnd_x").path,
            (self.root / "windows" / "mnd_x" / "windows.jsonl").resolve(),
        )
        plain = self.root / "plainstore"
        self.assertEqual(WindowStore(plain).path, plain.resolve())
        linked_parent = self.root / "linked-parent"
        linked_parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(WindowIntegrityError):
            WindowStore(linked_parent / "windows.jsonl")

    def test_store_lifecycle_statuses_and_actor_checks(self):
        window = self.issue()
        self.assertIsNone(self.store.get("win_missing"))
        future = self.issue(not_before=NOW + timedelta(seconds=120), ttl_seconds=300)
        expired = self.issue(not_before=NOW - timedelta(seconds=120), ttl_seconds=60)
        consumed = self.issue()
        self.assertTrue(self.verify(consumed, now=LATER, consume=True).verified)
        statuses = {item["window_id"]: item["status"] for item in self.store.list_windows(now=NOW)}
        self.assertEqual(statuses[consumed["window_id"]], "consumed")
        self.assertEqual(statuses[future["window_id"]], "not_yet_valid")
        self.assertEqual(statuses[expired["window_id"]], "expired")
        self.assertEqual(statuses[window["window_id"]], "active")
        self.assertEqual(self.store.status(window["window_id"], now=NOW)["status"], "active")
        self.assertEqual(self.store.status(future["window_id"], now=NOW)["status"], "not_yet_valid")
        self.assertEqual(self.store.status(expired["window_id"], now=NOW)["status"], "expired")
        self.assertEqual(self.store.status(now=NOW), self.store.list_windows(now=NOW))

        with self.assertRaises(WindowNotFound):
            self.store.window_status("win_missing", now=NOW)
        with self.assertRaises(WindowNotFound):
            self.store.status("win_missing", now=NOW)
        with self.assertRaises(WindowMalformed):
            self.store.issue(window, actor="")
        with self.assertRaises(WindowMalformed):
            self.store.revoke(window["window_id"], reason="lab", actor="")
        with self.assertRaises(WindowMalformed):
            self.store.consume(
                window["window_id"], action="DATA_DESTRUCTION",
                target="example.com", mission_id="", now=LATER,
                actor="",
            )
        with self.assertRaises(WindowNotFound):
            self.store.revoke("win_missing", reason="lab")
        with self.assertRaises(WindowNotFound):
            self.store.consume(
                "win_missing", action="DATA_DESTRUCTION",
                target="example.com", mission_id="", now=LATER,
            )

    def test_store_file_permissions_lock_symlink_and_newline_repair(self):
        linked = self.root / "linked.jsonl"
        target = self.root / "target.jsonl"
        target.write_text("", encoding="utf-8")
        os.chmod(target, 0o600)
        linked.symlink_to(target)
        linked_store = WindowStore(linked)
        self.assertTrue(linked_store.verify_chain())
        with self.assertRaises(WindowIntegrityError):
            linked_store.assert_integrity()

        lock_store = WindowStore(self.root / "lockstore.jsonl")
        lock_store.lock_path.symlink_to(target)
        with self.assertRaises(WindowIntegrityError):
            lock_store.verify_chain()
        lock_store.lock_path.unlink()
        lock_store.lock_path.mkdir()
        with self.assertRaises(WindowIntegrityError):
            lock_store.verify_chain()
        lock_store.lock_path.rmdir()

        perm_store = WindowStore(self.root / "permstore.jsonl")
        perm_store.issue(self.issue(store=None))
        os.chmod(perm_store.path, stat.S_IMODE(perm_store.path.stat().st_mode) | stat.S_IRGRP)
        with self.assertRaises(WindowIntegrityError):
            perm_store.issue(self.issue(store=None, window_id="win_second"))
        os.chmod(perm_store.path, 0o600)

        bad_utf8 = WindowStore(self.root / "badutf8.jsonl")
        bad_utf8.path.write_bytes(b"\xff\n")
        os.chmod(bad_utf8.path, 0o600)
        self.assertTrue(bad_utf8.verify_chain())
        with self.assertRaises(WindowIntegrityError):
            bad_utf8.assert_integrity()

        repair = WindowStore(self.root / "repair.jsonl")
        repair.issue(self.issue(store=None))
        repair.path.write_text(repair.path.read_text(encoding="utf-8").rstrip("\n"), encoding="utf-8")
        os.chmod(repair.path, 0o600)
        repair.issue(self.issue(store=None, window_id="win_repaired"))
        self.assertEqual(len(repair.events()), 2)
        self.assertEqual(repair.verify_chain(), [])
        self.assertEqual(len(repair.list_windows(now=NOW)), 2)

    def test_store_corruption_matrix(self):
        window = self.issue()
        issue = {"type": "issue", "window": window}
        consume = {
            "type": "consume", "window_id": window["window_id"],
            "action": "DATA_DESTRUCTION", "target": "example.com",
            "mission_id": "", "use_count": 1,
        }
        revoke = {"type": "revoke", "window_id": window["window_id"], "reason": "lab"}
        counter = [0]

        def store_with(events, raw=None):
            counter[0] += 1
            path = self.root / f"corrupt-{counter[0]}.jsonl"
            if raw is not None:
                path.write_bytes(raw)
            else:
                prev = ""
                lines = []
                for event in events:
                    record = {
                        "schema_version": 1, "type": "issue",
                        "at": NOW_TEXT, "actor": "operator",
                    }
                    record.update(event)
                    record["prev_hash"] = prev
                    record["hash"] = compute_record_hash(record, prev)
                    lines.append(canonical_json(record).decode("utf-8"))
                    prev = record["hash"]
                path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(path, 0o600)
            return WindowStore(path)

        cases = {
            "not_json": ([issue], b"{not json\n"),
            "non_object": ([issue], b"[]\n"),
            "invalid_utf8": ([issue], b"\xff\n"),
            "schema_version": ([{**issue, "schema_version": 2}], None),
            "invalid_type": ([{**issue, "type": "bogus"}], None),
            "unknown_field": ([{**issue, "extra": 1}], None),
            "invalid_timestamp": ([{**issue, "at": "bad"}], None),
            "invalid_actor": ([{**issue, "actor": ""}], None),
            "invalid_issue_window": ([{"type": "issue", "window": {"bad": 1}}], None),
            "duplicate_issue": ([issue, issue], None),
            "consumer_missing": ([issue, {**consume, "window_id": "win_missing"}], None),
            "consume_revoked": ([issue, revoke, consume], None),
            "invalid_use_count": ([issue, {**consume, "use_count": 2}], None),
            "exceeds_limit": ([issue, consume, {**consume, "use_count": 2}], None),
            "consume_invalid_action": ([issue, {**consume, "action": 5}], None),
            "consume_invalid_target": ([issue, {**consume, "target": 5}], None),
            "consume_invalid_mission": ([issue, {**consume, "mission_id": 5}], None),
            "revoke_missing": ([issue, {"type": "revoke", "window_id": "win_missing", "reason": "lab"}], None),
            "revoke_duplicate": ([issue, revoke, revoke], None),
            "revoke_invalid_reason": ([issue, {**revoke, "reason": 5}], None),
        }
        for name, (events, raw_data) in cases.items():
            with self.subTest(case=name):
                corrupt = store_with(events, raw_data)
                self.assertTrue(corrupt.verify_chain(), name)
                with self.assertRaises(WindowIntegrityError):
                    corrupt.assert_integrity()

        mismatch_record = {
            "schema_version": 1, "type": "issue", "at": NOW_TEXT,
            "actor": "operator", "window": window, "prev_hash": "deadbeef",
        }
        mismatch_record["hash"] = compute_record_hash(mismatch_record, "deadbeef")
        mismatch_path = self.root / "prev-mismatch.jsonl"
        mismatch_path.write_text(
            canonical_json(mismatch_record).decode("utf-8") + "\n",
            encoding="utf-8",
        )
        os.chmod(mismatch_path, 0o600)
        prev_store = WindowStore(mismatch_path)
        self.assertTrue(prev_store.verify_chain())
        with self.assertRaises(WindowIntegrityError):
            prev_store.assert_integrity()


if __name__ == "__main__":
    unittest.main()
