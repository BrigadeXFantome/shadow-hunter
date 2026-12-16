#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import mandate
from mandate import (
    DEFAULT_CLOCK_SKEW_SECONDS,
    SCHEMA_VERSION,
    MandateExpired,
    MandateInvalid,
    MandateKeyUnavailable,
    MandateMalformed,
    MandateMismatch,
    MandateMissing,
    MandatePolicyMismatch,
    MandateSignatureInvalid,
    canonical_json,
    compute_signature,
    init_key,
    load_key,
    parse_mandate,
    sign_mandate,
    validate_mandate_payload,
    verify_mandate,
)


KEY = "test-mandate-key-material-0123456789abcdef"
POLICY_HASH = "sha256:" + "a" * 64
PLAN_HASH = "sha256:" + "b" * 64
ISSUED = datetime(2026, 12, 16, 8, 0, 0, tzinfo=timezone.utc)
EXPIRES = datetime(2026, 12, 16, 9, 0, 0, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 16, 8, 30, 0, tzinfo=timezone.utc)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def make_payload(**overrides):
    payload = {
        "schema_version": SCHEMA_VERSION,
        "mandate_id": "mnd_test_01",
        "mission_id": "msn_test_01",
        "operator": "operator-1",
        "goal": "validate weekly web application scope",
        "scope_roots": [
            {
                "value": "app.example.test",
                "mode": "active",
                "ephemeral": False,
                "notes": "authorized web app",
            },
            {
                "value": "lab.example.test",
                "mode": "active",
                "ephemeral": True,
            },
        ],
        "tier_limits": {"max_tier": 2, "destructive_window": None},
        "budget": {
            "requests": 5000,
            "concurrency": 4,
            "detection_score_max": 0.7,
        },
        "issued_at": iso(ISSUED),
        "expires_at": iso(EXPIRES),
        "nonce": "0123456789abcdef0123456789abcdef",
        "policy_version": "gate-policy-1.0",
        "policy_hash": POLICY_HASH,
        "plan_hash": PLAN_HASH,
    }
    payload.update(overrides)
    return payload


def signed_payload(**overrides):
    return sign_mandate(make_payload(**overrides), KEY)


def signed_bytes(**overrides):
    return json.dumps(
        signed_payload(**overrides),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class CanonicalJsonTests(unittest.TestCase):
    def test_canonical_json_sorts_keys_compacts_and_preserves_utf8(self):
        raw = canonical_json({"b": 1, "a": {"z": True, "y": None}, "clé": "é"})
        self.assertEqual(raw, '{"a":{"y":null,"z":true},"b":1,"clé":"é"}'.encode("utf-8"))
        self.assertEqual(
            canonical_json({"x": [3, 2, 1], "flag": False}),
            b'{"flag":false,"x":[3,2,1]}',
        )

    def test_canonical_json_rejects_invalid_json_values(self):
        for value in (
            {"x": float("nan")},
            {"x": float("inf")},
            {1: "non-string-key"},
            {"x": {1, 2}},
            {"x": object()},
        ):
            with self.subTest(value=value):
                with self.assertRaises(MandateMalformed):
                    canonical_json(value)

    def test_canonical_json_rejects_reference_cycles(self):
        cyclic = {}
        cyclic["self"] = cyclic
        with self.assertRaises(MandateMalformed):
            canonical_json(cyclic)

    def test_canonical_json_accepts_tuples_as_arrays(self):
        self.assertEqual(canonical_json({"x": (1, True)}), b'{"x":[1,true]}')


class MandateSignatureTests(unittest.TestCase):
    def test_valid_mandate_verifies_and_exposes_fields(self):
        payload = make_payload()
        signed = sign_mandate(payload, KEY)
        self.assertEqual(payload, make_payload())
        self.assertEqual(signed["signature"], compute_signature(payload, KEY))
        expected = "hmac-sha256:" + hmac.new(
            KEY.encode("utf-8"),
            canonical_json(payload),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(signed["signature"], expected)

        verified = verify_mandate(signed_bytes(), KEY, NOW, POLICY_HASH)
        self.assertEqual(verified.schema_version, "1.0")
        self.assertEqual(verified.mandate_id, "mnd_test_01")
        self.assertEqual(verified.mission_id, "msn_test_01")
        self.assertEqual(verified.operator, "operator-1")
        self.assertEqual(verified.goal, payload["goal"])
        self.assertEqual(verified.scope_roots, payload["scope_roots"])
        self.assertEqual(verified.tier_limits, payload["tier_limits"])
        self.assertEqual(verified.budget, payload["budget"])
        self.assertEqual(verified.issued_at, payload["issued_at"])
        self.assertEqual(verified.expires_at, payload["expires_at"])
        self.assertEqual(verified.nonce, payload["nonce"])
        self.assertEqual(verified.policy_version, payload["policy_version"])
        self.assertEqual(verified.policy_hash, POLICY_HASH)
        self.assertEqual(verified.plan_hash, PLAN_HASH)
        self.assertEqual(verified.signature, signed["signature"])
        self.assertNotIn(KEY, repr(verified))
        self.assertNotIn(signed["signature"], repr(verified))

    def test_verify_accepts_bytes_str_and_mapping_forms(self):
        raw = signed_bytes()
        for candidate in (raw, raw.decode("utf-8"), json.loads(raw)):
            with self.subTest(candidate_type=type(candidate).__name__):
                verified = verify_mandate(candidate, KEY, NOW, POLICY_HASH)
                self.assertEqual(verified.mandate_id, "mnd_test_01")

    def test_tampered_payload_is_rejected(self):
        signed = signed_payload()
        signed["scope_roots"][0]["value"] = "evil.example.test"
        raw = json.dumps(signed, sort_keys=True).encode("utf-8")
        with self.assertRaises(MandateSignatureInvalid) as caught:
            verify_mandate(raw, KEY, NOW, POLICY_HASH)
        self.assertEqual(caught.exception.code, "mandate_signature_invalid")

    def test_wrong_key_is_rejected(self):
        with self.assertRaises(MandateSignatureInvalid) as caught:
            verify_mandate(signed_bytes(), "other-key", NOW, POLICY_HASH)
        self.assertEqual(caught.exception.code, "mandate_signature_invalid")

    def test_malformed_signature_values_are_classified(self):
        payload = signed_payload()
        payload["signature"] = "not-a-signature"
        with self.assertRaises(MandateSignatureInvalid):
            verify_mandate(
                json.dumps(payload).encode("utf-8"),
                KEY,
                NOW,
                POLICY_HASH,
            )
        del payload["signature"]
        with self.assertRaises(MandateMalformed):
            verify_mandate(
                json.dumps(payload).encode("utf-8"),
                KEY,
                NOW,
                POLICY_HASH,
            )
        payload["signature"] = 42
        with self.assertRaises(MandateMalformed):
            verify_mandate(
                json.dumps(payload).encode("utf-8"),
                KEY,
                NOW,
                POLICY_HASH,
            )

    def test_missing_raw_mandate_is_rejected(self):
        for raw in (None, b"", b"   ", ""):
            with self.subTest(raw=raw):
                with self.assertRaises(MandateMissing) as caught:
                    verify_mandate(raw, KEY, NOW, POLICY_HASH)
                self.assertEqual(caught.exception.code, "mandate_missing")

    def test_malformed_json_and_duplicate_keys_are_rejected(self):
        for raw in (b"{", b"[]", b"\xff\xfe", b"{} trailing"):
            with self.subTest(raw=raw):
                with self.assertRaises(MandateMalformed):
                    parse_mandate(raw)
        body = signed_bytes().decode("utf-8")
        duplicate = body[:-1] + ',"mission_id":"msn_other"}'
        with self.assertRaises(MandateMalformed) as caught:
            parse_mandate(duplicate.encode("utf-8"))
        self.assertEqual(caught.exception.code, "mandate_malformed")

    def test_unsupported_mandate_input_type_is_rejected(self):
        with self.assertRaises(MandateMalformed):
            parse_mandate(42)

    def test_signature_comparison_uses_constant_time_helper(self):
        real_compare = hmac.compare_digest
        with mock.patch("mandate.hmac.compare_digest", side_effect=real_compare) as compare:
            verify_mandate(signed_bytes(), KEY, NOW, POLICY_HASH)
        self.assertTrue(compare.called)

    def test_compute_signature_requires_valid_key_material(self):
        with self.assertRaises(MandateKeyUnavailable):
            compute_signature(make_payload(), "")
        with self.assertRaises(MandateKeyUnavailable):
            compute_signature(make_payload(), 123)


class MandateExpiryTests(unittest.TestCase):
    def test_mandate_valid_before_expiry_and_within_skew_boundary(self):
        raw = signed_bytes()
        for candidate in (
            EXPIRES - timedelta(seconds=1),
            EXPIRES,
            EXPIRES + timedelta(seconds=DEFAULT_CLOCK_SKEW_SECONDS - 1),
        ):
            with self.subTest(candidate=candidate):
                verified = verify_mandate(raw, KEY, candidate, POLICY_HASH)
                self.assertEqual(verified.mandate_id, "mnd_test_01")

    def test_mandate_expires_at_skew_boundary_and_after(self):
        raw = signed_bytes()
        for candidate in (
            EXPIRES + timedelta(seconds=DEFAULT_CLOCK_SKEW_SECONDS),
            EXPIRES + timedelta(seconds=DEFAULT_CLOCK_SKEW_SECONDS + 1),
            EXPIRES + timedelta(hours=1),
        ):
            with self.subTest(candidate=candidate):
                with self.assertRaises(MandateExpired) as caught:
                    verify_mandate(raw, KEY, candidate, POLICY_HASH)
                self.assertEqual(caught.exception.code, "mandate_expired")

    def test_zero_skew_expires_at_exact_expiry(self):
        with self.assertRaises(MandateExpired):
            verify_mandate(
                signed_bytes(),
                KEY,
                EXPIRES,
                POLICY_HASH,
                clock_skew_seconds=0,
            )

    def test_time_inputs_accept_iso_strings_and_epoch_numbers(self):
        raw = signed_bytes()
        self.assertEqual(
            verify_mandate(raw, KEY, iso(NOW), POLICY_HASH).mandate_id,
            "mnd_test_01",
        )
        self.assertEqual(
            verify_mandate(raw, KEY, NOW.timestamp(), POLICY_HASH).mandate_id,
            "mnd_test_01",
        )
        with self.assertRaises(MandateMalformed):
            verify_mandate(raw, KEY, "not-a-date", POLICY_HASH)
        with self.assertRaises(MandateMalformed):
            verify_mandate(raw, KEY, float("nan"), POLICY_HASH)
        with self.assertRaises(MandateMalformed):
            verify_mandate(raw, KEY, object(), POLICY_HASH)

    def test_naive_now_is_treated_as_utc(self):
        verified = verify_mandate(
            signed_bytes(),
            KEY,
            NOW.replace(tzinfo=None),
            POLICY_HASH,
        )
        self.assertEqual(verified.mandate_id, "mnd_test_01")

    def test_invalid_negative_skew_is_rejected(self):
        with self.assertRaises(MandateMalformed):
            verify_mandate(
                signed_bytes(),
                KEY,
                NOW,
                POLICY_HASH,
                clock_skew_seconds=-1,
            )

    def test_timestamp_format_and_order_are_validated(self):
        cases = [
            {"issued_at": "2026-12-16T08:00:00"},
            {"issued_at": "2026-12-16T08:00:00+02:00"},
            {"issued_at": " 2026-12-16T08:00:00Z"},
            {"expires_at": "not-a-date"},
            {"expires_at": iso(ISSUED)},
            {"expires_at": iso(ISSUED - timedelta(seconds=1))},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(MandateMalformed):
                    verify_mandate(
                        signed_bytes(**overrides),
                        KEY,
                        NOW,
                        POLICY_HASH,
                    )

    def test_explicit_utc_offset_timestamp_is_accepted(self):
        verified = verify_mandate(
            signed_bytes(expires_at="2026-12-16T09:00:00+00:00"),
            KEY,
            NOW,
            POLICY_HASH,
        )
        self.assertEqual(verified.expires_at, "2026-12-16T09:00:00+00:00")


class MandatePolicyAndBindingTests(unittest.TestCase):
    def test_policy_hash_mismatch_is_rejected(self):
        raw = signed_bytes()
        wrong = "sha256:" + "c" * 64
        with self.assertRaises(MandatePolicyMismatch) as caught:
            verify_mandate(raw, KEY, NOW, wrong)
        self.assertEqual(caught.exception.code, "mandate_policy_mismatch")
        for missing in (None, ""):
            with self.subTest(active_policy=missing):
                with self.assertRaises(MandatePolicyMismatch):
                    verify_mandate(raw, KEY, NOW, missing)

    def test_mission_mandate_and_nonce_bindings_are_checked(self):
        raw = signed_bytes()
        verified = verify_mandate(
            raw,
            KEY,
            NOW,
            POLICY_HASH,
            expected_mission_id="msn_test_01",
            expected_mandate_id="mnd_test_01",
            expected_nonce="0123456789abcdef0123456789abcdef",
        )
        self.assertEqual(verified.mandate_id, "mnd_test_01")
        verified = verify_mandate(
            raw,
            KEY,
            NOW,
            POLICY_HASH,
            mission_id="msn_test_01",
            mandate_id="mnd_test_01",
            nonce="0123456789abcdef0123456789abcdef",
        )
        self.assertEqual(verified.mission_id, "msn_test_01")
        for kwargs, label in (
            ({"expected_mission_id": "msn_other"}, "mission_id"),
            ({"expected_mandate_id": "mnd_other"}, "mandate_id"),
            ({"expected_nonce": "fedcba9876543210fedcba9876543210"}, "nonce"),
        ):
            with self.subTest(label=label):
                with self.assertRaises(MandateMismatch) as caught:
                    verify_mandate(raw, KEY, NOW, POLICY_HASH, **kwargs)
                self.assertEqual(caught.exception.code, "mandate_mismatch")
                self.assertIsInstance(caught.exception, MandateInvalid)
                self.assertIn(label, str(caught.exception))

    def test_plan_hash_is_audit_only_and_does_not_authorize(self):
        first = verify_mandate(
            signed_bytes(plan_hash="sha256:" + "1" * 64),
            KEY,
            NOW,
            POLICY_HASH,
        )
        second = verify_mandate(
            signed_bytes(plan_hash="sha256:" + "2" * 64),
            KEY,
            NOW,
            POLICY_HASH,
        )
        self.assertNotEqual(first.plan_hash, second.plan_hash)
        self.assertEqual(first.policy_hash, second.policy_hash)
        self.assertEqual(first.mandate_id, second.mandate_id)
        self.assertFalse(hasattr(first, "authorize"))

    def test_tampering_plan_hash_without_resigning_fails_signature(self):
        signed = signed_payload()
        signed["plan_hash"] = "sha256:" + "9" * 64
        with self.assertRaises(MandateSignatureInvalid):
            verify_mandate(
                json.dumps(signed).encode("utf-8"),
                KEY,
                NOW,
                POLICY_HASH,
            )


class MandateSchemaValidationTests(unittest.TestCase):
    def test_all_required_fields_are_enforced(self):
        for field_name in sorted(mandate.REQUIRED_FIELDS):
            with self.subTest(field=field_name):
                payload = signed_payload()
                del payload[field_name]
                if field_name == "signature":
                    with self.assertRaises(MandateMalformed):
                        verify_mandate(
                            json.dumps(payload).encode("utf-8"),
                            KEY,
                            NOW,
                            POLICY_HASH,
                        )
                else:
                    with self.assertRaises(MandateMalformed):
                        verify_mandate(
                            sign_mandate(payload, KEY),
                            KEY,
                            NOW,
                            POLICY_HASH,
                        )

    def test_unknown_fields_are_rejected(self):
        payload = signed_payload(extra_field=True)
        with self.assertRaises(MandateMalformed) as caught:
            verify_mandate(payload, KEY, NOW, POLICY_HASH)
        self.assertIn("unknown fields", str(caught.exception))

    def test_invalid_scalar_fields_are_rejected(self):
        cases = [
            {"schema_version": "2.0"},
            {"mandate_id": ""},
            {"mission_id": 7},
            {"operator": ""},
            {"goal": []},
            {"policy_version": ""},
            {"policy_hash": "md5:abc"},
            {"policy_hash": "sha256:"},
            {"plan_hash": "not-a-hash"},
            {"nonce": "short"},
            {"nonce": 123},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(MandateMalformed):
                    verify_mandate(
                        signed_bytes(**overrides),
                        KEY,
                        NOW,
                        POLICY_HASH,
                    )

    def test_invalid_scope_roots_are_rejected(self):
        cases = [
            [],
            "app.example.test",
            [{"value": "", "mode": "active"}],
            [{"value": "app.example.test", "mode": "invalid"}],
            [{"value": "app.example.test", "mode": "active", "ephemeral": "yes"}],
            [{"value": "app.example.test", "mode": "active", "notes": 3}],
            [{"value": "app.example.test", "mode": "active", "extra": True}],
            ["app.example.test"],
        ]
        for roots in cases:
            with self.subTest(roots=roots):
                with self.assertRaises(MandateMalformed):
                    verify_mandate(
                        signed_bytes(scope_roots=roots),
                        KEY,
                        NOW,
                        POLICY_HASH,
                    )

    def test_invalid_tier_limits_are_rejected(self):
        cases = [
            None,
            {},
            {"max_tier": 4},
            {"max_tier": -1},
            {"max_tier": True},
            {"max_tier": 2, "destructive_window": []},
            {"max_tier": 2, "unknown": 1},
        ]
        for limits in cases:
            with self.subTest(limits=limits):
                with self.assertRaises(MandateMalformed):
                    verify_mandate(
                        signed_bytes(tier_limits=limits),
                        KEY,
                        NOW,
                        POLICY_HASH,
                    )

    def test_invalid_budget_is_rejected(self):
        cases = [
            None,
            {},
            {"requests": 0, "concurrency": 1, "detection_score_max": 0.5},
            {"requests": 1, "concurrency": 0, "detection_score_max": 0.5},
            {"requests": True, "concurrency": 1, "detection_score_max": 0.5},
            {"requests": 1, "concurrency": 1, "detection_score_max": 1.1},
            {"requests": 1, "concurrency": 1, "detection_score_max": -0.1},
            {"requests": 1, "concurrency": 1, "detection_score_max": True},
            {"requests": 1, "concurrency": 1},
            {
                "requests": 1,
                "concurrency": 1,
                "detection_score_max": 0.5,
                "extra": 1,
            },
        ]
        for budget in cases:
            with self.subTest(budget=budget):
                with self.assertRaises(MandateMalformed):
                    verify_mandate(
                        signed_bytes(budget=budget),
                        KEY,
                        NOW,
                        POLICY_HASH,
                    )

    def test_valid_destructive_window_and_integer_detection_score(self):
        verified = verify_mandate(
            signed_bytes(
                tier_limits={
                    "max_tier": 3,
                    "destructive_window": {
                        "start": "2026-12-16T08:00:00Z",
                        "end": "2026-12-16T09:00:00Z",
                    },
                },
                budget={"requests": 1, "concurrency": 1, "detection_score_max": 1},
            ),
            KEY,
            NOW,
            POLICY_HASH,
        )
        self.assertEqual(verified.tier_limits["max_tier"], 3)
        self.assertEqual(verified.budget["detection_score_max"], 1)

    def test_validate_mandate_payload_accepts_signed_payload_and_rejects_non_object(self):
        validate_mandate_payload(signed_payload())
        with self.assertRaises(MandateMalformed):
            validate_mandate_payload([])
        bad_signature = signed_payload()
        bad_signature["signature"] = "sha256:not-hmac"
        with self.assertRaises(MandateMalformed):
            validate_mandate_payload(bad_signature)


class MandateKeyTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def test_key_creation_permissions_and_no_silent_regeneration(self):
        key_path = self.root / ".pentx" / "mandate.key"
        created = init_key(key_path)
        self.assertEqual(created, key_path)
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(key_path.parent.stat().st_mode), 0o700)
        first = load_key(key_path)
        self.assertGreaterEqual(len(first), 32)

        with self.assertRaises(MandateKeyUnavailable) as caught:
            init_key(key_path)
        self.assertEqual(caught.exception.code, "mandate_key_unavailable")
        self.assertIn("pentx mandate init --rotate", str(caught.exception))
        self.assertEqual(load_key(key_path), first)
        self.assertNotIn(first, str(caught.exception))

    def test_key_rotation_invalidates_old_mandates(self):
        key_path = self.root / ".pentx" / "mandate.key"
        init_key(key_path)
        first = load_key(key_path)
        raw = sign_mandate(make_payload(), first)
        self.assertEqual(
            verify_mandate(raw, first, NOW, POLICY_HASH).mandate_id,
            "mnd_test_01",
        )
        init_key(key_path, rotate=True)
        second = load_key(key_path)
        self.assertNotEqual(first, second)
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        with self.assertRaises(MandateSignatureInvalid):
            verify_mandate(raw, second, NOW, POLICY_HASH)

    def test_verify_can_load_key_from_path_or_default_home(self):
        key_path = self.root / ".pentx" / "mandate.key"
        init_key(key_path)
        key = load_key(key_path)
        raw = sign_mandate(make_payload(), key)
        self.assertEqual(
            verify_mandate(raw, key_path=key_path, now=NOW, policy_hash=POLICY_HASH).mandate_id,
            "mnd_test_01",
        )
        self.assertEqual(
            verify_mandate(raw, key_path, NOW, POLICY_HASH).mandate_id,
            "mnd_test_01",
        )
        with mock.patch.dict(os.environ, {"HOME": str(self.root)}):
            with mock.patch.object(Path, "home", return_value=self.root):
                self.assertEqual(
                    verify_mandate(raw, None, NOW, POLICY_HASH).mandate_id,
                    "mnd_test_01",
                )

    def test_load_key_rejects_missing_loose_symlink_and_empty_files(self):
        missing = self.root / "missing-mandate.key"
        with self.assertRaises(MandateKeyUnavailable) as caught:
            load_key(missing)
        self.assertIn("pentx mandate init", str(caught.exception))

        loose = self.root / "loose-mandate.key"
        loose.write_text("secret-key-value\n", encoding="utf-8")
        os.chmod(loose, 0o700)
        with self.assertRaises(MandateKeyUnavailable) as caught:
            load_key(loose)
        self.assertIn("0600", str(caught.exception))
        self.assertNotIn("secret-key-value", str(caught.exception))

        good = self.root / ".pentx" / "mandate.key"
        init_key(good)
        link = self.root / "linked-mandate.key"
        link.symlink_to(good)
        with self.assertRaises(MandateKeyUnavailable) as caught:
            load_key(link)
        self.assertIn("regular file", str(caught.exception))

        empty = self.root / "empty-mandate.key"
        empty.write_text("\n", encoding="utf-8")
        os.chmod(empty, 0o600)
        with self.assertRaises(MandateKeyUnavailable):
            load_key(empty)

        multiline = self.root / "multiline-mandate.key"
        multiline.write_text("first\nsecond\n", encoding="utf-8")
        os.chmod(multiline, 0o600)
        with self.assertRaises(MandateKeyUnavailable):
            load_key(multiline)

    def test_rotation_refuses_symlink_target(self):
        good = self.root / ".pentx" / "mandate.key"
        init_key(good)
        link = self.root / "linked-mandate.key"
        link.symlink_to(good)
        with self.assertRaises(MandateKeyUnavailable):
            init_key(link, rotate=True)

    def test_verify_without_key_fails_closed(self):
        raw = signed_bytes()
        with mock.patch("mandate.default_key_path", return_value=self.root / "missing.key"):
            with self.assertRaises(MandateKeyUnavailable):
                verify_mandate(raw, None, NOW, POLICY_HASH)

    def test_parse_mapping_copies_and_canonical_errors_do_not_leak_key(self):
        payload = signed_payload()
        parsed = parse_mandate(payload)
        self.assertEqual(parsed, payload)
        with self.assertRaises(MandateSignatureInvalid) as caught:
            verify_mandate(signed_bytes(), "wrong-key-material", NOW, POLICY_HASH)
        self.assertNotIn("wrong-key-material", str(caught.exception))
        self.assertNotIn("hmac-sha256:", str(caught.exception))

    def test_sign_mandate_rejects_non_mapping_payload(self):
        with self.assertRaises(MandateMalformed):
            sign_mandate([], KEY)


if __name__ == "__main__":
    unittest.main()
