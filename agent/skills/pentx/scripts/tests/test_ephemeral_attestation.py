#!/usr/bin/env python3
"""ADR-0002 / ADR-0004 ephemeral attestation tests."""

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from ephemeral_attestation import (
    AUTO_APPROVED_LABEL,
    AttestationResult,
    EphemeralAttestation,
    EphemeralAttestationVerifier,
    AttestationVerifier,
    _as_utc,
    _mandate_field,
    attest_ephemeral,
    parse_dns_txt_attestation,
    parse_http_header_attestation,
    parse_machine_attestation,
    verify_ephemeral_attestation,
)
from scope_context import ScopeContext
from scope_resolver import ScopeResolver, resolve


NOW = "2026-01-01T12:00:00Z"
FUTURE = "2099-01-01T00:00:00Z"


def _mandate(**overrides):
    mandate = {
        "mandate_id": "mnd-ephemeral",
        "nonce": "nonce-123",
        "expires_at": FUTURE,
        "scope_roots": [
            {"value": "lab.example.test", "mode": "active", "ephemeral": True}
        ],
    }
    mandate.update(overrides)
    return mandate


def _resolver(addresses=None):
    if addresses is None:
        addresses = ["203.0.113.10"]

    def lookup(_host):
        return list(addresses)

    return lookup


class ParserTests(unittest.TestCase):
    def test_machine_parser_accepts_boolean_mapping_and_list(self):
        self.assertEqual(parse_machine_attestation(True, "n1")[0], "valid")
        state, evidence, reason = parse_machine_attestation(
            {"pentx.ephemeral": "true", "pentx.nonce": "n1"}, "n1"
        )
        self.assertEqual((state, evidence["nonce_bound"], reason), ("valid", True, ""))
        self.assertEqual(
            parse_machine_attestation(["pentx.ephemeral=true"], "n1")[0], "valid"
        )
        self.assertEqual(
            parse_machine_attestation("pentx.ephemeral=true", "n1")[0], "valid"
        )
        self.assertEqual(parse_machine_attestation(False, "n1")[0], "invalid")
        self.assertEqual(parse_machine_attestation(True, "n1")[0], "valid")

    def test_machine_parser_rejects_mismatched_nonce_and_malformed(self):
        state, evidence, reason = parse_machine_attestation(
            {"pentx.ephemeral": "true", "pentx.nonce": "wrong"}, "n1"
        )
        self.assertEqual((state, evidence), ("invalid", None))
        self.assertIn("nonce", reason)
        self.assertEqual(parse_machine_attestation("n2", "n1")[0], "invalid")
        self.assertEqual(parse_machine_attestation("n1", "n1")[0], "valid")
        self.assertEqual(parse_machine_attestation(object(), "n1")[0], "invalid")
        self.assertEqual(parse_machine_attestation({"other": "true"}, "n1")[0], "missing")
        self.assertEqual(parse_machine_attestation(None, "n1")[0], "missing")

    def test_dns_txt_parser_accepts_exact_prefix_semicolon_and_wrapper(self):
        for raw in (
            "nonce-1",
            "pentx-nonce=nonce-1",
            "pentx.ephemeral=false;nonce=nonce-1",
            {"records": ["v=spf1", "pentx-ephemeral=nonce-1"]},
            ["something", "nonce=nonce-1"],
            b"nonce-1",
        ):
            state, evidence, _ = parse_dns_txt_attestation(raw, "nonce-1")
            self.assertEqual(state, "valid", raw)
            self.assertEqual(evidence["type"], "dns_txt")
            self.assertTrue(evidence["nonce_bound"])

    def test_dns_txt_parser_rejects_bad_or_wrong_nonce(self):
        state, evidence, reason = parse_dns_txt_attestation(
            "pentx-nonce=wrong", "nonce-1"
        )
        self.assertEqual((state, evidence), ("invalid", None))
        self.assertIn("nonce", reason)
        self.assertEqual(parse_dns_txt_attestation([123], "nonce-1")[0], "invalid")
        self.assertEqual(parse_dns_txt_attestation(None, "nonce-1")[0], "missing")
        self.assertEqual(parse_dns_txt_attestation("v=spf1", "nonce-1")[0], "missing")
        self.assertEqual(parse_dns_txt_attestation(123, "nonce-1")[0], "invalid")

    def test_http_header_parser_accepts_headers_and_object(self):
        for raw in (
            {"X-Pentx-Ephemeral-Nonce": "nonce-1"},
            {"x-pentx-nonce": ["nonce-1"]},
            {"X-Pentx-Attestation": "pentx-attestation=nonce-1"},
            {"headers": {"x-pentx-ephemeral": "nonce-1"}},
        ):
            state, evidence, _ = parse_http_header_attestation(raw, "nonce-1")
            self.assertEqual(state, "valid", raw)
            self.assertEqual(evidence["type"], "http_header")

    def test_http_header_parser_rejects_mismatch_and_bad_shapes(self):
        state, evidence, reason = parse_http_header_attestation(
            {"X-Pentx-Nonce": "wrong"}, "nonce-1"
        )
        self.assertEqual((state, evidence), ("invalid", None))
        self.assertIn("nonce", reason)
        self.assertEqual(
            parse_http_header_attestation({"X-Other": "x"}, "nonce-1")[0],
            "missing",
        )
        self.assertEqual(
            parse_http_header_attestation({"X-Pentx-Nonce": 3}, "nonce-1")[0],
            "invalid",
        )
        self.assertEqual(parse_http_header_attestation(None, "nonce-1")[0], "missing")
        self.assertEqual(parse_http_header_attestation(["x"], "nonce-1")[0], "invalid")


    def test_parser_edge_shapes_and_helpers(self):
        self.assertEqual(parse_machine_attestation(b"\xff", "n1")[0], "invalid")
        self.assertEqual(parse_machine_attestation([b"\xff"], "n1")[0], "invalid")
        self.assertEqual(parse_machine_attestation([1], "n1")[0], "invalid")
        self.assertEqual(
            parse_machine_attestation("pentx.ephemeral", "n1")[0], "valid"
        )
        self.assertEqual(parse_machine_attestation(1, "n1")[0], "valid")
        self.assertEqual(parse_machine_attestation(0, "n1")[0], "invalid")
        self.assertEqual(
            parse_machine_attestation("true:nonce-1", "nonce-1")[0], "valid"
        )
        self.assertEqual(
            parse_machine_attestation({"pentx.ephemeral": False}, "n1")[0],
            "invalid",
        )
        self.assertEqual(parse_machine_attestation("nope", "n1")[0], "invalid")

        self.assertEqual(parse_dns_txt_attestation([b"\xff"], "n1")[0], "invalid")
        self.assertEqual(
            parse_dns_txt_attestation(["  ", "nonce=nonce-1"], "nonce-1")[0],
            "valid",
        )
        self.assertEqual(
            parse_dns_txt_attestation("v=spf1;flag", "nonce-1")[0], "missing"
        )
        self.assertEqual(
            parse_dns_txt_attestation("v=spf1;nonce=wrong", "nonce-1")[0],
            "invalid",
        )
        self.assertEqual(
            parse_http_header_attestation(
                {"X-Pentx-Nonce": [b"\xff"]}, "nonce-1"
            )[0],
            "invalid",
        )
        self.assertEqual(
            parse_http_header_attestation(
                {"X-Pentx-Nonce": (b"nonce-1",)}, "nonce-1"
            )[0],
            "valid",
        )

    def test_time_mandate_helpers_edge_cases(self):
        naive = datetime(2026, 1, 1, 12, 0)
        self.assertEqual(_as_utc(naive).isoformat(), "2026-01-01T12:00:00+00:00")
        aware = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(_as_utc(aware), aware)
        self.assertIsNone(_as_utc(True))
        self.assertIsNone(_as_utc(float("nan")))
        self.assertIsNone(_as_utc(1e20))
        self.assertIsNotNone(_as_utc(aware.timestamp()))
        self.assertEqual(
            _as_utc("2026-01-01T12:00:00").isoformat(),
            "2026-01-01T12:00:00+00:00",
        )
        self.assertIsNone(_as_utc(""))
        self.assertIsNone(_as_utc(None))
        self.assertEqual(_mandate_field(None, "x", 1), 1)
        self.assertEqual(
            _mandate_field(type("M", (), {"x": 2})(), "x", 1), 2
        )
        self.assertEqual(_mandate_field({"x": 3}, "x", 1), 3)

    def test_discovery_edge_cases(self):
        class Obj:
            mandate_id = "mnd-obj"
            nonce = "nonce-123"
            expires_at = FUTURE
            scope_roots = {
                "value": "lab.example.test",
                "mode": "active",
                "ephemeral": True,
            }

        result = verify_ephemeral_attestation(
            "lab.example.test", Obj(), tier=3, machine=True, now=NOW
        )
        self.assertTrue(result.verified)
        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(scope_roots="not-a-list"),
            tier=3,
            machine=True,
            now=NOW,
        )
        self.assertFalse(result.verified)
        result = verify_ephemeral_attestation(
            "lab.example.test", _mandate(scope_roots=3), tier=3, machine=True, now=NOW
        )
        self.assertFalse(result.verified)
        result = verify_ephemeral_attestation(
            "",
            _mandate(
                scope_roots=[
                    {"value": "lab.example.test", "mode": "active", "ephemeral": True}
                ]
            ),
            tier=3,
            machine=True,
            now=NOW,
        )
        self.assertFalse(result.verified)
        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(scope_roots=[{"mode": "active", "ephemeral": True}]),
            tier=3,
            machine=True,
            now=NOW,
        )
        self.assertFalse(result.verified)


class VerifierTests(unittest.TestCase):
    def test_two_signals_machine_verify(self):
        verifier = EphemeralAttestationVerifier(
            machine_reader=lambda _host: {
                "pentx.ephemeral": "true",
                "pentx.nonce": "nonce-123",
            }
        )
        result = verifier.verify(
            ("https://LAB.Example.Test:8443/path"),
            _mandate(),
            tier=3,
            now=NOW,
        )
        self.assertTrue(result.verified)
        self.assertTrue(result.allowed)
        self.assertTrue(result.ok)
        self.assertEqual(result.label, AUTO_APPROVED_LABEL)
        self.assertEqual(result.mandate_id, "mnd-ephemeral")
        self.assertEqual(result.nonce, "nonce-123")
        self.assertEqual(len(result.signals), 2)
        self.assertEqual(result.expires_at, "2026-01-01T12:05:00Z")
        self.assertEqual(result.mandate_expires_at, "2099-01-01T00:00:00Z")
        self.assertTrue(result.to_dict()["allowed"])
        self.assertEqual(EphemeralAttestation, AttestationResult)
        self.assertIs(AttestationVerifier, EphemeralAttestationVerifier)

    def test_two_signals_dns_and_http(self):
        for kwargs in (
            {"dns_txt_reader": lambda _host: ["pentx-nonce=nonce-123"]},
            {"http_header_reader": lambda _host: {"X-Pentx-Ephemeral-Nonce": "nonce-123"}},
        ):
            result = verify_ephemeral_attestation(
                "lab.example.test", _mandate(), tier=3, now=NOW, **kwargs
            )
            self.assertTrue(result.verified, kwargs)
            self.assertEqual(len(result.signals), 2)
            self.assertEqual(result.label, AUTO_APPROVED_LABEL)
        self.assertIs(attest_ephemeral, verify_ephemeral_attestation)

    def test_declaration_is_discovered_from_mandate_root(self):
        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(),
            tier="3",
            machine=True,
            now=NOW,
            ttl_seconds=30,
        )
        self.assertTrue(result.verified)
        self.assertEqual(result.expires_at, "2026-01-01T12:00:30Z")

    def test_one_signal_denies_without_ephemeral_root_or_external_proof(self):
        mandate = _mandate(
            scope_roots=[{"value": "lab.example.test", "mode": "active"}]
        )
        result = verify_ephemeral_attestation(
            "lab.example.test", mandate, tier=3, machine=True, now=NOW
        )
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "attestation_missing")
        self.assertEqual(result.signals, [])

        result = verify_ephemeral_attestation(
            "lab.example.test", _mandate(), tier=3, machine=True, now=NOW
        )
        self.assertTrue(result.verified)
        self.assertEqual(result.signals[0]["type"], "mandate_declaration")
        self.assertEqual(result.signals[1]["type"], "machine")

        result = verify_ephemeral_attestation(
            "lab.example.test", _mandate(), tier=3, now=NOW
        )
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "attestation_missing")

    def test_invalid_nonce_and_malformed_attestation_deny(self):
        cases = (
            {"machine_reader": lambda _host: {"pentx.ephemeral": "true", "pentx.nonce": "wrong"}},
            {"dns_txt_reader": lambda _host: "pentx-nonce=wrong"},
            {"http_header_reader": lambda _host: {"X-Pentx-Nonce": "wrong"}},
            {"machine_reader": lambda _host: False},
            {"machine_reader": lambda _host: object()},
        )
        for kwargs in cases:
            result = verify_ephemeral_attestation(
                "lab.example.test", _mandate(), tier=3, now=NOW, **kwargs
            )
            self.assertFalse(result.verified, kwargs)
            self.assertEqual(result.reason_code, "attestation_invalid", kwargs)
            self.assertEqual(result.label, "")

    def test_mandate_and_tier_validation(self):
        result = verify_ephemeral_attestation(
            "lab.example.test", None, tier=3, machine=True, now=NOW
        )
        self.assertEqual(result.reason_code, "attestation_missing")
        result = verify_ephemeral_attestation(
            "lab.example.test", _mandate(nonce=""), tier=3, machine=True, now=NOW
        )
        self.assertEqual(result.reason_code, "attestation_invalid")
        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(expires_at="not-a-date"),
            tier=3,
            machine=True,
            now=NOW,
        )
        self.assertEqual(result.reason_code, "attestation_invalid")
        result = verify_ephemeral_attestation(
            "lab.example.test", _mandate(), tier="bogus", machine=True, now=NOW
        )
        self.assertEqual(result.reason_code, "attestation_invalid")
        result = verify_ephemeral_attestation(
            "lab.example.test", _mandate(), tier=3, machine=True, now="bad"
        )
        self.assertEqual(result.reason_code, "attestation_invalid")
        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(),
            tier=3,
            machine=True,
            now=NOW,
            ttl_seconds=0,
        )
        self.assertEqual(result.reason_code, "attestation_invalid")

    def test_tier_below_three_is_not_required(self):
        for tier in (0, 1, 2, "2"):
            result = verify_ephemeral_attestation(
                "lab.example.test", _mandate(), tier=tier, now=NOW
            )
            self.assertTrue(result.verified)
            self.assertFalse(result.required)
            self.assertEqual(result.reason_code, "attestation_not_required")
            self.assertEqual(result.label, "")

    def test_invalid_ttl_types_and_huge_ttl(self):
        for ttl in (True, "60"):
            result = verify_ephemeral_attestation(
                "lab.example.test",
                _mandate(),
                tier=3,
                machine=True,
                now=NOW,
                ttl_seconds=ttl,
            )
            self.assertFalse(result.verified)
            self.assertEqual(result.reason_code, "attestation_invalid")
        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(),
            tier=3,
            machine=True,
            now=NOW,
            ttl_seconds=1e308,
        )
        self.assertTrue(result.verified)
        self.assertEqual(result.expires_at, FUTURE)

    def test_verifier_cache_eviction(self):
        verifier = EphemeralAttestationVerifier()
        for index in range(1024):
            verifier._issued_expiries[f"key-{index}"] = 1.0
        result = verifier.verify(
            "lab.example.test",
            _mandate(),
            tier=3,
            machine=True,
            now=NOW,
        )
        self.assertTrue(result.verified)
        self.assertNotIn("key-0", verifier._issued_expiries)
        self.assertLessEqual(len(verifier._issued_expiries), 1024)

    def test_mandate_expiry_and_ttl_expiry_fail_closed(self):
        mandate = _mandate(expires_at="2026-01-01T12:01:00Z")
        result = verify_ephemeral_attestation(
            "lab.example.test", mandate, tier=3, machine=True, now=NOW
        )
        self.assertTrue(result.verified)
        self.assertEqual(result.expires_at, "2026-01-01T12:01:00Z")

        result = verify_ephemeral_attestation(
            "lab.example.test",
            mandate,
            tier=3,
            machine=True,
            now="2026-01-01T12:01:00Z",
        )
        self.assertFalse(result.verified)
        self.assertIn("expired", result.reason)

        clock_now = [datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc).timestamp()]
        verifier = EphemeralAttestationVerifier(
            machine_reader=lambda _host: True,
            ttl_seconds=60,
            clock=lambda: clock_now[0],
        )
        first = verifier.verify("lab.example.test", _mandate(), tier=3)
        self.assertTrue(first.verified)
        before = verifier.verify(
            "lab.example.test",
            _mandate(),
            tier=3,
            now=clock_now[0] + 30,
        )
        self.assertTrue(before.verified)
        self.assertEqual(before.expires_at, first.expires_at)
        clock_now[0] += 61
        expired = verifier.verify("lab.example.test", _mandate(), tier=3)
        self.assertFalse(expired.verified)
        self.assertEqual(expired.reason_code, "attestation_invalid")
        self.assertIn("TTL", expired.reason)

    def test_reader_errors_do_not_allow_or_leak_as_success(self):
        def broken(_host):
            raise RuntimeError("secret detail")

        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(),
            tier=3,
            now=NOW,
            machine_reader=broken,
        )
        self.assertFalse(result.verified)
        self.assertEqual(result.reason_code, "attestation_missing")
        self.assertNotIn("secret detail", result.reason)
        self.assertIn("RuntimeError", result.reason)

    def test_explicit_evidence_overrides_readers(self):
        def broken(_host):
            raise RuntimeError("should not be called")

        result = verify_ephemeral_attestation(
            "lab.example.test",
            _mandate(),
            tier=3,
            now=NOW,
            machine=True,
            machine_reader=broken,
            dns_txt=["nonce-123"],
        )
        self.assertTrue(result.verified)
        types = {item["type"] for item in result.evidence}
        self.assertEqual(types, {"machine", "dns_txt"})


class ResolverIntegrationTests(unittest.TestCase):
    def test_tier3_requires_two_signals_in_resolver(self):
        mandate = _mandate(
            scope_roots=[{"value": "lab.example.test", "mode": "active"}]
        )
        decision = resolve(
            "lab.example.test",
            mandate,
            resolver=_resolver(),
            tier=3,
            machine_reader=lambda _host: True,
            now=NOW,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_missing")
        self.assertEqual(decision.labels, [])

        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_missing")

    def test_shorthand_evidence_and_ttl_override(self):
        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            machine=True,
            dns_txt="nonce-123",
            ttl_seconds=30,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])
        self.assertEqual(
            decision.attestation["expires_at"], "2026-01-01T12:00:30Z"
        )
        context = ScopeContext.build(
            "https://node.lab.example.test",
            scope=["*.lab.example.test"],
            resolver=_resolver(),
        )
        decision = context.evaluate(
            "node.lab.example.test",
            now=NOW,
            tier=3,
            mandate=_mandate(
                scope_roots=[
                    {
                        "value": "*.lab.example.test",
                        "mode": "active",
                        "ephemeral": True,
                    }
                ]
            ),
            machine=True,
            dns_txt="nonce-123",
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])

    def test_tier3_with_two_signals_records_label_and_evidence(self):
        for kwargs in (
            {"machine_reader": lambda _host: {"pentx.ephemeral": "true"}},
            {"dns_txt_reader": lambda _host: "pentx-nonce=nonce-123"},
            {"http_header_reader": lambda _host: {"x-pentx-nonce": "nonce-123"}},
        ):
            decision = resolve(
                "lab.example.test",
                _mandate(),
                resolver=_resolver(),
                tier=3,
                now=NOW,
                attestation_ttl_seconds=60,
                **kwargs,
            )
            self.assertTrue(decision.allowed, kwargs)
            self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])
            self.assertEqual(decision.label, AUTO_APPROVED_LABEL)
            self.assertIsNotNone(decision.attestation)
            self.assertTrue(decision.attestation["verified"])
            self.assertEqual(decision.attestation["nonce"], "nonce-123")
            self.assertEqual(decision.attestation["mandate_id"], "mnd-ephemeral")
            self.assertEqual(decision.to_dict()["labels"], [AUTO_APPROVED_LABEL])

    def test_explicit_evidence_and_from_mandate_binding(self):
        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation_evidence={"machine": True, "dns_txt": "nonce-123"},
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])

        resolver = ScopeResolver.from_mandate(
            _mandate(),
            resolver=_resolver(),
            machine_reader=lambda _host: True,
        )
        decision = resolver.resolve("lab.example.test", tier=3, now=NOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])
        stale = resolver.resolve(
            "lab.example.test",
            tier=3,
            now="2026-01-01T12:05:00Z",
        )
        self.assertFalse(stale.allowed)
        self.assertEqual(stale.reason_code, "attestation_invalid")
        self.assertIn("TTL", stale.reason)

    def test_invalid_nonce_and_tier_deny_in_resolver(self):
        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            dns_txt_reader=lambda _host: "pentx-nonce=wrong",
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")
        self.assertEqual(decision.labels, [])
        self.assertEqual(decision.attestation["reason_code"], "attestation_invalid")

        for tier in (4, -1, True, "bogus"):
            decision = resolve(
                "lab.example.test",
                _mandate(),
                resolver=_resolver(),
                tier=tier,
                now=NOW,
                machine_reader=lambda _host: True,
            )
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason_code, "scope_invalid")

    def test_tier_below_three_does_not_need_attestation(self):
        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=2,
            now=NOW,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [])
        self.assertIsNone(decision.attestation)

    def test_mandate_expiry_denies_tier3(self):
        mandate = _mandate(expires_at="2026-01-01T12:00:00Z")
        decision = resolve(
            "lab.example.test",
            mandate,
            resolver=_resolver(),
            tier=3,
            now=NOW,
            machine_reader=lambda _host: True,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")
        self.assertIn("expired", decision.reason)

    def test_stale_precomputed_attestation_denies(self):
        mandate = _mandate()
        attestation = verify_ephemeral_attestation(
            "lab.example.test",
            mandate,
            tier=3,
            machine=True,
            now=NOW,
            ttl_seconds=10,
        )
        self.assertTrue(attestation.verified)
        decision = resolve(
            "lab.example.test",
            mandate,
            resolver=_resolver(),
            tier=3,
            now="2026-01-01T12:00:11Z",
            attestation=attestation,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")
        self.assertIn("TTL", decision.reason)

    def test_wildcard_ephemeral_root_and_scope_context_forwarding(self):
        mandate = _mandate(
            scope_roots=[
                {"value": "*.lab.example.test", "mode": "active", "ephemeral": True}
            ]
        )
        context = ScopeContext.build(
            "https://node.lab.example.test",
            scope=["*.lab.example.test"],
            resolver=_resolver(),
        )
        decision = context.evaluate(
            "node.lab.example.test",
            now=NOW,
            tier=3,
            mandate=mandate,
            attestation_evidence={"machine": True, "dns_txt": "nonce-123"},
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])
        self.assertEqual(decision.matched_root, "*.lab.example.test")

    def test_custom_verifier_results_and_errors(self):
        def approve(*_args, **_kwargs):
            return {"verified": True, "label": AUTO_APPROVED_LABEL}

        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation_verifier=approve,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.labels, [AUTO_APPROVED_LABEL])

        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation_verifier=lambda *_args, **_kwargs: False,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")

        def broken(*_args, **_kwargs):
            raise RuntimeError("boom")

        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation_verifier=broken,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")
        self.assertIn("RuntimeError", decision.reason)

        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation_evidence="not-an-object",
            machine_reader=lambda _host: True,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "attestation_invalid")

    def test_bad_attestation_result_binding_denies(self):
        mismatch = AttestationResult(
            verified=True,
            reason_code="attestation_verified",
            reason="ok",
            label=AUTO_APPROVED_LABEL,
            mandate_id="other-mandate",
            nonce="nonce-123",
            expires_at="2099-01-01T00:00:00Z",
        )
        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation=mismatch,
        )
        self.assertFalse(decision.allowed)
        self.assertIn("mandate_id", decision.reason)

        invalid_expiry = AttestationResult(
            verified=True,
            reason_code="attestation_verified",
            reason="ok",
            label=AUTO_APPROVED_LABEL,
            mandate_id="mnd-ephemeral",
            nonce="nonce-123",
            expires_at="not-a-date",
        )
        decision = resolve(
            "lab.example.test",
            _mandate(),
            resolver=_resolver(),
            tier=3,
            now=NOW,
            attestation=invalid_expiry,
        )
        self.assertFalse(decision.allowed)
        self.assertIn("expiry", decision.reason)


if __name__ == "__main__":
    unittest.main()

