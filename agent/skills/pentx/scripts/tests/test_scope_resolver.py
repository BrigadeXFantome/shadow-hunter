#!/usr/bin/env python3
"""ADR-0002 scope resolver, DNS pinning, and fail-closed gate tests."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_engine import RiskManager
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate, _host_in_scope
from scope_context import (
    ScopeContext,
    canonical_root,
    host,
    host_in_scope,
    is_ip,
    registrable_domain,
)
from scope_resolver import (
    ScopeResolutionError,
    ScopeResolver,
    ScopeRoot,
    canonical_host,
    resolve as resolve_scope,
)
from run_context import RunContext


def _public_resolver(address="203.0.113.10", aliases=None):
    def resolve(name):
        return {
            "cname_chain": list(aliases or []),
            "addresses": [address],
        }

    return resolve


class ScopeResolverTests(unittest.TestCase):
    def test_ipv4_cidr_boundaries(self):
        context = ScopeContext.build("192.168.1.5", scope=["192.168.1.0/24"])

        inside = context.evaluate("192.168.1.5")
        outside = context.evaluate("192.168.2.1")

        self.assertTrue(inside.allowed)
        self.assertEqual(inside.matched_root, "192.168.1.0/24")
        self.assertEqual(inside.pinned_ips, ["192.168.1.5"])
        self.assertFalse(outside.allowed)
        self.assertEqual(outside.reason_code, "scope_denied")
        self.assertEqual(outside.pinned_ips, [])
        self.assertTrue(host_in_scope("192.168.1.5", ["192.168.1.0/24"]))
        self.assertFalse(host_in_scope("192.168.2.1", ["192.168.1.0/24"]))

    def test_ipv6_cidr_compressed_and_expanded_forms(self):
        context = ScopeContext.build("2001:db8::1", scope=["2001:db8::/32"])

        expanded = "2001:0db8:0000:0000:0000:0000:0000:0001"
        self.assertTrue(context.evaluate(expanded).allowed)
        self.assertTrue(context.evaluate("2001:db8::1").allowed)
        outside = context.evaluate("2001:db9::1")
        self.assertFalse(outside.allowed)
        self.assertEqual(outside.reason_code, "scope_denied")

    def test_idna_2008_canonicalization_and_invalid_labels(self):
        self.assertEqual(host("exämple.com"), "xn--exmple-cua.com")
        self.assertEqual(host("EXÄMPLE.COM."), "xn--exmple-cua.com")
        self.assertEqual(canonical_root("https://exämple.com"), "xn--exmple-cua.com")
        self.assertEqual(host("bad..example.com"), "")
        self.assertEqual(host("exämple.com.."), "")
        self.assertEqual(host("-bad.example.com"), "")

        context = ScopeContext.build("https://exämple.com", scope=["xn--exmple-cua.com"])
        decision = context.evaluate()
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.canonical_host, "xn--exmple-cua.com")

    def test_wildcards_are_explicit_roots_only(self):
        context = ScopeContext.build(
            "host.lab.example.test",
            scope=["*.lab.example.test"],
        )
        self.assertTrue(context.evaluate().allowed)
        self.assertFalse(context.evaluate("lab.example.test").allowed)
        inferred = ScopeContext.build("host.lab.example.test")
        self.assertEqual(inferred.scope, ["host.lab.example.test"])
        self.assertFalse(inferred.evaluate("other.lab.example.test").allowed)

    def test_cname_inside_active_root_is_allowed(self):
        context = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
            resolver=_public_resolver(aliases=["edge.example.com"]),
        )
        decision = context.evaluate()

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.cname_chain, ["edge.example.com"])
        self.assertEqual(decision.pinned_ips, ["203.0.113.10"])
        self.assertTrue(decision.resolved)

    def test_cname_outside_active_root_denies_unless_final_vhost_explicit(self):
        context = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
            resolver=_public_resolver(aliases=["edge.provider.test"]),
        )
        denied = context.evaluate()
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "scope_denied")
        self.assertIn("CNAME", denied.reason)

        vhost = ScopeContext.build(
            "cdn.example.net",
            scope=["cdn.example.net"],
            resolver=_public_resolver(aliases=["edge.provider.test"]),
        )
        allowed = vhost.evaluate()
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.matched_root, "cdn.example.net")
        self.assertEqual(allowed.pinned_ips, ["203.0.113.10"])

    def test_cdn_vhost_allows_pinned_edge_but_denies_shared_ip_scan(self):
        context = ScopeContext.build(
            "cdn.example.net",
            scope=["cdn.example.net"],
            resolver=_public_resolver(
                address="203.0.113.10",
                aliases=["edge.provider.test"],
            ),
        )
        vhost = context.evaluate("cdn.example.net")
        self.assertTrue(vhost.allowed)
        self.assertEqual(vhost.pinned_ips, ["203.0.113.10"])

        self.assertFalse(context.evaluate("203.0.113.10").allowed)
        self.assertFalse(context.evaluate("203.0.113.11").allowed)
        self.assertFalse(host_in_scope("203.0.113.10", ["cdn.example.net"]))

    def test_metadata_link_local_loopback_and_other_specials_deny(self):
        cases = (
            ("169.254.169.254", "metadata"),
            ("fd00:ec2::254", "metadata"),
            ("169.254.1.1", "link_local"),
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("224.0.0.1", "multicast"),
            ("255.255.255.255", "broadcast"),
        )
        for address, reason in cases:
            with self.subTest(address=address):
                context = ScopeContext.build(address, scope=[address])
                decision = context.evaluate()
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason_code, "scope_excluded")
                self.assertEqual(decision.excluded_reason, reason)

    def test_private_ranges_require_explicit_ip_or_cidr_root(self):
        explicit = ScopeContext.build("192.168.1.5", scope=["192.168.1.0/24"])
        self.assertTrue(explicit.evaluate().allowed)

        hostname_context = ScopeContext.build(
            "internal.example",
            scope=["internal.example"],
            resolver=_public_resolver(address="192.168.1.5"),
        )
        denied = hostname_context.evaluate()
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "scope_excluded")
        self.assertEqual(denied.excluded_reason, "private")

        public_doc = ScopeContext.build("203.0.113.10", scope=["203.0.113.0/24"])
        self.assertTrue(public_doc.evaluate().allowed)

    def test_address_change_after_pinning_denies(self):
        state = {"address": "203.0.113.10"}

        def resolver(name):
            return {"addresses": [state["address"]]}

        context = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
            resolver=resolver,
        )
        first = context.evaluate()
        self.assertTrue(first.allowed)
        self.assertEqual(context.pinned_ips, ["203.0.113.10"])

        state["address"] = "203.0.113.11"
        changed = context.evaluate()
        self.assertFalse(changed.allowed)
        self.assertEqual(changed.reason_code, "scope_changed")
        self.assertEqual(changed.pinned_ips, ["203.0.113.10"])
        self.assertEqual(context.pinned_ips, ["203.0.113.10"])
        self.assertFalse(context.allows())

    def test_unresolved_and_empty_scope_deny(self):
        def raising(name):
            raise RuntimeError("dns failure")

        failed = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
            resolver=raising,
        ).evaluate()
        self.assertFalse(failed.allowed)
        self.assertEqual(failed.reason_code, "scope_unresolved")

        empty_resolution = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
            resolver=lambda name: {"addresses": []},
        ).evaluate()
        self.assertFalse(empty_resolution.allowed)
        self.assertEqual(empty_resolution.reason_code, "scope_unresolved")

        no_roots = ScopeContext(target="example.com", scope=[]).evaluate()
        self.assertFalse(no_roots.allowed)
        self.assertEqual(no_roots.reason_code, "scope_unresolved")

        no_target = ScopeContext.build("", scope=["example.com"]).evaluate()
        self.assertFalse(no_target.allowed)
        self.assertEqual(no_target.reason_code, "scope_unresolved")

    def test_scope_modes_block_active_and_out_actions(self):
        passive = ScopeContext.build(
            "example.com",
            scope=["example.com"],
            mode="passive",
        )
        self.assertFalse(passive.evaluate(active=True).allowed)
        self.assertEqual(
            passive.evaluate(active=True).reason_code,
            "scope_mode_denied",
        )
        self.assertTrue(passive.evaluate(active=False).allowed)

        out = ScopeContext.build("example.com", scope=["example.com"], mode="out")
        self.assertFalse(out.evaluate(active=False).allowed)
        self.assertEqual(out.evaluate(active=False).reason_code, "scope_mode_denied")

        invalid = ScopeContext.build("example.com", scope=["example.com"], mode="bogus")
        self.assertEqual(invalid.evaluate().reason_code, "scope_invalid")

    def test_scope_context_roundtrip_retains_policy_and_pinning(self):
        context = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
            resolver=_public_resolver(aliases=["edge.example.com"]),
            epoch=7,
        )
        context.evaluate()
        restored = ScopeContext.from_dict(context.to_dict())
        self.assertEqual(restored.pinned_ips, ["203.0.113.10"])
        self.assertEqual(restored.cname_chain, ["edge.example.com"])
        self.assertEqual(restored.policy_version, "1")
        self.assertEqual(restored.epoch, 7)
        self.assertTrue(restored.evaluate().allowed)
        self.assertIn("Mode: active", restored.summary())

    def test_helpers_reject_malformed_inputs_and_classify_domains(self):
        self.assertEqual(host(None), "")
        self.assertEqual(host(""), "")
        self.assertEqual(host("http://[::1"), "")
        self.assertEqual(host("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(canonical_root(None), "")
        self.assertEqual(canonical_root(""), "")
        self.assertEqual(canonical_root("192.168.1.0/33"), "192.168.1.0")
        self.assertTrue(is_ip("203.0.113.10"))
        self.assertFalse(is_ip("example.com"))
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("203.0.113.10"), "203.0.113.10")
        self.assertEqual(registrable_domain(""), "")
        self.assertFalse(host_in_scope("example.com", ["", "  "]))
        self.assertFalse(host_in_scope(None, ["example.com"]))

    def test_build_normalizes_entries_ports_and_custom_policy_version(self):
        context = ScopeContext.build(
            "https://app.example.com:8443",
            scope=["", "  ", "EXAMPLE.COM."],
            excluded=[" ", "bad.example.com"],
            ports=["bogus", 70000, 8443],
            super_audit=True,
            policy_version="2",
            epoch=4,
        )
        self.assertEqual(context.scope, ["example.com"])
        self.assertEqual(context.excluded, ["bad.example.com"])
        self.assertIn(8443, context.ports)
        self.assertTrue(any("policy version=2" in note for note in context.notes))
        self.assertIn("explicit operator scope", " ".join(context.notes))
        self.assertEqual(context.policy_version, "2")

    def test_resolver_return_shapes_are_coerced_and_pinned(self):
        class Resolution:
            cname = "edge.example.com"
            addresses = "203.0.113.10"

        cases = (
            ("string", "203.0.113.10", []),
            ("list", ["203.0.113.10"], []),
            (
                "tuple",
                (("edge.example.com",), ("203.0.113.10",)),
                ["edge.example.com"],
            ),
            (
                "mapping-cname",
                {"cname": "edge.example.com", "address": "203.0.113.10"},
                ["edge.example.com"],
            ),
            (
                "mapping-cname-chain",
                {
                    "cname_chain": "edge.example.com",
                    "addresses": ["203.0.113.10"],
                },
                ["edge.example.com"],
            ),
            (
                "mapping-aliases",
                {
                    "cnames": ["edge.example.com"],
                    "ips": "203.0.113.10",
                },
                ["edge.example.com"],
            ),
            ("object", Resolution(), ["edge.example.com"]),
        )
        for label, resolution, expected_aliases in cases:
            with self.subTest(label=label):
                context = ScopeContext.build(
                    "app.example.com",
                    scope=["example.com"],
                    resolver=lambda name, value=resolution: value,
                )
                decision = context.evaluate()
                self.assertTrue(decision.allowed)
                self.assertEqual(decision.pinned_ips, ["203.0.113.10"])
                self.assertEqual(decision.cname_chain, expected_aliases)

    def test_private_hostname_requires_explicit_matching_network_root(self):
        context = ScopeContext.build(
            "internal.example",
            scope=["internal.example", "192.168.1.0/24"],
            resolver=_public_resolver(address="192.168.1.5"),
        )
        decision = context.evaluate()
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.pinned_ips, ["192.168.1.5"])

    def test_ipv4_mapped_ipv6_addresses_use_ipv4_exclusions(self):
        loopback = ScopeContext.build(
            "[::ffff:127.0.0.1]",
            scope=["::ffff:127.0.0.1"],
        ).evaluate()
        self.assertFalse(loopback.allowed)
        self.assertEqual(loopback.excluded_reason, "loopback")

        metadata = ScopeContext.build(
            "[::ffff:169.254.169.254]",
            scope=["::ffff:169.254.169.254"],
        ).evaluate()
        self.assertFalse(metadata.allowed)
        self.assertEqual(metadata.excluded_reason, "metadata")

    def test_bracketed_ipv6_pinned_address_is_accepted(self):
        context = ScopeContext(
            target="app.example.com",
            scope=["example.com"],
            pinned_ips=["[2001:db8::1]"],
        )
        decision = context.evaluate()
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.pinned_ips, ["2001:db8::1"])

    def test_invalid_pinned_address_denies_unresolved(self):
        context = ScopeContext(
            target="app.example.com",
            scope=["example.com"],
            pinned_ips=["not-an-ip"],
        )
        decision = context.evaluate()
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "scope_unresolved")
        self.assertTrue(decision.resolved)

    def test_legacy_helpers_fail_closed(self):
        self.assertTrue(_host_in_scope("app.example.com", ["example.com"]))
        self.assertFalse(_host_in_scope("other.test", ["example.com"]))
        self.assertFalse(OperatorGrant(scope=["example.com"]).scope_allows("other.test"))
        self.assertTrue(OperatorGrant(scope=["example.com"]).scope_allows("app.example.com"))
        # ADR-0002: an empty grant scope fails closed.
        self.assertFalse(OperatorGrant().scope_allows("other.test"))


class GateScopeTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def gate(self, **kwargs):
        kwargs.setdefault("approval_ledger_path", str(self.root / "approvals.jsonl"))
        kwargs.setdefault("quick_approval_prompt", lambda request: True)
        mission_id = kwargs.get("mission_id") or "msn_test_fixture"
        mandate_id = kwargs.get("mandate_id") or "mnd_test_fixture"
        kwargs.setdefault(
            "mandate",
            fixture_mandate(mission_id=mission_id, mandate_id=mandate_id),
        )
        kwargs.setdefault("mandate_key", FIXTURE_KEY)
        return RiskGate(
            manager=RiskManager(),
            audit=GateAudit(self.root / "gate-audit.jsonl"),
            **kwargs,
        )

    def audit_records(self):
        path = self.root / "gate-audit.jsonl"
        return [
            json.loads(line)
            for line in path.read_text().splitlines()
            if line.strip()
        ]

    def test_scope_denial_precedes_human_authorization_and_is_journaled(self):
        context = ScopeContext.build(
            "example.com",
            scope=["example.com"],
            resolver=_public_resolver(),
            epoch=3,
        )
        gate = self.gate(scope_context=context)
        gate.approve_plan("example.com", "IMPACT", source="test", reason="lab")
        self.assertFalse(gate.human_covers("PERSISTENCE", "other.test", "IMPACT"))
        gate.approve_plan("other.test", "IMPACT", source="test", reason="lab")
        self.assertTrue(gate.human_covers("PERSISTENCE", "other.test", "IMPACT"))

        # ADR-0002/ADR-0004: scope denial still wins over a hard-deny class.
        denied = gate.evaluate("DOS", "IMPACT", target="other.test")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.authorization_source, "scope_denied")
        self.assertIn("scope denied", " ".join(denied.reasons))

        scope_record = [
            record
            for record in self.audit_records()
            if record.get("type") == "scope_decision"
        ][-1]
        scope = scope_record["scope"]
        self.assertFalse(scope["allowed"])
        self.assertEqual(scope["mode"], "active")
        self.assertEqual(scope["policy_version"], "1")
        self.assertEqual(scope["epoch"], 3)
        self.assertEqual(scope["pinned_ips"], [])

    def test_gate_re_resolves_and_denies_after_pinning_change(self):
        state = {"address": "203.0.113.10"}

        def resolver(name):
            return {"addresses": [state["address"]]}

        gate = self.gate(
            operator_grant=OperatorGrant(scope=["example.com"]),
            scope_resolver=resolver,
        )
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        scope_record = [
            record
            for record in self.audit_records()
            if record.get("type") == "scope_decision"
        ][-1]
        self.assertEqual(scope_record["scope"]["pinned_ips"], ["203.0.113.10"])
        self.assertEqual(scope_record["scope"]["matched_root"], "example.com")

        state["address"] = "203.0.113.11"
        changed = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(changed.allowed)
        self.assertEqual(changed.authorization_source, "scope_denied")
        self.assertIn("scope_changed", " ".join(changed.reasons))

    def test_run_context_scope_context_is_propagated_to_children(self):
        scope = ScopeContext.build(
            "example.com",
            scope=["example.com"],
            excluded=["api.example.com"],
        )
        context = RunContext.create(
            "https://example.com",
            self.root,
            scope_context=scope,
        )
        child = context.for_phase(2)
        self.assertIs(child.scope_context, scope)
        self.assertFalse(child.allows_host("api.example.com"))
        self.assertTrue(child.allows_host("app.example.com"))


class ScopeResolverModuleTests(unittest.TestCase):
    def test_strict_default_requires_pinned_resolution(self):
        strict = ScopeResolver(["example.com"])
        denied = strict.resolve("app.example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "scope_unresolved")

        unresolved = resolve_scope(
            "app.example.com",
            roots=["example.com"],
        )
        self.assertFalse(unresolved.allowed)
        self.assertEqual(unresolved.reason_code, "scope_unresolved")

        allowed = resolve_scope(
            "app.example.com",
            roots=["example.com"],
            resolver=_public_resolver(),
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.matched_root, "example.com")
        self.assertEqual(allowed.pinned_ips, ["203.0.113.10"])
        self.assertTrue(allowed.fingerprint.startswith("sha256:"))

        legacy = ScopeResolver(["example.com"], allow_unresolved=True).resolve(
            "app.example.com"
        )
        self.assertTrue(legacy.allowed)
        self.assertFalse(legacy.resolved)
        self.assertEqual(legacy.pinned_ips, [])

    def test_per_root_modes_and_most_specific_override(self):
        resolver = ScopeResolver(
            [
                {"value": "example.com", "mode": "active"},
                {"value": "passive.example.com", "mode": "passive"},
                {"value": "ctx.example.com", "mode": "contextual"},
                {"value": "out.example.com", "mode": "out"},
                {"value": "secret.example.com", "mode": "out"},
            ],
            resolver=_public_resolver(),
        )
        self.assertTrue(resolver.resolve("app.example.com", active=True).allowed)

        passive_active = resolver.resolve("passive.example.com", active=True)
        self.assertFalse(passive_active.allowed)
        self.assertEqual(passive_active.reason_code, "scope_mode_denied")
        self.assertEqual(passive_active.mode, "passive")
        passive_ok = resolver.resolve("passive.example.com", action="PASSIVE")
        self.assertTrue(passive_ok.allowed)
        self.assertEqual(passive_ok.mode, "passive")

        contextual_passive = resolver.resolve(
            "ctx.example.com", active=False
        )
        self.assertTrue(contextual_passive.allowed)
        contextual_active = resolver.resolve("ctx.example.com", active=True)
        self.assertFalse(contextual_active.allowed)
        self.assertEqual(contextual_active.reason_code, "scope_mode_denied")

        out_passive = resolver.resolve("out.example.com", active=False)
        self.assertFalse(out_passive.allowed)
        self.assertEqual(out_passive.mode, "out")
        overridden = resolver.resolve("secret.example.com", active=True)
        self.assertFalse(overridden.allowed)
        self.assertEqual(overridden.matched_root, "secret.example.com")
        self.assertEqual(overridden.mode, "out")

    def test_contextual_authorization_event_action_and_expiry(self):
        resolver = ScopeResolver(
            [{"value": "example.com", "mode": "contextual"}],
            resolver=_public_resolver(),
        )
        event_id = resolver.authorize_contextual(
            "example.com",
            authorization_id="ctx-event-1",
            action="SCAN",
            expires_at=100.0,
        )
        self.assertEqual(event_id, "ctx-event-1")
        allowed = resolver.resolve(
            "app.example.com",
            action="SCAN",
            now=50.0,
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.mode, "contextual")
        self.assertEqual(allowed.authorization_id, "ctx-event-1")
        wrong_action = resolver.resolve(
            "app.example.com",
            action="EXPLOIT",
            now=50.0,
        )
        self.assertFalse(wrong_action.allowed)
        expired = resolver.resolve(
            "app.example.com",
            action="SCAN",
            now=101.0,
        )
        self.assertFalse(expired.allowed)
        self.assertEqual(expired.reason_code, "scope_mode_denied")

        direct = ScopeResolver(
            [{"value": "other.example.com", "mode": "contextual"}],
            resolver=_public_resolver(),
        ).resolve(
            "other.example.com",
            active=True,
            context_authorized=True,
            authorization_id="direct",
        )
        self.assertTrue(direct.allowed)
        self.assertEqual(direct.authorization_id, "direct")

    def test_mandate_policy_resolution_and_invalid_root(self):
        mandate = {
            "scope_roots": [
                {
                    "value": "app.example.com",
                    "mode": "active",
                    "ephemeral": True,
                    "notes": "lab",
                },
                {"value": "cdn.example.net", "mode": "passive"},
            ],
            "policy_version": "mandate-policy-1",
        }
        policy = {
            "policy_version": "gate-policy-2",
            "epoch": 11,
            "excluded": ["blocked.example.com"],
        }
        decision = resolve_scope(
            "https://APP.EXAMPLE.COM:8443/path",
            mandate,
            policy,
            123,
            resolver=_public_resolver(),
            action="SCAN",
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.mode, "active")
        self.assertEqual(decision.matched_root, "app.example.com")
        self.assertEqual(decision.pinned_ips, ["203.0.113.10"])
        self.assertEqual(decision.policy_version, "gate-policy-2")
        self.assertEqual(decision.epoch, 11)
        self.assertTrue(decision.ephemeral)
        self.assertIsNone(decision.attestation)
        self.assertTrue(decision.fingerprint.startswith("sha256:"))

        excluded = resolve_scope(
            "blocked.example.com",
            mandate,
            policy,
            123,
            action="PASSIVE",
            resolver=_public_resolver(),
        )
        self.assertFalse(excluded.allowed)
        self.assertEqual(excluded.reason_code, "scope_excluded")
        self.assertEqual(excluded.excluded_reason, "excluded_root")

        passive = resolve_scope(
            "cdn.example.net",
            mandate,
            policy,
            123,
            action="PASSIVE",
            resolver=_public_resolver("203.0.113.20"),
        )
        self.assertTrue(passive.allowed)
        self.assertEqual(passive.mode, "passive")
        active_passive = resolve_scope(
            "cdn.example.net",
            mandate,
            policy,
            123,
            resolver=_public_resolver("203.0.113.20"),
        )
        self.assertFalse(active_passive.allowed)
        self.assertEqual(active_passive.reason_code, "scope_mode_denied")

        invalid = resolve_scope(
            "app.example.com",
            {"scope_roots": [{"value": "bad..example.com", "mode": "active"}]},
        )
        self.assertFalse(invalid.allowed)
        self.assertEqual(invalid.reason_code, "scope_invalid")

    def test_scope_root_validation_and_serialization(self):
        root = ScopeRoot.parse(
            {
                "value": "EXAMPLE.COM.",
                "mode": "passive",
                "ephemeral": True,
                "notes": "lab",
            }
        )
        self.assertEqual(root.value, "example.com")
        self.assertEqual(root.kind, "hostname")
        self.assertEqual(root.to_dict()["ephemeral"], True)
        self.assertEqual(ScopeRoot.parse(root), root)
        self.assertEqual(ScopeRoot.parse("Example.COM").mode, "active")
        for raw in (
            {"value": "example.com", "mode": "bogus"},
            {"value": "bad..example.com", "mode": "active"},
            {"value": "example.com", "mode": "active", "extra": 1},
            {"value": "example.com", "ephemeral": "yes"},
            {"value": "example.com", "notes": 5},
            {"value": 42},
            42,
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ScopeResolutionError):
                    ScopeRoot.parse(raw)
        invalid_mode = ScopeResolver(["example.com"], mode="bogus").resolve(
            "example.com"
        )
        self.assertFalse(invalid_mode.allowed)
        self.assertEqual(invalid_mode.reason_code, "scope_invalid")

        resolver = ScopeResolver(
            [
                {"value": "example.com", "mode": "passive"},
                {"value": "cdn.example.net", "mode": "active"},
            ],
            excluded=["blocked.example.com"],
            policy_version="2",
            epoch=5,
            target="app.example.com",
            pinned_ips=["203.0.113.10"],
            cname_chain=["edge.example.com"],
        )
        payload = resolver.to_dict()
        restored = ScopeResolver.from_dict(payload)
        self.assertEqual(restored.mode, "active")
        self.assertEqual(restored.roots[0].mode, "passive")
        self.assertEqual(restored.policy_version, "2")
        self.assertEqual(restored.epoch, 5)
        self.assertEqual(restored.pinned_ips, ["203.0.113.10"])
        self.assertTrue(
            restored.resolve("app.example.com", active=False).allowed
        )

    def test_cidr_targets_private_exclusions_and_special_ranges(self):
        allowed = resolve_scope(
            "192.168.1.0/24",
            roots=["192.168.1.0/24"],
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.canonical_host, "192.168.1.0/24")
        self.assertEqual(allowed.pinned_ips, ["192.168.1.0/24"])

        public_root = resolve_scope(
            "192.168.1.0/24",
            roots=["0.0.0.0/0"],
        )
        self.assertFalse(public_root.allowed)
        self.assertEqual(public_root.excluded_reason, "private")

        self.assertFalse(
            resolve_scope("127.0.0.0/8", roots=["127.0.0.0/8"]).allowed
        )
        self.assertFalse(
            resolve_scope("fc00::/7", roots=["fc00::/7"]).allowed
        )

        ipv6 = resolve_scope("2001:db8::/32", roots=["2001:db8::/32"])
        self.assertTrue(ipv6.allowed)
        ctx = ScopeContext.build("192.168.1.0/24", scope=["192.168.1.0/24"])
        self.assertTrue(ctx.evaluate().allowed)
        self.assertEqual(ctx.evaluate().pinned_ips, ["192.168.1.0/24"])

        too_specific = resolve_scope(
            "192.168.1.0/24", roots=["10.0.0.0/8"]
        )
        self.assertFalse(too_specific.allowed)
        self.assertEqual(too_specific.reason_code, "scope_denied")

    def test_resolved_addresses_aliases_and_exclusions(self):
        excluded_address = ScopeResolver(
            ["example.com", "192.168.1.0/24"],
            excluded=["203.0.113.0/24"],
            resolver=_public_resolver("203.0.113.10"),
        ).resolve("app.example.com")
        self.assertFalse(excluded_address.allowed)
        self.assertEqual(excluded_address.reason_code, "scope_excluded")
        self.assertEqual(excluded_address.excluded_reason, "excluded_root")

        excluded_alias = ScopeResolver(
            ["cdn.example.net"],
            excluded=["edge.provider.test"],
            resolver=_public_resolver(
                "203.0.113.10",
                aliases=["edge.provider.test"],
            ),
        ).resolve("cdn.example.net")
        self.assertFalse(excluded_alias.allowed)
        self.assertEqual(excluded_alias.reason_code, "scope_excluded")
        self.assertEqual(excluded_alias.excluded_reason, "excluded_root")

        metadata = ScopeResolver(
            ["app.example.com"],
            resolver=_public_resolver("169.254.169.254"),
        ).resolve("app.example.com")
        self.assertFalse(metadata.allowed)
        self.assertEqual(metadata.excluded_reason, "metadata")

        private_ok = ScopeResolver(
            ["internal.example", "192.168.1.0/24"],
            resolver=_public_resolver("192.168.1.5"),
        ).resolve("internal.example")
        self.assertTrue(private_ok.allowed)
        self.assertEqual(private_ok.pinned_ips, ["192.168.1.5"])

        private_denied = ScopeResolver(
            ["internal.example"],
            resolver=_public_resolver("192.168.1.5"),
        ).resolve("internal.example")
        self.assertFalse(private_denied.allowed)
        self.assertEqual(private_denied.excluded_reason, "private")

    def test_rebinding_and_state_restore(self):
        state = {"address": "203.0.113.10"}

        def resolver(name):
            return {
                "cname_chain": ["edge.example.com"],
                "addresses": [state["address"]],
            }

        engine = ScopeResolver(["example.com"], resolver=resolver)
        first = engine.resolve("app.example.com")
        self.assertTrue(first.allowed)
        self.assertEqual(first.pinned_ips, ["203.0.113.10"])
        self.assertEqual(first.cname_chain, ["edge.example.com"])

        state["address"] = "203.0.113.11"
        rebound = engine.resolve("app.example.com")
        self.assertFalse(rebound.allowed)
        self.assertEqual(rebound.reason_code, "scope_changed")
        self.assertEqual(rebound.pinned_ips, ["203.0.113.10"])

        restored = ScopeResolver.from_dict(engine.to_dict())
        restored_ok = restored.resolve("app.example.com")
        self.assertTrue(restored_ok.allowed)
        self.assertEqual(restored_ok.pinned_ips, ["203.0.113.10"])
        self.assertEqual(restored_ok.cname_chain, ["edge.example.com"])

    def test_idna_2008_wildcard_and_invalid_targets(self):
        self.assertEqual(canonical_host("faß.de"), "xn--fa-hia.de")
        self.assertEqual(canonical_host("EXÄMPLE.COM"), "xn--exmple-cua.com")

        unicode_ctx = ScopeContext.build(
            "https://exämple.com",
            scope=["xn--exmple-cua.com"],
        )
        self.assertTrue(unicode_ctx.evaluate().allowed)

        wildcard = ScopeResolver(
            [{"value": "*.lab.example.test", "mode": "active"}],
            resolver=_public_resolver(),
        )
        self.assertTrue(wildcard.resolve("host.lab.example.test").allowed)
        self.assertFalse(wildcard.resolve("lab.example.test").allowed)
        self.assertFalse(wildcard.resolve("other.example.test").allowed)
        self.assertFalse(wildcard.resolve("*.lab.example.test").allowed)

        for target in ("", "bad..example.com", "http://[::1", "*.example.com"):
            with self.subTest(target=target):
                decision = resolve_scope(target, roots=["example.com"])
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason_code, "scope_unresolved")

    def test_resolver_errors_invalid_outputs_and_pins(self):
        def raising(name):
            raise RuntimeError("dns down")

        failed = ScopeResolver(["example.com"], resolver=raising).resolve(
            "app.example.com"
        )
        self.assertFalse(failed.allowed)
        self.assertEqual(failed.reason_code, "scope_unresolved")

        empty = ScopeResolver(
            ["example.com"],
            resolver=lambda name: {"addresses": []},
        ).resolve("app.example.com")
        self.assertEqual(empty.reason_code, "scope_unresolved")

        invalid = ScopeResolver(
            ["example.com"],
            resolver=lambda name: {"addresses": ["not-an-ip"]},
        ).resolve("app.example.com")
        self.assertFalse(invalid.allowed)
        self.assertEqual(invalid.reason_code, "scope_unresolved")
        self.assertFalse(invalid.resolved)

        bad_pin = ScopeResolver(
            ["example.com"],
            target="app.example.com",
            pinned_ips=["bad-pin"],
        ).resolve()
        self.assertFalse(bad_pin.allowed)
        self.assertEqual(bad_pin.reason_code, "scope_unresolved")
        self.assertTrue(bad_pin.resolved)

    def test_scope_context_per_root_modes_and_invalid_roots(self):
        context = ScopeContext.build(
            "app.example.com",
            scope=[
                {"value": "example.com", "mode": "passive"},
                {"value": "api.example.com", "mode": "out"},
            ],
        )
        self.assertEqual(context.evaluate("app.example.com", active=True).reason_code, "scope_mode_denied")
        self.assertTrue(context.evaluate("app.example.com", active=False).allowed)
        self.assertFalse(context.evaluate("api.example.com", active=False).allowed)
        restored = ScopeContext.from_dict(context.to_dict())
        self.assertEqual(restored.roots, context.roots)
        self.assertTrue(restored.evaluate("app.example.com", active=False).allowed)

        invalid_mode = ScopeContext.build(
            "app.example.com",
            scope=[{"value": "example.com", "mode": "bogus"}],
        )
        self.assertEqual(invalid_mode.evaluate().reason_code, "scope_invalid")

        invalid_root = ScopeContext.build(
            "app.example.com",
            scope=["bad..example.com"],
        )
        self.assertEqual(invalid_root.scope, [])
        self.assertEqual(invalid_root.evaluate().reason_code, "scope_unresolved")

        legacy = ScopeContext.from_dict(
            {
                "target": "app.example.com",
                "scope": ["example.com"],
                "pinned_ips": ["203.0.113.10"],
            }
        )
        self.assertTrue(legacy.evaluate().allowed)
        self.assertEqual(legacy.evaluate().pinned_ips, ["203.0.113.10"])

    def test_scope_context_override_resolver_rebinding(self):
        context = ScopeContext.build(
            "app.example.com",
            scope=["example.com"],
        )
        first = context.evaluate(resolver=_public_resolver("203.0.113.10"))
        self.assertTrue(first.allowed)
        changed = context.evaluate(resolver=_public_resolver("203.0.113.11"))
        self.assertFalse(changed.allowed)
        self.assertEqual(changed.reason_code, "scope_changed")
        self.assertEqual(changed.pinned_ips, ["203.0.113.10"])

    def test_scope_context_root_objects_duplicates_and_failure_paths(self):
        root = ScopeRoot.parse({"value": "example.com", "mode": "passive"})
        object_context = ScopeContext.build(
            "app.example.com",
            scope=[root, root.to_dict(), "EXAMPLE.COM."],
        )
        self.assertEqual(
            [(item["value"], item["mode"]) for item in object_context.roots],
            [("example.com", "passive"), ("example.com", "active")],
        )
        duplicate_context = ScopeContext.build(
            "app.example.com",
            scope=["example.com", "EXAMPLE.COM."],
        )
        self.assertEqual(len(duplicate_context.roots), 1)
        none_mode = ScopeContext.build(
            "app.example.com",
            scope=[{"value": "example.com", "mode": None}],
        )
        self.assertEqual(none_mode.roots[0]["mode"], "active")

        invalid_slash_target = ScopeContext.build(
            "192.168.1.0/33", scope=["192.168.1.0"]
        )
        self.assertEqual(invalid_slash_target.target, "192.168.1.0")
        self.assertTrue(invalid_slash_target.evaluate().allowed)

        resolver_obj = ScopeResolver(
            ["example.com"],
            resolver=_public_resolver("203.0.113.10"),
        )
        adopted = ScopeContext.build("app.example.com", resolver=resolver_obj)
        self.assertTrue(adopted.evaluate().allowed)
        self.assertEqual(adopted.pinned_ips, ["203.0.113.10"])

        explicit_engine = ScopeResolver(
            ["example.com"],
            resolver=_public_resolver("203.0.113.10"),
        )
        evaluated = ScopeContext.build(
            "app.example.com", scope=["example.com"]
        ).evaluate(resolver=explicit_engine)
        self.assertTrue(evaluated.allowed)

        direct_engine = ScopeResolver(
            ["example.com"],
            resolver=_public_resolver("203.0.113.10"),
        )
        direct = ScopeContext(
            target="app.example.com",
            scope=["example.com"],
            _resolver=direct_engine,
        )
        self.assertTrue(direct.evaluate().allowed)

        restored_roots = ScopeContext.from_dict(
            {
                "target": "app.example.com",
                "scope": ["example.com"],
                "roots": ["example.com"],
                "mode": "passive",
            }
        )
        self.assertEqual(restored_roots.roots[0]["mode"], "passive")
        self.assertTrue(restored_roots.evaluate(active=False).allowed)

        bad = ScopeContext(target="app.example.com", scope=["example.com"])
        bad.roots = [{"value": "bad..example.com", "mode": "active"}]
        bad_decision = bad.evaluate()
        self.assertFalse(bad_decision.allowed)
        self.assertEqual(bad_decision.reason_code, "scope_invalid")

        broken = ScopeContext(target="app.example.com", scope=["example.com"])

        def explode(resolver=None):
            raise RuntimeError("boom")

        broken._engine = explode
        broken_decision = broken.evaluate()
        self.assertFalse(broken_decision.allowed)
        self.assertEqual(broken_decision.reason_code, "scope_unresolved")
        self.assertFalse(broken.allows())


class ScopeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def gate(self, **kwargs):
        kwargs.setdefault("approval_ledger_path", str(self.root / "approvals.jsonl"))
        kwargs.setdefault("quick_approval_prompt", lambda request: True)
        mission_id = kwargs.get("mission_id") or "msn_test_fixture"
        mandate_id = kwargs.get("mandate_id") or "mnd_test_fixture"
        kwargs.setdefault(
            "mandate",
            fixture_mandate(mission_id=mission_id, mandate_id=mandate_id),
        )
        kwargs.setdefault("mandate_key", FIXTURE_KEY)
        return RiskGate(
            manager=RiskManager(),
            audit=GateAudit(self.root / "gate-audit.jsonl"),
            **kwargs,
        )

    def test_run_context_accepts_root_dicts_and_passive_action(self):
        context = RunContext.create(
            "https://app.example.com:8443",
            self.root,
            scope=[{"value": "example.com", "mode": "passive"}],
            excluded=[{"value": "api.example.com"}],
        )
        self.assertFalse(context.allows_host("app.example.com"))
        self.assertTrue(
            context.allows_host("app.example.com", action="PASSIVE")
        )
        self.assertFalse(
            context.allows_host("api.example.com", action="PASSIVE")
        )
        passive = context.authorize_phase(
            "PASSIVE", target="app.example.com"
        )
        self.assertTrue(passive.allowed)
        active = context.authorize_phase("SCAN", target="app.example.com")
        self.assertFalse(active.allowed)
        self.assertEqual(active.reason, "scope_denied")

    def test_gate_uses_scope_resolver_per_root_modes_and_contextual_event(self):
        resolver = ScopeResolver(
            [
                {"value": "example.com", "mode": "active"},
                {"value": "passive.example.com", "mode": "passive"},
                {"value": "ctx.example.com", "mode": "contextual"},
            ],
            resolver=_public_resolver(),
        )
        gate = self.gate(scope_resolver=resolver)
        allowed = gate.evaluate("PASSIVE", "RECON", target="app.example.com")
        self.assertTrue(allowed.allowed)

        passive_active = gate.evaluate(
            "PASSIVE", "RECON", target="passive.example.com"
        )
        self.assertTrue(passive_active.allowed)
        denied = gate.evaluate("SCAN", "RECON", target="passive.example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.authorization_source, "scope_denied")
        self.assertIn("scope_mode_denied", " ".join(denied.reasons))

        contextual = gate.evaluate("SCAN", "RECON", target="ctx.example.com")
        self.assertFalse(contextual.allowed)
        gate.authorize_contextual("ctx.example.com", authorization_id="evt-1")
        scope_decision = gate._evaluate_scope(
            "SCAN", "ctx.example.com", active=True
        )
        self.assertTrue(scope_decision.allowed)
        self.assertEqual(scope_decision.authorization_id, "evt-1")

    def test_gate_accepts_scope_resolver_as_scope_context(self):
        resolver = ScopeResolver(
            [{"value": "example.com", "mode": "active"}],
            resolver=_public_resolver(),
        )
        gate = self.gate(scope_context=resolver)
        decision = gate._evaluate_scope("PASSIVE", "app.example.com", active=True)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.pinned_ips, ["203.0.113.10"])
        self.assertFalse(
            gate._evaluate_scope("PASSIVE", "other.test", active=True).allowed
        )


if __name__ == "__main__":
    unittest.main()
