#!/usr/bin/env python3
"""ADR-0002 scope resolver, DNS pinning, and fail-closed gate tests."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_engine import RiskManager
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate, _host_in_scope
from scope_context import (
    ScopeContext,
    canonical_root,
    host,
    host_in_scope,
    is_ip,
    registrable_domain,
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


if __name__ == "__main__":
    unittest.main()
