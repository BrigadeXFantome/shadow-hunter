#!/usr/bin/env python3
import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_engine import RiskManager
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from risk_gate import (
    ExecutionFeedback,
    GateAudit,
    GateCacheEntry,
    GateDecisionCache,
    GateStatus,
    OperatorGrant,
    RiskGate,
    _digest,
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


class Renderable:
    def to_dict(self):
        return {"b": 2, "a": 1}


class BrokenRenderable:
    def to_dict(self):
        raise RuntimeError("boom")

    def __str__(self):
        return "broken-renderable"


class PlainValue:
    def __str__(self):
        return "plain-value"


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class BrokenCache:
    ttl_seconds = 5.0
    max_entries = 128
    clock = None

    def get(self, *args, **kwargs):
        raise RuntimeError("cache unavailable")

    def put(self, *args, **kwargs):
        raise RuntimeError("cache unavailable")

    def invalidate(self, *args, **kwargs):
        raise RuntimeError("cache unavailable")


class GateCacheTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.audit_path = self.root / "gate-audit.jsonl"
        self.ledger_path = self.root / "mission" / "approvals.jsonl"

    def make_gate(self, grant=None, **kwargs):
        kwargs.setdefault("clock", self.clock)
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
            manager=RiskManager(),
            operator_grant=grant or OperatorGrant(),
            audit=GateAudit(self.audit_path),
            **kwargs,
        )

    def test_cache_hit_uses_normalized_target_and_records_metrics(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        second = gate.evaluate("PASSIVE", "RECON", target="EXAMPLE.COM")

        self.assertTrue(first.allowed)
        self.assertFalse(first.cache_hit)
        self.assertTrue(second.allowed)
        self.assertTrue(second.cache_hit)
        self.assertEqual(first.cache_key, second.cache_key)
        self.assertNotEqual(first.audit_id, second.audit_id)
        stats = gate.cache_metrics()
        self.assertEqual(stats["hits"], 1)
        self.assertEqual(stats["misses"], 1)
        self.assertEqual(stats["size"], 1)

    def test_cache_key_separates_targets_actions_and_findings(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        other_target = gate.evaluate("PASSIVE", "RECON", target="other.test")
        other_action = gate.evaluate("SCAN", "RECON", target="example.com")
        with_findings = gate.evaluate(
            "PASSIVE",
            "RECON",
            [{"host": "example.com", "category": "sqli", "cvss": 4.0}],
            target="example.com",
        )

        keys = {
            first.cache_key,
            other_target.cache_key,
            other_action.cache_key,
            with_findings.cache_key,
        }
        self.assertEqual(len(keys), 4)
        self.assertFalse(other_target.cache_hit)
        self.assertFalse(other_action.cache_hit)
        self.assertFalse(with_findings.cache_hit)
        self.assertTrue(gate.evaluate("PASSIVE", "RECON", target="example.com").cache_hit)

    def test_policy_mutation_invalidates_before_serving_allow(self):
        gate = self.make_gate(safe_mode=True, cache_ttl_seconds=30)
        cached = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(cached.allowed)

        gate.policy.safe_mode_allowlist = frozenset({"SCAN"})
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertFalse(decision.allowed)
        self.assertFalse(decision.cache_hit)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "mandate_policy_mismatch")
        self.assertEqual(decision.reason_code, "mandate_policy_mismatch")
        self.assertGreaterEqual(gate.cache_metrics()["invalidations"], 1)

    def test_policy_version_change_changes_key_and_policy_version(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        gate.policy.version = "2.0.0"
        second = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertEqual(first.policy_version, "0.1.0")
        self.assertEqual(second.policy_version, "2.0.0")
        self.assertNotEqual(first.cache_key, second.cache_key)
        self.assertFalse(second.cache_hit)

    def test_scope_mandate_and_graph_changes_invalidate_allow(self):
        grant = OperatorGrant(scope=["example.com", "other.test"])
        gate = self.make_gate(grant=grant, cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)

        gate.grant.scope = ["other.test"]
        scoped = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(scoped.allowed)
        self.assertEqual(scoped.authorization_source, "scope_denied")
        self.assertFalse(scoped.cache_hit)

        gate = self.make_gate(cache_ttl_seconds=30)
        initial = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(initial.allowed)
        replacement = fixture_mandate(nonce="ffffffffffffffffffffffffffffffff")
        gate.set_mandate(replacement)
        changed_mandate = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(changed_mandate.allowed)
        self.assertNotEqual(initial.cache_key, changed_mandate.cache_key)
        self.assertFalse(changed_mandate.cache_hit)

        gate.graph_version = "graph-v2"
        changed_graph = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(changed_graph.allowed)
        self.assertNotEqual(changed_mandate.cache_key, changed_graph.cache_key)
        self.assertFalse(changed_graph.cache_hit)

    def test_scope_resolver_pin_change_never_serves_cached_allow(self):
        state = {"address": "203.0.113.10"}

        def resolver(name):
            return {"addresses": [state["address"]]}

        gate = self.make_gate(
            grant=OperatorGrant(scope=["example.com"]),
            scope_resolver=resolver,
            cache_ttl_seconds=30,
        )
        self.assertTrue(gate.evaluate("PASSIVE", "RECON", target="example.com").allowed)
        state["address"] = "203.0.113.11"
        changed = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertFalse(changed.allowed)
        self.assertFalse(changed.cache_hit)
        self.assertIn("scope_changed", " ".join(changed.reasons))

    def test_ttl_expiration_and_grant_expiry_prevent_stale_allow(self):
        gate = self.make_gate(cache_ttl_seconds=2)
        self.assertTrue(gate.evaluate("PASSIVE", "RECON", target="example.com").allowed)
        self.clock.now += timedelta(seconds=3)
        after_ttl = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(after_ttl.allowed)
        self.assertFalse(after_ttl.cache_hit)
        self.assertGreaterEqual(gate.cache_metrics()["expirations"], 1)

        expiring = OperatorGrant(
            expires_at=(self.clock.now + timedelta(seconds=5)).isoformat()
        )
        gate = self.make_gate(grant=expiring, cache_ttl_seconds=60)
        self.assertTrue(gate.evaluate("PASSIVE", "RECON", target="example.com").allowed)
        self.clock.now += timedelta(seconds=6)
        expired = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(expired.allowed)
        self.assertFalse(expired.cache_hit)
        self.assertEqual(expired.status, GateStatus.APPROVAL_REQUIRED)

    def test_corrupt_entry_is_discarded_and_recomputed(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        entry = gate.cache._entries[first.cache_key]
        gate.cache._entries[first.cache_key] = GateCacheEntry(
            key=entry.key,
            decision="corrupt",
            created_at=entry.created_at,
            expires_at=entry.expires_at,
            policy_version=entry.policy_version,
            policy_fingerprint=entry.policy_fingerprint,
            epoch=entry.epoch,
            target=entry.target,
            action_fingerprint=entry.action_fingerprint,
        )
        original_assess = gate.manager.assess

        def deny_assess(*args, **kwargs):
            verdict = original_assess(*args, **kwargs)
            verdict.denied = True
            return verdict

        gate.manager.assess = deny_assess
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertFalse(decision.allowed)
        self.assertFalse(decision.cache_hit)
        self.assertGreaterEqual(gate.cache_metrics()["corruptions"], 1)

    def test_unavailable_cache_recomputes_fail_closed(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        gate.cache = BrokenCache()
        original_assess = gate.manager.assess

        def deny_assess(*args, **kwargs):
            verdict = original_assess(*args, **kwargs)
            verdict.denied = True
            return verdict

        gate.manager.assess = deny_assess
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertFalse(decision.allowed)
        self.assertFalse(decision.cache_hit)
        # ADR-0004: a denied verdict is a hard-deny refusal, not a pending
        # human approval request.
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "hard_deny")

    def test_cache_is_bounded_and_manual_invalidation_clears_entries(self):
        gate = self.make_gate(cache_ttl_seconds=30, cache_max_entries=2)
        for host in ("one.test", "two.test", "three.test"):
            self.assertTrue(
                gate.evaluate("PASSIVE", "RECON", target=host).allowed
            )
        self.assertEqual(len(gate.cache), 2)
        self.assertGreaterEqual(gate.cache_metrics()["evictions"], 1)

        gate.invalidate_cache("test")
        self.assertEqual(len(gate.cache), 0)
        decision = gate.evaluate("PASSIVE", "RECON", target="three.test")
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.cache_hit)

    def test_human_decisions_and_feedback_invalidate(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        gate.approve_plan("example.com", "DATA_READ", source="test")
        human = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            [
                {
                    "host": "example.com",
                    "category": "sqli",
                    "name": "SQLi",
                    "status": "Confirmed",
                    "severity": "Critical",
                    "cvss": 9.8,
                    "capability": "sqli",
                }
            ],
            target="example.com",
        )
        self.assertTrue(human.allowed)
        self.assertEqual(human.authorization_source, "human")
        self.assertEqual(len(gate.cache), 0)

        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        gate.record_feedback(
            first,
            ExecutionFeedback(success=False, status_code=403, waf_detected=True),
        )
        second = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertEqual(len(gate.cache), 1)
        self.assertFalse(second.cache_hit)

    def test_gate_decision_cache_standalone_get_put_invalidate(self):
        now = self.clock.now
        cache = GateDecisionCache(ttl_seconds=5, max_entries=4, clock=self.clock)
        self.assertEqual(cache.stats()["size"], 0)
        self.assertIsNone(cache.get("sha256:missing", now=now))
        cache.invalidate("test")
        self.assertEqual(cache.stats()["invalidations"], 1)

    def test_canonical_digest_is_stable_for_collections_and_objects(self):
        left = {
            "when": self.clock.now,
            "items": {3, 1, 2},
            "record": ExecutionFeedback(success=True, status_code=200),
            "renderable": Renderable(),
            "broken": BrokenRenderable(),
            "plain": PlainValue(),
        }
        right = {
            "plain": PlainValue(),
            "broken": BrokenRenderable(),
            "renderable": Renderable(),
            "record": ExecutionFeedback(success=True, status_code=200),
            "items": {2, 3, 1},
            "when": self.clock.now,
        }
        self.assertEqual(_digest(left), _digest(right))
        self.assertNotEqual(
            _digest(left),
            _digest({**right, "items": {1, 2, 4}}),
        )

    def test_decision_cache_put_get_validation_ttl_and_mismatches(self):
        now = self.clock.now
        decision = self.make_gate().evaluate(
            "PASSIVE", "RECON", target="example.com"
        )
        self.assertTrue(decision.allowed)
        cache = GateDecisionCache(ttl_seconds=5, max_entries=4, clock=self.clock)
        self.assertIsNone(cache.get("", now=now))
        self.assertFalse(cache.put("", decision, now=now))
        self.assertFalse(cache.put("k", "not-a-decision", now=now))

        denied = copy.deepcopy(decision)
        denied.status = GateStatus.DENY
        human = copy.deepcopy(decision)
        human.authorization_source = "human"
        override = copy.deepcopy(decision)
        override.override = {"reason": "manual"}
        authority = copy.deepcopy(decision)
        authority.human_authority = True
        for invalid in (denied, human, override, authority):
            self.assertFalse(cache.put("invalid", invalid, now=now))

        self.assertTrue(
            cache.put(
                "valid",
                decision,
                now=now,
                ttl_seconds=60,
                policy_version="policy-v1",
                policy_fingerprint="fingerprint-1",
                epoch=1,
                target="example.com",
                action_fingerprint="action-1",
            )
        )
        self.assertIn("valid", cache)
        self.assertEqual(len(cache), 1)
        self.assertEqual(cache.metrics(), cache.snapshot())
        self.assertEqual(cache.stats()["size"], 1)

        lookup = {
            "policy_version": "policy-v1",
            "policy_fingerprint": "fingerprint-1",
            "epoch": 1,
            "target": "example.com",
            "action_fingerprint": "action-1",
        }
        first = cache.get("valid", now=now + timedelta(seconds=4), **lookup)
        self.assertIsNotNone(first)
        first.reasons.append("mutated")
        again = cache.get("valid", now=now + timedelta(seconds=4), **lookup)
        self.assertNotIn("mutated", again.reasons)

        mismatches = (
            {"policy_version": "policy-v2"},
            {"policy_fingerprint": "fingerprint-2"},
            {"epoch": 2},
            {"target": "other.test"},
            {"action_fingerprint": "action-2"},
        )
        for index, override_lookup in enumerate(mismatches):
            key = f"mismatch-{index}"
            self.assertTrue(cache.put(key, decision, now=now, **lookup))
            lookup_override = dict(lookup)
            lookup_override.update(override_lookup)
            with self.subTest(override=override_lookup):
                self.assertIsNone(cache.get(key, now=now, **lookup_override))
                self.assertNotIn(key, cache)

        self.assertTrue(
            cache.put("short", decision, now=now, ttl_seconds=0.5, **lookup)
        )
        self.assertIsNone(
            cache.get("short", now=now + timedelta(seconds=1), **lookup)
        )
        self.assertGreaterEqual(cache.stats()["expirations"], 1)

    def test_decision_cache_handles_corrupt_entries_and_broken_storage(self):
        now = self.clock.now
        decision = self.make_gate().evaluate(
            "PASSIVE", "RECON", target="example.com"
        )
        cache = GateDecisionCache(ttl_seconds=5, max_entries=4, clock=self.clock)
        corrupt_entries = {
            "string-entry": "not-an-entry",
            "bad-expiry": GateCacheEntry(
                key="bad-expiry",
                decision=decision,
                created_at=now,
                expires_at="not-a-date",
                policy_version="",
                policy_fingerprint="",
                epoch=0,
                target="",
                action_fingerprint="",
            ),
            "bad-decision": GateCacheEntry(
                key="bad-decision",
                decision="corrupt",
                created_at=now,
                expires_at=now + timedelta(seconds=5),
                policy_version="",
                policy_fingerprint="",
                epoch=0,
                target="",
                action_fingerprint="",
            ),
        }
        for key, entry in corrupt_entries.items():
            cache._entries[key] = entry
            self.assertIsNone(cache.get(key, now=now))
            self.assertNotIn(key, cache)
        self.assertGreaterEqual(cache.stats()["corruptions"], 3)

        cache._entries = object()
        self.assertEqual(cache.size, 0)
        self.assertEqual(len(cache), 0)
        self.assertNotIn("x", cache)
        self.assertIsNone(cache.get("x", now=now))
        self.assertFalse(cache.put("x", decision, now=now))
        self.assertGreaterEqual(cache.stats()["corruptions"], 5)

        cache._entries = object()
        cache.invalidate("replace")
        self.assertIsInstance(cache._entries, dict)
        self.assertEqual(cache.stats()["invalidations"], 1)
        cache.clear()
        self.assertEqual(cache.stats()["invalidations"], 2)

    def test_gate_cache_configuration_and_invalidation_helpers(self):
        custom = GateDecisionCache(
            ttl_seconds=12, max_entries=7, clock=self.clock
        )
        custom.clock = None
        gate = self.make_gate(policy_version="override-1", cache=custom)
        self.assertIs(gate.decision_cache, custom)
        self.assertIs(gate.gate_cache, custom)
        self.assertIs(custom.clock, gate.clock)
        self.assertEqual(gate.cache_ttl_seconds, 12.0)
        self.assertEqual(gate.cache_max_entries, 7)
        self.assertEqual(gate.policy_version, "override-1")

        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        self.assertEqual(first.policy_version, "override-1")

        gate.policy_version = "override-2"
        self.assertEqual(gate.policy_version, "override-2")
        changed = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertNotEqual(first.cache_key, changed.cache_key)
        self.assertFalse(changed.cache_hit)

        replacement = GateDecisionCache(
            ttl_seconds=30, max_entries=3, clock=self.clock
        )
        gate.gate_cache = replacement
        self.assertIs(gate.decision_cache, replacement)
        gate.decision_cache = custom
        self.assertIs(gate.gate_cache, custom)
        gate.gate_cache = replacement

        gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertEqual(len(gate.cache), 1)
        epoch_before = gate.epoch
        gate.invalidate_cache("manual", bump_epoch=False)
        self.assertEqual(gate.epoch, epoch_before)
        self.assertEqual(len(gate.cache), 0)
        gate.invalidate_cache("manual")
        self.assertEqual(gate.epoch, epoch_before + 1)
        self.assertEqual(gate.advance_epoch(), epoch_before + 2)
        gate.epoch = 10
        self.assertEqual(gate.epoch, 10)
        invalidations_before = gate.cache_metrics()["invalidations"]
        gate.epoch = 10
        self.assertEqual(gate.cache_metrics()["invalidations"], invalidations_before)
        with self.assertRaises(ValueError):
            gate.epoch = "not-an-int"

        for invalidate in (
            gate.invalidate_scope,
            gate.invalidate_mandate,
            gate.invalidate_graph,
            gate.invalidate_policy,
        ):
            self.assertTrue(
                gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
            )
            self.assertEqual(len(gate.cache), 1)
            before = gate.cache_metrics()["invalidations"]
            invalidate()
            self.assertEqual(len(gate.cache), 0)
            self.assertEqual(gate.cache_metrics()["invalidations"], before + 1)

        gate.cache = BrokenCache()
        self.assertEqual(
            gate.cache_metrics(), {"size": 0, "hits": 0, "misses": 0}
        )
        gate.invalidate_cache("broken")
        self.assertIsInstance(gate.cache, GateDecisionCache)
        gate.cache = None
        self.assertEqual(
            gate.cache_metrics(), {"size": 0, "hits": 0, "misses": 0}
        )
        gate.invalidate_cache("none")
        self.assertIsNone(gate.cache)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.cache_hit)

    def test_policy_and_context_changes_invalidate_cache(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        gate.manager.require_attestation = True
        second = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(second.cache_hit)
        self.assertNotEqual(first.epoch, second.epoch)
        self.assertGreaterEqual(gate.cache_metrics()["invalidations"], 1)

        class BrokenContext:
            def to_dict(self):
                raise RuntimeError("context unavailable")

        fallback = self.make_gate(
            branch_id="fallback",
            scope_context=BrokenContext(),
            cache_ttl_seconds=30,
        )
        decision = fallback.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(decision.allowed)

        context = {
            "target": "example.com",
            "scope": ["example.com"],
            "mode": "active",
        }
        dynamic = self.make_gate(
            branch_id="dynamic", scope_context=context, cache_ttl_seconds=30
        )
        before = dynamic.evaluate("PASSIVE", "RECON", target="example.com")
        context["mode"] = "passive"
        after = dynamic.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(after.cache_hit)
        self.assertNotEqual(before.epoch, after.epoch)

    def test_cache_hit_skips_reassessment_and_caches_allow_log(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        original_assess = gate.manager.assess
        calls = {"count": 0}

        def counting_assess(*args, **kwargs):
            calls["count"] += 1
            return original_assess(*args, **kwargs)

        gate.manager.assess = counting_assess
        second = gate.evaluate("PASSIVE", "RECON", target="EXAMPLE.COM")
        self.assertTrue(first.allowed)
        self.assertTrue(second.allowed)
        self.assertTrue(second.cache_hit)
        self.assertEqual(calls["count"], 0)
        self.assertNotEqual(first.audit_id, second.audit_id)

        records = [
            json.loads(line)
            for line in self.audit_path.read_text().splitlines()
            if line.strip()
        ]
        hits = [record for record in records if record.get("cache_hit") is True]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["cache_key"], second.cache_key)
        self.assertEqual(hits[0]["policy_version"], second.policy_version)

        high_gate = self.make_gate(cache_ttl_seconds=30)
        findings = [finding(8.2)]
        high_first = high_gate.evaluate(
            "EXPLOIT_SQLI", "DATA_READ", findings, target="example.com"
        )
        high_second = high_gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            copy.deepcopy(findings),
            target="example.com",
        )
        self.assertEqual(high_first.status, GateStatus.ALLOW_LOG)
        self.assertTrue(high_second.cache_hit)
        self.assertEqual(high_second.status, GateStatus.ALLOW_LOG)

    def test_cache_rejects_tampered_decisions_and_recomputes_fail_closed(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        entry = gate.cache._entries[first.cache_key]
        entry.decision.policy_version = "tampered"
        recomputed = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(recomputed.allowed)
        self.assertFalse(recomputed.cache_hit)
        self.assertGreaterEqual(gate.cache_metrics()["invalidations"], 1)

        gate = self.make_gate(cache_ttl_seconds=30)
        gate.evaluate("PASSIVE", "RECON", target="example.com")
        original_integrity = gate._assert_approval_integrity
        state = {"failed": False}

        def flaky_integrity():
            if not state["failed"]:
                state["failed"] = True
                raise RuntimeError("approval ledger corrupted")
            original_integrity()

        gate._assert_approval_integrity = flaky_integrity
        second = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(second.allowed)
        self.assertFalse(second.cache_hit)
        self.assertGreaterEqual(gate.cache_metrics()["invalidations"], 1)

        class BadDecisionCache:
            ttl_seconds = 30.0
            max_entries = 4
            clock = None

            def __init__(self):
                self.invalidations = 0
                self.puts = 0

            def get(self, *args, **kwargs):
                return "not-a-decision"

            def put(self, *args, **kwargs):
                self.puts += 1
                return True

            def invalidate(self, *args, **kwargs):
                self.invalidations += 1

            def stats(self):
                return {"invalidations": self.invalidations, "puts": self.puts}

        bad_cache = BadDecisionCache()
        gate = self.make_gate(cache=bad_cache)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.cache_hit)
        self.assertGreaterEqual(bad_cache.invalidations, 1)
        self.assertEqual(bad_cache.puts, 1)

        class PutBrokenCache(BadDecisionCache):
            def get(self, *args, **kwargs):
                return None

            def put(self, *args, **kwargs):
                raise RuntimeError("cache write failure")

        put_broken = PutBrokenCache()
        gate = self.make_gate(cache=put_broken)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.cache_hit)
        self.assertGreaterEqual(put_broken.invalidations, 1)

    def test_cache_put_guards_reject_non_auto_human_and_expired_grant(self):
        gate = self.make_gate(cache_ttl_seconds=30)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        gate.invalidate_cache("test")
        lookup = {
            "now": self.clock.now,
            "policy_version": decision.policy_version,
            "policy_fingerprint": "fingerprint",
            "epoch": decision.epoch,
            "target": "example.com",
            "action_fingerprint": "action",
        }
        denied = copy.deepcopy(decision)
        denied.status = GateStatus.DENY
        human = copy.deepcopy(decision)
        human.authorization_source = "human"
        override = copy.deepcopy(decision)
        override.override = {"reason": "manual"}
        authority = copy.deepcopy(decision)
        authority.human_authority = True
        for candidate in (denied, human, override, authority):
            gate._cache_put("guarded", candidate, **lookup)
        self.assertEqual(len(gate.cache), 0)

        gate.grant.expires_at = (
            self.clock.now - timedelta(seconds=1)
        ).isoformat()
        gate._cache_put("expired-grant", decision, **lookup)
        self.assertEqual(len(gate.cache), 0)

        gate.cache = None
        gate._cache_put("no-cache", decision, **lookup)
        self.assertIsNone(gate.cache)


if __name__ == "__main__":
    unittest.main()
