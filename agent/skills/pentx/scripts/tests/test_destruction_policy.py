#!/usr/bin/env python3
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from action_registry import ActionRegistry, ActionSpec
from destruction_policy import (
    ActionProfile,
    DEFAULT_POLICY_PATH,
    DestructionPolicy,
    DestructionPolicyError,
    DestructionPolicyLoadError,
    DestructionPolicyValidationError,
    UnknownActionProfileError,
    authorization_tier_for,
    clear_destruction_policy_cache,
    coerce_destruction_policy,
    default_destruction_policy,
    get_profile,
    load_destruction_policy,
    load_policy,
    profile_for_action,
    tier_for_action,
)
from execution_policy import (
    IMPACT_BY_ACTION,
    ImpactClass,
    authorization_tier_for_action,
    impact_for_action,
)
from planner import Planner
from risk_engine import RiskManager
from risk_gate import (
    GateAudit,
    GateStatus,
    OperatorGrant,
    RiskGate,
    action_tier_for,
    compute_policy_hash,
)
from risk_policy import load_policy as load_risk_policy
from technique_card import TechniqueCard


def default_raw_policy():
    return json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))


def raw_profile(action_id, **overrides):
    value = {
        "action_id": action_id,
        "version": 1,
        "authorization_tier": 1,
        "reversible": True,
        "destructive": False,
        "blast_radius": "single_target",
        "compensation_required": False,
        "compensation_available": False,
        "allowed_themes": ["*"],
        "notes": "test profile",
    }
    value.update(overrides)
    return value


def raw_policy(profiles, **overrides):
    value = {
        "schema_version": 1,
        "version": "0.1.0",
        "profiles": profiles,
    }
    value.update(overrides)
    return value


class DestructionPolicyUnitTests(unittest.TestCase):
    def test_default_policy_is_complete_versioned_and_sorted(self):
        policy = load_destruction_policy(require_complete=True)

        self.assertEqual(policy.schema_version, 1)
        self.assertEqual(policy.version, "0.1.0")
        self.assertEqual(len(policy.profiles), 21)
        self.assertEqual(policy.action_ids, tuple(sorted(policy.profiles)))
        self.assertEqual(
            set(policy.action_ids),
            set(IMPACT_BY_ACTION),
        )
        self.assertEqual(set(policy.action_ids), set(load_risk_policy().action_types))
        policy.validate_complete()
        payload = policy.to_dict()
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(set(payload["profiles"]), set(policy.action_ids))
        self.assertEqual(
            DestructionPolicy.from_mapping(payload).to_dict(),
            payload,
        )

    def test_migration_matches_or_hardens_legacy_mapping(self):
        policy = load_destruction_policy()
        expected = {
            "PASSIVE": 0,
            "SCAN": 1,
            "PROBE": 1,
            "VALIDATE": 1,
            "EXPLOIT_SQLI": 2,
            "EXPLOIT_XSS": 2,
            "EXPLOIT_SSRF": 2,
            "EXPLOIT_LFI": 2,
            "EXPLOIT_RCE": 2,
            "EXPLOIT_OTHER": 2,
            "CRED_BRUTE": 2,
            "SESSION_HIJACK": 2,
            "LATERAL": 2,
            "CRED_HARVEST": 2,
            "CONFIG_CHANGE": 2,
            "DATA_ACCESS": 2,
            "PERSISTENCE": 3,
            "TAKEOVER": 3,
            "DOS": 3,
            "DATA_DESTRUCTION": 3,
            "SUPPLY_CHAIN": 3,
        }
        for action, legacy_tier in expected.items():
            profile = policy.profile_for(action)
            impact = IMPACT_BY_ACTION[action]
            if impact == ImpactClass.REVERSIBLE:
                derived = 0 if action == "PASSIVE" else 1
            elif impact == ImpactClass.DEGRADING:
                derived = 2
            else:
                derived = 3
            self.assertEqual(derived, legacy_tier)
            self.assertGreaterEqual(profile.authorization_tier, legacy_tier)
            self.assertEqual(profile.authorization_tier, expected[action])
            if profile.authorization_tier == 3:
                self.assertTrue(profile.destructive or not profile.reversible)
                self.assertTrue(profile.compensation_required)
            if profile.authorization_tier == 2:
                self.assertTrue(profile.reversible)
                self.assertFalse(profile.destructive)
                self.assertTrue(profile.compensation_required)
                self.assertTrue(profile.compensation_available)
        self.assertEqual(
            {name for name in policy.profiles if policy.profile_for(name).authorization_tier == 0},
            {"PASSIVE"},
        )
        self.assertEqual(
            {name for name in policy.profiles if policy.profile_for(name).authorization_tier == 1},
            {"SCAN", "PROBE", "VALIDATE"},
        )
        self.assertEqual(
            {name for name in policy.profiles if policy.profile_for(name).authorization_tier == 3},
            {"PERSISTENCE", "TAKEOVER", "DOS", "DATA_DESTRUCTION", "SUPPLY_CHAIN"},
        )
        hard_deny = {"DOS", "DATA_DESTRUCTION", "SUPPLY_CHAIN"}
        for action in hard_deny:
            self.assertEqual(policy.authorization_tier_for(action), 3)

    def test_lookup_normalizes_and_unknown_or_invalid_actions_fail_closed(self):
        policy = load_destruction_policy()

        self.assertEqual(policy.profile_for(" scan ").action_id, "SCAN")
        self.assertEqual(policy.authorization_tier_for("exploit_sqli"), 2)
        self.assertEqual(policy.require_tier("PASSIVE"), 0)
        self.assertIsNone(policy.get("UNKNOWN_ACTION"))
        self.assertIsNone(policy.get("bad-id"))
        self.assertIsNone(policy.get(""))
        for action in ("UNKNOWN_ACTION", "bad-id", "", None):
            with self.subTest(action=action):
                with self.assertRaises(UnknownActionProfileError):
                    policy.profile_for(action)
        with self.assertRaises(DestructionPolicyError):
            policy.authorization_tier_for("UNKNOWN_ACTION")

    def test_profile_helpers_and_serialization(self):
        policy = load_destruction_policy()
        passive = policy.profile_for("PASSIVE")
        scan = policy.profile_for("SCAN")
        persistence = policy.profile_for("PERSISTENCE")

        self.assertEqual(passive.tier, 0)
        self.assertEqual(passive.blast_radius, "none")
        self.assertTrue(scan.allows_theme("anything"))
        self.assertTrue(scan.allows_theme("authorized-lab-validation"))
        self.assertFalse(scan.allows_theme(""))
        self.assertTrue(persistence.allows_theme("authorized-lab-validation"))
        self.assertFalse(persistence.allows_theme("other"))
        self.assertEqual(
            list(persistence.allowed_themes), ["authorized-lab-validation"]
        )
        payload = persistence.to_dict()
        self.assertEqual(payload["action_id"], "PERSISTENCE")
        self.assertEqual(payload["allowed_themes"], ["authorized-lab-validation"])
        self.assertIsInstance(payload["allowed_themes"], list)
        rebuilt = ActionProfile.from_mapping(payload)
        self.assertEqual(rebuilt, persistence)

    def test_action_profile_validation_rejects_corrupt_fields(self):
        valid = raw_profile("TEST_ACTION")
        cases = [
            {"action_id": ""},
            {"action_id": "test_action"},
            {"action_id": 1},
            {"version": 0},
            {"version": True},
            {"version": "1"},
            {"authorization_tier": -1},
            {"authorization_tier": 4},
            {"authorization_tier": True},
            {"reversible": 1},
            {"destructive": "false"},
            {"blast_radius": "unbounded"},
            {"compensation_required": 1},
            {"compensation_available": None},
            {"allowed_themes": []},
            {"allowed_themes": "lab"},
            {"allowed_themes": ["lab", "lab"]},
            {"allowed_themes": ["Bad Theme"]},
            {"allowed_themes": [""]},
            {"allowed_themes": [1]},
            {"notes": 12},
        ]
        for update in cases:
            with self.subTest(update=update):
                raw = copy.deepcopy(valid)
                raw.update(update)
                with self.assertRaises(DestructionPolicyValidationError):
                    ActionProfile.from_mapping(raw)

        missing = copy.deepcopy(valid)
        missing.pop("allowed_themes")
        with self.assertRaises(DestructionPolicyValidationError):
            ActionProfile.from_mapping(missing)
        unknown = copy.deepcopy(valid)
        unknown["unexpected"] = True
        with self.assertRaises(DestructionPolicyValidationError):
            ActionProfile.from_mapping(unknown)
        with self.assertRaises(DestructionPolicyValidationError):
            ActionProfile.from_mapping([])

    def test_action_profile_coherence_invariants(self):
        cases = [
            raw_profile("X", authorization_tier=2, destructive=True,
                        compensation_required=True, compensation_available=True),
            raw_profile("X", authorization_tier=2, reversible=False,
                        compensation_required=True, compensation_available=True),
            raw_profile("X", authorization_tier=3, reversible=True,
                        destructive=False, compensation_required=True,
                        compensation_available=True),
            raw_profile("X", authorization_tier=0, compensation_required=True),
            raw_profile("X", authorization_tier=1, compensation_required=True),
            raw_profile("X", authorization_tier=2, compensation_required=False,
                        compensation_available=False),
            raw_profile("X", authorization_tier=2, compensation_required=True,
                        compensation_available=False),
            raw_profile("X", authorization_tier=2, compensation_required=False,
                        compensation_available=True),
            raw_profile("X", authorization_tier=0, blast_radius="single_target"),
            raw_profile("X", authorization_tier=1, blast_radius="none"),
            raw_profile("X", authorization_tier=0, compensation_available=True),
            raw_profile("X", authorization_tier=0, reversible=False,
                        compensation_required=False),
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(DestructionPolicyValidationError):
                    ActionProfile.from_mapping(raw)

        tier3_irreversible = raw_profile(
            "X",
            authorization_tier=3,
            reversible=False,
            destructive=False,
            compensation_required=True,
            compensation_available=False,
            blast_radius="target_set",
        )
        profile = ActionProfile.from_mapping(tier3_irreversible)
        self.assertEqual(profile.authorization_tier, 3)
        self.assertFalse(profile.reversible)

    def test_policy_document_validation_is_strict(self):
        valid = raw_profile("SCAN")
        corrupt_docs = [
            [],
            raw_policy({"SCAN": valid}, schema_version=2),
            raw_policy({"SCAN": valid}, schema_version=True),
            raw_policy({"SCAN": valid}, version=""),
            raw_policy({"SCAN": valid}, version="x" * 65),
            raw_policy({"SCAN": valid}, version=1),
            raw_policy({}),
            raw_policy([]),
            raw_policy({"SCAN": valid}, extra=True),
            raw_policy({"SCAN": valid, "scan": valid}),
            raw_policy({"scan": valid}),
            raw_policy({"SCAN": raw_profile("PROBE")}),
            raw_policy({"SCAN": []}),
            raw_policy({"SCAN": valid}) | {"profiles_missing": {}},
        ]
        for raw in corrupt_docs:
            with self.subTest(raw=raw):
                with self.assertRaises(DestructionPolicyValidationError):
                    DestructionPolicy.from_mapping(raw)

        missing = raw_policy({"SCAN": valid})
        missing.pop("schema_version")
        with self.assertRaises(DestructionPolicyValidationError):
            DestructionPolicy.from_mapping(missing)

    def test_loader_errors_and_environment_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                load_destruction_policy(root / "missing.json")

            invalid = root / "invalid.json"
            invalid.write_text("{not json", encoding="utf-8")
            with self.assertRaises(DestructionPolicyLoadError):
                load_destruction_policy(invalid)

            duplicate = root / "duplicate.json"
            duplicate.write_text(
                '{"schema_version":1,"version":"0.1.0","profiles":{'
                '"SCAN":{},"SCAN":{}}}',
                encoding="utf-8",
            )
            with self.assertRaises(DestructionPolicyValidationError):
                load_destruction_policy(duplicate)

            wrong_root = root / "array.json"
            wrong_root.write_text("[]", encoding="utf-8")
            with self.assertRaises(DestructionPolicyValidationError):
                load_destruction_policy(wrong_root)

            valid = root / "valid.json"
            valid.write_text(json.dumps(raw_policy({"SCAN": raw_profile("SCAN")})), encoding="utf-8")
            self.addCleanup(clear_destruction_policy_cache)
            with mock.patch.dict(
                os.environ, {"PENTX_DESTRUCTION_POLICY": str(valid)}, clear=False
            ):
                loaded = load_destruction_policy()
            self.assertEqual(loaded.action_ids, ("SCAN",))

            with mock.patch.object(Path, "read_text", side_effect=OSError("boom")):
                with self.assertRaises(DestructionPolicyLoadError):
                    load_destruction_policy(valid)

    def test_default_cache_and_stat_failure_are_safe(self):
        clear_destruction_policy_cache()
        self.addCleanup(clear_destruction_policy_cache)
        first = default_destruction_policy()
        second = default_destruction_policy()
        self.assertIs(first, second)
        clear_destruction_policy_cache()
        self.assertIsNot(first, default_destruction_policy())

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PENTX_DESTRUCTION_POLICY", None)
            with mock.patch.object(Path, "stat", side_effect=OSError("denied")):
                with self.assertRaises(DestructionPolicyLoadError):
                    load_destruction_policy()

    def test_validate_complete_and_require_complete(self):
        raw = default_raw_policy()
        raw["profiles"].pop("SCAN")
        policy = DestructionPolicy.from_mapping(raw)
        with self.assertRaises(DestructionPolicyValidationError) as caught:
            policy.validate_complete()
        self.assertIn("SCAN", str(caught.exception))
        with self.assertRaises(DestructionPolicyValidationError):
            policy.validate_complete(["PASSIVE", "SCAN"])
        self.assertIsNone(policy.validate_complete(["PASSIVE"]))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(DestructionPolicyValidationError):
                load_destruction_policy(path, require_complete=True)

        with mock.patch(
            "risk_policy.load_policy", side_effect=RuntimeError("no risk policy")
        ):
            with self.assertRaises(DestructionPolicyValidationError):
                policy.validate_complete()

    def test_coerce_and_module_level_helpers(self):
        default = default_destruction_policy()
        raw = raw_policy({"SCAN": raw_profile("SCAN")})
        from_mapping = coerce_destruction_policy(raw)
        self.assertEqual(from_mapping.action_ids, ("SCAN",))
        self.assertIs(coerce_destruction_policy(default), default)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            self.assertEqual(coerce_destruction_policy(path).action_ids, ("SCAN",))
            self.assertEqual(coerce_destruction_policy(str(path)).action_ids, ("SCAN",))

        class DuckPolicy:
            def profile_for(self, action):
                return default.profile_for(action)

        duck = DuckPolicy()
        self.assertIs(coerce_destruction_policy(duck), duck)
        with self.assertRaises(DestructionPolicyError):
            coerce_destruction_policy(123)
        with self.assertRaises(DestructionPolicyError):
            coerce_destruction_policy(object())

        self.assertEqual(profile_for_action("SCAN").authorization_tier, 1)
        self.assertEqual(authorization_tier_for("SCAN"), 1)
        self.assertEqual(get_profile("SCAN").action_id, "SCAN")
        self.assertEqual(tier_for_action("SCAN"), 1)
        self.assertEqual(load_policy().version, "0.1.0")


class DestructionPolicyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def write_policy(self, raw, name="policy.json"):
        path = self.root / name
        path.write_text(json.dumps(raw), encoding="utf-8")
        return load_destruction_policy(path)

    def make_gate(self, *, policy=None, grant=None, max_tier=3):
        policy = policy or load_destruction_policy()
        mandate = fixture_mandate(
            policy_hash=compute_policy_hash(destruction_policy=policy),
            tier_limits={"max_tier": max_tier},
        )
        return RiskGate(
            manager=RiskManager(),
            operator_grant=grant or OperatorGrant(floor="Low", cap="Critical"),
            audit=GateAudit(self.root / "gate-audit.jsonl"),
            approval_ledger_path=str(self.root / "approvals.jsonl"),
            mandate=mandate,
            mandate_key=FIXTURE_KEY,
            destruction_policy=policy,
        )

    def hardened_scan_policy(self):
        raw = default_raw_policy()
        raw["profiles"]["SCAN"].update(
            {
                "authorization_tier": 2,
                "compensation_required": True,
                "compensation_available": True,
            }
        )
        return raw

    def test_execution_policy_helpers_use_authoritative_profiles(self):
        policy = load_destruction_policy()
        self.assertEqual(authorization_tier_for_action("SCAN"), 1)
        self.assertEqual(authorization_tier_for_action("PERSISTENCE", policy), 3)
        with self.assertRaises(UnknownActionProfileError):
            authorization_tier_for_action("UNKNOWN_ACTION")
        self.assertEqual(impact_for_action("SCAN", policy), ImpactClass.REVERSIBLE)
        self.assertEqual(impact_for_action("DOS", policy), ImpactClass.CATASTROPHIC)
        self.assertEqual(
            impact_for_action("PERSISTENCE", policy), ImpactClass.IRREVERSIBLE
        )

        raw = raw_policy(
            {
                "SCAN": raw_profile(
                    "SCAN",
                    authorization_tier=2,
                    compensation_required=True,
                    compensation_available=True,
                )
            }
        )
        custom = DestructionPolicy.from_mapping(raw)
        self.assertEqual(impact_for_action("SCAN", custom), ImpactClass.DEGRADING)

        raw_global = raw_policy(
            {
                "SCAN": raw_profile(
                    "SCAN",
                    authorization_tier=3,
                    reversible=False,
                    destructive=True,
                    blast_radius="global",
                    compensation_required=True,
                    compensation_available=False,
                )
            }
        )
        self.assertEqual(
            impact_for_action("SCAN", DestructionPolicy.from_mapping(raw_global)),
            ImpactClass.CATASTROPHIC,
        )
        raw_irreversible = raw_policy(
            {
                "SCAN": raw_profile(
                    "SCAN",
                    authorization_tier=3,
                    reversible=False,
                    destructive=True,
                    blast_radius="target_set",
                    compensation_required=True,
                    compensation_available=True,
                )
            }
        )
        self.assertEqual(
            impact_for_action(
                "SCAN", DestructionPolicy.from_mapping(raw_irreversible)
            ),
            ImpactClass.IRREVERSIBLE,
        )
        with self.assertRaises(UnknownActionProfileError):
            impact_for_action("UNKNOWN_ACTION", custom)

    def test_registry_and_cards_expose_profiles_without_breaking_custom_cards(self):
        registry = ActionRegistry()
        action = registry.get("recon.surface")
        self.assertEqual(action.destruction_profile.authorization_tier, 1)
        self.assertEqual(action.profile().action_id, "SCAN")
        self.assertEqual(
            registry.profile_for("exploit.validate").authorization_tier, 2
        )
        self.assertEqual(
            registry.destruction_profile("vuln.assess").action_id, "VALIDATE"
        )
        with self.assertRaises(UnknownActionProfileError):
            registry.profile_for("missing.action")

        card = TechniqueCard.from_action(action)
        self.assertEqual(card.destruction_profile.authorization_tier, 1)
        self.assertEqual(card.resolve_destruction_profile().action_id, "SCAN")
        payload = card.to_dict()
        self.assertEqual(payload["destruction_profile"]["action_id"], "SCAN")

        custom_spec = ActionSpec("custom.action", 1, "NOT_REAL", "custom")
        self.assertIsNone(custom_spec.destruction_profile)
        with self.assertRaises(UnknownActionProfileError):
            custom_spec.profile()
        custom_card = TechniqueCard.from_action(custom_spec)
        self.assertIsNone(custom_card.destruction_profile)
        self.assertNotIn("destruction_profile", custom_card.to_dict())
        with self.assertRaises(UnknownActionProfileError):
            custom_card.resolve_destruction_profile()

        direct_card = TechniqueCard(
            technique_id="custom.card",
            name="Custom",
            domain="web",
            phase=1,
            action_id="custom.action",
            risk_action="DATA_READ",
        )
        self.assertIsNone(direct_card.destruction_profile)
        self.assertIn("technique_id", direct_card.to_dict())

    def test_planner_uses_policy_tier_and_rejects_unknown_actions(self):
        state = SimpleNamespace(
            target="https://example.com", completed_actions=[], safe_mode=False,
            no_exploit=False,
        )
        default_plan = Planner().plan(state)
        self.assertEqual(default_plan.action_id, "recon.surface")
        self.assertEqual(default_plan.tier, 1)
        self.assertEqual(
            Planner._tier_for_action(ActionSpec("x", 1, "PASSIVE", "x")), 0
        )
        self.assertEqual(
            Planner._tier_for_action(ActionSpec("x", 1, "EXPLOIT_RCE", "x")), 2
        )
        with self.assertRaises(UnknownActionProfileError):
            Planner._tier_for_action(ActionSpec("x", 1, "NOT_REAL", "x"))

        custom = self.write_policy(self.hardened_scan_policy())
        hardened_plan = Planner(destruction_policy=custom).plan(state)
        self.assertEqual(hardened_plan.action_id, "recon.surface")
        self.assertEqual(hardened_plan.tier, 2)
        self.assertGreater(hardened_plan.expected_cost, default_plan.expected_cost)

        unknown_registry = ActionRegistry(
            [ActionSpec("unknown.action", 1, "NOT_REAL", "unknown")]
        )
        self.assertIsNone(
            Planner(unknown_registry, destruction_policy=custom).plan(state)
        )
        mixed_registry = ActionRegistry(
            [
                ActionSpec("unknown.action", 1, "NOT_REAL", "unknown"),
                ActionSpec("known.action", 1, "SCAN", "known"),
            ]
        )
        mixed = Planner(mixed_registry, destruction_policy=custom).plan(state)
        self.assertEqual(mixed.action_id, "known.action")
        rejected = [
            item
            for item in mixed.alternatives
            if item.action_id == "unknown.action"
        ]
        self.assertEqual(rejected[0].reason_rejected, "destruction_profile_missing")

    def test_gate_uses_profiles_unknown_actions_and_missing_profiles_fail_closed(self):
        gate = self.make_gate()
        decision = gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(decision.status, GateStatus.ALLOW)
        self.assertEqual(decision.authorization_tier, 1)
        self.assertEqual(decision.destruction_profile.action_id, "SCAN")
        self.assertEqual(decision.to_dict()["authorization_tier"], 1)
        self.assertEqual(
            decision.to_dict()["destruction_profile"]["authorization_tier"], 1
        )
        audit = json.loads(gate.audit.path.read_text().splitlines()[-1])
        self.assertEqual(audit["authorization_tier"], 1)

        unknown = gate.evaluate("UNKNOWN_ACTION", "RECON", target="example.com")
        self.assertEqual(unknown.status, GateStatus.DENY)
        self.assertFalse(unknown.allowed)
        self.assertEqual(unknown.reason_code, "unknown_action")
        self.assertEqual(unknown.authorization_source, "destruction_policy_denied")
        self.assertIsNone(unknown.authorization_tier)
        self.assertIsNone(unknown.destruction_profile)

        raw = default_raw_policy()
        raw["profiles"].pop("SCAN")
        missing_policy = self.write_policy(raw, "missing.json")
        missing_gate = self.make_gate(policy=missing_policy)
        missing = missing_gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(missing.status, GateStatus.DENY)
        self.assertEqual(missing.reason_code, "destruction_profile_missing")
        self.assertEqual(
            missing.authorization_source, "destruction_policy_denied"
        )
        self.assertIn("SCAN", " ".join(missing.reasons))

    def test_gate_applies_policy_tier_to_max_tier_and_profile_selection(self):
        custom = self.write_policy(self.hardened_scan_policy())
        self.assertEqual(action_tier_for("SCAN", custom), 2)
        self.assertNotEqual(
            compute_policy_hash(destruction_policy=custom), compute_policy_hash()
        )

        denied_gate = self.make_gate(policy=custom, max_tier=1)
        denied = denied_gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.authorization_source, "tier_denied")
        self.assertEqual(denied.authorization_tier, 2)
        self.assertIn("exceeds mandate max_tier 1", " ".join(denied.reasons))

        allowed_gate = self.make_gate(policy=custom, max_tier=2)
        allowed = allowed_gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(allowed.status, GateStatus.ALLOW)
        self.assertEqual(allowed.authorization_tier, 2)
        self.assertEqual(allowed.profile.tier, "Medium")
        self.assertEqual(allowed_gate.policy_hash, compute_policy_hash(destruction_policy=custom))

        capped_gate = self.make_gate(
            policy=custom,
            grant=OperatorGrant(floor="Low", cap="Low"),
            max_tier=2,
        )
        capped = capped_gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertEqual(capped.status, GateStatus.ALLOW)
        self.assertEqual(capped.profile.tier, "Low")
        self.assertLessEqual(capped.level, 2.9)

    def test_gate_rejects_corrupt_explicit_policy(self):
        with self.assertRaises(DestructionPolicyValidationError):
            RiskGate(
                manager=RiskManager(),
                destruction_policy={"schema_version": 1},
                audit=GateAudit(self.root / "bad.jsonl"),
                approval_ledger_path=str(self.root / "bad-approvals.jsonl"),
                mandate=fixture_mandate(),
                mandate_key=FIXTURE_KEY,
            )

    def test_gate_tier3_path_still_requires_ephemeral_attestation(self):
        gate = self.make_gate(max_tier=3)
        decision = gate.evaluate("PERSISTENCE", "PERSISTENCE", target="example.com")
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "tier_denied")
        self.assertEqual(decision.authorization_tier, 3)
        self.assertEqual(decision.destruction_profile.action_id, "PERSISTENCE")


if __name__ == "__main__":
    unittest.main()
