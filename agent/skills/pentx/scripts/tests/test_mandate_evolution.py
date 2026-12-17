#!/usr/bin/env python3
import copy
import io
import json
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pentx
from _gate_fixtures import FIXTURE_KEY, fixture_mandate, write_fixture_key, write_fixture_mandate
from mandate import MandateError, MandateMalformed, load_mandate, verify_mandate
from mandate_evolution import (
    AmendmentStore,
    apply_amendment,
    authorize_amendment,
    auto_approval_decision,
    propose_budget_adjustment,
    propose_from_discovery,
    propose_scope_exclusion,
    propose_scope_extension,
    propose_tier_escalation,
    reject_amendment,
    resolve_amendments_path,
)
from scope_resolver import ScopeResolver


AUTONOMY_OFF = {
    "mode": "auto_pilot",
    "auto_approval": {
        "scope_extension_within_root": False,
        "tier_escalation_within_max": False,
        "budget_adjustment_within_20_percent": False,
    },
}
AUTONOMY_ON = {
    "mode": "auto_pilot",
    "auto_approval": {
        "scope_extension_within_root": True,
        "tier_escalation_within_max": True,
        "budget_adjustment_within_20_percent": True,
    },
}


class MandateEvolutionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.key_path = write_fixture_key(self.root / "mandate.key")
        self.mandate_path = self.root / "mandate.json"

    def mandate(self, **overrides):
        return fixture_mandate(**overrides)

    def test_scope_extension_resigns_persists_and_records_history(self):
        write_fixture_mandate(
            self.mandate_path,
            autonomy={"mode": "co_pilot", "auto_approval": {}},
            scope_exclusions=["skip.test"],
        )
        raw = load_mandate(self.mandate_path)
        proposal = propose_scope_extension(
            raw,
            "https://new.test/path",
            mode="active",
            justification="discovered during recon",
            notes="external host",
            evidence={"source": "dns"},
            now="2026-01-02T00:00:00Z",
        )

        self.assertEqual(proposal["type"], "scope_extension")
        self.assertTrue(proposal["amendment_id"].startswith("amd_"))
        self.assertEqual(proposal["status"], "proposed")
        self.assertEqual(proposal["target"], "new.test")
        self.assertEqual(proposal["diff"]["scope_roots"]["add"][0]["value"], "new.test")
        self.assertEqual(proposal["diff"]["scope_roots"]["add"][0]["notes"], "external host")

        store = AmendmentStore(mandate_path=self.mandate_path)
        store.add(proposal)
        stored = store.get(proposal["amendment_id"])
        self.assertEqual(stored["amendment_id"], proposal["amendment_id"])
        self.assertEqual(len(store.list("proposed")), 1)

        approved = authorize_amendment(
            raw,
            stored,
            decided_by="operator",
            reason="approved for objective",
            now="2026-01-02T00:01:00Z",
        )
        signed = apply_amendment(
            raw,
            approved,
            key_path=self.key_path,
            persist_path=self.mandate_path,
            now="2026-01-02T00:02:00Z",
        )
        stored = store.update(signed["amendments"][-1])
        self.assertEqual(stored["status"], "applied")
        self.assertEqual(store.list("applied")[0]["amendment_id"], proposal["amendment_id"])
        self.assertEqual(store.list("rejected"), [])

        self.assertNotEqual(signed["nonce"], raw["nonce"])
        self.assertEqual([r["value"] for r in signed["scope_roots"]][-1], "new.test")
        self.assertEqual(len(signed["amendments"]), 1)
        saved = load_mandate(self.mandate_path)
        self.assertEqual(saved["nonce"], signed["nonce"])
        self.assertEqual(stat.S_IMODE(self.mandate_path.stat().st_mode), 0o600)
        verify_mandate(
            saved,
            key_path=self.key_path,
            now="2026-01-02T00:03:00Z",
            policy_hash=saved["policy_hash"],
        )

        resolver = ScopeResolver.from_mandate(signed, allow_unresolved=True)
        self.assertTrue(
            resolver.resolve("new.test", action="SCAN", active=True, tier=0).allowed
        )
        self.assertFalse(
            resolver.resolve("skip.test", action="SCAN", active=True, tier=0).allowed
        )

    def test_scope_proposal_validation(self):
        raw = self.mandate(scope_exclusions=["skip.test"])
        with self.assertRaises(MandateMalformed):
            propose_scope_extension(raw, "example.com", justification="dup")
        with self.assertRaises(MandateMalformed):
            propose_scope_extension(raw, "skip.test", justification="excluded")
        with self.assertRaises(MandateMalformed):
            propose_scope_extension(raw, "new.test", justification=" ")
        with self.assertRaises(MandateMalformed):
            propose_scope_extension(raw, "", justification="empty")
        with self.assertRaises(MandateMalformed):
            propose_scope_extension(raw, "new.test", mode="mystery", justification="bad mode")
        with self.assertRaises(MandateMalformed):
            propose_scope_extension(raw, "bad host !!", justification="bad root")

    def test_object_scope_exclusion_is_validated_and_preserved(self):
        raw = self.mandate(
            scope_exclusions=[{"value": "skip.test", "reason": "operator quarantine"}]
        )
        proposal = propose_scope_exclusion(raw, "other.test", reason="retired")
        approved = authorize_amendment(raw, proposal, decided_by="operator")
        changed = apply_amendment(
            raw,
            approved,
            key_path=self.key_path,
            now="2026-01-02T00:00:00Z",
        )
        self.assertEqual(
            changed["scope_exclusions"],
            [{"value": "skip.test", "reason": "operator quarantine"}, "other.test"],
        )

    def test_ephemeral_addition_and_exclusion_apply(self):
        raw = self.mandate(autonomy=AUTONOMY_ON)
        ephemeral = propose_scope_extension(
            raw,
            "ephemeral.example.com",
            ephemeral=True,
            justification="temporary foothold validation",
        )
        self.assertEqual(ephemeral["type"], "ephemeral_addition")
        root = ephemeral["diff"]["scope_roots"]["add"][0]
        self.assertTrue(root["ephemeral"])
        self.assertEqual(root["mode"], "active")

        exclusion = propose_scope_exclusion(
            raw,
            "skip.test",
            reason="operator quarantine",
        )
        self.assertEqual(exclusion["type"], "scope_exclusion")
        self.assertEqual(exclusion["diff"], {"scope_exclusions": {"add": ["skip.test"]}})

        approved_ephemeral = authorize_amendment(raw, ephemeral, decided_by="auto")
        changed = apply_amendment(
            raw,
            approved_ephemeral,
            key_path=self.key_path,
            now="2026-01-02T00:00:00Z",
        )
        approved_exclusion = authorize_amendment(changed, exclusion, decided_by="auto")
        changed = apply_amendment(
            changed,
            approved_exclusion,
            key_path=self.key_path,
            now="2026-01-02T00:01:00Z",
        )
        self.assertIn("skip.test", changed["scope_exclusions"])
        self.assertEqual(
            [x["value"] for x in changed["scope_roots"] if x.get("ephemeral")],
            ["ephemeral.example.com"],
        )
        with self.assertRaises(MandateMalformed):
            propose_scope_exclusion(changed, "skip.test")

    def test_tier_and_budget_proposals_and_apply(self):
        raw = self.mandate(
            tier_limits={"max_tier": 1},
            budget={"requests": 100, "concurrency": 2, "detection_score_max": 0.5},
            autonomy=AUTONOMY_ON,
        )
        tier = propose_tier_escalation(raw, 3, justification="pivot to tier 3")
        self.assertEqual(tier["type"], "tier_escalation")
        self.assertEqual(tier["diff"]["tier_limits"]["max_tier"], {"from": 1, "to": 3})

        budget = propose_budget_adjustment(
            raw,
            requests=115,
            concurrency=2,
            detection_score_max=0.6,
            justification="larger discovered surface",
        )
        self.assertEqual(budget["type"], "budget_adjustment")
        self.assertNotIn("concurrency", budget["diff"]["budget"])
        self.assertEqual(budget["diff"]["budget"]["requests"], {"from": 100, "to": 115})
        self.assertEqual(
            budget["diff"]["budget"]["detection_score_max"], {"from": 0.5, "to": 0.6}
        )

        changed = apply_amendment(
            raw,
            authorize_amendment(raw, tier),
            key_path=self.key_path,
            now="2026-01-02T00:00:00Z",
        )
        changed = apply_amendment(
            changed,
            authorize_amendment(changed, budget),
            key_path=self.key_path,
            now="2026-01-02T00:01:00Z",
        )
        self.assertEqual(changed["tier_limits"]["max_tier"], 3)
        self.assertEqual(changed["budget"]["requests"], 115)
        self.assertEqual(changed["budget"]["concurrency"], 2)
        verify_mandate(
            changed,
            key_path=self.key_path,
            now="2026-01-02T00:02:00Z",
            policy_hash=changed["policy_hash"],
        )

    def test_tier_and_budget_validation(self):
        raw = self.mandate(
            tier_limits={"max_tier": 2},
            budget={"requests": 100, "concurrency": 2, "detection_score_max": 0.5},
        )
        for bad_tier in (2, 1, 4, -1, True, "x"):
            with self.subTest(bad_tier=bad_tier):
                with self.assertRaises(MandateMalformed):
                    propose_tier_escalation(raw, bad_tier, justification="why")
        for kwargs in (
            {},
            {"requests": 100},
            {"requests": 0},
            {"concurrency": 0},
            {"concurrency": True},
            {"detection_score_max": 1.5},
            {"detection_score_max": -0.1},
            {"detection_score_max": True},
            {"requests": "x"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(MandateMalformed):
                    propose_budget_adjustment(raw, justification="why", **kwargs)

    def test_auto_approval_policy_decisions(self):
        co_pilot = self.mandate(
            tier_limits={"max_tier": 0},
            budget={"requests": 100, "concurrency": 2, "detection_score_max": 0.5},
            autonomy={"mode": "co_pilot", "auto_approval": AUTONOMY_ON["auto_approval"]},
        )
        inside = propose_scope_extension(co_pilot, "api.example.com", justification="discovered")
        decision, reason = auto_approval_decision(co_pilot, inside)
        self.assertFalse(decision)
        self.assertIn("co_pilot", reason)

        off = self.mandate(
            tier_limits={"max_tier": 0},
            budget={"requests": 100, "concurrency": 2, "detection_score_max": 0.5},
            autonomy=AUTONOMY_OFF,
        )
        for proposal in (
            inside,
            propose_tier_escalation(off, 2, justification="tier"),
            propose_budget_adjustment(off, requests=110, justification="budget"),
        ):
            ok, reason = auto_approval_decision(off, proposal)
            self.assertFalse(ok)
            self.assertIn("disabled", reason)

        on = self.mandate(
            tier_limits={"max_tier": 0},
            budget={"requests": 100, "concurrency": 2, "detection_score_max": 0.5},
            autonomy=AUTONOMY_ON,
        )
        ok, reason = auto_approval_decision(on, inside)
        self.assertTrue(ok)
        self.assertIn("existing authorized root", reason)

        outside = propose_scope_extension(on, "outside.test", justification="outside")
        ok, reason = auto_approval_decision(on, outside)
        self.assertFalse(ok)
        self.assertIn("outside existing authorized roots", reason)

        excluded = {
            "type": "scope_extension",
            "diff": {"scope_roots": {"add": [{"value": "skip.test"}]}},
        }
        on_excluded = self.mandate(scope_exclusions=["skip.test"], autonomy=AUTONOMY_ON)
        ok, reason = auto_approval_decision(on_excluded, excluded)
        self.assertFalse(ok)
        self.assertIn("excluded", reason)

        exclusion = propose_scope_exclusion(on, "skip.test")
        ok, reason = auto_approval_decision(on, exclusion)
        self.assertTrue(ok)
        self.assertIn("narrows", reason)

        tier = propose_tier_escalation(on, 2, justification="tier")
        ok, reason = auto_approval_decision(on, tier)
        self.assertTrue(ok)
        self.assertIn("ceiling", reason)

        budget_ok = propose_budget_adjustment(on, requests=120, justification="budget")
        self.assertTrue(auto_approval_decision(on, budget_ok)[0])
        budget_high = propose_budget_adjustment(on, requests=121, justification="budget")
        ok, reason = auto_approval_decision(on, budget_high)
        self.assertFalse(ok)
        self.assertIn("20 percent", reason)
        budget_down = {"type": "budget_adjustment", "diff": {"budget": {"requests": {"from": 100, "to": 50}}}}
        self.assertTrue(auto_approval_decision(on, budget_down)[0])

        for malformed in (
            {},
            {"type": "scope_extension", "diff": "bad"},
            {"type": "scope_extension", "diff": {"scope_roots": "bad"}},
            {"type": "tier_escalation", "diff": {"tier_limits": "bad"}},
            {"type": "tier_escalation", "diff": {"tier_limits": {"max_tier": {"to": "x"}}}},
            {"type": "tier_escalation", "diff": {"tier_limits": {"max_tier": {"to": 9}}}},
            {"type": "budget_adjustment", "diff": "bad"},
            {"type": "budget_adjustment", "diff": {"budget": {"requests": "bad"}}},
            {"type": "budget_adjustment", "diff": {"budget": {"requests": {"from": "x", "to": 1}}}},
            {"type": "unknown", "diff": {}},
        ):
            with self.subTest(malformed=malformed):
                self.assertFalse(auto_approval_decision(on, malformed)[0])

    def test_discovery_turns_observations_into_deduplicated_proposals(self):
        raw = self.mandate(scope_exclusions=["skip.example.com"])
        observations = [
            "api.example.com",
            {"url": "https://new.test/path", "justification": "new endpoint", "evidence": {"port": 443}},
            {"host": "new.test", "justification": "duplicate"},
            {"host": "example.com"},
            {"host": "skip.example.com"},
            {"host": "bad host !!"},
            {"host": ""},
            42,
            {"target": "other.test"},
        ]
        proposals = propose_from_discovery(raw, observations, max_proposals=10)
        self.assertEqual([p["target"] for p in proposals], ["api.example.com", "new.test"])
        self.assertEqual(proposals[1]["justification"], "new endpoint")
        self.assertEqual(proposals[1]["evidence"], {"port": 443})
        self.assertIn("api.example.com", proposals[0]["justification"])

        limited = propose_from_discovery(raw, observations, max_proposals=1)
        self.assertEqual(len(limited), 1)
        self.assertEqual(propose_from_discovery(raw, [], max_proposals=5), [])

    def test_authorize_reject_and_apply_failure_paths(self):
        raw = self.mandate(autonomy={"mode": "co_pilot", "auto_approval": {}})
        proposal = propose_scope_extension(raw, "new.test", justification="new")
        with self.assertRaises(MandateMalformed):
            authorize_amendment(raw, proposal, decided_by="auto")

        rejected = reject_amendment(proposal, reason="not needed", decided_by="operator")
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual(rejected["reason"], "not needed")
        with self.assertRaises(MandateMalformed):
            authorize_amendment(raw, rejected)
        with self.assertRaises(MandateMalformed):
            reject_amendment(rejected, reason="again")

        with self.assertRaises(MandateMalformed):
            apply_amendment(raw, proposal, key_path=self.key_path)

        approved = authorize_amendment(raw, proposal, decided_by="operator", reason="ok")
        applied = apply_amendment(
            raw,
            approved,
            key_path=self.key_path,
            now="2026-01-02T00:00:00Z",
        )
        with self.assertRaises(MandateMalformed):
            apply_amendment(
                applied,
                approved,
                key_path=self.key_path,
                now="2026-01-02T00:01:00Z",
            )

        invalid_cases = [
            {"type": "scope_extension", "status": "approved", "diff": {"unknown": {}}},
            {"type": "scope_extension", "status": "approved", "diff": {"scope_roots": "bad"}},
            {"type": "scope_extension", "status": "approved", "diff": {"scope_roots": {"add": ["example.com"]}}},
            {"type": "scope_extension", "status": "approved", "diff": {"scope_roots": {"add": ["bad host !!"]}}},
            {"type": "scope_extension", "status": "approved", "diff": {"scope_exclusions": "bad"}},
            {"type": "tier_escalation", "status": "approved", "diff": {"tier_limits": "bad"}},
            {"type": "tier_escalation", "status": "approved", "diff": {"tier_limits": {"max_tier": {}}}},
            {"type": "tier_escalation", "status": "approved", "diff": {"tier_limits": {"max_tier": {"to": 9}}}},
            {"type": "budget_adjustment", "status": "approved", "diff": {"budget": "bad"}},
            {"type": "budget_adjustment", "status": "approved", "diff": {"budget": {"unknown": {"to": 1}}}},
            {"type": "budget_adjustment", "status": "approved", "diff": {"budget": {"requests": {}}}},
            {"type": "unknown", "status": "approved", "diff": {}},
        ]
        for index, bad in enumerate(invalid_cases):
            amendment = copy.deepcopy(proposal)
            amendment.update(bad)
            amendment["amendment_id"] = f"amd_bad_{index}"
            with self.subTest(bad=bad):
                with self.assertRaises(MandateMalformed):
                    apply_amendment(
                        raw,
                        amendment,
                        key_path=self.key_path,
                        now="2026-01-02T00:00:00Z",
                    )
        bad_id = authorize_amendment(raw, proposal)
        bad_id["amendment_id"] = ""
        with self.assertRaises(MandateMalformed):
            apply_amendment(raw, bad_id, key_path=self.key_path)
        bad_type = authorize_amendment(raw, proposal)
        bad_type["type"] = "unknown"
        with self.assertRaises(MandateMalformed):
            apply_amendment(raw, bad_type, key_path=self.key_path)
        with self.assertRaises(MandateError):
            apply_amendment(
                raw,
                authorize_amendment(raw, proposal),
                key=object(),
                now="2026-01-02T00:00:00Z",
            )

    def test_store_crud_permissions_and_corruption(self):
        store = AmendmentStore(mandate_path=self.mandate_path)
        self.assertEqual(store.path, resolve_amendments_path(self.mandate_path))
        self.assertEqual(store.load(), [])

        raw = self.mandate()
        proposal = propose_scope_extension(raw, "new.test", justification="new")
        added = store.add(proposal)
        self.assertEqual(added["amendment_id"], proposal["amendment_id"])
        self.assertEqual(stat.S_IMODE(store.path.stat().st_mode), 0o600)
        self.assertEqual(len(store.list()), 1)
        self.assertIsNone(store.get("missing"))
        with self.assertRaises(MandateMalformed):
            store.add(proposal)
        with self.assertRaises(MandateMalformed):
            store.add({"amendment_id": ""})

        rejected = reject_amendment(proposal, reason="no")
        store.update(rejected)
        self.assertEqual(store.get(proposal["amendment_id"])["status"], "rejected")
        with self.assertRaises(MandateMalformed):
            store.update({"amendment_id": "missing"})

        custom = AmendmentStore(self.root / "custom.json")
        custom.save([proposal])
        self.assertEqual(custom.load()[0]["amendment_id"], proposal["amendment_id"])

        store.path.write_text("{bad", encoding="utf-8")
        with self.assertRaises(MandateMalformed):
            store.load()
        store.path.write_text("{}", encoding="utf-8")
        with self.assertRaises(MandateMalformed):
            store.load()

    def run_cli(self, *argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = pentx.run_mandate_cli(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_amendment_lifecycle(self):
        write_fixture_mandate(
            self.mandate_path,
            tier_limits={"max_tier": 1},
            budget={"requests": 100, "concurrency": 2, "detection_score_max": 0.5},
            autonomy=AUTONOMY_ON,
        )
        common = ("--mandate-file", str(self.mandate_path))

        code, out, err = self.run_cli(
            "propose-extension",
            "api.example.com",
            "--justification",
            "discovered",
            *common,
            "--json",
        )
        self.assertEqual(code, 0, err)
        extension = json.loads(out)
        self.assertEqual(extension["type"], "scope_extension")

        code, out, err = self.run_cli(
            "propose-tier", "2", "--justification", "need tier 2", *common, "--json"
        )
        self.assertEqual(code, 0, err)
        tier = json.loads(out)

        code, out, err = self.run_cli(
            "propose-budget",
            "--requests",
            "110",
            "--justification",
            "more budget",
            *common,
            "--json",
        )
        self.assertEqual(code, 0, err)
        budget = json.loads(out)

        code, out, err = self.run_cli(
            "propose-exclude",
            "skip.test",
            "--reason",
            "quarantine",
            *common,
            "--json",
        )
        self.assertEqual(code, 0, err)
        exclusion = json.loads(out)

        code, out, err = self.run_cli("amendments", *common, "--status", "proposed", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(json.loads(out)), 4)
        code, out, err = self.run_cli("amendments", *common)
        self.assertEqual(code, 0, err)
        self.assertIn(extension["amendment_id"], out)
        self.assertIn("[proposed]", out)

        code, out, err = self.run_cli(
            "approve",
            extension["amendment_id"],
            "--key-file",
            str(self.key_path),
            "--reason",
            "approved",
            *common,
            "--json",
        )
        self.assertEqual(code, 0, err)
        approved = json.loads(out)
        self.assertEqual(approved["status"], "applied")
        self.assertEqual(approved["mandate_id"], "mnd_test_fixture")

        code, out, err = self.run_cli(
            "reject",
            exclusion["amendment_id"],
            "--reason",
            "not now",
            *common,
            "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "rejected")

        code, out, err = self.run_cli("history", *common, "--json")
        self.assertEqual(code, 0, err)
        history = json.loads(out)
        self.assertEqual([item["amendment_id"] for item in history], [extension["amendment_id"]])
        code, out, err = self.run_cli("history", *common)
        self.assertEqual(code, 0, err)
        self.assertIn(extension["amendment_id"], out)

        code, out, err = self.run_cli(
            "status",
            "--key-file",
            str(self.key_path),
            *common,
            "--json",
        )
        self.assertEqual(code, 0, err)
        status = json.loads(out)
        self.assertEqual(status["amendments_count"], 1)
        self.assertEqual(status["autonomy"]["mode"], "auto_pilot")

        # Tier and budget remain proposed until approved.
        for item in (tier, budget):
            code, out, err = self.run_cli(
                "approve",
                item["amendment_id"],
                "--key-file",
                str(self.key_path),
                *common,
                "--json",
            )
            self.assertEqual(code, 0, err)
        stored = load_mandate(self.mandate_path)
        self.assertEqual(stored["tier_limits"]["max_tier"], 2)
        self.assertEqual(stored["budget"]["requests"], 110)

    def test_cli_amendments_errors_and_empty_outputs(self):
        write_fixture_mandate(self.mandate_path)
        common = ("--mandate-file", str(self.mandate_path))

        code, out, err = self.run_cli("amendments", *common)
        self.assertEqual(code, 0, err)
        self.assertIn("No amendments.", out)
        code, out, err = self.run_cli("history", *common)
        self.assertEqual(code, 0, err)
        self.assertIn("No applied amendments.", out)

        for args in (
            ("approve", "missing", "--key-file", str(self.key_path), *common),
            ("reject", "missing", "--reason", "no", *common),
            ("propose-extension", "example.com", "--justification", "dup", *common),
            ("propose-tier", "4", "--justification", "bad", *common),
            ("propose-budget", "--requests", "0", "--justification", "bad", *common),
            ("propose-exclude", "bad host !!", *common),
        ):
            code, out, err = self.run_cli(*args)
            self.assertEqual(code, 1, args)
            self.assertIn("pentx mandate:", err)

        missing = self.root / "missing.json"
        code, out, err = self.run_cli("amendments", "--mandate-file", str(missing))
        self.assertEqual(code, 0)
        code, out, err = self.run_cli("history", "--mandate-file", str(missing))
        self.assertEqual(code, 1)
        code, out, err = self.run_cli(
            "propose-extension", "new.test", "--justification", "x", "--mandate-file", str(missing)
        )
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
