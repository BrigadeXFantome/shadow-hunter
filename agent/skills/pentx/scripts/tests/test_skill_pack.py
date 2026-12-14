#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_registry import ActionRegistry, ActionSpec
from skill_pack import SkillPack, SkillPackRegistry
from technique_card import TechniqueCard


class SkillPackTests(unittest.TestCase):
    def setUp(self):
        self.registry = ActionRegistry()
        self.packs = SkillPackRegistry(self.registry)

    def test_default_is_core_only(self):
        self.assertEqual(self.packs.resolve([]), ["core"])
        cards = self.packs.cards_for([])
        self.assertEqual(
            [card.technique_id for card in cards],
            [
                "recon.surface",
                "scan.discovery",
                "vuln.assess",
                "exploit.validate",
                "report.generate",
            ],
        )

    def test_web_pack_includes_core_and_web_cards(self):
        resolved = self.packs.resolve(["web"])
        self.assertEqual(resolved, ["core", "web"])
        cards = self.packs.cards_for(resolved)
        ids = {card.technique_id for card in cards}
        self.assertIn("recon.surface", ids)
        self.assertIn("web.http_surface", ids)
        self.assertIn("web.tls_posture", ids)
        self.assertIn("web.auth_flow", ids)
        self.assertNotIn("api.schema", ids)

    def test_all_packs_are_available_and_unique(self):
        cards = self.packs.cards_for(["all"])
        ids = [card.technique_id for card in cards]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(
            self.packs.resolve(["all"]),
            ["core", "web", "api", "cloud", "infrastructure"],
        )
        self.assertGreaterEqual(len(cards), 13)

    def test_unknown_pack_is_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            self.packs.resolve(["does-not-exist"])
        self.assertIn("unknown skill pack", str(ctx.exception))
        self.assertIn("web", str(ctx.exception))

    def test_duplicate_pack_is_rejected(self):
        pack = SkillPack("web", "Web", "duplicate")
        with self.assertRaises(ValueError):
            SkillPackRegistry(self.registry, [pack, pack])

    def test_core_uses_custom_registry_actions(self):
        registry = ActionRegistry(
            [ActionSpec("custom.action", 1, "SCAN", "Custom action")]
        )
        packs = SkillPackRegistry(registry)
        cards = packs.cards_for(["core"])
        self.assertEqual([card.action_id for card in cards], ["custom.action"])

    def test_custom_default_pack_without_core_resolves(self):
        packs = SkillPackRegistry(
            self.registry,
            [SkillPack("special", "Special", "Custom default", default=True)],
        )

        self.assertEqual(packs.resolve([]), ["special"])

    def test_cards_for_skips_actions_missing_from_registry(self):
        registry = ActionRegistry(
            [ActionSpec("custom.action", 1, "SCAN", "Custom action")]
        )
        missing = TechniqueCard(
            technique_id="missing.card",
            name="Missing action",
            domain="custom",
            phase=1,
            action_id="missing.action",
            risk_action="SCAN",
        )
        packs = SkillPackRegistry(
            registry,
            [
                SkillPack("core", "Core", "Empty core"),
                SkillPack("web", "Web", "Missing action", cards=(missing,)),
            ],
        )

        self.assertEqual(packs.cards_for(["web"]), [])

    def test_describe_exposes_default_and_techniques(self):
        rows = self.packs.describe()
        core = {row["pack_id"]: row for row in rows}["core"]
        self.assertTrue(core["default"])
        self.assertIn("recon.surface", core["techniques"])
        web = {row["pack_id"]: row for row in rows}["web"]
        self.assertFalse(web["default"])
        self.assertIn("web.auth_flow", web["techniques"])


if __name__ == "__main__":
    unittest.main()
