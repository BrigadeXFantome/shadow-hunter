#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_registry import ActionRegistry, ActionSpec
from target_profile import ServiceEndpoint, TargetProfile
from technique_card import (
    DEFAULT_TECHNIQUE_CARDS,
    TechniqueCard,
    cards_by_domain,
    catalog_for_registry,
)


class TechniqueCardTests(unittest.TestCase):
    def test_default_catalog_matches_registry_order(self):
        registry = ActionRegistry()
        cards = catalog_for_registry(registry)

        self.assertEqual(
            [card.action_id for card in cards],
            [action.action_id for action in registry.all()],
        )
        self.assertEqual(len(DEFAULT_TECHNIQUE_CARDS), 5)
        self.assertEqual(cards[0].technique_id, "recon.surface")
        self.assertEqual(cards[0].domain, "discovery")
        self.assertTrue(cards[-1].terminal)
        self.assertEqual(cards[-1].domain, "reporting")

    def test_profile_signals_gate_a_card(self):
        wordpress = TargetProfile(
            target="https://example.com",
            host="example.com",
            scheme="https",
            technologies=["wordpress", "php"],
            auth_surfaces=["login"],
            services=[ServiceEndpoint("example.com", 443, service="https", tls=True)],
        )
        card = TechniqueCard(
            technique_id="web.wordpress",
            name="WordPress validation",
            domain="web",
            phase=3,
            action_id="vuln.assess",
            risk_action="VALIDATE",
            target_signals=("tech:wordpress", "auth"),
        )

        self.assertTrue(card.applicable(wordpress))
        self.assertFalse(
            card.applicable(
                TargetProfile(target="https://other.test", host="other.test")
            )
        )
        self.assertTrue(card.signal_matches(wordpress, "service:https"))
        self.assertTrue(card.signal_matches(wordpress, "tls"))
        self.assertTrue(card.signal_matches(wordpress, "scheme:https"))
        self.assertFalse(card.signal_matches(wordpress, "tech:drupal"))

    def test_required_capabilities_must_all_match(self):
        profile = TargetProfile(
            target="https://example.com",
            host="example.com",
            capabilities=["sqli", "data_read"],
        )
        card = TechniqueCard(
            technique_id="web.sqli.dump",
            name="SQLi data proof",
            domain="injection",
            phase=4,
            action_id="exploit.validate",
            risk_action="DATA_READ",
            required_capabilities=("sqli", "data_read"),
        )

        self.assertTrue(card.applicable(profile))
        card = TechniqueCard(
            technique_id="web.sqli.rce",
            name="SQLi to RCE",
            domain="injection",
            phase=4,
            action_id="exploit.validate",
            risk_action="EXPLOIT_OTHER",
            required_capabilities=("sqli", "rce"),
        )
        self.assertFalse(card.applicable(profile))

    def test_custom_action_gets_a_generic_card(self):
        action = ActionSpec(
            "custom.action",
            2,
            "SCAN",
            "Custom phase action",
            requires_confirmed=True,
        )
        card = TechniqueCard.from_action(action)

        self.assertEqual(card.technique_id, "custom.action")
        self.assertEqual(card.domain, "custom")
        self.assertTrue(card.requires_confirmed)
        self.assertIn("custom", card.tags)

    def test_cards_group_by_domain(self):
        groups = cards_by_domain(DEFAULT_TECHNIQUE_CARDS)

        self.assertEqual(
            [card.action_id for card in groups["discovery"]],
            ["recon.surface", "scan.discovery"],
        )
        self.assertEqual(
            [card.action_id for card in groups["validation"]],
            ["vuln.assess"],
        )

    def test_invalid_cards_are_rejected(self):
        with self.assertRaises(ValueError):
            TechniqueCard("", "x", "web", 1, "a", "SCAN")
        with self.assertRaises(ValueError):
            TechniqueCard("x", "x", "", 1, "a", "SCAN")
        with self.assertRaises(ValueError):
            TechniqueCard("x", "x", "web", 1, "", "SCAN")
        with self.assertRaises(ValueError):
            TechniqueCard(
                "x", "x", "web", 0, "a", "SCAN", terminal=True
            )


if __name__ == "__main__":
    unittest.main()
