#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from coverage_matrix import CoverageMatrix, CoverageStatus
from target_profile import TargetProfile
from technique_card import DEFAULT_TECHNIQUE_CARDS, TechniqueCard


class CoverageMatrixTests(unittest.TestCase):
    def test_from_cards_marks_profile_inapplicable_techniques(self):
        card = TechniqueCard(
            technique_id="web.wordpress",
            name="WordPress validation",
            domain="web",
            phase=3,
            action_id="vuln.assess",
            risk_action="VALIDATE",
            target_signals=("tech:wordpress",),
        )
        matrix = CoverageMatrix.from_cards(
            [*DEFAULT_TECHNIQUE_CARDS, card],
            TargetProfile(target="https://example.com", host="example.com"),
        )

        self.assertEqual(
            matrix.status_for_technique("recon.surface"),
            CoverageStatus.UNCOVERED.value,
        )
        self.assertEqual(
            matrix.status_for_technique("web.wordpress"),
            CoverageStatus.NOT_APPLICABLE.value,
        )
        self.assertEqual(matrix.percent(), 0.0)

    def test_sync_state_maps_history_and_completed_actions(self):
        state = SimpleNamespace(
            action_history=[
                {"action_id": "recon.surface", "status": "completed", "attempts": 1},
                {"action_id": "scan.discovery", "status": "skipped", "attempts": 1,
                 "reason": "nmap skipped"},
                {"action_id": "vuln.assess", "status": "completed", "attempts": 2},
                {"action_id": "exploit.validate", "status": "blocked", "attempts": 1,
                 "reason": "approval required"},
            ],
            completed_actions=[
                "recon.surface",
                "scan.discovery",
                "vuln.assess",
            ],
        )
        matrix = CoverageMatrix.from_cards(DEFAULT_TECHNIQUE_CARDS).sync_state(
            state, DEFAULT_TECHNIQUE_CARDS
        )

        self.assertEqual(
            matrix.status_for_action("recon.surface"),
            CoverageStatus.COVERED.value,
        )
        self.assertEqual(
            matrix.status_for_action("scan.discovery"),
            CoverageStatus.NOT_APPLICABLE.value,
        )
        self.assertEqual(
            matrix.status_for_action("vuln.assess"),
            CoverageStatus.COVERED.value,
        )
        self.assertEqual(
            matrix.status_for_action("exploit.validate"),
            CoverageStatus.BLOCKED.value,
        )
        self.assertEqual(
            matrix.entry_for_action("vuln.assess").attempts,
            2,
        )
        self.assertTrue(matrix.available(
            next(card for card in DEFAULT_TECHNIQUE_CARDS
                 if card.action_id == "exploit.validate")
        ))
        self.assertFalse(matrix.available(
            next(card for card in DEFAULT_TECHNIQUE_CARDS
                 if card.action_id == "vuln.assess")
        ))

    def test_resume_completed_after_blocked_wins(self):
        state = SimpleNamespace(
            action_history=[
                {"action_id": "exploit.validate", "status": "blocked", "attempts": 1},
                {"action_id": "exploit.validate", "status": "completed", "attempts": 1},
            ],
            completed_actions=["exploit.validate"],
        )
        matrix = CoverageMatrix.from_cards(DEFAULT_TECHNIQUE_CARDS).sync_state(
            state, DEFAULT_TECHNIQUE_CARDS
        )

        self.assertEqual(
            matrix.status_for_action("exploit.validate"),
            CoverageStatus.COVERED.value,
        )
        self.assertEqual(
            matrix.entry_for_action("exploit.validate").attempts,
            2,
        )

    def test_packs_and_percent_exclude_not_applicable(self):
        card = TechniqueCard(
            technique_id="cloud.metadata",
            name="Cloud metadata",
            domain="cloud",
            phase=2,
            action_id="scan.discovery",
            risk_action="SCAN",
            target_signals=("tech:aws",),
        )
        matrix = CoverageMatrix.from_cards(
            [*DEFAULT_TECHNIQUE_CARDS, card],
            TargetProfile(target="https://example.com", host="example.com"),
        )
        matrix.mark("recon.surface", CoverageStatus.COVERED)
        matrix.mark("scan.discovery", CoverageStatus.COVERED)

        packs = matrix.packs()
        self.assertEqual(packs["discovery"]["covered"], 2)
        self.assertEqual(packs["discovery"]["percent"], 100.0)
        self.assertEqual(packs["cloud"]["not_applicable"], 1)
        self.assertNotIn("cloud.metadata", matrix.summary()["pending"])
        self.assertIn("vuln.assess", matrix.summary()["pending"])

    def test_mark_action_does_not_override_not_applicable(self):
        from target_profile import TargetProfile
        from technique_card import TechniqueCard

        shared = TechniqueCard(
            technique_id="web.auth_flow",
            name="Auth flow",
            domain="web",
            phase=3,
            action_id="vuln.assess",
            risk_action="VALIDATE",
            target_signals=("auth",),
        )
        profile = TargetProfile(target="https://example.com", host="example.com")
        matrix = CoverageMatrix.from_cards(DEFAULT_TECHNIQUE_CARDS + (shared,), profile)

        matrix.mark_action("vuln.assess", "covered", reason="generic validation")

        self.assertEqual(matrix.status_for_technique("vuln.assess"), "covered")
        self.assertEqual(matrix.status_for_technique("web.auth_flow"), "not_applicable")

    def test_round_trip_and_save(self):
        matrix = CoverageMatrix.from_cards(DEFAULT_TECHNIQUE_CARDS)
        matrix.mark(
            "recon.surface",
            CoverageStatus.COVERED,
            finding_keys=["example.com:443:web:sqli"],
            attempts=2,
        )

        with tempfile.TemporaryDirectory() as tempdir:
            path = Path(tempdir) / "coverage.json"
            matrix.save(path)
            raw = json.loads(path.read_text())
            loaded = CoverageMatrix.load(path)

        self.assertEqual(raw["version"], 1)
        self.assertEqual(
            loaded.status_for_technique("recon.surface"),
            CoverageStatus.COVERED.value,
        )
        self.assertEqual(
            loaded.entry_for_technique("recon.surface").finding_keys,
            ["example.com:443:web:sqli"],
        )
        self.assertFalse((path.parent / "coverage.json.tmp").exists())

    def test_ensure_cards_reactivates_profile_gated_card(self):
        card = TechniqueCard(
            technique_id="web.wordpress",
            name="WordPress validation",
            domain="web",
            phase=3,
            action_id="vuln.assess",
            risk_action="VALIDATE",
            target_signals=("tech:wordpress",),
        )
        matrix = CoverageMatrix.from_cards(
            [card],
            TargetProfile(target="https://example.com", host="example.com"),
        )
        self.assertEqual(
            matrix.status_for_technique("web.wordpress"),
            CoverageStatus.NOT_APPLICABLE.value,
        )

        matrix.ensure_cards(
            [card],
            TargetProfile(
                target="https://example.com",
                host="example.com",
                technologies=["wordpress"],
            ),
        )
        self.assertEqual(
            matrix.status_for_technique("web.wordpress"),
            CoverageStatus.UNCOVERED.value,
        )


if __name__ == "__main__":
    unittest.main()
