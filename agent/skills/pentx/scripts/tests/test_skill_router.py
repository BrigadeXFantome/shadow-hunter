#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_registry import ActionRegistry, ActionSpec
from coverage_matrix import CoverageMatrix, CoverageStatus
from skill_router import SkillRouter
from target_profile import TargetProfile
from technique_card import DEFAULT_TECHNIQUE_CARDS, TechniqueCard


def confirmed_finding():
    return {
        "key": "example.com:443:web:sqli",
        "host": "example.com",
        "port": 443,
        "category": "web",
        "name": "sqli",
        "severity": "Critical",
        "status": "Confirmed",
        "capability": "sqli",
        "effects": ["data_read"],
        "evidence": {},
    }


class SkillRouterTests(unittest.TestCase):
    def setUp(self):
        self.registry = ActionRegistry()
        self.router = SkillRouter(self.registry, DEFAULT_TECHNIQUE_CARDS)
        self.state = SimpleNamespace(completed_actions=[])
        self.coverage = CoverageMatrix.from_cards(DEFAULT_TECHNIQUE_CARDS)

    def test_routes_first_uncovered_technique(self):
        decision = self.router.route(
            coverage=self.coverage,
            state=self.state,
            findings=[],
        )

        self.assertIsNotNone(decision)
        self.assertEqual(decision.action_id, "recon.surface")
        self.assertEqual(decision.card.domain, "discovery")
        self.assertIn("phase=1", decision.reasons)

    def test_skips_covered_techniques(self):
        self.coverage.mark("recon.surface", CoverageStatus.COVERED)
        decision = self.router.route(
            coverage=self.coverage,
            state=self.state,
            findings=[],
        )

        self.assertEqual(decision.action_id, "scan.discovery")

    def test_exploit_requires_confirmed_finding(self):
        self.coverage.mark("recon.surface", CoverageStatus.COVERED)
        self.coverage.mark("scan.discovery", CoverageStatus.COVERED)
        self.coverage.mark("vuln.assess", CoverageStatus.COVERED)

        without = self.router.route(
            coverage=self.coverage,
            state=self.state,
            findings=[],
        )
        self.assertEqual(without.action_id, "report.generate")

        with_confirmed = self.router.route(
            coverage=self.coverage,
            state=self.state,
            findings=[confirmed_finding()],
        )
        self.assertEqual(with_confirmed.action_id, "exploit.validate")

    def test_terminal_only_after_progress(self):
        cards = [card for card in DEFAULT_TECHNIQUE_CARDS if card.terminal]
        router = SkillRouter(self.registry, cards)
        empty = CoverageMatrix.from_cards(cards)
        self.assertEqual(
            router.candidates(
                coverage=empty,
                state=self.state,
                findings=[],
            ),
            [],
        )

        progress_state = SimpleNamespace(completed_actions=["recon.surface"])
        decisions = router.candidates(
            coverage=empty,
            state=progress_state,
            findings=[],
        )
        self.assertEqual(
            [decision.action_id for decision in decisions],
            ["report.generate"],
        )

    def test_terminal_can_be_excluded_for_pending_plan(self):
        state = SimpleNamespace(completed_actions=["recon.surface"])
        decisions = self.router.candidates(
            coverage=self.coverage,
            state=state,
            findings=[],
            include_terminal=False,
        )

        self.assertNotIn("report.generate", [item.action_id for item in decisions])

    def test_profile_signal_gates_custom_card(self):
        card = TechniqueCard(
            technique_id="web.wordpress",
            name="WordPress validation",
            domain="web",
            phase=3,
            action_id="vuln.assess",
            risk_action="VALIDATE",
            target_signals=("tech:wordpress",),
            priority=99,
        )
        router = SkillRouter(self.registry, [card])
        coverage = CoverageMatrix.from_cards(
            [card],
            TargetProfile(target="https://example.com", host="example.com"),
        )

        self.assertIsNone(
            router.route(
                profile=TargetProfile(
                    target="https://example.com",
                    host="example.com",
                ),
                coverage=coverage,
                state=self.state,
            )
        )
        profile = TargetProfile(
            target="https://example.com",
            host="example.com",
            technologies=["wordpress"],
        )
        coverage.ensure_cards([card], profile)
        decision = router.route(
            profile=profile,
            coverage=coverage,
            state=self.state,
        )
        self.assertEqual(decision.technique_id, "web.wordpress")

    def test_unregistered_action_is_not_routed(self):
        card = TechniqueCard(
            technique_id="missing.action",
            name="Missing action",
            domain="custom",
            phase=1,
            action_id="missing.action",
            risk_action="SCAN",
        )
        router = SkillRouter(self.registry, [card])

        self.assertIsNone(router.route(state=self.state))

    def test_plan_orders_by_phase_then_priority(self):
        decisions = self.router.plan(
            coverage=self.coverage,
            state=self.state,
            findings=[confirmed_finding()],
        )

        self.assertEqual(
            [item.action_id for item in decisions],
            [
                "recon.surface",
                "scan.discovery",
                "vuln.assess",
                "exploit.validate",
            ],
        )
        self.assertEqual(
            self.router.next_action(
                coverage=self.coverage,
                state=self.state,
                findings=[],
            ).action_id,
            "recon.surface",
        )


if __name__ == "__main__":
    unittest.main()
