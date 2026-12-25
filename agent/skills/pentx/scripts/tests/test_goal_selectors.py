#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from goal_selectors import (
    GOAL_SELECTOR_VERSION,
    GoalKind,
    GoalRejection,
    GoalSelection,
    GoalSelector,
    GoalSelectorError,
    GoalSelectorSet,
    select_goals,
)


def make_selector(
    selector_id="goal-1",
    *,
    kind="reduce_uncertainty",
    target_type="Identity",
    target_id="identity-1",
    priority=50,
    max_risk_tier=3,
):
    return GoalSelector(
        selector_id=selector_id,
        kind=kind,
        target_type=target_type,
        target_id=target_id,
        priority=priority,
        max_risk_tier=max_risk_tier,
    )


def make_mapping(selector_id="goal-1", **overrides):
    values = {
        "selector_id": selector_id,
        "kind": "reduce_uncertainty",
        "target_type": "Identity",
        "target_id": "identity-1",
        "priority": 50,
        "max_risk_tier": 3,
    }
    values.update(overrides)
    return values


class GoalSelectorValidationTests(unittest.TestCase):
    def test_valid_mapping_roundtrip_and_defaults(self):
        selector = GoalSelector(
            selector_id="goal-1",
            kind=GoalKind.REDUCE_UNCERTAINTY,
            target_type="Identity",
            target_id="identity-1",
        )
        self.assertEqual(selector.kind, GoalKind.REDUCE_UNCERTAINTY)
        self.assertEqual(selector.priority, 50)
        self.assertEqual(selector.max_risk_tier, 3)
        self.assertEqual(selector.target_key, ("Identity", "identity-1"))
        self.assertEqual(GoalSelector.from_value(selector), selector)
        self.assertEqual(GoalSelector.from_value(selector.to_dict()), selector)
        self.assertEqual(
            GoalSelector.from_value(make_mapping("goal-2", kind="prove_identity")),
            make_selector("goal-2", kind=GoalKind.PROVE_IDENTITY),
        )

    def test_all_goal_kinds_accept_their_documented_targets(self):
        cases = (
            (GoalKind.REDUCE_UNCERTAINTY, "Evidence"),
            (GoalKind.VALIDATE_IMPACT, "BusinessAsset"),
            (GoalKind.PROVE_IDENTITY, "Identity"),
            (GoalKind.PROVE_SERVICE_EXPOSURE, "Service"),
            (GoalKind.MAP_SERVICE, "Endpoint"),
            (GoalKind.DISCOVER_NEIGHBORS, "Host"),
        )
        for index, (kind, target_type) in enumerate(cases):
            with self.subTest(kind=kind.value, target_type=target_type):
                selector = make_selector(
                    f"goal-{index}",
                    kind=kind,
                    target_type=target_type,
                    target_id=f"target-{index}",
                )
                self.assertEqual(selector.kind, kind)
                self.assertEqual(selector.target_type, target_type)

    def test_invalid_scalar_values_fail_closed(self):
        base = make_mapping()
        invalid_values = (
            ("selector_id", ""),
            ("selector_id", "   "),
            ("selector_id", " goal-1 "),
            ("selector_id", "s" * 129),
            ("selector_id", 1),
            ("kind", "unknown_goal"),
            ("kind", "REDUCE_UNCERTAINTY"),
            ("kind", 1),
            ("target_type", "Queue"),
            ("target_type", ""),
            ("target_type", 1),
            ("target_id", ""),
            ("target_id", "t" * 257),
            ("target_id", "target\nid"),
            ("target_id", 1),
            ("priority", -1),
            ("priority", 101),
            ("priority", True),
            ("priority", 50.0),
            ("priority", "50"),
            ("max_risk_tier", -1),
            ("max_risk_tier", 4),
            ("max_risk_tier", False),
            ("max_risk_tier", "3"),
        )
        for name, value in invalid_values:
            with self.subTest(name=name, value=value):
                values = dict(base)
                values[name] = value
                with self.assertRaises(GoalSelectorError):
                    GoalSelector.from_value(values)

    def test_target_type_must_match_goal_kind(self):
        cases = (
            ("validate_impact", "Identity"),
            ("prove_identity", "Host"),
            ("prove_service_exposure", "Data"),
            ("map_service", "Evidence"),
            ("discover_neighbors", "Evidence"),
        )
        for kind, target_type in cases:
            with self.subTest(kind=kind, target_type=target_type):
                with self.assertRaises(GoalSelectorError):
                    make_selector(
                        kind=kind,
                        target_type=target_type,
                        target_id="target-1",
                    )

    def test_mapping_shape_unknown_and_missing_fields_fail_closed(self):
        for value in ("bad", [], 1, object(), None):
            with self.subTest(value=value):
                with self.assertRaises(GoalSelectorError):
                    GoalSelector.from_value(value)
        with self.assertRaises(GoalSelectorError) as error:
            GoalSelector.from_value(make_mapping(unknown=1))
        self.assertIn("unknown goal selector field", str(error.exception))
        values = make_mapping()
        del values["target_id"]
        with self.assertRaises(GoalSelectorError) as error:
            GoalSelector.from_value(values)
        self.assertIn("missing field: target_id", str(error.exception))

    def test_secret_values_are_rejected_without_echoing_secret(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        for field_name in ("selector_id", "target_id"):
            with self.subTest(field_name=field_name):
                values = make_mapping(selector_id="goal-1", target_id="identity-1")
                values[field_name] = secret
                with self.assertRaises(GoalSelectorError) as error:
                    GoalSelector.from_value(values)
                self.assertNotIn(secret, str(error.exception))


class GoalSelectorSetTests(unittest.TestCase):
    def test_set_roundtrip_and_deterministic_serialization(self):
        raw = {
            "version": "1.0",
            "selectors": [
                make_mapping("goal-b", priority=50),
                make_mapping("goal-a", priority=80, kind="prove_identity"),
                make_mapping("goal-c", priority=50, target_id="identity-2"),
            ],
        }
        selector_set = GoalSelectorSet.from_value(raw)
        self.assertEqual(len(selector_set), 3)
        self.assertEqual(
            [item.selector_id for item in selector_set.selectors],
            ["goal-a", "goal-b", "goal-c"],
        )
        self.assertEqual(GoalSelectorSet.from_value(selector_set), selector_set)
        self.assertEqual(GoalSelectorSet.from_value(selector_set.to_dict()), selector_set)
        self.assertEqual(selector_set.to_dict()["version"], GOAL_SELECTOR_VERSION)
        self.assertEqual(len(selector_set.to_dict()["selectors"]), 3)

    def test_set_rejects_duplicates_bad_shapes_and_versions(self):
        with self.assertRaises(GoalSelectorError):
            GoalSelectorSet([make_selector("goal-1"), make_selector("goal-1")])
        for value in ("bad", b"bad", 1, None):
            with self.subTest(value=value):
                with self.assertRaises(GoalSelectorError):
                    GoalSelectorSet.from_value(value)
        with self.assertRaises(GoalSelectorError):
            GoalSelectorSet.from_value({"selectors": make_mapping()})
        with self.assertRaises(GoalSelectorError):
            GoalSelectorSet.from_value({"version": "2.0", "selectors": []})
        with self.assertRaises(GoalSelectorError) as error:
            GoalSelectorSet.from_value({"selectors": [], "unknown": True})
        self.assertIn("unknown goal selector set field", str(error.exception))

    def test_empty_set_and_selector_property(self):
        empty = GoalSelectorSet()
        self.assertEqual(len(empty), 0)
        self.assertEqual(empty.selectors, ())
        selection = empty.select()
        self.assertEqual(selection.selected, ())
        self.assertEqual(selection.rejected, ())
        self.assertFalse(selection.override_applied)
        self.assertEqual(selection.override_selector_id, "")
        self.assertEqual(selection.rationale, "no goal selectors")
        self.assertNotEqual(empty, object())
        self.assertNotEqual(empty, [])
        self.assertEqual(hash(empty), hash(GoalSelectorSet()))
        with self.assertRaises(GoalSelectorError):
            GoalSelectorSet("bad")
        with self.assertRaises(GoalSelectorError):
            GoalSelectorSet([{"selector_id": "goal-1"}])

    def test_invalid_override_fails_closed(self):
        selector_set = GoalSelectorSet([make_selector("goal-1")])
        for override in ("missing", "", " ", 1, "s" * 129):
            with self.subTest(override=override):
                with self.assertRaises(GoalSelectorError):
                    selector_set.select(override_selector_id=override)


class GoalSelectionTests(unittest.TestCase):
    def test_selects_all_non_conflicting_goals_ordered_by_priority_and_id(self):
        selection = select_goals(
            [
                make_mapping("goal-b", priority=50, target_id="identity-2"),
                make_mapping("goal-c", priority=80, kind="prove_identity"),
                make_mapping("goal-a", priority=50, target_id="identity-1"),
            ]
        )
        self.assertEqual(
            [item.selector_id for item in selection.selected],
            ["goal-c", "goal-a", "goal-b"],
        )
        self.assertEqual(selection.rejected, ())
        self.assertFalse(selection.override_applied)
        self.assertEqual(selection.rationale, "selected 3 goal(s)")

    def test_complementary_goals_on_same_target_are_preserved(self):
        selection = select_goals(
            [
                make_mapping(
                    "goal-identity",
                    kind="reduce_uncertainty",
                    target_type="Identity",
                    target_id="identity-1",
                    priority=80,
                ),
                make_mapping(
                    "goal-prove",
                    kind="prove_identity",
                    target_type="Identity",
                    target_id="identity-1",
                    priority=70,
                ),
                make_mapping(
                    "goal-map",
                    kind="map_service",
                    target_type="Service",
                    target_id="service-1",
                    priority=60,
                ),
                make_mapping(
                    "goal-exposure",
                    kind="prove_service_exposure",
                    target_type="Service",
                    target_id="service-1",
                    priority=60,
                ),
            ]
        )
        self.assertEqual(
            [item.selector_id for item in selection.selected],
            ["goal-identity", "goal-prove", "goal-exposure", "goal-map"],
        )
        self.assertEqual(selection.rejected, ())

    def test_same_target_same_kind_higher_priority_wins(self):
        selection = select_goals(
            [
                make_mapping("goal-low", priority=40),
                make_mapping("goal-high", priority=90),
            ]
        )
        self.assertEqual([item.selector_id for item in selection.selected], ["goal-high"])
        rejection = selection.rejected[0]
        self.assertEqual(rejection.selector_id, "goal-low")
        self.assertEqual(rejection.reason, "duplicate_goal_kind")
        self.assertEqual(rejection.conflicting_selector_id, "goal-high")
        self.assertEqual(rejection.resolution, "higher_priority")

    def test_incompatible_goals_resolve_by_priority_and_tie_break(self):
        higher = select_goals(
            [
                make_mapping(
                    "goal-reduce",
                    kind="reduce_uncertainty",
                    target_type="Data",
                    target_id="data-1",
                    priority=80,
                ),
                make_mapping(
                    "goal-validate",
                    kind="validate_impact",
                    target_type="Data",
                    target_id="data-1",
                    priority=90,
                ),
            ]
        )
        self.assertEqual(
            [item.selector_id for item in higher.selected], ["goal-validate"]
        )
        self.assertEqual(higher.rejected[0].reason, "incompatible_goal_kinds")
        self.assertEqual(higher.rejected[0].resolution, "higher_priority")

        tied = select_goals(
            [
                make_mapping(
                    "goal-b",
                    kind="validate_impact",
                    target_type="Data",
                    target_id="data-1",
                    priority=80,
                ),
                make_mapping(
                    "goal-a",
                    kind="reduce_uncertainty",
                    target_type="Data",
                    target_id="data-1",
                    priority=80,
                ),
            ]
        )
        self.assertEqual([item.selector_id for item in tied.selected], ["goal-a"])
        self.assertEqual(tied.rejected[0].selector_id, "goal-b")
        self.assertEqual(tied.rejected[0].conflicting_selector_id, "goal-a")
        self.assertEqual(tied.rejected[0].resolution, "stable_tie_break")

    def test_conflict_with_multiple_selected_goals_uses_first_blocker(self):
        selection = select_goals(
            [
                make_mapping(
                    "goal-identity-high",
                    kind="prove_identity",
                    target_type="Identity",
                    target_id="identity-1",
                    priority=90,
                ),
                make_mapping(
                    "goal-reduce-low",
                    kind="reduce_uncertainty",
                    target_type="Identity",
                    target_id="identity-1",
                    priority=70,
                ),
                make_mapping(
                    "goal-identity-low",
                    kind="prove_identity",
                    target_type="Identity",
                    target_id="identity-1",
                    priority=60,
                ),
            ]
        )
        self.assertEqual(
            [item.selector_id for item in selection.selected],
            ["goal-identity-high", "goal-reduce-low"],
        )
        self.assertEqual(selection.rejected[0].selector_id, "goal-identity-low")
        self.assertEqual(
            selection.rejected[0].conflicting_selector_id, "goal-identity-high"
        )
        self.assertEqual(selection.rejected[0].reason, "duplicate_goal_kind")

    def test_operator_override_wins_conflicts_and_is_audited(self):
        selector_set = GoalSelectorSet(
            [
                make_mapping("goal-high", priority=90),
                make_mapping("goal-operator", priority=10),
                make_mapping(
                    "goal-other",
                    kind="reduce_uncertainty",
                    target_type="Identity",
                    target_id="identity-2",
                    priority=20,
                ),
            ]
        )
        selection = selector_set.select(override_selector_id="goal-operator")
        self.assertTrue(selection.override_applied)
        self.assertEqual(selection.override_selector_id, "goal-operator")
        self.assertEqual(
            [item.selector_id for item in selection.selected],
            ["goal-operator", "goal-other"],
        )
        rejection = selection.rejected[0]
        self.assertEqual(rejection.selector_id, "goal-high")
        self.assertEqual(rejection.conflicting_selector_id, "goal-operator")
        self.assertEqual(rejection.resolution, "operator_override")
        self.assertEqual(rejection.reason, "duplicate_goal_kind")
        self.assertIn("operator_override=goal-operator", selection.rationale)

    def test_operator_override_can_prioritize_complementary_goal(self):
        selection = select_goals(
            [
                make_mapping(
                    "goal-reduce",
                    kind="reduce_uncertainty",
                    target_type="Data",
                    target_id="data-1",
                    priority=90,
                ),
                make_mapping(
                    "goal-validate",
                    kind="validate_impact",
                    target_type="Data",
                    target_id="data-1",
                    priority=10,
                ),
            ],
            override_selector_id="goal-validate",
        )
        self.assertEqual(
            [item.selector_id for item in selection.selected], ["goal-validate"]
        )
        self.assertEqual(selection.rejected[0].resolution, "operator_override")
        self.assertEqual(selection.rejected[0].reason, "incompatible_goal_kinds")

    def test_selection_is_deterministic_across_repeated_and_reordered_input(self):
        raw = [
            make_mapping("goal-b", priority=50, target_id="identity-2"),
            make_mapping("goal-c", priority=80, kind="prove_identity"),
            make_mapping("goal-a", priority=50, target_id="identity-1"),
        ]
        first = select_goals(raw).to_dict()
        second = select_goals(list(reversed(raw))).to_dict()
        self.assertEqual(first, second)
        self.assertEqual(
            first["version"], GOAL_SELECTOR_VERSION
        )
        self.assertEqual(
            first["selected"][0]["selector_id"], "goal-c"
        )
        self.assertIn("rejected", first)
        self.assertIn("override_applied", first)


class GoalResultValidationTests(unittest.TestCase):
    def test_selection_payload_and_validation(self):
        selector = make_selector("goal-1")
        rejection = GoalRejection(
            selector_id="goal-2",
            reason="duplicate_goal_kind",
            conflicting_selector_id="goal-1",
            resolution="higher_priority",
        )
        selection = GoalSelection(
            selected=(selector,),
            rejected=(rejection,),
            override_applied=False,
            rationale="selected 1 goal(s)",
        )
        payload = selection.to_dict()
        self.assertEqual(payload["version"], GOAL_SELECTOR_VERSION)
        self.assertEqual(payload["selected"][0]["selector_id"], "goal-1")
        self.assertEqual(payload["rejected"][0]["selector_id"], "goal-2")

        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector, selector))
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=("bad",))
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector,), rejected=("bad",))
        with self.assertRaises(GoalSelectorError):
            GoalSelection(
                selected=(selector,),
                rejected=(
                    GoalRejection(
                        selector_id="goal-1",
                        reason="duplicate_goal_kind",
                        conflicting_selector_id="goal-2",
                        resolution="higher_priority",
                    ),
                ),
            )
        with self.assertRaises(GoalSelectorError):
            GoalSelection(
                selected=(selector,),
                rejected=(
                    rejection,
                    GoalRejection(
                        selector_id="goal-2",
                        reason="duplicate_goal_kind",
                        conflicting_selector_id="goal-1",
                        resolution="higher_priority",
                    ),
                ),
            )
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector,), version="2.0")
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector,), override_applied="yes")
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector,), override_applied=True)
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector,), override_selector_id="goal-1")
        with self.assertRaises(GoalSelectorError):
            GoalSelection(selected=(selector,), rationale="r" * 513)
        with self.assertRaises(GoalSelectorError):
            GoalRejection(
                selector_id="goal-2",
                reason="bad",
                conflicting_selector_id="goal-1",
                resolution="higher_priority",
            )
        with self.assertRaises(GoalSelectorError):
            GoalRejection(
                selector_id="goal-2",
                reason="duplicate_goal_kind",
                conflicting_selector_id="goal-1",
                resolution="bad",
            )
        with self.assertRaises(GoalSelectorError):
            GoalRejection(
                selector_id="goal-2",
                reason="duplicate_goal_kind",
                conflicting_selector_id="",
                resolution="higher_priority",
            )


if __name__ == "__main__":
    unittest.main()
