#!/usr/bin/env python3
import json
import stat
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_budget import (
    BudgetConfigError,
    BudgetEstimate,
    BudgetExceeded,
    BudgetIntegrityError,
    BudgetLimits,
    BudgetReservationError,
    CONFIGURE_EVENT,
    DEFAULT_TTL_SECONDS,
    DETECTION_EVENT,
    EXPIRED,
    EXPIRATION_EVENT,
    GENESIS_HASH,
    INVALIDATED,
    JOURNAL_FILENAME,
    RELEASED,
    RELEASE_EVENT,
    RECONFIGURE_EVENT,
    RESERVED,
    RESERVATION_EVENT,
    RESET_EVENT,
    ReservationExpired,
    ReservationNotFound,
    ReservationStateError,
    RiskBudget,
    SCHEMA_VERSION,
    SETTLED,
    SETTLEMENT_EVENT,
    canonical_json,
    compute_hash,
    estimate_action_budget,
    estimate_budget_for_verdict,
)


class MutableClock:
    def __init__(self, start):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)
        return self.now


def start_time():
    return datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_budget(path=None, **kwargs):
    defaults = {
        "mission_id": "msn-1",
        "branch_id": "main",
        "limits": BudgetLimits(
            requests=10,
            concurrency=2,
            detection_score_max=0.8,
            destructive_potential=1.0,
            expires_at="2099-01-01T00:00:00Z",
        ),
        "policy_version": "1.0",
        "clock": MutableClock(start_time()),
        "mandate_id": "mnd-1",
        "mandate_nonce": "nonce-1",
    }
    if path is not None:
        defaults["path"] = path
    defaults.update(kwargs)
    return RiskBudget(**defaults)


class RiskBudgetConfigTests(unittest.TestCase):
    def test_budget_limits_from_mandate_and_mapping(self):
        mandate = SimpleNamespace(
            budget={"requests": 7, "concurrency": 3, "detection_score_max": 0.5},
            expires_at="2099-01-01T00:00:00Z",
        )
        limits = BudgetLimits.from_mandate(mandate)
        self.assertEqual(limits.requests, 7)
        self.assertEqual(limits.concurrency, 3)
        self.assertEqual(limits.detection_score_max, 0.5)
        self.assertEqual(limits.destructive_potential, 1.0)
        self.assertEqual(limits.expires_at, "2099-01-01T00:00:00Z")

        payload = {
            "budget": {
                "requests": 4,
                "concurrency": 2,
                "detection_score_max": 0.4,
                "destructive_potential": 0.25,
            },
            "expires_at": "2099-02-01T00:00:00Z",
        }
        mapped = BudgetLimits.from_mandate(payload)
        self.assertEqual(mapped.destructive_potential, 0.25)
        self.assertEqual(mapped.requests, 4)
        self.assertEqual(mapped.expires_at, "2099-02-01T00:00:00Z")

        direct = BudgetLimits.from_value({"requests": 2, "destructive_potential_max": 0.3})
        self.assertEqual(direct.requests, 2)
        self.assertEqual(direct.destructive_potential, 0.3)
        self.assertEqual(direct.to_dict()["concurrency"], 1)
        self.assertIs(BudgetLimits.from_value(direct), direct)

        self.assertEqual(BudgetLimits.from_mandate({}).requests, 0)
        with self.assertRaises(BudgetConfigError):
            BudgetLimits.from_mandate({"budget": "bad"})
        with self.assertRaises(BudgetConfigError):
            BudgetLimits.from_value("bad")

    def test_limit_validation(self):
        invalid = [
            {"requests": True},
            {"requests": -1},
            {"requests": 1.5},
            {"concurrency": 0},
            {"concurrency": "2"},
            {"detection_score_max": 1.1},
            {"detection_score_max": -0.1},
            {"detection_score_max": True},
            {"destructive_potential": -0.1},
            {"destructive_potential": float("nan")},
            {"destructive_potential": True},
            {"expires_at": "not-a-time"},
        ]
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaises(BudgetConfigError):
                    BudgetLimits(**payload)

    def test_budget_estimate_forms_and_validation(self):
        estimate = BudgetEstimate.from_value({"requests": 3, "destructive": 0.4})
        self.assertEqual(estimate.requests, 3)
        self.assertEqual(estimate.concurrency, 1)
        self.assertEqual(estimate.destructive_potential, 0.4)
        self.assertIsNone(estimate.detection_score)

        numeric = BudgetEstimate.from_value(4, concurrency=2, detection_score=0.5)
        self.assertEqual(numeric.requests, 4)
        self.assertEqual(numeric.concurrency, 2)
        self.assertEqual(numeric.detection_score, 0.5)
        self.assertEqual(numeric.to_dict()["requests"], 4)
        self.assertEqual(BudgetEstimate.from_value().requests, 1)
        self.assertEqual(BudgetEstimate.from_value(estimate), estimate)
        with self.assertRaises(BudgetConfigError):
            BudgetEstimate.from_value("bad")
        with self.assertRaises(BudgetConfigError):
            BudgetEstimate(requests=-1)
        with self.assertRaises(BudgetConfigError):
            BudgetEstimate(concurrency=0)
        with self.assertRaises(BudgetConfigError):
            BudgetEstimate(detection_score=2.0)
        with self.assertRaises(BudgetConfigError):
            BudgetEstimate(destructive_potential=-1)

    def test_estimates_for_actions_and_verdicts(self):
        scan = estimate_action_budget("scan")
        self.assertEqual(scan.requests, 5)
        self.assertEqual(scan.destructive_potential, 0.0)
        brute = estimate_action_budget("CRED_BRUTE")
        self.assertEqual(brute.requests, 20)
        self.assertEqual(brute.destructive_potential, 0.1)
        persistence = estimate_action_budget("PERSISTENCE")
        self.assertEqual(persistence.destructive_potential, 0.5)
        dos = estimate_action_budget("DOS")
        self.assertEqual(dos.destructive_potential, 1.0)
        self.assertEqual(estimate_action_budget("UNKNOWN").requests, 1)
        verdict = SimpleNamespace(action="EXPLOIT_SQLI")
        estimated = estimate_budget_for_verdict(verdict)
        self.assertEqual(estimated.requests, 5)
        self.assertEqual(estimated.destructive_potential, 0.1)

    def test_encoded_event_hash_and_constants(self):
        payload = {"a": 1, "hash": "ignored"}
        self.assertEqual(compute_hash(payload), compute_hash({"a": 1}))
        self.assertIn(b'"a":1', canonical_json(payload))
        self.assertEqual(SCHEMA_VERSION, 1)
        self.assertEqual(len(GENESIS_HASH), 64)
        self.assertEqual(JOURNAL_FILENAME, "risk-budget.jsonl")
        self.assertEqual(DEFAULT_TTL_SECONDS, 300.0)

    def test_constructor_validation(self):
        with self.assertRaises(BudgetConfigError):
            make_budget(ttl_seconds=0)
        with self.assertRaises(BudgetConfigError):
            make_budget(ttl_seconds=-1)
        with self.assertRaises(BudgetConfigError):
            make_budget(ttl_seconds=True)
        with self.assertRaises(BudgetConfigError):
            make_budget(epoch=-1)
        with self.assertRaises(BudgetConfigError):
            make_budget(epoch=True)
        budget = make_budget(branch_id="", actor="")
        self.assertEqual(budget.branch_id, "main")
        self.assertEqual(budget.actor, "risk-budget")
        self.assertEqual(budget.epoch, 0)
        self.assertIsInstance(budget.reservations, list)


class RiskBudgetCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / JOURNAL_FILENAME
        self.clock = MutableClock(start_time())
        self.budget = make_budget(self.path, clock=self.clock)

    def test_initial_status_and_permissions(self):
        status = self.budget.status()
        self.assertEqual(status["state"], "ok")
        self.assertEqual(status["requests_limit"], 10)
        self.assertEqual(status["requests_used"], 0)
        self.assertEqual(status["requests_remaining"], 10)
        self.assertEqual(status["concurrency_limit"], 2)
        self.assertEqual(status["detection_score"], 0.0)
        self.assertEqual(status["mandate_id"], "mnd-1")
        self.assertEqual(status["policy_version"], "1.0")
        self.assertEqual(status["branch_id"], "main")
        self.assertEqual(self.budget.epoch, 0)
        self.assertEqual(self.budget.mandate_id, "mnd-1")
        self.assertEqual(self.budget.mandate_nonce, "nonce-1")
        self.assertEqual(self.budget.verify(), 1)
        self.assertEqual(self.budget.snapshot()["state"], "ok")
        self.assertEqual(self.budget.get_status()["state"], "ok")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.budget.lock_path.stat().st_mode), 0o600)
        self.assertEqual(len(self.budget.events), 1)
        self.assertEqual(self.budget.events[0]["event_type"], CONFIGURE_EVENT)

    def test_reserve_settle_release_lifecycle(self):
        first = self.budget.reserve(
            BudgetEstimate(requests=3, concurrency=1, destructive_potential=0.2),
            action="SCAN",
            metadata={"target": "example.com"},
        )
        self.assertEqual(first.state, RESERVED)
        self.assertEqual(first.requests, 3)
        self.assertEqual(first.action, "SCAN")
        self.assertEqual(first.metadata, {"target": "example.com"})
        self.assertTrue(first.active)
        self.assertEqual(self.budget.validate_reservation(first.reservation_id).state, RESERVED)
        self.assertEqual(self.budget.get_reservation(first.reservation_id).state, RESERVED)
        self.assertIsNone(self.budget.get_reservation("missing"))
        self.assertEqual(len(self.budget.reservations), 1)
        status = self.budget.status()
        self.assertEqual(status["requests_reserved"], 3)
        self.assertEqual(status["requests_remaining"], 7)
        self.assertEqual(status["active_reservations"], 1)
        self.assertEqual(status["reservation_count"], 1)
        self.assertAlmostEqual(status["reserved"]["destructive_potential"], 0.2)

        settled = self.budget.settle(
            first.reservation_id,
            {"requests": 2, "destructive_potential": 0.1},
            detection_score=0.3,
            concurrency=1,
        )
        self.assertEqual(settled.state, SETTLED)
        self.assertEqual(settled.actual_requests, 2)
        self.assertAlmostEqual(settled.actual_destructive_potential, 0.1)
        self.assertEqual(settled.settled_at, settled.reserved_at)
        self.assertEqual(self.budget.get_reservation(first.reservation_id).state, SETTLED)
        self.assertEqual(len(self.budget.reservations), 0)
        status = self.budget.status()
        self.assertEqual(status["requests_used"], 2)
        self.assertEqual(status["requests_reserved"], 0)
        self.assertEqual(status["requests_remaining"], 8)
        self.assertEqual(status["detection_score"], 0.3)
        self.assertAlmostEqual(status["settled"]["destructive_potential"], 0.1)
        with self.assertRaises(ReservationStateError):
            self.budget.validate_reservation(first.reservation_id)
        repeated = self.budget.settle(first.reservation_id, requests=9)
        self.assertEqual(repeated.state, SETTLED)
        self.assertEqual(repeated.actual_requests, 2)

        second = self.budget.reserve(requests=2)
        released = self.budget.release(second.reservation_id, reason="cancelled")
        self.assertEqual(released.state, RELEASED)
        self.assertEqual(len(self.budget.reservations), 0)
        still = self.budget.release(second.reservation_id)
        self.assertEqual(still.state, RELEASED)
        with self.assertRaises(ReservationStateError):
            self.budget.validate_reservation(second.reservation_id)
        with self.assertRaises(ReservationStateError):
            self.budget.settle(second.reservation_id)
        self.assertEqual(self.budget.status()["requests_used"], 2)

    def test_reserve_defaults_numeric_mapping_and_idempotency(self):
        numeric = self.budget.reserve(2)
        self.assertEqual((numeric.requests, numeric.concurrency), (2, 1))
        same = self.budget.reserve(2, reservation_id=numeric.reservation_id)
        self.assertEqual(same.reservation_id, numeric.reservation_id)
        with self.assertRaises(BudgetReservationError):
            self.budget.reserve(3, reservation_id=numeric.reservation_id)
        self.budget.release(numeric.reservation_id)

        mapped = self.budget.reserve(
            {"requests": 1, "concurrency": 1, "destructive": 0.1},
            reservation_id="custom-id",
        )
        self.assertEqual(mapped.reservation_id, "custom-id")
        self.assertAlmostEqual(mapped.destructive_potential, 0.1)
        with self.assertRaises(BudgetReservationError):
            self.budget.reserve(1, reservation_id="")
        with self.assertRaises(BudgetConfigError):
            self.budget.reserve(1, ttl_seconds=0)
        with self.assertRaises(BudgetConfigError):
            self.budget.reserve(1, metadata=["bad"])
        self.budget.release("custom-id")

    def test_disabled_memory_limits_and_check(self):
        memory = make_budget(
            limits=BudgetLimits(requests=3, concurrency=1, detection_score_max=0.5),
            clock=self.clock,
        )
        self.assertIsNone(memory.path)
        self.assertEqual(memory.status()["state"], "ok")
        memory.check(1)
        self.assertTrue(memory.can_reserve(2))
        self.assertFalse(memory.can_reserve(4))
        self.assertFalse(memory.can_reserve(1, concurrency=2))
        reserved = memory.reserve(2)
        self.assertFalse(memory.can_reserve(2))
        self.assertEqual(memory.reserve(2, reservation_id=reserved.reservation_id).requests, 2)
        memory.release(reserved.reservation_id)
        memory.update_detection_score(0.4)
        self.assertFalse(memory.can_reserve(1, detection_score=0.6))
        self.assertTrue(memory.can_reserve(1))
        memory.update_detection_score(0.6)
        self.assertFalse(memory.can_reserve(1))
        memory.update_detection_score(0.2)
        self.assertTrue(memory.can_reserve(1))
        with self.assertRaises(BudgetConfigError):
            memory.update_detection_score(1.5)
        with self.assertRaises(BudgetConfigError):
            memory.check("bad")

    def test_request_concurrency_destructive_and_detection_limits(self):
        with self.assertRaises(BudgetExceeded) as raised:
            self.budget.reserve(11)
        self.assertEqual(raised.exception.reason, "requests")
        self.assertTrue(self.budget.can_reserve(10))

        first = self.budget.reserve(1, concurrency=2)
        with self.assertRaises(BudgetExceeded) as raised:
            self.budget.reserve(1, concurrency=1)
        self.assertEqual(raised.exception.reason, "concurrency")
        self.budget.settle(first.reservation_id, 1)

        destructive = self.budget.reserve(1, destructive_potential=0.75)
        with self.assertRaises(BudgetExceeded) as raised:
            self.budget.reserve(1, destructive_potential=0.5)
        self.assertEqual(raised.exception.reason, "destructive_potential")
        self.budget.settle(destructive.reservation_id, 1, destructive_potential=0.75)
        with self.assertRaises(BudgetExceeded) as raised:
            self.budget.reserve(1, destructive_potential=0.3)
        self.assertEqual(raised.exception.reason, "destructive_potential")

        self.budget.update_detection_score(0.7)
        with self.assertRaises(BudgetExceeded) as raised:
            self.budget.reserve(1, detection_score=0.9)
        self.assertEqual(raised.exception.reason, "detection_score")
        self.budget.update_detection_score(0.0)

    def test_budget_expiry_and_reservation_ttl(self):
        budget = make_budget(
            Path(self.tmp.name) / "past-expiry.jsonl",
            limits=BudgetLimits(expires_at="2000-01-01T00:00:00Z"),
            clock=self.clock,
        )
        with self.assertRaises(BudgetExceeded) as raised:
            budget.reserve(1)
        self.assertEqual(raised.exception.reason, "expired")

    def test_expired_budget_denies_operations(self):
        expired_path = Path(self.tmp.name) / "expired.jsonl"
        clock = MutableClock(start_time())
        budget = make_budget(
            expired_path,
            clock=clock,
            limits=BudgetLimits(
                requests=5,
                concurrency=1,
                expires_at="2026-01-01T12:00:10Z",
            ),
        )
        budget.check(1)
        clock.advance(11)
        with self.assertRaises(BudgetExceeded) as raised:
            budget.check(1)
        self.assertEqual(raised.exception.reason, "expired")
        with self.assertRaises(BudgetExceeded):
            budget.reserve(1)
        self.assertFalse(budget.can_reserve(1))

    def test_ttl_expiration_status_expire_stale_and_settle(self):
        short = make_budget(
            Path(self.tmp.name) / "ttl.jsonl",
            clock=self.clock,
            ttl_seconds=10,
        )
        reservation = short.reserve(2)
        self.assertEqual(short.status()["active_reservations"], 1)
        self.clock.advance(11)
        self.assertEqual(short.status()["active_reservations"], 0)
        self.assertEqual(short.status()["requests_remaining"], 10)
        self.assertEqual(short.get_reservation(reservation.reservation_id).state, EXPIRED)
        with self.assertRaises(ReservationExpired):
            short.validate_reservation(reservation.reservation_id)
        self.assertEqual(len(short.expire_stale()), 1)
        self.assertEqual(len(short.expire_stale()), 0)
        events = short.events
        self.assertEqual(events[-1]["event_type"], EXPIRATION_EVENT)
        self.assertEqual(events[-1]["details"]["reservation_id"], reservation.reservation_id)

        second = short.reserve(1)
        self.clock.advance(11)
        with self.assertRaises(ReservationExpired):
            short.settle(second.reservation_id)
        self.assertEqual(short.get_reservation(second.reservation_id).state, EXPIRED)
        self.assertEqual(short.release(second.reservation_id).state, EXPIRED)
        self.assertEqual(short.status()["requests_used"], 0)

    def test_expiry_during_reserve_commits_housekeeping(self):
        short = make_budget(
            Path(self.tmp.name) / "house.jsonl",
            clock=self.clock,
            ttl_seconds=10,
        )
        reservation = short.reserve(5)
        self.clock.advance(11)
        new_reservation = short.reserve(5)
        self.assertEqual(short.get_reservation(reservation.reservation_id).state, EXPIRED)
        self.assertEqual(new_reservation.state, RESERVED)
        types = [event["event_type"] for event in short.events]
        self.assertIn(EXPIRATION_EVENT, types)

    def test_settlement_exceeds_reserved_and_budget_limits(self):
        reservation = self.budget.reserve(3, destructive_potential=0.4)
        with self.assertRaises(BudgetExceeded) as raised:
            self.budget.settle(reservation.reservation_id, requests=4)
        self.assertEqual(raised.exception.reason, "settlement_exceeds_reservation")
        with self.assertRaises(BudgetExceeded):
            self.budget.settle(
                reservation.reservation_id,
                requests=2,
                destructive_potential=0.5,
            )
        with self.assertRaises(BudgetConfigError):
            self.budget.settle(reservation.reservation_id, requests=-1)
        with self.assertRaises(BudgetConfigError):
            self.budget.settle(reservation.reservation_id, destructive_potential=-0.1)
        with self.assertRaises(BudgetConfigError):
            self.budget.settle(reservation.reservation_id, detection_score=2.0)
        self.assertEqual(self.budget.get_reservation(reservation.reservation_id).state, RESERVED)

        settled = self.budget.settle(reservation.reservation_id, 1, destructive_potential=0.1)
        self.assertEqual(settled.actual_requests, 1)
        with self.assertRaises(ReservationNotFound):
            self.budget.settle("unknown")
        with self.assertRaises(ReservationNotFound):
            self.budget.release("unknown")
        with self.assertRaises(ReservationNotFound):
            self.budget.validate_reservation("unknown")

    def test_settlement_forms_and_detection_forms(self):
        first = self.budget.reserve(3)
        self.budget.settle(
            first.reservation_id,
            BudgetEstimate(requests=2, destructive_potential=0.0, detection_score=0.25),
        )
        self.assertEqual(
            self.budget.get_reservation(first.reservation_id).actual_requests, 2
        )
        self.assertEqual(self.budget.status()["detection_score"], 0.25)

        second = self.budget.reserve(2)
        self.budget.settle(second.reservation_id, {"requests": 1, "destructive": 0.0}, requests=0)
        self.assertEqual(
            self.budget.get_reservation(second.reservation_id).actual_requests, 0
        )

        third = self.budget.reserve(1)
        self.budget.settle(third.reservation_id)
        self.assertEqual(
            self.budget.get_reservation(third.reservation_id).actual_requests, 1
        )

        with self.assertRaises(BudgetConfigError):
            self.budget.reserve(1, concurrency=0)

    def test_reset_and_reconfigure(self):
        first = self.budget.reserve(2, destructive_potential=0.2)
        self.budget.update_detection_score(0.4)
        status = self.budget.reset(reason="operator_reset")
        self.assertEqual(status["requests_used"], 0)
        self.assertEqual(status["detection_score"], 0.0)
        self.assertEqual(status["active_reservations"], 0)
        self.assertEqual(self.budget.get_reservation(first.reservation_id).state, INVALIDATED)
        self.assertEqual(self.budget.events[-1]["event_type"], RESET_EVENT)

        reconfigured = self.budget.reconfigure(
            BudgetLimits(requests=5, concurrency=1, detection_score_max=0.5),
            policy_version="2.0",
            mandate_id="mnd-2",
            mandate_nonce="nonce-2",
            reason="new_mandate",
        )
        self.assertEqual(reconfigured["epoch"], 1)
        self.assertEqual(reconfigured["requests_limit"], 5)
        self.assertEqual(reconfigured["policy_version"], "2.0")
        self.assertEqual(reconfigured["mandate_id"], "mnd-2")
        self.assertEqual(self.budget.limits.requests, 5)
        self.assertEqual(self.budget.policy_version, "2.0")
        self.assertEqual(self.budget.epoch, 1)
        self.assertEqual(self.budget.events[-1]["event_type"], RECONFIGURE_EVENT)
        with self.assertRaises(BudgetConfigError):
            self.budget.reconfigure(epoch=1)
        with self.assertRaises(BudgetConfigError):
            self.budget.reconfigure(reset="yes")
        same = self.budget.reconfigure(
            BudgetLimits(requests=5, concurrency=1, detection_score_max=0.5),
            policy_version="2.0",
            mandate_id="mnd-2",
            mandate_nonce="nonce-2",
            reset=False,
        )
        self.assertEqual(same["epoch"], 1)
        explicit = self.budget.reconfigure(
            {"requests": 6, "concurrency": 2, "detection_score_max": 1.0},
            epoch=5,
            reset=False,
        )
        self.assertEqual(explicit["epoch"], 5)
        self.assertEqual(explicit["requests_limit"], 6)

    def test_reconfigure_reset_false_preserves_usage_and_expires_housekeeping(self):
        reservation = self.budget.reserve(3)
        self.budget.settle(reservation.reservation_id, 2)
        active = self.budget.reserve(2)
        self.clock.advance(301)
        status = self.budget.reconfigure(
            {"requests": 8, "concurrency": 2, "detection_score_max": 1.0},
            reset=False,
        )
        self.assertEqual(status["requests_used"], 2)
        self.assertEqual(status["epoch"], 1)
        self.assertEqual(self.budget.get_reservation(active.reservation_id).state, EXPIRED)
        types = [event["event_type"] for event in self.budget.events]
        self.assertEqual(types[-2], EXPIRATION_EVENT)
        self.assertEqual(types[-1], RECONFIGURE_EVENT)

    def test_reopen_preserves_config_and_usage(self):
        reservation = self.budget.reserve(2)
        self.budget.settle(reservation.reservation_id, 1, detection_score=0.4)
        reopened = RiskBudget(
            path=self.path,
            clock=self.clock,
        )
        self.assertEqual(reopened.limits.requests, 10)
        self.assertEqual(reopened.policy_version, "1.0")
        self.assertEqual(reopened.mandate_id, "mnd-1")
        self.assertEqual(reopened.epoch, 0)
        status = reopened.status()
        self.assertEqual(status["requests_used"], 1)
        self.assertEqual(status["detection_score"], 0.4)
        self.assertEqual(reopened.verify(), 3)

    def test_reopen_with_changed_config_reconfigures(self):
        self.budget.reserve(2)
        changed = RiskBudget(
            path=self.path,
            limits=BudgetLimits(requests=4, concurrency=1, detection_score_max=0.5),
            policy_version="2.0",
            mandate_id="mnd-2",
            mandate_nonce="nonce-2",
            clock=self.clock,
        )
        self.assertEqual(changed.epoch, 1)
        status = changed.status()
        self.assertEqual(status["requests_used"], 0)
        self.assertEqual(status["requests_limit"], 4)
        self.assertEqual(status["policy_version"], "2.0")
        self.assertEqual(changed.events[-1]["event_type"], RECONFIGURE_EVENT)

    def test_branch_isolation_in_shared_ledger(self):
        other = make_budget(
            self.path,
            branch_id="branch-b",
            mission_id="msn-1",
            clock=self.clock,
            limits=BudgetLimits(requests=3, concurrency=1),
        )
        self.assertTrue(other.path == self.path)
        first = self.budget.reserve(5)
        branch = other.reserve(3)
        self.assertEqual(self.budget.status()["requests_remaining"], 5)
        self.assertEqual(other.status()["requests_remaining"], 0)
        self.budget.settle(first.reservation_id, 5)
        status = other.status()
        self.assertEqual(status["requests_used"], 0)
        self.assertEqual(status["requests_remaining"], 0)
        other.settle(branch.reservation_id, 3)
        self.assertEqual(other.status()["requests_used"], 3)
        self.assertGreaterEqual(self.budget.verify(), 5)
        third = make_budget(
            self.path,
            branch_id="branch-c",
            mission_id="msn-1",
            clock=self.clock,
            limits=BudgetLimits(requests=1, concurrency=1),
        )
        self.assertEqual(third.epoch, 0)
        self.assertEqual(third.status()["requests_limit"], 1)

    def test_memory_tail_and_events_are_isolated_copies(self):
        reservation = self.budget.reserve(1)
        events = self.budget.events
        events[0]["details"]["limits"]["requests"] = 999
        self.assertEqual(self.budget.status()["requests_limit"], 10)
        first = self.budget.reservations[0]
        first.state = "tampered"
        self.assertEqual(self.budget.get_reservation(reservation.reservation_id).state, RESERVED)
        self.assertEqual(self.budget.verify(), 2)

    def test_duplicate_reservation_id_after_terminal_state(self):
        first = self.budget.reserve(2, reservation_id="rid-1")
        self.budget.settle(first.reservation_id, 2)
        again = self.budget.reserve(2, reservation_id="rid-1")
        self.assertEqual(again.state, SETTLED)
        with self.assertRaises(BudgetReservationError):
            self.budget.reserve(1, reservation_id="rid-1")

    def test_manual_ledger_without_trailing_newline_and_partial_tail(self):
        first = self.budget.reserve(1)
        self.budget.settle(first.reservation_id, 1)
        raw = self.path.read_bytes()
        self.path.write_bytes(raw.rstrip(b"\n"))
        reopened = RiskBudget(
            path=self.path, mission_id="msn-1", clock=self.clock
        )
        self.assertEqual(reopened.status()["requests_remaining"], 9)
        reopened.reserve(1)
        reopened.verify()
        lines = self.path.read_bytes().splitlines()
        for line in lines:
            json.loads(line.decode("utf-8"))

        last_line = lines[-1]
        with self.path.open("ab") as handle:
            handle.write(b'{"partial":')
        self.assertEqual(self.budget.status()["state"], "ok")
        self.assertEqual(self.budget.verify(), len(lines))
        self.budget.reserve(1)
        verify = self.budget.verify()
        self.assertGreaterEqual(verify, len(lines) + 1)
        self.assertNotIn(b"partial", self.path.read_bytes())
        self.assertTrue(self.path.read_bytes().endswith(b"\n"))
        del last_line

    def test_constructor_reconciles_mandate_id_nonce_and_deleted_ledger(self):
        self.budget.reserve(1)
        reconfigured = RiskBudget(
            path=self.path,
            mission_id="msn-1",
            branch_id="main",
            clock=self.clock,
            mandate_id="mnd-other",
            mandate_nonce="nonce-other",
        )
        self.assertEqual(reconfigured.mandate_id, "mnd-other")
        self.assertEqual(reconfigured.mandate_nonce, "nonce-other")
        self.assertEqual(reconfigured.epoch, 1)
        self.assertEqual(reconfigured.status()["requests_used"], 0)
        self.path.unlink()
        status = self.budget.status()
        self.assertEqual(status["state"], "integrity_error")
        self.assertEqual(status["requests_remaining"], 0)
        with self.assertRaises(BudgetIntegrityError):
            self.budget.check(1)
        with self.assertRaises(BudgetIntegrityError):
            self.budget.verify()
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

    def test_status_catches_integrity_and_missing_ledger(self):
        self.path.unlink()
        fresh = RiskBudget.__new__(RiskBudget)
        del fresh
        self.assertTrue(self.budget.status()["integrity_error"])
        self.assertTrue(self.budget.snapshot()["integrity_error"])


class RiskBudgetIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / JOURNAL_FILENAME
        self.clock = MutableClock(start_time())
        self.budget = make_budget(self.path, clock=self.clock)
        self.events = self.budget.events

    def _write_events(self, events):
        self.path.write_text(
            "".join(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n" for event in events),
            encoding="utf-8",
        )

    def _rehash_events(self, events):
        prev_hash = GENESIS_HASH
        for event in events:
            event["prev_hash"] = prev_hash
            event["hash"] = compute_hash(event)
            prev_hash = event["hash"]
        return events

    def test_empty_and_invalid_json_ledger_fail_closed(self):
        for content in (b"", b"not-json\n", b'{"a":1}\n', b"\n"):
            with self.subTest(content=content):
                path = Path(self.tmp.name) / f"bad-{len(content)}-{content[:1].hex()}.jsonl"
                path.write_bytes(content)
                with self.assertRaises(BudgetIntegrityError):
                    RiskBudget(path=path, clock=self.clock)

    def test_tampered_hash_and_chain_fail_closed(self):
        tampered = json.loads(json.dumps(self.events))
        tampered[0]["details"]["limits"]["requests"] = 1000
        self._write_events(tampered)
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        broken_chain = json.loads(json.dumps(self.events))
        broken_chain[0]["prev_hash"] = "f" * 64
        broken_chain[0]["hash"] = compute_hash(broken_chain[0])
        self._write_events(broken_chain)
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        duplicate_id = json.loads(json.dumps(self.events))
        duplicate_id.append(json.loads(json.dumps(duplicate_id[0])))
        self._rehash_events(duplicate_id[1:])
        self._write_events(duplicate_id)
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

    def test_structural_event_validation_errors(self):
        base = json.loads(json.dumps(self.events[0]))
        variants = []
        missing = json.loads(json.dumps(base))
        del missing["event_id"]
        variants.append(missing)
        schema = dict(base, schema_version=True)
        variants.append(schema)
        schema2 = dict(base, schema_version=2)
        variants.append(schema2)
        bad_type = dict(base, event_type="unknown")
        variants.append(bad_type)
        bad_mission = dict(base, mission_id="other")
        variants.append(bad_mission)
        bad_branch = dict(base, branch_id="")
        variants.append(bad_branch)
        bad_actor = dict(base, actor="")
        variants.append(bad_actor)
        bad_policy = dict(base, policy_version="")
        variants.append(bad_policy)
        bad_epoch = dict(base, epoch=True)
        variants.append(bad_epoch)
        bad_epoch2 = dict(base, epoch=-1)
        variants.append(bad_epoch2)
        bad_time = dict(base, timestamp="bad")
        variants.append(bad_time)
        bad_details = dict(base, details=[])
        variants.append(bad_details)
        for index, event in enumerate(variants):
            with self.subTest(index=index):
                path = Path(self.tmp.name) / f"variant-{index}.jsonl"
                event["hash"] = compute_hash(event)
                path.write_text(
                    json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(BudgetIntegrityError):
                    RiskBudget(path=path, mission_id="msn-1", clock=self.clock)
        non_object = Path(self.tmp.name) / "not-object.jsonl"
        non_object.write_text("[]\n", encoding="utf-8")
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=non_object, clock=self.clock)

    def test_duplicate_event_id_detected_on_replay(self):
        duplicated = json.loads(json.dumps(self.events))
        extra = json.loads(json.dumps(duplicated[0]))
        extra["details"]["reason"] = "duplicate"
        extra["prev_hash"] = duplicated[-1]["hash"]
        extra["hash"] = compute_hash(extra)
        duplicated.append(extra)
        self._write_events(duplicated)
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

    def test_semantic_replay_rejects_invalid_config_events(self):
        self.budget.reserve(1)
        events = self.budget.events
        duplicate_configure = json.loads(json.dumps(events))
        configure = json.loads(json.dumps(events[0]))
        configure["prev_hash"] = duplicate_configure[-1]["hash"]
        configure["hash"] = compute_hash(configure)
        duplicate_configure.append(configure)
        self._write_events(duplicate_configure)
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        before_config = json.loads(json.dumps(events[1]))
        before_config["prev_hash"] = GENESIS_HASH
        before_config["hash"] = compute_hash(before_config)
        self._write_events([before_config])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        bad_policy = json.loads(json.dumps(events[1]))
        bad_policy["policy_version"] = "9.9"
        bad_policy["prev_hash"] = events[0]["hash"]
        bad_policy["hash"] = compute_hash(bad_policy)
        self._write_events([events[0], bad_policy])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

    def test_semantic_settlement_and_references_integrity(self):
        reservation = self.budget.reserve(3, destructive_potential=0.5)
        events = self.budget.events
        configured = events[0]
        reservation_event = json.loads(json.dumps(events[-1]))
        settlement = {
            "schema_version": SCHEMA_VERSION,
            "event_id": "settle-1",
            "event_type": SETTLEMENT_EVENT,
            "mission_id": "msn-1",
            "branch_id": "main",
            "timestamp": "2026-01-01T12:00:05Z",
            "actor": "risk-budget",
            "policy_version": "1.0",
            "epoch": 0,
            "prev_hash": reservation_event["hash"],
            "details": {
                "reservation_id": reservation.reservation_id,
                "actual_requests": 4,
                "actual_destructive_potential": 0.0,
            },
        }
        settlement["hash"] = compute_hash(settlement)
        self._write_events([configured, reservation_event, settlement])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        unknown = json.loads(json.dumps(settlement))
        unknown["event_id"] = "unknown-ref"
        unknown["details"]["reservation_id"] = "missing"
        unknown["details"]["actual_requests"] = 1
        unknown["hash"] = compute_hash(unknown)
        self._write_events([configured, reservation_event, unknown])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        release = json.loads(json.dumps(unknown))
        release["event_id"] = "release-1"
        release["event_type"] = RELEASE_EVENT
        release["details"] = {"reservation_id": reservation.reservation_id}
        release["hash"] = compute_hash(release)
        second_release = json.loads(json.dumps(release))
        second_release["event_id"] = "release-2"
        second_release["prev_hash"] = release["hash"]
        second_release["hash"] = compute_hash(second_release)
        self._write_events([configured, reservation_event, release, second_release])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        bad_settlement = json.loads(json.dumps(settlement))
        bad_settlement["details"]["actual_requests"] = 1
        bad_settlement["details"]["actual_destructive_potential"] = 0.6
        bad_settlement["hash"] = compute_hash(bad_settlement)
        self._write_events([configured, reservation_event, bad_settlement])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

    def test_semantic_reservation_limit_and_detection_integrity(self):
        events = self.budget.events
        configured = json.loads(json.dumps(events[0]))
        reservation_event = {
            "schema_version": SCHEMA_VERSION,
            "event_id": "res-1",
            "event_type": RESERVATION_EVENT,
            "mission_id": "msn-1",
            "branch_id": "main",
            "timestamp": "2026-01-01T12:00:00Z",
            "actor": "risk-budget",
            "policy_version": "1.0",
            "epoch": 0,
            "prev_hash": configured["hash"],
            "details": {
                "reservation_id": "res-1",
                "requests": 11,
                "concurrency": 1,
                "destructive_potential": 0.0,
                "reserved_at": "2026-01-01T12:00:00Z",
                "expires_at": "2026-01-01T12:05:00Z",
                "metadata": {},
            },
        }
        reservation_event["hash"] = compute_hash(reservation_event)
        self._write_events([configured, reservation_event])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        detection = {
            "schema_version": SCHEMA_VERSION,
            "event_id": "det-1",
            "event_type": DETECTION_EVENT,
            "mission_id": "msn-1",
            "branch_id": "main",
            "timestamp": "2026-01-01T12:00:01Z",
            "actor": "risk-budget",
            "policy_version": "1.0",
            "epoch": 0,
            "prev_hash": configured["hash"],
            "details": {"detection_score": 0.5},
        }
        detection["hash"] = compute_hash(detection)
        over = json.loads(json.dumps(reservation_event))
        over["details"]["requests"] = 1
        over["event_id"] = "res-2"
        over["prev_hash"] = detection["hash"]
        over["details"]["reservation_id"] = "res-2"
        over["details"]["detection_score"] = 0.9
        over["hash"] = compute_hash(over)
        self._write_events([configured, detection, over])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

    def test_reconfigure_semantic_errors_and_reset_replay(self):
        events = self.budget.events
        configured = json.loads(json.dumps(events[0]))
        reconfigure = {
            "schema_version": SCHEMA_VERSION,
            "event_id": "rc-1",
            "event_type": RECONFIGURE_EVENT,
            "mission_id": "msn-1",
            "branch_id": "main",
            "timestamp": "2026-01-01T12:00:01Z",
            "actor": "risk-budget",
            "policy_version": "1.0",
            "epoch": 0,
            "prev_hash": configured["hash"],
            "details": {
                "limits": {"requests": 5, "concurrency": 1, "detection_score_max": 1.0},
                "reset": True,
            },
        }
        reconfigure["hash"] = compute_hash(reconfigure)
        self._write_events([configured, reconfigure])
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=self.path, clock=self.clock)

        reconfigure["epoch"] = 1
        reconfigure["hash"] = compute_hash(reconfigure)
        self._write_events([configured, reconfigure])
        budget = RiskBudget(path=self.path, clock=self.clock)
        self.assertEqual(budget.status()["epoch"], 1)
        budget.reserve(1)

        events = budget.events
        reset = {
            "schema_version": SCHEMA_VERSION,
            "event_id": "reset-1",
            "event_type": RESET_EVENT,
            "mission_id": "msn-1",
            "branch_id": "main",
            "timestamp": "2026-01-01T12:00:02Z",
            "actor": "risk-budget",
            "policy_version": "1.0",
            "epoch": 1,
            "prev_hash": events[-1]["hash"],
            "details": {"reason": "test"},
        }
        reset["hash"] = compute_hash(reset)
        self._write_events([events[0], reconfigure, events[2], reset])
        reopened = RiskBudget(path=self.path, clock=self.clock)
        self.assertEqual(reopened.status()["requests_used"], 0)
        self.assertEqual(reopened.status()["active_reservations"], 0)
        self.assertEqual(len(reopened.reservations), 0)

    def test_reservation_event_validation_variants(self):
        configured = self.budget.events[0]

        def make_event(details, index=0, **overrides):
            base = {
                "schema_version": SCHEMA_VERSION,
                "event_id": f"ev-{index}",
                "event_type": RESERVATION_EVENT,
                "mission_id": "msn-1",
                "branch_id": "main",
                "timestamp": "2026-01-01T12:00:00Z",
                "actor": "risk-budget",
                "policy_version": "1.0",
                "epoch": 0,
                "prev_hash": configured["hash"],
                "details": details,
            }
            base.update(overrides)
            base["hash"] = compute_hash(base)
            return base

        good_details = {
            "reservation_id": "res-1",
            "requests": 1,
            "concurrency": 1,
            "destructive_potential": 0.0,
            "reserved_at": "2026-01-01T12:00:00Z",
            "expires_at": "2026-01-01T12:05:00Z",
            "metadata": {},
        }
        bad_variants = []
        bad_variants.append({**good_details, "requests": None})
        bad_variants.append({**good_details, "concurrency": 0})
        bad_variants.append({**good_details, "destructive_potential": -1})
        bad_variants.append({**good_details, "expires_at": "bad"})
        bad_variants.append({**good_details, "reserved_at": "2026-01-01T12:00:00Z", "expires_at": "2026-01-01T11:59:59Z"})
        bad_variants.append({**good_details, "expires_at": None})
        bad_variants.append({**good_details, "policy_version": "9.9"})
        bad_variants.append({**good_details, "detection_score": 1.5})
        bad_variants.append({**good_details, "metadata": "bad"})
        bad_variants.append({**good_details, "metadata": []})
        bad_variants.append({**good_details, "destructive_potential": 2.0})
        bad_variants.append({**good_details, "concurrency": 3})
        for index, details in enumerate(bad_variants):
            path = Path(self.tmp.name) / f"res-bad-{index}.jsonl"
            event = make_event(details, index)
            path.write_text(
                json.dumps(configured, sort_keys=True, separators=(",", ":"))
                + "\n"
                + json.dumps(event, sort_keys=True, separators=(",", ":"))
                + "\n",
                encoding="utf-8",
            )
            with self.subTest(index=index, details=details):
                with self.assertRaises(BudgetIntegrityError):
                    RiskBudget(path=path, clock=self.clock)

        dup_path = Path(self.tmp.name) / "res-dup.jsonl"
        first = make_event(good_details, 0)
        second = make_event({**good_details, "reservation_id": "res-1"}, 1)
        second["prev_hash"] = first["hash"]
        second["hash"] = compute_hash(second)
        dup_path.write_text(
            json.dumps(configured, sort_keys=True, separators=(",", ":"))
            + "\n"
            + json.dumps(first, sort_keys=True, separators=(",", ":"))
            + "\n"
            + json.dumps(second, sort_keys=True, separators=(",", ":"))
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(BudgetIntegrityError):
            RiskBudget(path=dup_path, clock=self.clock)


class RiskBudgetConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / JOURNAL_FILENAME

    def test_concurrent_reservations_never_overspend(self):
        clock = MutableClock(start_time())

        def worker(index):
            budget = RiskBudget(
                path=self.path,
                mission_id="msn-1",
                limits=BudgetLimits(requests=5, concurrency=5),
                policy_version="1.0",
                clock=clock,
            )
            try:
                reservation = budget.reserve(1, requests=1)
                return reservation.reservation_id
            except BudgetExceeded:
                return None

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(worker, range(12)))
        granted = [item for item in results if item is not None]
        self.assertEqual(len(granted), 5)
        self.assertEqual(len(set(granted)), 5)
        status = RiskBudget(path=self.path, mission_id="msn-1", clock=clock).status()
        self.assertEqual(status["requests_reserved"], 5)
        self.assertEqual(status["requests_remaining"], 0)

    def test_concurrent_consume_never_overspends(self):
        clock = MutableClock(start_time())
        budget = RiskBudget(
            path=self.path,
            mission_id="msn-1",
            limits=BudgetLimits(requests=5, concurrency=1, destructive_potential=0.5),
            clock=clock,
        )

        def worker(index):
            try:
                return budget.consume(
                    1,
                    destructive_potential=0.1,
                    action="PASSIVE",
                ).reservation_id
            except BudgetExceeded:
                return None

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(worker, range(12)))
        granted = [item for item in results if item is not None]
        self.assertEqual(len(granted), 5)
        status = budget.status()
        self.assertEqual(status["requests_used"], 5)
        self.assertEqual(status["requests_remaining"], 0)
        self.assertEqual(status["active_reservations"], 0)
        self.assertEqual(status["reservation_count"], 5)
        self.assertEqual(budget.verify(), 1 + 5 * 2)

    def test_consume_idempotent_and_forms(self):
        clock = MutableClock(start_time())
        budget = RiskBudget(
            path=self.path,
            mission_id="msn-1",
            limits=BudgetLimits(requests=5, concurrency=2),
            clock=clock,
        )
        consumed = budget.consume(2, action="SCAN", metadata={"x": 1})
        self.assertEqual(consumed.state, SETTLED)
        self.assertEqual(consumed.actual_requests, 2)
        self.assertEqual(budget.status()["requests_used"], 2)
        again = budget.consume(2, reservation_id=consumed.reservation_id)
        self.assertEqual(again.reservation_id, consumed.reservation_id)
        with self.assertRaises(BudgetReservationError):
            budget.consume(3, reservation_id=consumed.reservation_id)
        mapped = budget.consume(
            {"requests": 2, "destructive_potential": 0.1},
            actual={"requests": 1, "detection_score": 0.2},
            reservation_id="consume-1",
        )
        self.assertEqual(mapped.actual_requests, 1)
        self.assertEqual(budget.status()["detection_score"], 0.2)
        self.assertEqual(budget.status()["requests_remaining"], 2)
        with self.assertRaises(BudgetExceeded):
            budget.consume(2, actual={"requests": 5})
        self.assertEqual(budget.status()["requests_remaining"], 2)
        with self.assertRaises(BudgetConfigError):
            budget.consume(1, ttl_seconds=0)
        with self.assertRaises(BudgetConfigError):
            budget.consume(1, metadata=[])
        with self.assertRaises(BudgetReservationError):
            budget.consume(1, reservation_id="")
        with self.assertRaises(BudgetConfigError):
            budget.consume(1, actual={"requests": -1})
        with self.assertRaises(BudgetExceeded):
            budget.consume(3)
        reserved = budget.reserve(2, reservation_id="reserved-consume")
        self.assertEqual(reserved.state, RESERVED)
        consumed_reserved = budget.consume(
            2,
            reservation_id="reserved-consume",
            actual={"requests": 1},
        )
        self.assertEqual(consumed_reserved.state, SETTLED)
        self.assertEqual(consumed_reserved.actual_requests, 1)
        self.assertEqual(budget.status()["requests_used"], 4)
        self.assertEqual(budget.status()["requests_remaining"], 1)
        self.assertEqual(budget.status()["active_reservations"], 0)


if __name__ == "__main__":
    unittest.main()
