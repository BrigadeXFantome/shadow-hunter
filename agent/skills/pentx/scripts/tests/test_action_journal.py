#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_journal import (
    ActionJournal,
    COMPENSATED,
    COMPENSATION_EVENT,
    COMPENSATION_FAILED,
    DECISION_EVENT,
    EXECUTED,
    GENESIS_HASH,
    INTEGRITY_ERROR,
    IntegrityError,
    JournalWriteError,
    SETTLEMENT_EVENT,
    SIMULATED,
    SUSPENDED,
    SCHEMA_VERSION,
    compute_hash,
)


def write_chain(path, events):
    prev = GENESIS_HASH
    lines = []
    for raw in events:
        event = dict(raw)
        event.pop("hash", None)
        event["prev_hash"] = prev
        event["hash"] = compute_hash(event)
        lines.append(json.dumps(event, sort_keys=True, separators=(",", ":")))
        prev = event["hash"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_journal(path, mission_id="mission-1"):
    return ActionJournal(path, mission_id=mission_id)


def record_decision(journal, action_id="recon.surface", decision="allow"):
    return journal.record_decision(
        action_id=action_id,
        decision=decision,
        tier="Low",
        target="example.com",
        action_fingerprint=f"fp-{action_id}",
        details={"phase": 1},
    )


class ActionJournalTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "mission" / "actions.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def test_decision_and_settlement_form_a_chain(self):
        journal = make_journal(self.path)
        decision = record_decision(journal, "recon.surface")
        settlement = journal.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
            details={"findings": 0},
        )

        self.assertEqual(decision["prev_hash"], GENESIS_HASH)
        self.assertEqual(settlement["prev_hash"], decision["hash"])
        self.assertEqual(settlement["hash"], compute_hash(settlement))

        events = make_journal(self.path).replay()
        self.assertEqual([event["event_type"] for event in events], [
            DECISION_EVENT,
            SETTLEMENT_EVENT,
        ])
        self.assertEqual(events[1]["decision_event_id"], decision["event_id"])
        self.assertEqual(events[1]["status"], EXECUTED)

    def test_crash_between_decision_and_settlement_is_recoverable(self):
        journal = make_journal(self.path)
        decision = record_decision(journal, "scan.discovery")

        reopened = make_journal(self.path)
        pending = reopened.pending_decisions
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event_id"], decision["event_id"])

        settlement = reopened.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="scan.discovery",
            decision="allow",
            tier="Low",
            target="example.com",
            status=SUSPENDED,
            details={"reason": "process restarted before settlement"},
        )
        self.assertEqual(settlement["prev_hash"], decision["hash"])
        self.assertEqual(make_journal(self.path).pending_decisions, [])

    def test_replay_is_idempotent(self):
        journal = make_journal(self.path)
        decision = record_decision(journal)
        journal.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )

        first = make_journal(self.path).replay()
        second = make_journal(self.path).replay()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)

    def test_middle_corruption_raises_integrity_error(self):
        journal = make_journal(self.path)
        first = record_decision(journal, "recon.surface")
        journal.record_settlement(
            decision_event_id=first["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )
        second = record_decision(journal, "scan.discovery")
        journal.record_settlement(
            decision_event_id=second["event_id"],
            action_id="scan.discovery",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )

        lines = self.path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[1])
        tampered["status"] = INTEGRITY_ERROR
        lines[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        with self.assertRaises(IntegrityError):
            make_journal(self.path).replay()

    def test_truncated_tail_is_ignored_and_repaired(self):
        journal = make_journal(self.path)
        decision = record_decision(journal)
        with self.path.open("ab") as handle:
            handle.write(b'{"incomplete":')

        reopened = make_journal(self.path)
        self.assertEqual(len(reopened.replay()), 1)
        self.assertTrue(reopened.truncated_tail)

        reopened.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )
        self.assertNotIn("incomplete", self.path.read_text(encoding="utf-8"))
        self.assertEqual(len(make_journal(self.path).replay()), 2)

    def test_partial_valid_json_tail_is_ignored(self):
        journal = make_journal(self.path)
        record_decision(journal)
        with self.path.open("ab") as handle:
            handle.write(b'{"schema_version":1}')

        reopened = make_journal(self.path)
        self.assertEqual(len(reopened.replay()), 1)
        self.assertTrue(reopened.truncated_tail)

    def test_valid_record_without_newline_is_kept(self):
        journal = make_journal(self.path)
        decision = record_decision(journal)
        data = self.path.read_bytes()
        self.path.write_bytes(data.rstrip(b"\n"))

        first = make_journal(self.path)
        self.assertEqual(len(first.replay()), 1)
        self.assertFalse(first.truncated_tail)

        first.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )
        self.assertEqual(len(make_journal(self.path).replay()), 2)

    def test_concurrent_writers_keep_one_valid_chain(self):
        def write(index):
            journal = make_journal(self.path)
            return record_decision(journal, f"action-{index}")

        with ThreadPoolExecutor(max_workers=8) as pool:
            decisions = list(pool.map(write, range(24)))

        events = make_journal(self.path).replay()
        self.assertEqual(len(events), 24)
        self.assertEqual(len({event["event_id"] for event in events}), 24)
        prev = GENESIS_HASH
        for event in events:
            self.assertEqual(event["prev_hash"], prev)
            prev = event["hash"]
        self.assertEqual({event["event_id"] for event in events}, {
            decision["event_id"] for decision in decisions
        })

    def test_file_and_lock_permissions_are_0600(self):
        journal = make_journal(self.path)
        record_decision(journal)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(journal.lock_path).st_mode & 0o777, 0o600)

    def test_settlement_requires_known_decision(self):
        journal = make_journal(self.path)
        with self.assertRaises(JournalWriteError):
            journal.record_settlement(
                decision_event_id="missing",
                action_id="recon.surface",
                decision="allow",
                tier="Low",
                target="example.com",
                status=EXECUTED,
            )

    def test_settlement_cannot_be_recorded_twice(self):
        journal = make_journal(self.path)
        decision = record_decision(journal)
        journal.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )
        with self.assertRaises(JournalWriteError):
            journal.record_settlement(
                decision_event_id=decision["event_id"],
                action_id="recon.surface",
                decision="allow",
                tier="Low",
                target="example.com",
                status=EXECUTED,
            )

    def test_target_credentials_are_not_stored(self):
        journal = make_journal(self.path)
        decision = journal.record_decision(
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="https://user:secret@example.com/path?token=abc",
        )
        self.assertEqual(decision["target"], "https://example.com/path")
        self.assertNotIn("secret", self.path.read_text(encoding="utf-8"))
        self.assertNotIn("token=abc", self.path.read_text(encoding="utf-8"))
        for action_id, target, expected in (
            ("a1", "", ""),
            ("a2", "https://example.com:8443/path", "https://example.com:8443/path"),
            ("a3", "example.com/path?token=abc", "example.com/path"),
        ):
            event = journal.record_decision(
                action_id=action_id,
                decision="allow",
                tier="Low",
                target=target,
            )
            self.assertEqual(event["target"], expected)

    def test_replay_helpers_and_settled_ids(self):
        journal = make_journal(self.path)
        decision = record_decision(journal)
        self.assertEqual(journal.verify(), 1)
        self.assertEqual(len(journal.events), 1)
        self.assertEqual(journal.settled_decision_ids, set())
        journal.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )
        self.assertEqual(journal.verify(), 2)
        self.assertEqual(len(journal.events), 2)
        self.assertEqual(journal.settled_decision_ids, {decision["event_id"]})

    def test_compensation_cycle_reloads_and_keeps_decision_pending(self):
        journal = make_journal(self.path)
        decision = record_decision(journal, "db.drop")
        before = journal.record_compensation(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="before",
            target="example.com",
            tier="High",
            status="pending",
            compensation_plan_hash="sha256:plan",
        )
        self.assertEqual(before["prev_hash"], decision["hash"])

        reopened = make_journal(self.path)
        self.assertEqual(reopened.verify(), 2)
        self.assertEqual(
            [event["event_id"] for event in reopened.pending_decisions],
            [decision["event_id"]],
        )
        after = reopened.record_compensation(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="after",
            target="example.com",
            tier="High",
            status=COMPENSATED,
            compensation_plan_hash="sha256:plan",
        )
        self.assertEqual(after["prev_hash"], before["hash"])

        final = make_journal(self.path)
        self.assertEqual(final.verify(), 3)
        self.assertEqual(
            [event["event_id"] for event in final.pending_decisions],
            [decision["event_id"]],
        )
        final.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="db.drop",
            decision="allow",
            tier="High",
            target="example.com",
            status=COMPENSATED,
        )
        self.assertEqual(make_journal(self.path).pending_decisions, [])
        self.assertEqual(make_journal(self.path).verify(), 4)

    def test_compensation_double_begin_and_unknown_or_double_end_are_rejected(self):
        journal = make_journal(self.path)
        record_decision(journal, "db.drop")
        journal.record_compensation(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="before",
            target="example.com",
            status="pending",
            compensation_plan_hash="sha256:plan",
        )
        with self.assertRaises(JournalWriteError):
            journal.record_compensation(
                compensation_id="comp-1",
                action_id="db.drop",
                phase="before",
                target="example.com",
                status="pending",
                compensation_plan_hash="sha256:plan",
            )
        journal.record_compensation(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="after",
            target="example.com",
            status=COMPENSATED,
            compensation_plan_hash="sha256:plan",
        )
        with self.assertRaises(JournalWriteError):
            journal.record_compensation(
                compensation_id="comp-1",
                action_id="db.drop",
                phase="after",
                target="example.com",
                status=COMPENSATED,
                compensation_plan_hash="sha256:plan",
            )

        other = make_journal(Path(self.temp.name) / "other" / "actions.jsonl")
        record_decision(other, "db.drop")
        with self.assertRaises(JournalWriteError):
            other.record_compensation(
                compensation_id="comp-1",
                action_id="db.drop",
                phase="after",
                target="example.com",
                status=COMPENSATED,
                compensation_plan_hash="sha256:plan",
            )

    def test_compensation_arguments_are_validated(self):
        journal = make_journal(self.path)
        record_decision(journal, "db.drop")
        base = dict(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="before",
            target="example.com",
            status="pending",
            compensation_plan_hash="sha256:plan",
        )
        invalid = (
            {"status": COMPENSATED},
            {"status": COMPENSATION_FAILED},
            {"status": SIMULATED},
            {"status": "Not-Restorable"},
            {"phase": "during"},
            {"compensation_id": ""},
            {"compensation_id": "  "},
            {"compensation_id": "x" * 129},
            {"compensation_id": "comp\x00"},
            {"compensation_id": "comp\n"},
            {"compensation_plan_hash": ""},
            {"compensation_plan_hash": "  "},
            {"compensation_plan_hash": "x" * 257},
            {"compensation_plan_hash": "plan\x00"},
            {"compensation_plan_hash": "plan\x7f"},
        )
        for overrides in invalid:
            kwargs = dict(base, **overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    journal.record_compensation(**kwargs)

        valid = dict(base)
        journal.record_compensation(**valid)
        for status in ("pending", "bogus"):
            with self.subTest(after_status=status):
                with self.assertRaises(ValueError):
                    journal.record_compensation(
                        **dict(base, phase="after", status=status)
                    )

    def test_compensation_validation_rejects_invalid_records(self):
        journal = make_journal(self.path)
        decision = record_decision(journal, "db.drop")
        before = journal.record_compensation(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="before",
            target="example.com",
            status="pending",
            compensation_plan_hash="sha256:plan",
        )
        after = journal.record_compensation(
            compensation_id="comp-1",
            action_id="db.drop",
            phase="after",
            target="example.com",
            status=COMPENSATED,
            compensation_plan_hash="sha256:plan",
        )
        self.assertEqual(after["prev_hash"], before["hash"])

        cases = []
        for field, value in (
            ("phase", "during"),
            ("phase", ""),
            ("status", COMPENSATED),
            ("status", "bogus"),
            ("compensation_id", ""),
            ("compensation_plan_hash", ""),
            ("simulation", "yes"),
        ):
            event = dict(before)
            event[field] = value
            cases.append([decision, event])
        for events in cases:
            with self.subTest(events=events):
                write_chain(self.path, events)
                with self.assertRaises(IntegrityError):
                    journal.replay()

        records = [
            ("after_unknown", [decision, after]),
            (
                "double_before",
                [decision, before, dict(before, event_id="comp-before-2")],
            ),
            (
                "double_after",
                [decision, before, after, dict(after, event_id="comp-after-2")],
            ),
        ]
        for name, events in records:
            with self.subTest(name=name):
                write_chain(self.path, events)
                with self.assertRaises(IntegrityError):
                    journal.replay()

    def test_validation_rejects_invalid_records(self):
        journal = make_journal(self.path)
        decision = record_decision(journal)
        settlement = journal.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="example.com",
            status=EXECUTED,
        )
        self.path.write_text("[1, 2]\n", encoding="utf-8")
        with self.assertRaises(IntegrityError):
            journal.replay()

        cases = []
        for field, value in (
            ("schema_version", SCHEMA_VERSION + 1),
            ("event_type", "bogus"),
            ("status", "bogus"),
            ("timestamp", ""),
        ):
            event = dict(decision)
            event[field] = value
            cases.append([event])

        not_object = dict(decision)
        not_object["event_type"] = SETTLEMENT_EVENT
        not_object["status"] = EXECUTED
        not_object["decision_event_id"] = ""
        cases.append([not_object])
        for events in cases:
            write_chain(self.path, events)
            with self.assertRaises(IntegrityError):
                journal.replay()

        invalid_settlement = dict(settlement)
        invalid_settlement["status"] = "bogus"
        write_chain(self.path, [decision, invalid_settlement])
        with self.assertRaises(IntegrityError):
            journal.replay()

        broken = dict(settlement)
        broken.pop("hash", None)
        broken["prev_hash"] = GENESIS_HASH
        broken["hash"] = compute_hash(broken)
        lines = [
            json.dumps(decision, sort_keys=True, separators=(",", ":")),
            json.dumps(broken, sort_keys=True, separators=(",", ":")),
        ]
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(IntegrityError):
            journal.replay()

        unknown = dict(settlement)
        unknown["decision_event_id"] = "missing"
        write_chain(self.path, [decision, unknown])
        with self.assertRaises(IntegrityError):
            journal.replay()

        duplicate_settlement = dict(settlement)
        duplicate_settlement["event_id"] = "settlement-2"
        write_chain(self.path, [decision, settlement, duplicate_settlement])
        with self.assertRaises(IntegrityError):
            journal.replay()

        write_chain(self.path, [decision, decision])
        with self.assertRaises(IntegrityError):
            journal.replay()

        no_id = dict(decision)
        no_id["event_id"] = ""
        write_chain(self.path, [no_id])
        with self.assertRaises(IntegrityError):
            journal.replay()

    def test_empty_file_and_blank_lines_are_ignored(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(b"")
        self.assertEqual(make_journal(self.path).replay(), [])
        decision = record_decision(make_journal(self.path))
        line = self.path.read_text(encoding="utf-8")
        self.path.write_text("\n" + line, encoding="utf-8")
        self.assertEqual(len(make_journal(self.path).replay()), 1)
        self.assertEqual(make_journal(self.path).replay()[0]["event_id"], decision["event_id"])

    def test_invalid_argument_statuses_are_rejected(self):
        journal = make_journal(self.path)
        with self.assertRaises(ValueError):
            journal.record_decision(
                action_id="recon.surface",
                decision="allow",
                tier="Low",
                target="example.com",
                status="bogus",
            )
        with self.assertRaises(ValueError):
            journal.record_settlement(
                decision_event_id="missing",
                action_id="recon.surface",
                decision="allow",
                tier="Low",
                target="example.com",
                status="bogus",
            )

    def test_integrity_error_is_cached_and_append_failure_is_reported(self):
        journal = make_journal(self.path)
        record_decision(journal)
        with self.path.open("ab") as handle:
            handle.write(b"not-json\n")
        with self.assertRaises(IntegrityError):
            record_decision(journal, "recon.surface")
        with self.assertRaises(IntegrityError):
            record_decision(journal, "recon.surface")
        with self.assertRaises(IntegrityError):
            journal.replay()

        other_path = Path(self.temp.name) / "other" / "actions.jsonl"
        other = make_journal(other_path)
        real_open = os.open

        def failing_open(path, *args, **kwargs):
            if str(path).endswith(".lock"):
                return real_open(path, *args, **kwargs)
            raise OSError("disk full")

        with mock.patch("action_journal.os.open", side_effect=failing_open):
            with self.assertRaises(JournalWriteError):
                record_decision(other)

    def test_another_mission_cannot_reuse_the_journal(self):
        first = make_journal(self.path, mission_id="mission-1")
        record_decision(first)
        with self.assertRaises(IntegrityError):
            make_journal(self.path, mission_id="mission-2").replay()


if __name__ == "__main__":
    unittest.main()
