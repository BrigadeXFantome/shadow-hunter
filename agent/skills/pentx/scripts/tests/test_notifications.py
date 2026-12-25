#!/usr/bin/env python3
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import notifications
from notifications import (
    NotificationConflict,
    NotificationIntegrityError,
    NotificationStore,
    emit_notification,
    inspect_notifications_readonly,
)


class NotificationStoreTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.mission_dir = Path(self.tempdir.name) / "mission"
        self.mission_dir.mkdir(parents=True)
        self.store = NotificationStore.for_mission_dir(
            self.mission_dir, mission_id="msn_test"
        )

    def emit(self, key="key-1", **overrides):
        values = {
            "mission_id": "msn_test",
            "event_type": "suspension",
            "dedupe_key": key,
            "message": "branch suspended",
            "severity": "warning",
            "branch_id": "main",
        }
        values.update(overrides)
        return emit_notification(self.mission_dir, **values)

    def test_append_deduplicates_persists_and_acknowledges(self):
        first = self.emit()
        second = self.emit()
        self.assertEqual(first["notification_id"], second["notification_id"])
        self.assertEqual(self.store.verify(), 1)
        self.assertEqual(stat.S_IMODE(self.store.path.stat().st_mode), 0o600)

        with self.assertRaises(NotificationConflict):
            self.emit(message="different payload")

        for event_type, severity in (
            ("integrity", "critical"),
            ("compensation_failure", "critical"),
            ("budget_exhausted", "critical"),
            ("mode_changed", "info"),
        ):
            self.emit(key=f"key-{event_type}", event_type=event_type, severity=severity)
        self.assertEqual(self.store.verify(), 5)

        rows = self.store.list_readonly()
        self.assertEqual(len(rows), 5)
        self.assertFalse(rows[0]["acked"])
        acked = self.store.ack([first["notification_id"]], actor="operator")
        self.assertEqual(acked["count"], 1)
        self.assertEqual(acked["acked"], [first["notification_id"]])
        self.assertEqual(self.store.ack([first["notification_id"]], actor="operator")["count"], 0)
        unacked = self.store.list_readonly(unacked_only=True)
        self.assertEqual(len(unacked), 4)
        self.assertTrue(all(not row["acked"] for row in unacked))
        all_acked = self.store.ack_all(actor="operator")
        self.assertEqual(all_acked["count"], 4)
        self.assertEqual(self.store.list_readonly(unacked_only=True), [])
        self.assertEqual(stat.S_IMODE(self.store.ack_path.stat().st_mode), 0o600)

    def test_redaction_and_secret_rejection_happen_before_persistence(self):
        secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        event = self.emit(
            key="redact",
            message=f"token={secret} exposed",
            details={"api_key": secret, "safe": "ok"},
        )
        raw = self.store.path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertNotIn(secret, json.dumps(event))
        self.assertIn("ok", event["details"].get("safe", ""))
        self.assertEqual(self.store.verify(), 1)

    def test_readonly_inspection_does_not_mutate_and_corruption_fails_closed(self):
        first = self.emit()
        before = {
            path.name: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in self.store.path.parent.iterdir()
            if path.is_file()
        }
        rows, errors = inspect_notifications_readonly(
            self.store.path, mission_id="msn_test"
        )
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 1)
        after = {
            path.name: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in self.store.path.parent.iterdir()
            if path.is_file()
        }
        self.assertEqual(before, after)

        lines = self.store.path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[0])
        tampered["message"] = "tampered"
        self.store.path.write_text(
            json.dumps(tampered, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        rows, errors = inspect_notifications_readonly(
            self.store.path, mission_id="msn_test"
        )
        self.assertEqual(rows, [])
        self.assertTrue(errors)
        with self.assertRaises(NotificationIntegrityError):
            self.store.ack([first["notification_id"]], actor="operator")

    def test_ack_all_is_noop_when_outbox_is_empty(self):
        result = self.store.ack_all(actor="operator")
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["acked"], [])
        self.assertEqual(result["notifications"], [])
        self.assertFalse(self.store.ack_path.exists())

    def test_truncated_tail_is_repaired_only_by_writer(self):
        event = self.emit()
        with self.store.path.open("ab") as handle:
            handle.write(b'{"partial": true')
        rows, errors = inspect_notifications_readonly(
            self.store.path, mission_id="msn_test"
        )
        self.assertEqual(rows, [])
        self.assertTrue(errors)
        self.assertTrue(self.store.path.read_bytes().endswith(b'{"partial": true'))
        repaired = self.emit(key="key-2", message="next event")
        self.assertNotEqual(event["notification_id"], repaired["notification_id"])
        self.assertEqual(self.store.verify(), 2)
        self.assertNotIn("partial", self.store.path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
