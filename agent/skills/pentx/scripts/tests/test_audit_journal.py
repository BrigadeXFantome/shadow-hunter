#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import stat
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS / "lib"))

import audit_journal
import evidence_audit
import findings_schema
import pentx_common
from pentx_common import FindingsStore, make_evidence_artifact


def _artifact(raw: str, mode: str = "lab"):
    return make_evidence_artifact(
        raw,
        tool="curl",
        tool_version="8.1.0",
        command="curl https://example.test",
        target="https://example.test",
        mission_id="m-1",
        action_id="a-1",
        engagement_mode=mode,
    )


def _concurrent_append(path: str, worker: int, count: int) -> None:
    for index in range(count):
        audit_journal.append_event(
            path,
            "concurrent_test",
            artifact_id=f"worker-{worker}-{index}",
        )


class AuditJournalCoreTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.path = self.root / "evidence_audit.jsonl"
        self.digest = hashlib.sha256(b"artifact one").hexdigest()
        self.digest_two = hashlib.sha256(b"artifact two").hexdigest()

    def _append(self, index: int = 1) -> dict:
        return audit_journal.append_event(
            self.path,
            "artifact_stored",
            artifact_id=f"evidence/{index}.txt",
            artifact_sha256=self.digest if index == 1 else self.digest_two,
            engagement_mode=" LAB ",
            details={"note": "metadata"},
        )

    def test_uses_compatibility_module_and_write_files_are_private(self):
        self.assertIs(
            evidence_audit.EvidenceAuditJournal,
            audit_journal.EvidenceAuditJournal,
        )
        record = evidence_audit.append_event(
            self.path,
            "artifact_stored",
            artifact_id="evidence/one.txt",
            artifact_hash=self.digest,
            engagement_mode="lab",
        )
        self.assertEqual(record["seq"], 1)
        self.assertEqual(record["prev_hash"], audit_journal.GENESIS_HASH)
        self.assertEqual(record["hash"], audit_journal.compute_hash(record))
        self.assertEqual(record["artifact_hash"], self.digest)
        self.assertEqual(record["artifact_sha256"], f"sha256:{self.digest}")
        self.assertEqual(record["engagement_mode"], "lab")
        self.assertTrue(audit_journal.verify_chain(self.path))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        lock_path = self.path.with_name(self.path.name + ".lock")
        self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)
        self.assertEqual(evidence_audit.read_events(self.path), [record])

    def test_read_and_verify_absent_journal_are_read_only(self):
        self.assertFalse(self.path.exists())
        self.assertEqual(audit_journal.read_events(self.path), [])
        self.assertTrue(audit_journal.verify_chain(self.path))
        self.assertFalse(self.path.exists())
        self.assertFalse(
            self.path.with_name(self.path.name + ".lock").exists()
        )

    def test_append_chains_events_and_normalizes_aliases(self):
        first = self._append(1)
        second = audit_journal.append_event(
            self.path,
            operation="artifact_refreshed",
            artifact_id="evidence/2.txt",
            artifact_sha256=self.digest_two,
            mode="CTF",
            outcome="ok",
            metadata={"note": "refreshed"},
        )
        self.assertEqual(first["seq"], 1)
        self.assertEqual(second["seq"], 2)
        self.assertEqual(second["prev_hash"], first["hash"])
        self.assertEqual(second["hash"], audit_journal.compute_hash(second))
        self.assertEqual(second["event_type"], "artifact_refreshed")
        self.assertEqual(second["engagement_mode"], "ctf")
        self.assertEqual(second["artifact_hash"], self.digest_two)
        records = audit_journal.read_events(self.path)
        self.assertEqual([record["seq"] for record in records], [1, 2])
        self.assertTrue(audit_journal.verify_chain(self.path))

    def test_rejects_secrets_raw_fields_and_invalid_metadata(self):
        attempts = [
            {
                "artifact_id": "Authorization: Bearer topsecret-token-value",
            },
            {
                "artifact_id": "evidence/one.txt",
                "details": {"raw_output": "HTTP/1.1 200 OK"},
            },
            {
                "artifact_id": "evidence/one.txt",
                "details": {"note": "password=hunter2"},
            },
            {
                "artifact_id": "evidence/one.txt",
                "engagement_mode": "invalid",
            },
            {
                "artifact_id": "evidence/one.txt",
                "result": "not valid",
            },
            {
                "artifact_id": "evidence/one.txt",
                "artifact_hash": "not-a-hash",
            },
            {
                "artifact_id": "evidence/one.txt",
                "timestamp": "2026-01-01T00:00:00",
            },
        ]
        for kwargs in attempts:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(audit_journal.AuditJournalError):
                    audit_journal.append_event(
                        self.path, "artifact_stored", **kwargs
                    )
                self.assertFalse(self.path.exists())

    def test_integrity_failures_detect_tamper_delete_reorder_truncate(self):
        for index in range(1, 4):
            self._append(index)
        original = self.path.read_bytes()
        lines = original.splitlines(keepends=True)

        tampered = original.replace(b"evidence/1.txt", b"evidence/X.txt", 1)
        reordered = b"".join([lines[1], lines[0], lines[2]])
        deleted = b"".join([lines[0], lines[2]])
        truncated = original[:-5]
        blank_line = original + b"\n"
        noncanonical = (
            json.dumps(
                json.loads(lines[0].decode("utf-8")), sort_keys=True
            ).encode("utf-8")
            + b"\n"
            + b"".join(lines[1:])
        )
        for label, data in (
            ("tampered", tampered),
            ("reordered", reordered),
            ("deleted", deleted),
            ("truncated", truncated),
            ("blank_line", blank_line),
            ("noncanonical", noncanonical),
        ):
            with self.subTest(label=label):
                self.path.write_bytes(data)
                with self.assertRaises(audit_journal.IntegrityError):
                    audit_journal.read_events(self.path)
                with self.assertRaises(audit_journal.IntegrityError):
                    audit_journal.verify_chain(self.path)
                before = self.path.read_bytes()
                with self.assertRaises(audit_journal.IntegrityError):
                    audit_journal.append_event(
                        self.path, "artifact_stored", artifact_id="x"
                    )
                self.assertEqual(self.path.read_bytes(), before)
        self.path.write_bytes(original)
        self.assertTrue(audit_journal.verify_chain(self.path))

    def test_durable_append_failure_is_wrapped_and_does_not_report_success(self):
        with patch("audit_journal.os.write", side_effect=OSError("disk full")):
            with self.assertRaises(audit_journal.JournalWriteError):
                audit_journal.append_event(
                    self.path, "artifact_stored", artifact_id="x"
                )

    def test_concurrent_thread_and_process_appends_preserve_chain(self):
        def run_threads():
            with ThreadPoolExecutor(max_workers=6) as pool:
                list(
                    pool.map(
                        lambda pair: audit_journal.append_event(
                            self.path,
                            "concurrent_test",
                            artifact_id=f"thread-{pair[0]}-{pair[1]}",
                        ),
                        [(worker, index) for worker in range(6) for index in range(4)],
                    )
                )

        run_threads()
        records = audit_journal.read_events(self.path)
        self.assertEqual(len(records), 24)
        self.assertEqual([record["seq"] for record in records], list(range(1, 25)))
        self.assertTrue(audit_journal.verify_chain(self.path))

        if hasattr(os, "fork"):
            process_path = self.root / "process_audit.jsonl"
            context = multiprocessing.get_context("fork")
            processes = [
                context.Process(
                    target=_concurrent_append,
                    args=(str(process_path), worker, 5),
                )
                for worker in range(4)
            ]
            for process in processes:
                process.start()
            for process in processes:
                process.join(10)
                self.assertFalse(process.is_alive())
                self.assertEqual(process.exitcode, 0)
            process_records = audit_journal.read_events(process_path)
            self.assertEqual(len(process_records), 20)
            self.assertEqual(
                [record["seq"] for record in process_records],
                list(range(1, 21)),
            )
            self.assertTrue(audit_journal.verify_chain(process_path))


class EvidenceAuditStoreIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name) / "phase3-vuln"
        self.store = FindingsStore(self.root)

    def test_read_only_operations_do_not_create_audit_journal(self):
        self.assertFalse(self.store.audit_path.exists())
        self.assertTrue(self.store.verify_evidence_audit())
        self.assertFalse(self.store.audit_path.exists())
        pentx_common.inventory_evidence(self.root)
        FindingsStore(self.root)
        self.assertFalse(self.store.audit_path.exists())
        self.assertFalse((self.root / "retention.jsonl").exists())

    def test_add_and_set_poc_append_metadata_only_events(self):
        secret = "Bearer topsecret-token-value"
        artifact = _artifact(f"HTTP/1.1 200 OK\nAuthorization: {secret}\nbody")
        key = self.store.add(
            "example.test",
            443,
            "sqli",
            "SQLi",
            "High",
            "Confirmed",
            {},
            evidence_artifact=artifact,
        )
        stored = self.store.get_all()[0]
        first_digest = stored["evidence_artifact"]["sha256"]
        records = audit_journal.read_events(self.store.audit_path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["event_type"], "artifact_stored")
        self.assertEqual(records[0]["artifact_hash"], first_digest)
        self.assertEqual(records[0]["engagement_mode"], "lab")
        self.assertEqual(
            records[0]["artifact_id"],
            stored["evidence_artifact"]["artifact_path"],
        )

        self.store.set_poc(
            key,
            "GET /?id=1 HTTP/1.1\nHost: example.test",
            "HTTP/1.1 200 OK\nupdated body token=another-secret",
        )
        refreshed = self.store.get_all()[0]
        refreshed_digest = refreshed["evidence_artifact"]["sha256"]
        self.assertNotEqual(refreshed_digest, first_digest)
        records = audit_journal.read_events(self.store.audit_path)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["event_type"], "artifact_refreshed")
        self.assertEqual(records[1]["artifact_hash"], refreshed_digest)
        self.assertEqual(records[1]["engagement_mode"], "lab")
        self.assertEqual(records[1]["prev_hash"], records[0]["hash"])
        self.assertTrue(self.store.verify_evidence_audit())

        journal_text = self.store.audit_path.read_text(encoding="utf-8")
        self.assertNotIn("topsecret-token-value", journal_text)
        self.assertNotIn("another-secret", journal_text)
        self.assertNotIn("HTTP/1.1 200 OK", journal_text)
        self.assertFalse((self.root / "retention.jsonl").exists())
        self.assertNotIn(
            "previous_digest", refreshed["evidence_artifact"]
        )
        for forbidden in findings_schema.FORBIDDEN_ARTIFACT_CHAIN_FIELDS:
            self.assertNotIn(forbidden, refreshed["evidence_artifact"])

    def test_corrupted_journal_blocks_store_artifact_writes(self):
        key = self.store.add(
            "example.test",
            443,
            "sqli",
            "SQLi",
            "High",
            "Confirmed",
            {},
            evidence_artifact=_artifact("HTTP/1.1 200 OK\nfirst"),
        )
        before_findings = self.store.path.read_bytes()
        original = self.store.audit_path.read_bytes()
        self.store.audit_path.write_bytes(original + b"not-valid-json\n")

        raw = "HTTP/1.1 200 OK\nsecond"
        digest = findings_schema.sha256_hex(raw.encode("utf-8"))
        new_artifact = make_evidence_artifact(
            raw,
            tool="curl",
            tool_version="8.1.0",
            command="curl https://example.test",
            target="https://example.test",
            mission_id="m-1",
            action_id="a-1",
            engagement_mode="lab",
        )
        with self.assertRaises(audit_journal.IntegrityError):
            self.store.add(
                "example.test",
                443,
                "sqli",
                "SQLi 2",
                "High",
                "Confirmed",
                {},
                evidence_artifact=new_artifact,
            )
        self.assertEqual(self.store.path.read_bytes(), before_findings)
        self.assertFalse(
            (self.root / "evidence" / f"{digest}.txt").exists()
        )
        with self.assertRaises(audit_journal.IntegrityError):
            self.store.set_poc(key, "GET / HTTP/1.1", "new")
        self.assertEqual(self.store.path.read_bytes(), before_findings)


class EvidenceAuditPruneIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name) / "out"
        self.store = FindingsStore(self.root)
        self._add_referenced()
        self.orphan_raw = b"orphan evidence Authorization: Bearer orphan-secret"
        self.orphan_digest = findings_schema.sha256_hex(self.orphan_raw)
        self.orphan_path = (
            self.root / "evidence" / f"{self.orphan_digest}.txt"
        )
        self.orphan_path.write_bytes(self.orphan_raw)

    def _add_referenced(self):
        artifact = _artifact(
            "HTTP/1.1 200 OK\nAuthorization: Bearer referenced-secret\nbody",
            mode="lab",
        )
        self.store.add(
            "example.test",
            443,
            "sqli",
            "SQLi",
            "High",
            "Confirmed",
            {},
            evidence_artifact=artifact,
        )
        self.referenced_digest = self.store.get_all()[0][
            "evidence_artifact"
        ]["sha256"]

    def test_prune_logs_intents_and_results_without_raw_content(self):
        result = pentx_common.prune_evidence(self.root, confirm=True)
        self.assertEqual(len(result["removed"]), 1)
        self.assertFalse(self.orphan_path.exists())
        self.assertTrue((self.root / "mission" / "retention.jsonl").exists())
        self.assertTrue(self.store.audit_path.exists())
        records = audit_journal.read_events(self.store.audit_path)
        orphan_events = [
            record
            for record in records
            if record["artifact_hash"] == self.orphan_digest
        ]
        self.assertEqual(
            [record["event_type"] for record in orphan_events],
            ["artifact_prune_intent", "artifact_pruned"],
        )
        self.assertEqual([record["result"] for record in orphan_events], ["intent", "deleted"])
        self.assertEqual(orphan_events[1]["prev_hash"], orphan_events[0]["hash"])
        self.assertTrue(self.store.verify_evidence_audit())
        self.assertIsNotNone(
            result["operation"]["evidence_audit_intent_seq"]
        )
        self.assertIsNotNone(
            result["operation"]["evidence_audit_result_seq"]
        )
        journal_text = self.store.audit_path.read_text(encoding="utf-8")
        self.assertNotIn("orphan-secret", journal_text)
        self.assertNotIn("referenced-secret", journal_text)
        self.assertNotIn("HTTP/1.1 200 OK", journal_text)
        retention = (
            self.root / "mission" / "retention.jsonl"
        ).read_text(encoding="utf-8")
        self.assertNotIn("evidence_audit.jsonl", retention)

    def test_prune_downgrade_records_engagement_mode(self):
        pentx_common.prune_evidence(
            self.root, confirm=True, include_referenced=True
        )
        records = audit_journal.read_events(self.store.audit_path)
        matched = [
            record
            for record in records
            if record["artifact_hash"] == self.referenced_digest
            and record["event_type"] == "artifact_pruned"
        ]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["engagement_mode"], "lab")
        self.assertEqual(matched[0]["result"], "deleted")
        self.assertEqual(
            FindingsStore(self.root).get_all()[0]["status"], "Suspected"
        )

    def test_prune_noop_does_not_create_audit_journal(self):
        empty_root = Path(self.tempdir.name) / "empty"
        FindingsStore(empty_root)
        result = pentx_common.prune_evidence(empty_root, confirm=True)
        self.assertFalse(result["operation"]["performed"])
        self.assertFalse((empty_root / "evidence_audit.jsonl").exists())

    def test_corrupted_journal_aborts_prune_before_deletion_or_retention(self):
        self.store.audit_path.write_bytes(b"{broken\n")
        before_findings = self.store.path.read_bytes()
        with self.assertRaises(audit_journal.IntegrityError):
            pentx_common.prune_evidence(self.root, confirm=True)
        self.assertTrue(self.orphan_path.exists())
        self.assertEqual(self.store.path.read_bytes(), before_findings)
        self.assertFalse((self.root / "mission" / "retention.jsonl").exists())

    def test_failed_audit_append_prevents_rewrite_and_deletion(self):
        before_findings = self.store.path.read_bytes()
        with patch.object(
            audit_journal,
            "append_event",
            side_effect=audit_journal.JournalWriteError("disk full"),
        ):
            with self.assertRaises(audit_journal.JournalWriteError):
                pentx_common.prune_evidence(self.root, confirm=True)
        self.assertTrue(self.orphan_path.exists())
        self.assertEqual(self.store.path.read_bytes(), before_findings)
        self.assertFalse((self.root / "mission" / "retention.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
