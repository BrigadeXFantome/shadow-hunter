#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from storage_retention import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_STORAGE_RETENTION_CONFIG,
    MAX_RETENTION_ARCHIVES,
    MAX_RETENTION_BYTES,
    StorageRetentionConfig,
    StorageRetentionConfigError,
    RetentionAuditError,
    RetentionAuditLedger,
    format_storage_retention_status,
    parse_retention_bytes,
    parse_retention_count,
    resolve_storage_retention_config,
)
from storage_retention import (
    OpsLogIntegrityError,
    OpsLogWriteError,
    append_ops_log_line,
    list_ops_archives,
    read_ops_log_lines,
    rotate_ops_log,
)


class StorageRetentionConfigTest(unittest.TestCase):
    def test_defaults_and_status(self):
        config = resolve_storage_retention_config(environ={})
        self.assertEqual(config.ops_log_segment_bytes, 8 * 1024 * 1024)
        self.assertEqual(config.ops_log_keep_archives, 4)
        self.assertEqual(config.graph_compact_threshold_bytes, 64 * 1024 * 1024)
        self.assertFalse(config.auto_purge_audit)
        self.assertFalse(config.auto_purge_graph_archives)
        self.assertFalse(config.auto_purge_evidence)
        self.assertEqual(set(config.source_map().values()), {"default"})
        text = format_storage_retention_status(config)
        self.assertIn("ops_log_segment_bytes", text)
        self.assertIn("8388608 (8 MiB)", text)
        self.assertIn("[default]", text)
        self.assertEqual(config.values()["graph_compact_threshold_bytes"], 67108864)

    def test_parse_bytes_and_counts_strict(self):
        self.assertEqual(parse_retention_bytes("0"), 0)
        self.assertEqual(parse_retention_bytes("1024"), 1024)
        self.assertEqual(parse_retention_bytes("8MiB"), 8 * 1024 * 1024)
        self.assertEqual(parse_retention_bytes("1GiB"), 1 << 30)
        self.assertEqual(parse_retention_bytes(str(MAX_RETENTION_BYTES)), MAX_RETENTION_BYTES)
        for invalid in ("", "00", "01", "-1", "+1", "1.5MiB", "1MB", "1kib", " 1", "1 "):
            with self.assertRaises(ValueError):
                parse_retention_bytes(invalid)
        with self.assertRaises(ValueError):
            parse_retention_bytes(str(MAX_RETENTION_BYTES + 1))
        self.assertEqual(parse_retention_count("0"), 0)
        self.assertEqual(parse_retention_count(str(MAX_RETENTION_ARCHIVES)), MAX_RETENTION_ARCHIVES)
        for invalid in ("", "00", "01", "-1", "+1", "1 ", "1.0"):
            with self.assertRaises(ValueError):
                parse_retention_count(invalid)
        with self.assertRaises(ValueError):
            parse_retention_count(str(MAX_RETENTION_ARCHIVES + 1))

    def test_precedence_config_env_cli_and_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg_path = root / "retention.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "ops_log_segment_bytes": 4096,
                        "ops_log_keep_archives": 2,
                        "graph_compact_threshold_bytes": 8192,
                    }
                ),
                encoding="utf-8",
            )
            config = resolve_storage_retention_config(
                {
                    "ops_log_segment_bytes": "16KiB",
                    "ops_log_keep_archives": "7",
                },
                environ={
                    "PENTX_STORAGE_RETENTION_CONFIG": str(cfg_path),
                    "PENTX_STORAGE_RETENTION_OPS_LOG_SEGMENT_BYTES": "1MiB",
                    "PENTX_STORAGE_RETENTION_GRAPH_COMPACT_THRESHOLD_BYTES": "2MiB",
                },
            )
            self.assertEqual(config.ops_log_segment_bytes, 16384)
            self.assertEqual(config.ops_log_keep_archives, 7)
            self.assertEqual(config.graph_compact_threshold_bytes, 2 * 1024 * 1024)
            self.assertEqual(config.auto_purge_audit, False)
            self.assertEqual(config.source_for("ops_log_segment_bytes"), "cli")
            self.assertEqual(config.source_for("ops_log_keep_archives"), "cli")
            self.assertEqual(config.source_for("graph_compact_threshold_bytes"), "env")
            self.assertEqual(config.source_for("auto_purge_audit"), "default")

            config_path_override = root / "override.json"
            config_path_override.write_text(
                json.dumps({"ops_log_keep_archives": 9}), encoding="utf-8"
            )
            resolved = resolve_storage_retention_config(
                environ={"PENTX_STORAGE_RETENTION_CONFIG": str(cfg_path)},
                config_path=str(config_path_override),
            )
            self.assertEqual(resolved.ops_log_keep_archives, 9)
            self.assertEqual(resolved.source_for("ops_log_keep_archives"), "config")
            self.assertEqual(resolved.ops_log_segment_bytes, 8 * 1024 * 1024)
            self.assertEqual(resolved.source_for("ops_log_segment_bytes"), "default")

    def test_invalid_layers_fail_closed_without_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cases = [
                {"auto_purge_audit": True},
                {"auto_purge_graph_archives": True},
                {"auto_purge_evidence": True},
                {"ops_log_segment_bytes": 0},
                {"ops_log_keep_archives": -1},
                {"graph_compact_threshold_bytes": True},
                {"graph_compact_threshold_bytes": 1.5},
                {"unknown_field": 1},
            ]
            for value in cases:
                with self.subTest(config=value):
                    path = root / "bad.json"
                    path.write_text(json.dumps(value), encoding="utf-8")
                    with self.assertRaises(StorageRetentionConfigError):
                        resolve_storage_retention_config(
                            environ={},
                            config_path=str(path),
                        )
            dup = root / "dup.json"
            dup.write_text(
                '{"ops_log_keep_archives": 1, "ops_log_keep_archives": 2}',
                encoding="utf-8",
            )
            with self.assertRaises(StorageRetentionConfigError):
                resolve_storage_retention_config(environ={}, config_path=str(dup))
            with self.assertRaises(StorageRetentionConfigError):
                resolve_storage_retention_config(
                    environ={}, config_path=str(root / "missing.json")
                )
            with self.assertRaises(StorageRetentionConfigError):
                resolve_storage_retention_config(
                    environ={"PENTX_STORAGE_RETENTION_AUTO_PURGE_AUDIT": "true"}
                )
            with self.assertRaises(StorageRetentionConfigError):
                resolve_storage_retention_config(
                    environ={"PENTX_STORAGE_RETENTION_OPS_LOG_KEEP_ARCHIVES": "01"}
                )
            with self.assertRaises(StorageRetentionConfigError):
                resolve_storage_retention_config(
                    {"auto_purge_evidence": "yes"}, environ={}
                )
            with self.assertRaises(StorageRetentionConfigError):
                StorageRetentionConfig(
                    ops_log_segment_bytes=1,
                    ops_log_keep_archives=1,
                    graph_compact_threshold_bytes=1,
                    auto_purge_audit=True,
                )

    def test_default_config_file_is_optional_and_explicit_empty_env_fails(self):
        resolved = resolve_storage_retention_config(
            environ={}, default_config_path=Path("/nonexistent/retention.json")
        )
        self.assertEqual(resolved, DEFAULT_STORAGE_RETENTION_CONFIG)
        self.assertTrue(str(DEFAULT_CONFIG_PATH).endswith("storage_retention.json"))
        with self.assertRaises(StorageRetentionConfigError):
            resolve_storage_retention_config(
                environ={"PENTX_STORAGE_RETENTION_CONFIG": ""}
            )


class RetentionAuditLedgerTest(unittest.TestCase):
    def test_append_verify_permissions_and_no_read_creates_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "mission" / "retention.jsonl"
            ledger = RetentionAuditLedger(path, mission_id="m1")
            self.assertEqual(ledger.read(), [])
            self.assertFalse(path.exists())
            self.assertFalse(ledger.lock_path.exists())
            first = ledger.append("ops_rotation", {"count": 1}, actor="ops")
            second = ledger.append("graph_compaction", {"ok": True}, actor="ops")
            self.assertEqual(first["seq"], 1)
            self.assertEqual(first["prev_hash"], "genesis")
            self.assertEqual(second["seq"], 2)
            self.assertEqual(second["prev_hash"], first["hash"])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(ledger.verify(), 2)
            self.assertEqual(
                [record["action"] for record in ledger.read()],
                ["ops_rotation", "graph_compaction"],
            )
            self.assertEqual(
                RetentionAuditLedger(path, mission_id="m1").verify(), 2
            )
            with self.assertRaises(RetentionAuditError):
                RetentionAuditLedger(path, mission_id="other").read()

    def test_tampered_or_truncated_ledger_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "retention.jsonl"
            ledger = RetentionAuditLedger(path, mission_id="m1")
            ledger.append("ops_rotation", {"count": 1})
            original = path.read_bytes()
            path.write_bytes(original[:-1])
            with self.assertRaises(RetentionAuditError):
                ledger.read()
            with self.assertRaises(RetentionAuditError):
                ledger.append("ops_rotation", {"count": 2})
            path.write_bytes(original.replace(b"ops_rotation", b"ops_rotatioX"))
            with self.assertRaises(RetentionAuditError):
                ledger.read()
            path.write_bytes(original)
            self.assertEqual(ledger.verify(), 1)

    def test_write_failure_is_atomic_and_secret_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "retention.jsonl"
            ledger = RetentionAuditLedger(path, mission_id="m1")
            with self.assertRaises(RetentionAuditError):
                ledger.append("ops", {"note": "AKIAIOSFODNN7EXAMPLE"})
            self.assertFalse(path.exists())
            with mock.patch("storage_retention.os.replace", side_effect=OSError("disk")):
                with self.assertRaises(RetentionAuditError):
                    ledger.append("ops", {"count": 1})
            self.assertFalse(path.exists())
            self.assertEqual(list(path.parent.glob(".retention.jsonl.*.tmp")), [])
            ledger.append("ops", {"count": 1})
            self.assertEqual(ledger.verify(), 1)


class OpsLogRotationTest(unittest.TestCase):
    def test_rotation_seals_complete_records_and_aggregates_in_order(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log = root / "mission" / "trace.jsonl"
            retention = root / "mission" / "retention.jsonl"
            config = StorageRetentionConfig(
                ops_log_segment_bytes=120,
                ops_log_keep_archives=3,
                graph_compact_threshold_bytes=1024,
            )
            payloads = [
                {"version": 1, "event": "decision", "iteration": index}
                for index in range(1, 9)
            ]
            for payload in payloads:
                append_ops_log_line(
                    log,
                    json.dumps(payload, sort_keys=True, separators=(",", ":")),
                    config=config,
                    retention_path=retention,
                    mission_id="mission-1",
                    log_name="trace",
                )
            archives = list_ops_archives(log)
            self.assertTrue(archives)
            for _sequence, archive in archives:
                self.assertEqual(stat.S_IMODE(os.stat(archive).st_mode), 0o600)
                text = archive.read_text(encoding="utf-8")
                self.assertTrue(text.endswith("\n"))
                for line in text.splitlines():
                    self.assertIsInstance(json.loads(line), dict)
            rows = read_ops_log_lines(log, retention_path=retention)
            observed = [json.loads(line) for _source, _line, line in rows]
            self.assertEqual(observed, payloads)
            ledger = RetentionAuditLedger(retention, mission_id="mission-1")
            records = ledger.read()
            rotations = [r for r in records if r["action"] == "ops_rotation"]
            self.assertTrue(rotations)
            for record in rotations:
                details = record["details"]
                self.assertEqual(details["log"], "trace")
                self.assertTrue(details["archive_sha256"].startswith("sha256:"))
                self.assertGreater(details["record_count"], 0)

    def test_partial_tail_is_preserved_and_not_counted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log = root / "mission" / "trace.jsonl"
            retention = root / "mission" / "retention.jsonl"
            log.parent.mkdir(parents=True)
            log.write_bytes(b'{"complete":1}\n{"partial":')
            config = StorageRetentionConfig(
                ops_log_segment_bytes=5,
                ops_log_keep_archives=2,
                graph_compact_threshold_bytes=1024,
            )
            result = rotate_ops_log(
                log, config=config, retention_path=retention
            )
            self.assertTrue(result["rotated"])
            self.assertEqual(result["record_count"], 1)
            archives = list_ops_archives(log)
            self.assertEqual(len(archives), 1)
            self.assertEqual(
                archives[0][1].read_text(encoding="utf-8"), '{"complete":1}\n'
            )
            self.assertEqual(log.read_bytes(), b'{"partial":')
            with self.assertRaises(OpsLogWriteError):
                append_ops_log_line(
                    log,
                    '{"new":1}',
                    config=config,
                    retention_path=retention,
                )

    def test_archive_cap_removes_only_oldest_ops_archive_and_audits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log = root / "gate-audit.jsonl"
            retention = root / "mission" / "retention.jsonl"
            config = StorageRetentionConfig(
                ops_log_segment_bytes=60,
                ops_log_keep_archives=2,
                graph_compact_threshold_bytes=1024,
            )
            payload = {"status": "PASS", "pad": "x" * 30}
            for index in range(7):
                append_ops_log_line(
                    log,
                    json.dumps({"index": index, **payload}, sort_keys=True),
                    config=config,
                    retention_path=retention,
                    mission_id="m1",
                )
            archives = list_ops_archives(log)
            self.assertLessEqual(len(archives), 2)
            records = RetentionAuditLedger(retention, mission_id="m1").read()
            removed = [
                row
                for record in records
                if record["action"] == "ops_rotation"
                for row in record["details"].get("removed", [])
            ]
            self.assertTrue(removed)
            for row in removed:
                self.assertFalse((root / row["archive"]).exists())
            self.assertGreaterEqual(len(archives), 1)
            for _sequence, archive in archives:
                self.assertIn("status", json.loads(archive.read_text().splitlines()[0]))

    def test_failed_audit_write_blocks_archive_creation_and_removal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log = root / "mission" / "trace.jsonl"
            retention = root / "mission" / "retention.jsonl"
            config = StorageRetentionConfig(
                ops_log_segment_bytes=45,
                ops_log_keep_archives=1,
                graph_compact_threshold_bytes=1024,
            )
            for index in range(3):
                append_ops_log_line(
                    log,
                    json.dumps({"index": index, "pad": "x" * 20}),
                    config=config,
                    retention_path=retention,
                )
            before_archives = [
                (sequence, archive.name, archive.read_bytes())
                for sequence, archive in list_ops_archives(log)
            ]
            before_ledger = retention.read_bytes()
            before_active = log.read_bytes()
            with mock.patch.object(
                RetentionAuditLedger,
                "append",
                side_effect=RetentionAuditError("audit unavailable"),
            ):
                with self.assertRaises(RetentionAuditError):
                    append_ops_log_line(
                        log,
                        json.dumps({"index": 99, "pad": "y" * 30}),
                        config=config,
                        retention_path=retention,
                    )
            after_archives = [
                (sequence, archive.name, archive.read_bytes())
                for sequence, archive in list_ops_archives(log)
            ]
            self.assertEqual(after_archives, before_archives)
            self.assertEqual(retention.read_bytes(), before_ledger)
            self.assertTrue(log.read_bytes().startswith(before_active))
            self.assertEqual(
                len(log.read_text().splitlines()),
                len(before_active.decode().splitlines()) + 1,
            )

    def test_readers_aggregate_trace_and_gate_audit_archives(self):
        from mission_report import _count_audit
        from mission_trace import MissionTrace, load_trace
        from observation_service import _scan_gate_audit
        from risk_gate import GateAudit

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = StorageRetentionConfig(
                ops_log_segment_bytes=120,
                ops_log_keep_archives=5,
                graph_compact_threshold_bytes=1024,
            )
            trace = MissionTrace(
                root / "mission" / "trace.jsonl",
                target="example.test",
                goal="RECON",
                mission_id="m1",
                retention_config=config,
            )
            for iteration in range(1, 6):
                trace.decision(
                    iteration=iteration,
                    state=SimpleNamespace(),
                    findings=[],
                    action=SimpleNamespace(action_id=f"a{iteration}"),
                )
            self.assertTrue(list_ops_archives(trace.path))
            loaded = load_trace(root)
            self.assertEqual(len(loaded.decisions), 5)
            reopened = MissionTrace(
                trace.path,
                target="example.test",
                goal="RECON",
                mission_id="m1",
                retention_config=config,
            )
            self.assertEqual(reopened.header["mission_id"], "m1")

            audit_path = root / "gate-audit.jsonl"
            audit = GateAudit(
                audit_path,
                retention_config=config,
                mission_id="m1",
            )
            for index in range(5):
                audit.append(
                    {"status": "PASS", "budget": {"step": index}}
                )
            counts = _count_audit(audit_path)
            self.assertEqual(counts.get("PASS"), 5)
            issues = []
            latest = _scan_gate_audit(audit_path, issues)
            self.assertIsNotNone(latest)
            self.assertEqual(latest["budget"]["step"], 4)
            self.assertEqual(issues, [])

    def test_tampered_or_missing_retained_archive_fails_closed_readonly(self):
        from observation_service import _scan_gate_audit
        from risk_gate import GateAudit

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = StorageRetentionConfig(
                ops_log_segment_bytes=80,
                ops_log_keep_archives=3,
                graph_compact_threshold_bytes=1024,
            )
            audit_path = root / "gate-audit.jsonl"
            audit = GateAudit(
                audit_path,
                retention_config=config,
                mission_id="m1",
            )
            for index in range(4):
                audit.append(
                    {"status": "PASS", "budget": {"step": index}}
                )
            archives = list_ops_archives(audit_path)
            self.assertTrue(archives)
            archive = archives[0][1]
            original = archive.read_bytes()
            archive.write_bytes(original.replace(b"PASS", b"FAIL"))
            issues = []
            self.assertIsNone(_scan_gate_audit(audit_path, issues))
            self.assertTrue(
                any("integrity" in issue["message"] for issue in issues)
            )
            archive.unlink()
            with self.assertRaises(OpsLogIntegrityError):
                read_ops_log_lines(audit_path)

    def test_observation_reader_does_not_chmod_retention_ledger(self):
        from observation_service import _scan_gate_audit
        from risk_gate import GateAudit

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = StorageRetentionConfig(
                ops_log_segment_bytes=80,
                ops_log_keep_archives=3,
                graph_compact_threshold_bytes=1024,
            )
            audit_path = root / "gate-audit.jsonl"
            audit = GateAudit(
                audit_path,
                retention_config=config,
                mission_id="m1",
            )
            for index in range(3):
                audit.append(
                    {"status": "PASS", "budget": {"step": index}}
                )
            retention = root / "mission" / "retention.jsonl"
            os.chmod(retention, 0o600 | stat.S_IRGRP)
            issues = []
            _scan_gate_audit(audit_path, issues)
            self.assertEqual(
                stat.S_IMODE(os.stat(retention).st_mode), 0o640
            )


if __name__ == "__main__":
    unittest.main()
