#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
