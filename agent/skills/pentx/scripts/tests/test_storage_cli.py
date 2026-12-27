#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import findings_schema
import pentx_common
from graph_loader import GraphLoader
from storage_cli import run_storage_cli


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = run_storage_cli(list(argv))
    return code, stdout.getvalue(), stderr.getvalue()


def tree_state(root):
    state = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_dir():
            state[relative] = ("dir",)
        else:
            state[relative] = ("file", path.read_bytes())
    return state


class StorageCliTests(unittest.TestCase):
    def test_status_json_is_read_only_and_reports_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            before = tree_state(root)
            with mock.patch.dict(
                os.environ,
                {"PENTX_STORAGE_RETENTION_OPS_LOG_KEEP_ARCHIVES": "7"},
                clear=False,
            ):
                code, stdout, stderr = run_cli(
                    [
                        "status",
                        "--json",
                        "--ops-log-segment-bytes",
                        "1MiB",
                    ]
                )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(tree_state(root), before)
            payload = json.loads(stdout)
            self.assertEqual(
                payload["ops_log_segment_bytes"],
                {"value": 1048576, "source": "cli"},
            )
            self.assertEqual(
                payload["ops_log_keep_archives"],
                {"value": 7, "source": "env"},
            )
            self.assertEqual(
                payload["graph_compact_threshold_bytes"]["source"],
                "default",
            )

    def test_status_text_and_invalid_config_nonzero(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            code, stdout, stderr = run_cli(["status"])
            self.assertEqual(code, 0, stderr)
            self.assertIn("ops_log_segment_bytes", stdout)
            self.assertIn("[default]", stdout)
            bad = root / "bad.json"
            bad.write_text(
                json.dumps({"ops_log_segment_bytes": 0}), encoding="utf-8"
            )
            code, stdout, stderr = run_cli(
                ["status", "--config", str(bad), "--json"]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("StorageRetentionConfigError", stderr)
            self.assertIn("ops_log_segment_bytes", stderr)

    def test_compact_requires_confirm_and_is_explicit(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "out"
            mission = out / "mission"
            graph = mission / "graph"
            mission.mkdir(parents=True)
            (mission / "state.json").write_text(
                json.dumps({"mission_id": "m1", "out_dir": str(out)}),
                encoding="utf-8",
            )
            loader = GraphLoader(
                graph / "graph-events.jsonl",
                graph / "graph-snapshot.sqlite3",
                mission_id="m1",
            )
            loader.append_event(
                "node_upserted",
                {
                    "node": {
                        "id": "host-1",
                        "type": "Host",
                        "confidence": 0.8,
                        "source": "recon",
                        "properties": {"address": "10.0.0.1"},
                    }
                },
                event_id="evt-1",
            )
            code, stdout, stderr = run_cli(
                [
                    "compact",
                    "--mission-dir",
                    str(mission),
                    "--graph-compact-threshold-bytes",
                    "0",
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("confirm", stderr)
            self.assertEqual(list(graph.glob("graph-events.segment-*")), [])

            code, stdout, stderr = run_cli(
                [
                    "compact",
                    "--mission-dir",
                    str(mission),
                    "--graph-compact-threshold-bytes",
                    "0",
                    "--confirm",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, stderr)
            payload = json.loads(stdout)
            self.assertTrue(payload["compacted"])
            self.assertEqual(payload["reason"], "explicit")
            self.assertTrue((mission / "retention.jsonl").exists())
            self.assertTrue(list(graph.glob("graph-events.segment-*")))

    def test_prune_requires_confirm_and_reports_json_without_secrets(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "out"
            pentx_common.FindingsStore(out)
            (out / "evidence").mkdir(mode=0o700)
            orphan_raw = b"Authorization: Bearer topsecret-token-value"
            orphan = findings_schema.sha256_hex(orphan_raw)
            orphan_path = out / "evidence" / f"{orphan}.txt"
            orphan_path.write_bytes(orphan_raw)
            before = tree_state(out)
            code, stdout, stderr = run_cli(
                ["prune", "--mission-dir", str(out / "mission"), "--json"]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, "")
            self.assertIn("confirm", stderr)
            self.assertEqual(tree_state(out), before)

            code, stdout, stderr = run_cli(
                [
                    "prune",
                    "--mission-dir",
                    str(out / "mission"),
                    "--confirm",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, stderr)
            payload = json.loads(stdout)
            self.assertEqual(len(payload["removed"]), 1)
            self.assertFalse(orphan_path.exists())
            self.assertNotIn("topsecret-token-value", stdout)
            self.assertTrue((out / "mission" / "retention.jsonl").exists())
            code2, stdout2, stderr2 = run_cli(
                [
                    "prune",
                    "--mission-dir",
                    str(out / "mission"),
                    "--confirm",
                    "--json",
                ]
            )
            self.assertEqual(code2, 0, stderr2)
            self.assertFalse(json.loads(stdout2)["operation"]["performed"])
            self.assertNotIn("topsecret-token-value", stdout2)


if __name__ == "__main__":
    unittest.main()
