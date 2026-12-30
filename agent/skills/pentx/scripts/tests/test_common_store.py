#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from pentx_common import FindingsStore, make_evidence_artifact
from risk_engine import RiskManager
from risk_policy import load_policy


class FindingsStoreTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.out_dir = Path(self.tempdir.name)

    def tearDown(self):
        self.tempdir.cleanup()

    def _artifact(self):
        return make_evidence_artifact(
            "HTTP/1.1 200 OK\nSQL syntax error",
            tool="pytest",
            tool_version="1.0",
            command="GET /?id='",
            target="https://example.com",
            mission_id="m-1",
            action_id="a-1",
            engagement_mode="lab",
        )

    def _add(self, store, name="SQLi", status="Confirmed", severity="High", cvss=8.2, **kwargs):
        if status == "Confirmed" and "evidence_artifact" not in kwargs and "artifact" not in kwargs:
            kwargs["evidence_artifact"] = self._artifact()
        return store.add(
            "example.com", 443, "sqli", name, severity, status, {"payload": "'"},
            "SQL injection", "Use prepared statements", cvss,
            ["https://example.test/sqli"], "GET /?id='", "SQL syntax error",
            **kwargs,
        )

    def test_add_with_legacy_positional_arguments(self):
        store = FindingsStore(self.out_dir)
        key = self._add(store)
        self.assertTrue(store.path.exists())

        finding = store.get_all()[0]
        self.assertEqual(finding["key"], key)
        self.assertEqual(finding["schema_version"], 3)
        self.assertEqual(finding["engagement_mode"], "lab")
        self.assertEqual(finding["confidence"], 1.0)
        self.assertEqual(finding["capability"], "sqli")
        self.assertEqual(finding["effects"], ["data_read", "db_access"])
        self.assertIsNone(finding["risk"])
        self.assertEqual(finding["source_action"], "")
        self.assertEqual(store.validate(), [])

    def test_reload_migrates_v1_records(self):
        v1 = {
            "key": "example.com:443:sqli:Old SQLi",
            "host": "example.com",
            "port": 443,
            "category": "sqli",
            "name": "Old SQLi",
            "severity": "High",
            "status": "Confirmed",
            "evidence": {},
            "cvss": 8.0,
        }
        (self.out_dir / "findings.jsonl").write_text(json.dumps(v1) + "\n")
        store = FindingsStore(self.out_dir)
        loaded = store.get_all()[0]
        self.assertEqual(loaded["schema_version"], 2)
        self.assertEqual(loaded["status"], "Suspected")
        self.assertEqual(loaded["confidence"], 0.5)
        self.assertEqual(loaded["capability"], "sqli")

        self._add(store, name="New SQLi")
        lines = (self.out_dir / "findings.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), 2)
        versions = sorted(json.loads(line)["schema_version"] for line in lines)
        self.assertEqual(versions, [2, 3])
        legacy_line = [
            json.loads(line)
            for line in lines
            if json.loads(line)["name"] == "Old SQLi"
        ][0]
        self.assertNotIn("engagement_mode", legacy_line)

    def test_add_without_mode_keeps_legacy_v2_and_confirmed(self):
        store = FindingsStore(self.out_dir)
        legacy_artifact = self._artifact()
        legacy_artifact.pop("engagement_mode")
        self._add(
            store,
            name="Legacy",
            evidence_artifact=legacy_artifact,
        )
        finding = store.get_all()[0]
        self.assertEqual(finding["schema_version"], 2)
        self.assertNotIn("engagement_mode", finding)
        self.assertNotIn("engagement_mode", finding["evidence_artifact"])
        self.assertEqual(finding["status"], "Confirmed")
        self.assertEqual(store.validate(), [])

    def test_reload_preserves_legacy_v2_without_mode_and_promotes_explicitly(self):
        store = FindingsStore(self.out_dir)
        legacy_artifact = self._artifact()
        legacy_artifact.pop("engagement_mode")
        key = self._add(
            store,
            name="Legacy",
            evidence_artifact=legacy_artifact,
        )
        reopened = FindingsStore(self.out_dir)
        loaded = reopened.get_all()[0]
        self.assertEqual(loaded["schema_version"], 2)
        self.assertEqual(loaded["status"], "Confirmed")
        self.assertNotIn("engagement_mode", loaded)
        self.assertNotIn("engagement_mode", loaded["evidence_artifact"])

        reopened.set_poc(
            key,
            "GET /?id='",
            "SQL syntax error",
            engagement_mode="LAB",
        )
        promoted = reopened.get_all()[0]
        self.assertEqual(promoted["schema_version"], 3)
        self.assertEqual(promoted["engagement_mode"], "lab")
        self.assertEqual(
            promoted["evidence_artifact"]["engagement_mode"], "lab"
        )
        self.assertEqual(promoted["status"], "Confirmed")
        self.assertEqual(reopened.validate(), [])

    def test_future_schema_version_in_archive_fails_closed(self):
        store = FindingsStore(self.out_dir)
        self._add(store)
        finding = store.get_all()[0]
        finding["schema_version"] = 4
        (self.out_dir / "findings.jsonl").write_text(
            json.dumps(finding) + "\n"
        )
        with self.assertRaises(ValueError):
            FindingsStore(self.out_dir)
        with self.assertRaises(ValueError):
            FindingsStore.merge_dirs([self.out_dir])

    def test_dedup_keeps_strongest_fields(self):
        store = FindingsStore(self.out_dir)
        key = self._add(store)
        self._add(store, status="Potential", severity="Critical", cvss=9.8)

        self.assertEqual(len(store.get_all()), 1)
        finding = store.get_all()[0]
        self.assertEqual(finding["key"], key)
        self.assertEqual(finding["status"], "Confirmed")
        self.assertEqual(finding["severity"], "Critical")
        self.assertEqual(finding["cvss"], 9.8)

    def test_set_risk_and_summary(self):
        store = FindingsStore(self.out_dir)
        key = self._add(store)
        manager = RiskManager(load_policy())
        verdict = manager.assess("EXPLOIT_SQLI", "DATA_READ", store.get_all(), target="example.com")
        self.assertTrue(store.set_risk(key, verdict))

        summary = store.get_risk_summary(goal="DATA_READ")
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["assessed"], 1)
        self.assertEqual(summary["confirmed"], 1)
        self.assertEqual(summary["by_tier"], {"High": 1})
        self.assertEqual(summary["top_findings"][0]["tier"], "High")
        self.assertAlmostEqual(summary["max_cvss"], 8.2, places=4)
        self.assertEqual(store.get_all()[0]["source_action"], "EXPLOIT_SQLI")

    def test_set_status_and_poc(self):
        store = FindingsStore(self.out_dir)
        key = self._add(store)
        store.set_status(key, "FalsePositive")
        self.assertEqual(store.get_all()[0]["status"], "FalsePositive")
        self.assertEqual(store.get_all()[0]["confidence"], 0.0)
        self.assertEqual(store.get_confirmed(), [])

        store.set_poc(key, "req", "x" * 60000)
        self.assertEqual(len(store.get_all()[0]["poc_response"]), 50000)

    def test_two_store_instances_merge_on_save(self):
        first = FindingsStore(self.out_dir)
        second = FindingsStore(self.out_dir)
        self._add(first, name="First")
        self._add(second, name="Second")

        reloaded = FindingsStore(self.out_dir)
        names = sorted(finding["name"] for finding in reloaded.get_all())
        self.assertEqual(names, ["First", "Second"])

    def test_merge_dirs(self):
        dir_one = self.out_dir / "one"
        dir_two = self.out_dir / "two"
        store_one = FindingsStore(dir_one)
        store_two = FindingsStore(dir_two)
        self._add(store_one, status="Confirmed", severity="High", cvss=8.0)
        self._add(store_two, status="Potential", severity="Critical", cvss=9.8)

        merged = FindingsStore.merge_dirs([dir_one, dir_two])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["status"], "Confirmed")
        self.assertEqual(merged[0]["severity"], "Critical")
        self.assertEqual(merged[0]["cvss"], 9.8)

    def test_get_by_capability(self):
        store = FindingsStore(self.out_dir)
        self._add(store)
        store.add(
            "example.com", 443, "xss", "XSS", "High", "Confirmed", {}, cvss=6.1,
            evidence_artifact=self._artifact(),
        )
        self.assertEqual(len(store.get_by_capability("sqli")), 1)
        self.assertEqual(len(store.get_by_capability("xss")), 1)

    def test_context_snapshot_aggregates_prior_phases_and_imports(self):
        phase1 = FindingsStore(self.out_dir / "phase1-recon")
        phase2 = FindingsStore(self.out_dir / "phase2-scan")
        phase3 = FindingsStore(self.out_dir / "phase3-vuln")
        phase4 = FindingsStore(self.out_dir / "phase4-exploit")

        phase1.add(
            "example.com", 443, "sqli", "SQLi", "High", "Confirmed",
            {"parameter": "id"}, "SQL injection", "Patch", 8.2,
            evidence_artifact=self._artifact(),
        )
        phase1.add(
            "other.test", 443, "xss", "XSS", "Medium", "Confirmed",
            {}, "XSS", "Patch", 6.1,
            evidence_artifact=self._artifact(),
        )
        phase2.add(
            "example.com", 80, "service", "open-port", "Info", "Confirmed",
            {}, "Open port", "Review", 0.0,
            evidence_artifact=self._artifact(),
        )
        phase3.add(
            "example.com", 443, "web", "false-positive", "Low", "FalsePositive",
            {}, "FP", "None", 9.9,
        )

        snapshot = phase4.get_context_snapshot(
            4, target="https://example.com", goal="DATA_EXFIL"
        )

        self.assertEqual(snapshot["target_phase"], 4)
        self.assertEqual(snapshot["total"], 2)
        self.assertEqual(snapshot["confirmed"], 2)
        self.assertAlmostEqual(snapshot["v_aggregated"], 8.2, places=4)
        self.assertEqual(snapshot["excluded"]["false_positive"], 1)
        self.assertEqual(snapshot["excluded"]["out_of_scope"], 1)
        self.assertEqual(snapshot["by_capability"]["sqli"], 1)
        self.assertEqual(len(snapshot["source_dirs"]), 4)

        imported = phase4.import_findings(snapshot["findings"])
        reloaded = FindingsStore(self.out_dir / "phase4-exploit")
        self.assertEqual(imported, 2)
        self.assertEqual(len(reloaded.get_all()), 2)
        self.assertEqual(
            max(float(item["cvss"]) for item in reloaded.get_all()),
            8.2,
        )


if __name__ == "__main__":
    unittest.main()
