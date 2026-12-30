#!/usr/bin/env python3
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import findings_schema as schema


class FindingsSchemaTests(unittest.TestCase):
    def _artifact(self):
        return schema.make_evidence_artifact(
            "HTTP/1.1 200 OK\nSQL syntax error",
            tool="sqlmap",
            tool_version="1.7.2",
            command="sqlmap -u https://example.com/?id=1 --batch",
            target="https://example.com/?id=1",
            mission_id="m-1",
            action_id="a-1",
            engagement_mode="lab",
        )

    def _v1_finding(self, **overrides):
        finding = {
            "key": "example.com:443:sqli:Error-based SQLi",
            "host": "example.com",
            "port": 443,
            "category": "sqli",
            "name": "Error-based SQLi",
            "severity": "High",
            "status": "Confirmed",
            "evidence": {"payload": "'"},
            "description": "SQL injection",
            "remediation": "Use prepared statements",
            "cvss": 8.2,
            "references": ["https://example.test/sqli"],
            "poc_request": "GET /?id='",
            "poc_response": "SQL syntax error",
            "timestamp": "2026-01-01T00:00:00Z",
            "evidence_artifact": self._artifact(),
        }
        finding.update(overrides)
        return finding

    def test_migrate_v1_adds_v3_fields(self):
        migrated = schema.migrate_finding(self._v1_finding())
        self.assertEqual(migrated["schema_version"], 3)
        self.assertNotIn("schema_version", migrated["evidence_artifact"])
        self.assertEqual(migrated["confidence"], 1.0)
        self.assertEqual(migrated["capability"], "sqli")
        self.assertEqual(migrated["effects"], ["data_read", "db_access"])
        self.assertIsNone(migrated["risk"])
        self.assertEqual(migrated["source_action"], "")

    def test_confidence_by_status(self):
        for status, expected in (
            ("Confirmed", 1.0),
            ("Potential", 0.5),
            ("Info", 0.1),
            ("FalsePositive", 0.0),
        ):
            migrated = schema.migrate_finding(self._v1_finding(status=status))
            self.assertEqual(migrated["confidence"], expected)

    def test_capability_inference(self):
        cases = [
            ("xss", "Reflected XSS", "xss"),
            ("rce", "Remote command execution", "rce"),
            ("auth", "Default credentials", "auth"),
            ("network", "Open port 443", "network"),
            ("secret", "Exposed .env", "secret"),
            ("takeover", "Subdomain takeover", "takeover"),
            ("logic", "IDOR on invoice", "logic"),
            ("misc", "Something unknown", "unknown"),
        ]
        for category, name, expected in cases:
            self.assertEqual(schema.infer_capability(category, name), expected)

    def test_validate_finding(self):
        valid = schema.migrate_finding(self._v1_finding())
        self.assertEqual(schema.validate_finding(valid), [])

        missing = dict(valid)
        del missing["host"]
        self.assertIn("missing field: host", schema.validate_finding(missing))

        bad_confidence = dict(valid, confidence=1.5)
        self.assertTrue(any("confidence" in error for error in schema.validate_finding(bad_confidence)))

        bad_risk = dict(valid, risk={"vector": {"v": 1}, "composite": "x"})
        errors = schema.validate_finding(bad_risk)
        self.assertTrue(any("risk.vector.i" in error for error in errors))
        self.assertTrue(any("risk.composite" in error for error in errors))

    def test_v3_requires_engagement_mode_on_finding_and_artifact(self):
        valid = schema.migrate_finding(self._v1_finding())
        self.assertEqual(valid["schema_version"], 3)
        self.assertEqual(valid["engagement_mode"], "lab")
        self.assertEqual(schema.validate_finding(valid), [])

        missing_root = copy.deepcopy(valid)
        missing_root.pop("engagement_mode")
        errors = schema.validate_finding(missing_root)
        self.assertTrue(any("engagement_mode" in error for error in errors))

        missing_artifact_mode = copy.deepcopy(valid)
        missing_artifact_mode["evidence_artifact"].pop("engagement_mode")
        errors = schema.validate_finding(missing_artifact_mode)
        self.assertTrue(
            any("artifact.engagement_mode" in error for error in errors)
        )
        self.assertTrue(
            schema.validate_evidence_artifact(
                missing_artifact_mode["evidence_artifact"], valid
            )
        )
        self.assertTrue(
            schema.validate_evidence_artifact(
                missing_artifact_mode["evidence_artifact"],
                schema_version=3,
            )
        )

        invalid_artifact = copy.deepcopy(valid)
        invalid_artifact["evidence_artifact"]["engagement_mode"] = "bogus"
        errors = schema.validate_finding(invalid_artifact)
        self.assertTrue(
            any("artifact.engagement_mode" in error for error in errors)
        )
        self.assertFalse(
            schema.evidence_artifact_valid(
                invalid_artifact["evidence_artifact"], valid
            )
        )

    def test_legacy_v2_without_mode_stays_valid_and_confirmed(self):
        legacy_artifact = copy.deepcopy(self._artifact())
        legacy_artifact.pop("engagement_mode")
        legacy = self._v1_finding(
            schema_version=2,
            confidence=1.0,
            capability="sqli",
            effects=["data_read", "db_access"],
            risk=None,
            source_action="",
            evidence_artifact=legacy_artifact,
        )
        self.assertEqual(schema.validate_finding(legacy), [])
        migrated = schema.migrate_finding(legacy)
        self.assertEqual(migrated["schema_version"], 2)
        self.assertNotIn("engagement_mode", migrated)
        self.assertNotIn("engagement_mode", migrated["evidence_artifact"])
        self.assertEqual(migrated["status"], "Confirmed")
        self.assertEqual(migrated["confidence"], 1.0)
        self.assertEqual(schema.validate_finding(migrated), [])

    def test_future_schema_version_fails_closed(self):
        valid = schema.migrate_finding(self._v1_finding())
        future = copy.deepcopy(valid)
        future["schema_version"] = 4
        errors = schema.validate_finding(future)
        self.assertTrue(any("schema_version" in error for error in errors))
        with self.assertRaises(ValueError) as raised:
            schema.migrate_finding(future)
        self.assertIn("schema_version", str(raised.exception))
        artifact_errors = schema.validate_evidence_artifact(
            future["evidence_artifact"], future
        )
        self.assertTrue(
            any("schema_version" in error for error in artifact_errors)
        )
        with self.assertRaises(ValueError):
            schema.merge_findings(valid, future)
        downgraded_errors = schema.validate_evidence_artifact(
            future["evidence_artifact"], future, schema_version=2
        )
        self.assertTrue(
            any("schema_version" in error for error in downgraded_errors)
        )

    def test_v3_migrate_requires_explicit_modes_and_rejects_conflicts(self):
        valid = schema.migrate_finding(self._v1_finding())
        missing_root = copy.deepcopy(valid)
        missing_root.pop("engagement_mode")
        with self.assertRaises(ValueError):
            schema.migrate_finding(missing_root)

        missing_artifact = copy.deepcopy(valid)
        missing_artifact["evidence_artifact"].pop("engagement_mode")
        with self.assertRaises(ValueError):
            schema.migrate_finding(missing_artifact)

        conflicting = copy.deepcopy(valid)
        conflicting["engagement_mode"] = "client"
        with self.assertRaises(ValueError):
            schema.migrate_finding(conflicting)

    def test_merge_rejects_v3_engagement_mode_conflict(self):
        left = schema.migrate_finding(self._v1_finding())
        right = copy.deepcopy(left)
        right["engagement_mode"] = "client"
        right["evidence_artifact"]["engagement_mode"] = "client"
        with self.assertRaises(ValueError) as raised:
            schema.merge_findings(left, right)
        self.assertIn("engagement_mode conflict", str(raised.exception))
        with self.assertRaises(ValueError) as raised_many:
            schema.merge_many([left, right])
        self.assertIn("engagement_mode conflict", str(raised_many.exception))

    def test_chain_fields_are_forbidden_in_artifacts(self):
        valid = schema.migrate_finding(self._v1_finding())
        for field in (
            "previous_digest",
            "previous_sha256",
            "chain",
            "chain_truncated",
            "pruned_count",
        ):
            with self.subTest(field=field):
                artifact = copy.deepcopy(valid["evidence_artifact"])
                artifact[field] = "forbidden"
                errors = schema.validate_evidence_artifact(artifact, valid)
                self.assertTrue(
                    any(field in error for error in errors), errors
                )

    def test_merge_keeps_strongest_signal(self):
        existing = schema.migrate_finding(
            self._v1_finding(
                status="Confirmed",
                severity="Low",
                cvss=4.0,
                references=["a"],
                effects=["data_read"],
                confidence=0.5,
                risk={"composite": 4.0, "computed_tier": "Medium", "vector": {"v": 4, "i": 2, "s": 1}},
            )
        )
        incoming = schema.migrate_finding(
            self._v1_finding(
                status="Potential",
                severity="Critical",
                cvss=9.8,
                references=["b"],
                effects=["db_access"],
                confidence=0.9,
                risk={"composite": 8.0, "computed_tier": "Critical", "vector": {"v": 9.8, "i": 8, "s": 2}},
            )
        )
        merged = schema.merge_findings(existing, incoming)
        self.assertEqual(merged["status"], "Confirmed")
        self.assertEqual(merged["severity"], "Critical")
        self.assertEqual(merged["cvss"], 9.8)
        self.assertEqual(merged["confidence"], 0.9)
        self.assertEqual(merged["references"], ["a", "b"])
        self.assertEqual(merged["effects"], ["data_read", "db_access"])
        self.assertEqual(merged["risk"]["composite"], 8.0)

    def test_merge_many(self):
        first = schema.migrate_finding(self._v1_finding(status="Potential", severity="Medium", cvss=5.0))
        second = schema.migrate_finding(self._v1_finding(status="Confirmed", severity="High", cvss=8.0))
        merged = schema.merge_many([first, second])
        self.assertEqual(len(merged), 1)
        finding = merged[first["key"]]
        self.assertEqual(finding["status"], "Confirmed")
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["cvss"], 8.0)


if __name__ == "__main__":
    unittest.main()
