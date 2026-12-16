#!/usr/bin/env python3
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import findings_schema as schema
import mission_report
import pentx_common
import report_gen
from pentx_common import FindingsStore


def make_finding(**overrides):
    row = {
        "key": "example.com:443:sqli:SQLi",
        "host": "example.com",
        "port": 443,
        "category": "sqli",
        "name": "SQLi",
        "severity": "High",
        "status": "Confirmed",
        "confidence": 0.9,
        "capability": "sqli",
        "cvss": 8.2,
        "source_action": "EXPLOIT_SQLI",
        "evidence": {"parameter": "id"},
        "description": "SQL injection",
        "remediation": "Use prepared statements",
        "references": ["https://example.test/advisory"],
        "poc_request": "GET /?id=1 HTTP/1.1\nHost: example.com",
        "poc_response": "HTTP/1.1 200 OK\nSQL syntax error",
    }
    row.update(overrides)
    return row


def make_artifact(raw="HTTP/1.1 200 OK\nSQL syntax error", **overrides):
    values = {
        "tool": "sqlmap",
        "tool_version": "1.7.2",
        "command": "sqlmap -u https://example.com/?id=1 --batch",
        "target": "https://example.com/?id=1",
        "mission_id": "m-1",
        "action_id": "a-1",
    }
    values.update(overrides)
    return schema.make_evidence_artifact(raw, **values)


class EvidenceIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name) / "phase3-vuln"
        self.store = FindingsStore(self.root)

    def test_confirmed_requires_valid_artifact(self):
        missing = schema.migrate_finding(make_finding())
        self.assertEqual(missing["status"], "Suspected")
        self.assertLessEqual(missing["confidence"], 0.5)

        tampered = make_artifact()
        tampered["sha256"] = "0" * 64
        bad = schema.migrate_finding(make_finding(evidence_artifact=tampered))
        self.assertEqual(bad["status"], "Suspected")
        self.assertLessEqual(bad["confidence"], 0.5)

        incomplete = make_artifact()
        incomplete.pop("redaction")
        no_redaction = schema.migrate_finding(make_finding(evidence_artifact=incomplete))
        self.assertEqual(no_redaction["status"], "Suspected")

        valid = schema.migrate_finding(make_finding(evidence_artifact=make_artifact()))
        self.assertEqual(valid["status"], "Confirmed")
        self.assertGreaterEqual(valid["confidence"], 0.9)

    def test_store_persists_content_addressed_artifact_without_raw_content(self):
        artifact = make_artifact(
            "HTTP/1.1 200 OK\nAuthorization: Bearer supersecrettoken123\npassword=hunter2"
        )
        self.store.add(
            "example.com", 443, "sqli", "SQLi", "High", "Confirmed", {},
            evidence_artifact=artifact,
        )
        saved = self.store.get_all()[0]
        self.assertEqual(saved["status"], "Confirmed")
        stored = saved["evidence_artifact"]
        self.assertTrue(stored["artifact_path"].startswith("evidence/"))
        self.assertNotIn("raw_output", stored)
        self.assertNotIn("supersecrettoken123", self.store.path.read_text())
        self.assertNotIn("hunter2", self.store.path.read_text())

        evidence_file = self.root / stored["artifact_path"]
        self.assertTrue(evidence_file.exists())
        self.assertEqual(stat.S_IMODE(evidence_file.stat().st_mode), 0o600)
        content = evidence_file.read_text()
        self.assertNotIn("supersecrettoken123", content)
        self.assertNotIn("hunter2", content)
        self.assertIn("[REDACTED]", content)
        self.assertEqual(schema.sha256_hex(content), schema._normalize_hash(stored["sha256"]))
        self.assertEqual(self.store.validate(), [])

    def test_tampered_artifact_file_invalidates_finding(self):
        self.store.add(
            "example.com", 443, "sqli", "SQLi", "High", "Confirmed", {},
            evidence_artifact=make_artifact(),
        )
        stored = self.store.get_all()[0]["evidence_artifact"]
        (self.root / stored["artifact_path"]).write_text("tampered content")
        reloaded = FindingsStore(self.root)
        finding = reloaded.get_all()[0]
        self.assertEqual(finding["status"], "Suspected")
        self.assertLessEqual(finding["confidence"], 0.5)
        self.assertTrue(reloaded.validate())

    def test_simulated_placeholder_and_status_validation(self):
        simulated = schema.migrate_finding(
            make_finding(status="Executed", simulated=True, evidence_artifact=make_artifact())
        )
        self.assertEqual(simulated["status"], "Simulated")
        self.assertNotEqual(simulated["status"], "Executed")

        key = self.store.add(
            "example.com", 443, "sqli", "SQLi", "High", "Confirmed", {},
            evidence_artifact=make_artifact(), simulated=True,
        )
        self.assertEqual(self.store.get_all()[0]["status"], "Simulated")
        self.store.set_status(key, "Executed")
        self.assertEqual(self.store.get_all()[0]["status"], "Simulated")

        placeholder = schema.migrate_finding(
            make_finding(status="Confirmed", placeholder=True, evidence_artifact=make_artifact())
        )
        self.assertEqual(placeholder["status"], "Suspected")

        self.store.add(
            "example.com", 443, "sqli", "NoArtifact", "High", "Confirmed", {},
        )
        self.assertTrue(all(f["status"] != "Confirmed" for f in self.store.get_all()))

    def test_store_builds_artifact_from_confirmed_metadata(self):
        key = self.store.add(
            "example.com", 443, "sqli", "SQLi", "High", "Confirmed", {},
            poc_response="HTTP/1.1 200 OK\nSQL syntax error",
            tool="curl", tool_version="8.5.0", command="curl https://example.com/?id=1",
            target="https://example.com/?id=1", mission_id="m-1", action_id="a-1",
        )
        finding = self.store.get_by_capability("sqli")[0]
        self.assertEqual(finding["key"], key)
        self.assertEqual(finding["status"], "Confirmed")
        self.assertTrue((self.root / finding["evidence_artifact"]["artifact_path"]).exists())

    def test_redaction_patterns_absent_from_persistence_and_reports(self):
        raw = (
            "HTTP/1.1 200 OK\n"
            "Authorization: Bearer topsecretbearer987\n"
            "Set-Cookie: sessionid=supersecretcookie; Path=/\n"
            "password=hunter2\n"
            "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
            "custom_token=CustomSecretValue123"
        )
        with tempfile.TemporaryDirectory() as config_dir:
            config_file = Path(config_dir) / "patterns.txt"
            config_file.write_text("custom_token=[A-Za-z0-9]+")
            env = {
                "PENTX_REDACTION_PATTERNS_FILE": str(config_file),
            }
            with patch.dict(os.environ, env, clear=False):
                artifact = make_artifact(raw)
                key = self.store.add(
                    "example.com", 443, "sqli", "SQLi", "High", "Confirmed",
                    {"note": "password=hunter2"},
                    "description token=ExposedToken123",
                    "remediation",
                    8.2, [], "Authorization: Bearer topsecretbearer987",
                    "HTTP/1.1 200 OK\nSet-Cookie: sessionid=supersecretcookie",
                    evidence_artifact=artifact,
                )
                self.assertEqual(self.store.get_all()[0]["status"], "Confirmed")
                self.store.set_poc(
                    key,
                    "GET /?token=ExposedToken123 HTTP/1.1\nAuthorization: Bearer topsecretbearer987",
                    "HTTP/1.1 200 OK\npassword=hunter2",
                )
                self.store.add(
                    "example.com", 443, "web", "XSS", "High", "Confirmed",
                    {"detail": "<script>alert('xss')</script> password=hunter2"},
                    "<img src=x onerror=alert(1)>",
                    "remediation",
                    6.1, [], poc_response="<script>alert(9)</script>",
                    evidence_artifact=make_artifact("HTTP/1.1 200 OK\n" + raw),
                    business_impact={
                        "impact_label": "Operator-Provided",
                        "low": 1000,
                        "high": 5000,
                        "currency": "USD",
                        "unit": "amount",
                    },
                )
                out = Path(self.tempdir.name) / "out"
                phase_out = out / "phase3-vuln"
                phase_out.mkdir(parents=True)
                (phase_out / "findings.jsonl").write_text(self.store.path.read_text())
                report_gen.run(out_dir=str(out), target="https://example.com")
                report_html = (out / "report.html").read_text()
                report_md = (out / "report.md").read_text()
                merged = (out / "findings-merged.json").read_text()
                poc_files = list((out / "poc-full").glob("*.txt"))
                combined = "\n".join(
                    [report_html, report_md, merged]
                    + [path.read_text() for path in poc_files]
                )
                for secret in (
                    "topsecretbearer987",
                    "supersecretcookie",
                    "hunter2",
                    "ExposedToken123",
                    "MIIBVQIBADANBgkqhkiG9w0BAQEFAASC",
                    "CustomSecretValue123",
                ):
                    self.assertNotIn(secret, combined)
                self.assertNotIn("<script>alert('xss')</script>", report_html)
                self.assertNotIn("<script>alert(9)</script>", report_html)
                self.assertIn("&lt;script&gt;", report_html)
                self.assertNotIn("raw_output", merged)
                self.assertIn("[REDACTED]", report_html)
                exec_md = (out / "exec-summary.md").read_text()
                exec_html = (out / "exec-summary.html").read_text()
                self.assertNotIn("<script>alert('xss')</script>", exec_md)
                self.assertNotIn("<script>alert(9)</script>", exec_md)
                self.assertNotIn("<script>alert('xss')</script>", exec_html)
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;", exec_html)
                self.assertNotIn("hunter2", exec_md + exec_html)
                self.assertTrue((out / "exec-summary.html").exists())

    def test_report_redaction_failure_fails_closed(self):
        artifact = make_artifact()
        artifact["redaction"] = {"applied": False, "patterns": []}
        finding = make_finding(evidence_artifact=artifact)
        with self.assertRaises(report_gen.ReportRedactionError):
            report_gen.build_exec_summary([finding], "https://example.com")

        html_text = report_gen.build_html(
            [make_finding(evidence_artifact=make_artifact())],
            "https://example.com",
            Path(self.tempdir.name),
            "description password=hunter2",
        )
        self.assertNotIn("hunter2", html_text)
        self.assertIn("[REDACTED]", html_text)

        safe_finding = make_finding(evidence_artifact=make_artifact())
        with patch.object(schema, "find_secret_patterns", return_value=["secret_assignment"]):
            with self.assertRaises(report_gen.ReportRedactionError):
                report_gen.build_markdown([safe_finding], "https://example.com", self.root)

    def test_executive_summary_preserves_statuses_and_impact_ranges(self):
        findings = [
            make_finding(
                key="a", name="Operator finding", status="Confirmed",
                evidence_artifact=make_artifact(),
                business_impact={
                    "impact_label": "Operator-Provided",
                    "low": 1000,
                    "high": 5000,
                    "currency": "USD",
                    "unit": "amount",
                },
            ),
            make_finding(
                key="b", name="Model finding", status="Suspected",
                evidence_artifact=None,
                business_impact={
                    "impact_label": "Model-Based-Estimate",
                    "low": 100,
                    "high": 250,
                    "currency": "EUR",
                    "source": "local-model",
                    "source_date": "2026-01-01",
                    "region": "EU",
                    "model_id": "m1",
                    "version": "1",
                },
            ),
            make_finding(
                key="c", name="Simulated finding", status="Executed",
                evidence_artifact=make_artifact(), simulated=True,
            ),
            make_finding(
                key="d", name="Denied finding", status="Denied",
                evidence_artifact=None,
            ),
        ]
        summary = report_gen.build_exec_summary(findings, "https://example.com")
        for expected in (
            "Confirmed: 1",
            "Suspected: 1",
            "Simulated: 1",
            "Denied: 1",
            "Operator-Provided",
            "Model-Based-Estimate",
            "1000",
            "5000",
            "100",
            "250",
            "local-model",
            "2026-01-01",
            "EU",
            "Not-Quantified",
            "Scope",
        ):
            self.assertIn(expected, summary)
        self.assertNotIn("Executed: 1", summary)

    def test_merge_downgrades_confidence_and_prefers_operator_impact(self):
        placeholder = make_finding(
            key="merge",
            status="Confirmed",
            placeholder=True,
            evidence_artifact=make_artifact(),
            business_impact={
                "impact_label": "Model-Based-Estimate",
                "low": 100,
                "high": 200,
                "source": "local-model",
                "source_date": "2026-01-01",
                "region": "EU",
            },
        )
        valid = make_finding(
            key="merge",
            status="Confirmed",
            evidence_artifact=make_artifact(),
            business_impact={
                "impact_label": "Operator-Provided",
                "low": 1000,
                "high": 5000,
                "currency": "USD",
            },
        )
        merged = schema.merge_findings(placeholder, valid)
        self.assertEqual(merged["status"], "Suspected")
        self.assertLessEqual(merged["confidence"], 0.5)
        impact = merged["business_impact"]
        self.assertEqual(impact["impact_label"], "Operator-Provided")
        self.assertEqual((impact["low"], impact["high"]), (1000, 5000))
        self.assertEqual(impact["region"], "EU")

        invalid = make_finding(
            key="merge2",
            status="Confirmed",
            evidence_artifact=None,
            confidence=0.9,
        )
        invalid_merged = schema.merge_findings(
            make_finding(key="merge2", status="Suspected", evidence_artifact=None, confidence=0.9),
            invalid,
        )
        self.assertEqual(invalid_merged["status"], "Suspected")
        self.assertLessEqual(invalid_merged["confidence"], 0.5)

    def test_invalid_redaction_pattern_fails_closed(self):
        finding = make_finding(evidence_artifact=make_artifact())
        with patch.dict(os.environ, {"PENTX_REDACTION_PATTERNS": "("}, clear=False):
            with self.assertRaises(schema.SecretRedactionError):
                schema.redact_text("safe text")
            with self.assertRaises(report_gen.ReportRedactionError):
                report_gen.build_markdown(
                    [finding],
                    "https://example.com",
                    self.root,
                )

    def test_mission_report_escapes_and_redacts(self):
        out = Path(self.tempdir.name) / "mission-out"
        out.mkdir()
        (out / "report.md").write_text("# Report\n")
        (out / "report.html").write_text("<html><body></body></html>")
        state = SimpleNamespace(
            out_dir=out,
            session_id="<script>alert(1)</script>",
            mission_id="m-1",
            target="https://example.com",
            goal="password=hunter2",
            skill_packs=["core"],
            status="done",
            iteration=1,
            findings_count=0,
            stop_reason="",
            pending_approval_id="",
            started_at="2026-01-01T00:00:00Z",
            finished_at="",
            scope_context={},
            target_profile={},
            coverage={},
            human_authorization=None,
            human_authorizations=[],
            action_history=[],
            finding_keys=[],
            operator_notices=[],
            resistance_observations=[],
        )
        mission_report.write_summary(out, state)
        html_text = (out / "report.html").read_text()
        summary_text = (out / "mission" / "summary.md").read_text()
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)
        self.assertNotIn("hunter2", summary_text)
        self.assertIn("[REDACTED]", summary_text)


if __name__ == "__main__":
    unittest.main()
