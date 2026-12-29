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

import autonomy_mode
import findings_schema as schema
import mission_report
import pentx_common
import report_gen
from pentx_common import FindingsStore
from storage_retention import RetentionAuditLedger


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

    def test_store_artifact_canonicalizes_hashes(self):
        raw = b"canonical evidence"
        digest = schema.sha256_hex(raw)
        artifact = {
            "hash": f"sha256:{digest.upper()}",
            "tool": "fixture",
            "tool_version": "1",
            "command": "fixture command",
            "target": "https://example.test",
            "timestamp": "2026-01-01T00:00:00Z",
            "captured_at": "2026-01-01T00:00:00Z",
            "mission_id": "m-1",
            "action_id": "a-1",
            "redaction": {"applied": True, "patterns": []},
            "raw_output": raw.decode(),
        }
        stored = self.store._store_artifact(artifact)
        self.assertEqual(stored["artifact_sha256"], f"sha256:{digest}")
        self.assertEqual(stored["sha256"], digest)
        self.assertEqual(stored["artifact_path"], f"evidence/{digest}.txt")
        self.assertNotIn("raw_output", stored)
        self.assertEqual((self.root / stored["artifact_path"]).read_bytes(), raw)

    def test_store_artifact_rejects_divergent_declared_hash(self):
        for key in schema._HASH_KEYS:
            with self.subTest(key=key):
                raw = f"divergent-{key}".encode()
                artifact = schema.make_evidence_artifact(
                    raw,
                    tool="fixture",
                    tool_version="1",
                    command="fixture command",
                    target="https://example.test",
                    mission_id="m-1",
                    action_id="a-1",
                )
                artifact[key] = "0" * 64
                store_dir = Path(self.tempdir.name) / f"reject-{key}"
                store = FindingsStore(store_dir)
                with self.assertRaises(schema.EvidenceArtifactError):
                    store._store_artifact(artifact)
                digest = schema.sha256_hex(raw)
                self.assertFalse(
                    (store_dir / "evidence" / f"{digest}.txt").exists()
                )

    def test_store_downgrades_divergent_artifact_without_repair(self):
        artifact = make_artifact()
        artifact["sha256"] = "0" * 64
        self.store.add(
            "example.com", 443, "sqli", "SQLi", "High", "Confirmed", {},
            evidence_artifact=artifact,
        )
        finding = self.store.get_all()[0]
        self.assertEqual(finding["status"], "Suspected")
        self.assertEqual(
            finding["status_reason"],
            schema.STATUS_REASON_ARTIFACT_INVALID,
        )
        stored = finding["evidence_artifact"]
        self.assertNotIn("raw_output", stored)
        self.assertEqual(stored["sha256"], "0" * 64)
        self.assertFalse(self.store.evidence_dir.exists())

    def test_artifact_redaction_patterns_union_raw_command_target(self):
        artifact = schema.make_evidence_artifact(
            "rawpassword=rawsecret123",
            tool="curl",
            tool_version="8.0",
            command=(
                "curl -H 'Authorization: Bearer commandtoken123' "
                "https://example.test"
            ),
            target="https://user:targetpass@example.test/path",
            mission_id="m-1",
            action_id="a-1",
        )
        self.assertIs(artifact["redaction"]["applied"], True)
        patterns = artifact["redaction"]["patterns"]
        self.assertEqual(patterns, sorted(set(patterns)))
        self.assertTrue(
            {"secret_assignment", "bearer_token", "url_credentials"}.issubset(
                set(patterns)
            )
        )
        self.assertNotIn("rawsecret123", artifact["raw_output"])
        self.assertNotIn("commandtoken123", artifact["command"])
        self.assertNotIn("targetpass", artifact["target"])

    def test_migration_preserves_unverified_redaction_marker(self):
        artifact = make_artifact()
        artifact["redaction"] = {"applied": False, "patterns": []}
        migrated = schema.migrate_finding(
            make_finding(evidence_artifact=artifact)
        )
        self.assertEqual(migrated["status"], "Suspected")
        self.assertIs(
            migrated["evidence_artifact"]["redaction"]["applied"], False
        )
        marked = schema.migrate_finding(
            make_finding(
                redaction={"applied": False, "patterns": []},
                evidence_artifact=make_artifact(),
            )
        )
        self.assertIs(marked["redaction"]["applied"], False)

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


class EvidencePruneTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name) / "out"
        self.root.mkdir()
        self.store = FindingsStore(self.root)
        self.referenced = schema.sha256_hex(b"confirmed proof")
        self.artifact = schema.make_evidence_artifact(
            b"confirmed proof",
            tool="sqlmap",
            tool_version="1.7",
            command="sqlmap -u https://example.test/?id=1",
            target="https://example.test/?id=1",
            mission_id="m-1",
            action_id="a-1",
        )
        self.store.add(
            "example.test",
            443,
            "sqli",
            "SQLi",
            "High",
            "Confirmed",
            {"parameter": "id"},
            evidence_artifact=self.artifact,
        )
        self.orphan_bytes = b"orphan proof"
        self.orphan = schema.sha256_hex(self.orphan_bytes)
        self.orphan_path = self.root / "evidence" / f"{self.orphan}.txt"
        self.orphan_path.write_bytes(self.orphan_bytes)
        self.orphan_path.chmod(0o600)

    def test_inventory_is_deterministic_and_marks_refs_and_orphans(self):
        first = pentx_common.inventory_evidence(self.root)
        second = pentx_common.inventory_evidence(self.root)
        self.assertEqual(first, second)
        self.assertEqual(first["summary"]["referenced"], 1)
        self.assertEqual(first["summary"]["orphans"], 1)
        rows = {row["name"]: row for row in first["artifacts"]}
        self.assertEqual(rows[f"{self.referenced}.txt"]["status"], "referenced")
        self.assertEqual(rows[f"{self.orphan}.txt"]["status"], "orphan")
        self.assertTrue(rows[f"{self.referenced}.txt"]["verified"])
        self.assertEqual(
            rows[f"{self.referenced}.txt"]["referenced_by"],
            ["example.test:443:sqli:SQLi"],
        )

    def test_prune_requires_confirm_and_removes_orphans_with_audit(self):
        with self.assertRaises(pentx_common.EvidencePruneError):
            pentx_common.prune_evidence(self.root, confirm=False)
        self.assertTrue(self.orphan_path.exists())
        result = pentx_common.prune_evidence(self.root, confirm=True)
        self.assertEqual(len(result["removed"]), 1)
        self.assertFalse(self.orphan_path.exists())
        self.assertTrue(
            (self.root / "evidence" / f"{self.referenced}.txt").exists()
        )
        self.assertEqual(result["skipped_referenced"][0]["referenced"], True)
        store = FindingsStore(self.root)
        finding = store.get_all()[0]
        self.assertEqual(finding["status"], "Confirmed")
        records = RetentionAuditLedger(
            self.root / "mission" / "retention.jsonl"
        ).read()
        self.assertEqual(
            [record["action"] for record in records],
            ["evidence_prune_intent", "evidence_prune_result"],
        )
        self.assertEqual(
            records[0]["details"]["artifacts"][0]["artifact"],
            result["removed"][0]["artifact"],
        )

    def test_prune_referenced_downgrades_before_deletion(self):
        result = pentx_common.prune_evidence(
            self.root, confirm=True, include_referenced=True
        )
        self.assertEqual(len(result["removed"]), 2)
        self.assertEqual(result["downgraded"][0]["to"], "Suspected")
        self.assertFalse(
            (self.root / "evidence" / f"{self.referenced}.txt").exists()
        )
        finding = FindingsStore(self.root).get_all()[0]
        self.assertEqual(finding["status"], "Suspected")
        self.assertLessEqual(finding["confidence"], 0.5)
        self.assertEqual(
            stat.S_IMODE(
                os.stat(self.root / "findings.jsonl").st_mode
            ),
            0o600,
        )

    def test_tampered_evidence_aborts_before_any_deletion(self):
        tampered = self.root / "evidence" / f"{'0' * 64}.txt"
        tampered.write_bytes(b"tampered")
        with self.assertRaises(pentx_common.EvidencePruneError):
            pentx_common.prune_evidence(self.root, confirm=True)
        self.assertTrue(self.orphan_path.exists())
        self.assertTrue(tampered.exists())
        self.assertFalse((self.root / "mission" / "retention.jsonl").exists())

    def test_failed_audit_write_prevents_rewrite_and_deletion(self):
        original = (self.root / "findings.jsonl").read_bytes()
        with patch.object(
            RetentionAuditLedger,
            "append",
            side_effect=RuntimeError("disk full"),
        ):
            with self.assertRaises(RuntimeError):
                pentx_common.prune_evidence(
                    self.root, confirm=True, include_referenced=True
                )
        self.assertEqual((self.root / "findings.jsonl").read_bytes(), original)
        self.assertTrue(self.orphan_path.exists())
        self.assertTrue(
            (self.root / "evidence" / f"{self.referenced}.txt").exists()
        )

    def test_prune_removes_only_expired_unconsumed_proposals(self):
        mission = self.root / "mission"
        proposals = mission / "mode-proposals"
        proposals.mkdir(parents=True)
        now = "2026-02-01T00:00:00Z"

        def proposal(expiry, nonce):
            return {
                "schema_version": 1,
                "mission_id": "m-1",
                "target": "example.test",
                "goal": "RECON",
                "branch_id": "main",
                "from_mode": "co_pilot",
                "requested_mode": "auto_pilot",
                "requested_input": "x",
                "actor": "operator",
                "reason": "test",
                "mandate_id": "",
                "mandate_nonce": "",
                "policy_hash": "",
                "mandate_allows_auto_pilot": False,
                "nonce": nonce,
                "created_at": "2026-01-01T00:00:00Z",
                "expires_at": expiry,
                "state_digest": "d",
                "state_status": "ok",
                "state_branch_state": "active",
                "safety_clear": True,
            }

        def write_proposal(row):
            proposal_hash = autonomy_mode.sha256_hex(row)
            (proposals / f"{proposal_hash}.json").write_text(
                json.dumps(
                    {"proposal_hash": proposal_hash, "proposal": row}
                ),
                encoding="utf-8",
            )
            return proposal_hash

        expired_hash = write_proposal(
            proposal("2026-01-02T00:00:00Z", "expired")
        )
        valid_hash = write_proposal(
            proposal("2026-03-01T00:00:00Z", "valid")
        )
        consumed_hash = write_proposal(
            proposal("2026-01-03T00:00:00Z", "consumed")
        )
        mode_event = {
            "schema_version": 1,
            "event_type": "mode_transition",
            "sequence": 1,
            "mission_id": "m-1",
            "from_mode": "co_pilot",
            "to_mode": "co_pilot",
            "actor": "operator",
            "reason": "consumed",
            "created_at": "2026-01-01T01:00:00Z",
            "prev_hash": autonomy_mode.GENESIS_HASH,
            "proposal_hash": consumed_hash,
        }
        mode_event["hash"] = autonomy_mode.sha256_hex(mode_event)
        (mission / "mode-transitions.jsonl").write_text(
            json.dumps(mode_event, sort_keys=True, separators=(",", ":"))
            + "\n",
            encoding="utf-8",
        )
        result = pentx_common.prune_evidence(
            self.root, mission_dir=mission, confirm=True, now=now
        )
        removed = {row["proposal_hash"] for row in result["removed_proposals"]}
        self.assertEqual(removed, {expired_hash})
        self.assertFalse((proposals / f"{expired_hash}.json").exists())
        self.assertTrue((proposals / f"{valid_hash}.json").exists())
        self.assertTrue((proposals / f"{consumed_hash}.json").exists())


if __name__ == "__main__":
    unittest.main()
