#!/usr/bin/env python3
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import report_gen
import findings_schema


def finding(name, severity, status="Confirmed", **overrides):
    row = {
        "key": f"example.com:443:test:{name}",
        "host": "example.com",
        "port": 443,
        "category": "test",
        "name": name,
        "severity": severity,
        "status": status,
        "confidence": 0.9,
        "capability": "test",
        "cvss": 7.5,
        "source_action": "test.action",
        "evidence": {"name": name},
        "description": f"{name} description",
        "remediation": "Fix it.",
        "references": ["https://example.org/advisory"],
        "poc_request": "GET / HTTP/1.1",
        "poc_response": "HTTP/1.1 200 OK",
    }
    row.update(overrides)
    return row


class ReportGenExportTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)
        phase = self.out / "phase3-vuln"
        phase.mkdir()
        rows = [
            finding("High finding", "High"),
            finding("Low finding", "Low", status="Potential"),
            finding("High finding", "High", status="Confirmed"),
        ]
        (phase / "findings.jsonl").write_text(
            "\n".join(json.dumps(row) for row in rows) + "\n"
        )

    def test_report_exports_csv_and_sarif(self):
        report_gen.run(out_dir=str(self.out), target="https://example.com")

        with (self.out / "findings.csv").open(newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["severity"] for row in rows], ["High", "Low"])
        self.assertEqual(rows[0]["phases"], "phase3")
        self.assertEqual(json.loads(rows[0]["evidence"]), {"name": "High finding"})

        sarif = json.loads((self.out / "findings.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "pentx")
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][1]["level"], "note")
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "example.com")
        self.assertEqual(run["results"][0]["properties"]["severity"], "High")
        self.assertEqual(run["properties"]["target"], "https://example.com")
        self.assertTrue(
            {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        )

    def test_executive_summary_html_is_one_page_print_ready(self):
        artifact = findings_schema.make_evidence_artifact(
            "HTTP/1.1 200 OK\nSQL syntax error",
            tool="sqlmap",
            tool_version="1.7.2",
            command="sqlmap -u https://example.com/?id=1",
            target="https://example.com/?id=1",
            mission_id="m-1",
            action_id="a-1",
        )
        findings = [
            finding(
                "Confirmed issue",
                "High",
                status="Confirmed",
                evidence_artifact=artifact,
                business_impact={
                    "impact_label": "Operator-Provided",
                    "low": 1000,
                    "high": 5000,
                    "currency": "USD",
                    "unit": "amount",
                },
            ),
            finding(
                "Model issue",
                "Medium",
                status="Suspected",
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
            finding(
                "Simulated issue",
                "Low",
                status="Simulated",
                simulated=True,
                evidence_artifact=artifact,
            ),
            finding("Denied issue", "Info", status="Denied", evidence_artifact=None),
        ]
        context = {
            "mission_id": "m-1",
            "status": "done",
            "scope": {
                "scope": ["example.com"],
                "excluded": ["admin.example.com"],
                "ports": [443, 8443],
                "source": "operator",
            },
            "authorization": {
                "approval_id": "approval-1",
                "operator": "alice",
                "scope": "mission",
                "actions": ["scan", "validate"],
                "approved_at": "2026-01-01T00:00:00Z",
            },
            "action_outcomes": {"Executed": 2, "Denied": 1},
            "uncertainties": ["Conflicting service banners"],
            "conflicts": ["Two graph edges disagree"],
            "data_gaps": ["TLS scan not run"],
            "confidence": {"conflict_nodes": 1, "min_confidence": 0.2},
            "degraded": ["Planner degraded (cost_unavailable)"],
        }

        markdown = report_gen.build_exec_summary(
            findings, "https://example.com", context=context
        )
        html_text = report_gen.build_exec_summary_html(
            findings, "https://example.com", md_text=markdown, context=context
        )

        for expected in (
            "@page",
            "size:A4 portrait",
            "min-height:297mm",
            "@media print",
            "Scope and Authorization",
            "approval-1",
            "alice",
            "example.com",
            "admin.example.com",
            "Confirmed",
            "Suspected",
            "Simulated",
            "Denied",
            "Operator-Provided",
            "Model-Based-Estimate",
            "Not-Quantified",
            "1000–5000",
            "100–250",
            "local-model",
            "2026-01-01",
            "EU",
            "artifact:",
            "TLS scan not run",
            "Conflicting service banners",
            "Two graph edges disagree",
            "Planner degraded (cost_unavailable)",
        ):
            self.assertIn(expected, html_text)
        lower_html = html_text.lower()
        self.assertNotIn("<script", lower_html)
        self.assertNotIn("<link", lower_html)
        self.assertNotIn("<img", lower_html)
        self.assertIn("range=USD 1000–5000", markdown)

    def test_executive_summary_html_escapes_and_redacts_context(self):
        payload = "<script>alert('exec')</script>"
        finding_row = finding(
            payload,
            "High",
            status="Suspected",
            evidence_artifact=None,
            description=f"{payload} password=hunter2",
        )
        context = {
            "goal": f"assess {payload} password=hunter2",
            "scope": {"scope": [payload], "source": payload},
            "authorization": {"operator": payload, "approval_id": "approval-1"},
            "uncertainties": [payload],
            "data_gaps": [payload],
        }

        markdown = report_gen.build_exec_summary(
            [finding_row], "https://example.com", context=context
        )
        html_text = report_gen.build_exec_summary_html(
            [finding_row], "https://example.com", context=context
        )

        for output in (markdown, html_text):
            self.assertNotIn(payload, output)
            self.assertNotIn("hunter2", output)
            self.assertIn("&lt;script&gt;", output)
        self.assertIn("[REDACTED]", html_text)
        self.assertIn("[REDACTED]", markdown)

    def test_executive_summary_never_confirms_without_evidence(self):
        finding_row = finding(
            "Unproven issue",
            "High",
            status="Confirmed",
            evidence_artifact=None,
        )
        html_text = report_gen.build_exec_summary_html(
            [finding_row], "https://example.com"
        )
        markdown = report_gen.build_exec_summary(
            [finding_row], "https://example.com"
        )

        self.assertIn("- Confirmed: 0", markdown)
        self.assertIn("- Suspected: 1", markdown)
        self.assertIn("<b>Confirmed</b> 0", html_text)
        self.assertIn("<b>Suspected</b> 1", html_text)
        self.assertIn("no replayable artifact", html_text)
        self.assertNotIn('<span class="status ok">Confirmed</span>', html_text)

    def test_report_run_loads_mission_context_for_executive_summary(self):
        mission = self.out / "mission"
        mission.mkdir()
        (mission / "state.json").write_text(
            json.dumps(
                {
                    "mission_id": "mission-1",
                    "target": "https://example.com",
                    "goal": "assess example.com",
                    "status": "suspended",
                    "scope_context": {
                        "scope": ["example.com"],
                        "excluded": ["admin.example.com"],
                        "ports": [443],
                        "source": "operator",
                    },
                    "human_authorization": {
                        "approval_id": "approval-1",
                        "operator": "alice",
                        "scope": "mission",
                        "actions": ["scan"],
                    },
                    "action_history": [{"action_id": "a1", "status": "completed"}],
                    "suspension": {"reason": "budget threshold"},
                }
            )
        )

        report_gen.run(out_dir=str(self.out), target="https://example.com")

        exec_md = (self.out / "exec-summary.md").read_text()
        exec_html = (self.out / "exec-summary.html").read_text()
        for expected in (
            "mission-1",
            "admin.example.com",
            "approval-1",
            "alice",
            "suspended",
            "budget threshold",
        ):
            self.assertIn(expected, exec_md)
            self.assertIn(expected, exec_html)
        self.assertIn("| `Executed` | 1 |", exec_md)

    def test_empty_findings_still_export_valid_files(self):
        for path in (self.out / "phase3-vuln").glob("findings.jsonl"):
            path.unlink()

        report_gen.run(out_dir=str(self.out), target="https://example.com")

        self.assertEqual(
            (self.out / "findings.csv").read_text().strip(),
            ",".join(report_gen.CSV_FIELDS),
        )
        sarif = json.loads((self.out / "findings.sarif").read_text())
        self.assertEqual(sarif["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
