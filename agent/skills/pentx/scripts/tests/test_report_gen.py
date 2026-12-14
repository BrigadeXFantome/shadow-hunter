#!/usr/bin/env python3
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import report_gen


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
