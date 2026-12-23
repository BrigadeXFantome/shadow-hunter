#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from mission_report import build_summary, write_summary


def mission_state(out, **overrides):
    values = {
        "out_dir": out,
        "session_id": "session-1",
        "mission_id": "mission-1",
        "target": "https://example.com",
        "goal": "assess example.com",
        "skill_packs": ["core"],
        "status": "done",
        "iteration": 2,
        "findings_count": 1,
        "stop_reason": "",
        "pending_approval_id": "",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "",
        "scope_context": {
            "scope": ["example.com"],
            "excluded": ["admin.example.com"],
            "ports": [443, 8443],
            "source": "operator",
        },
        "human_authorization": {
            "approval_id": "approval-1",
            "operator": "alice",
            "scope": "mission",
            "actions": ["scan", "validate"],
            "source": "cli",
            "approved_at": "2026-01-01T00:00:00Z",
            "revoked_at": "",
        },
        "human_authorizations": [],
        "action_history": [],
        "finding_keys": [],
        "operator_notices": [],
        "resistance_observations": [],
        "circuit_breaker": {},
        "suspension": None,
        "calibration": {},
        "coverage": {},
        "metadata": {},
        "safe_mode": False,
        "no_exploit": False,
        "branch_id": "main",
        "branch_state": "active",
        "mandate_id": "mandate-1",
        "mandate_status": "valid",
        "mandate_expires_at": "2027-01-01T00:00:00Z",
        "budget_seconds": 600,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class MissionReportOutcomeTests(unittest.TestCase):
    def test_reports_canonical_action_outcomes(self):
        history = [
            {"action_id": "a", "status": "completed"},
            {
                "action_id": "b",
                "status": "completed",
                "compensation": {"status": "Compensated"},
            },
            {
                "action_id": "c",
                "status": "completed",
                "compensation": {"status": "Simulated"},
            },
            {"action_id": "d", "status": "awaiting_approval"},
            {
                "action_id": "e",
                "status": "blocked",
                "decision": {"status": "awaiting_approval"},
            },
            {"action_id": "f", "status": "blocked"},
            {"action_id": "g", "status": "Compensation-Failed"},
        ]
        state = SimpleNamespace(
            out_dir=tempfile.gettempdir(),
            action_history=history,
        )

        summary = build_summary(state)

        self.assertIn("## Action Outcomes", summary)
        self.assertIn("| `Executed` | 1 |", summary)
        self.assertIn("| `Compensated` | 1 |", summary)
        self.assertIn("| `Simulated` | 1 |", summary)
        self.assertIn("| `Suspended` | 2 |", summary)
        self.assertIn("| `Denied` | 1 |", summary)
        self.assertIn("| `Compensation-Failed` | 1 |", summary)
        self.assertIn("| 1 | `a` | `Executed` |", summary)
        self.assertIn("| 2 | `b` | `Compensated` |", summary)
        self.assertIn("| 3 | `c` | `Simulated` |", summary)
        self.assertIn("| 4 | `d` | `Suspended` |", summary)
        self.assertIn("| 7 | `g` | `Compensation-Failed` |", summary)

    def test_explicit_outcome_wins_over_raw_status(self):
        state = SimpleNamespace(
            out_dir=tempfile.gettempdir(),
            action_history=[
                {
                    "action_id": "a",
                    "status": "completed",
                    "outcome": "Simulated",
                }
            ],
        )

        summary = build_summary(state)

        self.assertIn("| `Simulated` | 1 |", summary)
        self.assertNotIn("| `Executed` | 1 |", summary)
        self.assertIn("| 1 | `a` | `Simulated` |", summary)

    def test_written_report_preserves_action_outcomes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "report.md").write_text("# Report\n")
            state = SimpleNamespace(
                out_dir=out,
                action_history=[
                    {
                        "action_id": "a",
                        "status": "completed",
                        "outcome": "Compensated",
                    }
                ],
            )

            write_summary(out, state)

            report = (out / "report.md").read_text()
            self.assertIn("## Action Outcomes", report)
            self.assertIn("| `Compensated` | 1 |", report)
            self.assertIn("| 1 | `a` | `Compensated` |", report)

    def test_write_summary_generates_print_ready_executive_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            phase = out / "phase3-vuln"
            phase.mkdir()
            rows = [
                {
                    "key": "example.com:443:sqli:SQLi",
                    "host": "example.com",
                    "port": 443,
                    "category": "sqli",
                    "name": "SQLi",
                    "severity": "High",
                    "status": "Suspected",
                    "confidence": 0.5,
                    "capability": "sqli",
                    "cvss": 8.2,
                    "description": "SQL injection",
                    "evidence": {"parameter": "id"},
                    "business_impact": {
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
                },
                {
                    "key": "example.com:443:xss:XSS",
                    "host": "example.com",
                    "port": 443,
                    "category": "xss",
                    "name": "XSS",
                    "severity": "Medium",
                    "status": "Suspected",
                    "confidence": 0.4,
                    "capability": "xss",
                    "cvss": 6.1,
                    "description": "Cross-site scripting",
                    "evidence": {"parameter": "q"},
                },
            ]
            (phase / "findings.jsonl").write_text(
                "\n".join(json.dumps(row) for row in rows) + "\n"
            )
            (out / "report.md").write_text("# Report\n")
            (out / "report.html").write_text("<html><body></body></html>")
            state = mission_state(
                out,
                findings_count=2,
                status="suspended",
                stop_reason="budget threshold",
                human_authorizations=[{"approval_id": "approval-1"}],
                action_history=[
                    {"action_id": "a1", "status": "awaiting_approval"},
                    {"action_id": "a2", "status": "completed"},
                ],
                suspension={
                    "reason": "budget threshold",
                    "reason_code": "budget_threshold",
                },
                circuit_breaker={"state": "open", "reason": "budget threshold"},
                coverage={
                    "entries": [
                        {"domain": "web", "status": "blocked"},
                        {"domain": "tls", "status": "covered"},
                    ]
                },
                metadata={
                    "graph": {"confidence": {"conflict_nodes": 1}},
                    "planner": {
                        "degraded": True,
                        "fallback_reason": "cost_unavailable",
                    },
                },
                safe_mode=True,
            )

            write_summary(out, state)
            write_summary(out, state)

            exec_md = (out / "exec-summary.md").read_text()
            exec_html = (out / "exec-summary.html").read_text()
            for expected in (
                "https://example.com",
                "example.com",
                "admin.example.com",
                "443, 8443",
                "approval-1",
                "alice",
                "mission-1",
                "mandate-1",
                "suspended",
                "Model-Based-Estimate",
                "100–250",
                "EUR",
                "local-model",
                "2026-01-01",
                "EU",
                "Not-Quantified",
                "Suspended",
                "Executed",
                "budget threshold",
                "cost_unavailable",
                "Coverage matrix",
                "Safe mode enabled",
            ):
                self.assertIn(expected, exec_md)
                self.assertIn(expected, exec_html)
            self.assertIn("@page", exec_html)
            self.assertIn("size:A4 portrait", exec_html)
            self.assertIn("min-height:297mm", exec_html)
            self.assertIn("@media print", exec_html)
            self.assertEqual(exec_html.count("Scope and Authorization"), 1)
            self.assertNotIn("<script", exec_html.lower())
            self.assertNotIn("<link", exec_html.lower())
            self.assertNotIn("<img", exec_html.lower())
            self.assertIn("## Action Outcomes", exec_md)
            self.assertIn("| `Suspended` | 1 |", exec_md)
            self.assertIn("| `Executed` | 1 |", exec_md)
            report_html = (out / "report.html").read_text()
            self.assertEqual(report_html.count("<!-- mission-control -->"), 1)

    def test_exec_summary_escapes_and_redacts_mission_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "report.md").write_text("# Report\n")
            (out / "report.html").write_text("<html><body></body></html>")
            payload = "<script>alert('mission')</script>"
            state = mission_state(
                out,
                session_id=payload,
                goal=f"password=hunter2 {payload}",
                scope_context={
                    "scope": ["<img src=x onerror=alert(3)>"],
                    "source": "password=hunter2",
                },
                human_authorization={
                    "approval_id": "approval-1",
                    "operator": payload,
                    "scope": "mission",
                },
                metadata={"uncertainties": [payload]},
            )

            write_summary(out, state)

            exec_html = (out / "exec-summary.html").read_text()
            exec_md = (out / "exec-summary.md").read_text()
            for output in (exec_html, exec_md):
                self.assertNotIn(payload, output)
                self.assertNotIn("<img src=x onerror=alert(3)>", output)
                self.assertNotIn("hunter2", output)
                self.assertIn("[REDACTED]", output)
            self.assertIn("&lt;script&gt;", exec_html)
            self.assertIn("&lt;img src=x onerror=alert(3)&gt;", exec_html)
            self.assertNotIn("<script", exec_html.lower())
            self.assertNotIn("<img", exec_html.lower())


if __name__ == "__main__":
    unittest.main()
