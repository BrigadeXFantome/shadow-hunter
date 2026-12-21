#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from mission_report import build_summary, write_summary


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


if __name__ == "__main__":
    unittest.main()
