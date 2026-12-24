#!/usr/bin/env python3
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import observation_cli
import observation_server
import pentx


class ObservationCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.out = self.root / "run"
        self.mission_dir = self.out / "mission"
        self.mission_dir.mkdir(parents=True)
        self.write_state()

    def write_state(self, **overrides):
        raw = {
            "mission_id": "mission-cli",
            "target": "https://example.com",
            "goal": "RECON",
            "out_dir": str(self.out),
            "status": "running",
            "iteration": 3,
            "pending_approval_id": "approval-cli",
            "pending_action": "EXPLOIT_SQLI",
            "branches": None,
            "metadata": {
                "mode": "auto_pilot",
                "actor": "operator-cli",
                "agent": "agent-cli",
                "graph": {
                    "status": "degraded",
                    "graph_version": 2,
                    "nodes": 4,
                    "edges": 5,
                    "degraded": True,
                },
            },
            "circuit_breaker": {
                "state": "open",
                "reason_code": "BUDGET",
                "reason": "budget low",
                "action_required": "operator review",
                "detection_score": 0.5,
                "detection_ceiling": 0.4,
            },
            "action_history": [
                {
                    "action_id": "RECON_SURFACE",
                    "status": "executed",
                    "outcome": "success",
                    "duration_ms": 12.5,
                    "reason": "ok",
                }
            ],
        }
        raw.update(overrides)
        path = self.mission_dir / "state.json"
        path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    def test_text_output_is_read_only_and_contains_sections(self):
        (self.out / "report.html").write_text("<html>ok</html>", encoding="utf-8")
        phase4 = self.out / "phase4-exploit"
        phase4.mkdir()
        (phase4 / "post-exploit.json").write_text(
            json.dumps([{"host": "example.com"}, {"host": "example.org"}]),
            encoding="utf-8",
        )
        before = {
            path.relative_to(self.out).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.stat().st_mtime_ns,
            )
            for path in self.out.rglob("*")
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = observation_cli.main(["--mission-dir", str(self.out)])
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")
        output = stdout.getvalue()
        self.assertIn("Pentx Observatoire (lecture seule)", output)
        self.assertIn("mission-cli", output)
        self.assertIn("Mode : Co-Pilot — non enregistré (défaut) (source=default)", output)
        self.assertIn("state metadata.mode is ignored", output)
        self.assertIn("acteur=operator-cli  agent=agent-cli", output)
        self.assertIn("approval-cli", output)
        self.assertIn("EXPLOIT_SQLI", output)
        self.assertIn("statut=awaiting_approval  source=state.pending", output)
        self.assertIn("état=open  raison_code=BUDGET", output)
        self.assertIn("operator review", output)
        self.assertIn("Heuristiques (non confirmées)", output)
        self.assertIn("total=2", output)
        self.assertIn("post_exploit", output)
        self.assertIn("Rapport complet (HTML) : report.html (html)", output)
        self.assertIn("Notifications", output)
        self.assertIn("graphe", output.lower())
        self.assertIn("RECON_SURFACE", output)
        self.assertNotIn("traceback", output.lower())
        after = {
            path.relative_to(self.out).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.stat().st_mtime_ns,
            )
            for path in self.out.rglob("*")
        }
        self.assertEqual(after, before)

    def test_json_output_is_parseable_and_accepts_state_file_or_mission_dir(self):
        for target in (self.out, self.mission_dir, self.mission_dir / "state.json"):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = observation_cli.main(["--mission-dir", str(target), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["schema_version"], "1.0")
            self.assertEqual(payload["mission"]["mission_id"], "mission-cli")
            self.assertEqual(payload["mode"]["value"], "co_pilot")
            self.assertEqual(payload["notifications"]["count"], 0)
            self.assertTrue(payload["read_only"])

    def test_missing_state_returns_error_without_traceback(self):
        missing = self.root / "missing"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = observation_cli.main(["--mission-dir", str(missing)])
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("pentx observe:", stderr.getvalue())
        self.assertIn("not found", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_json_and_serve_are_mutually_exclusive(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                observation_cli.main(
                    ["--mission-dir", str(self.out), "--json", "--serve"]
                )
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--json", stderr.getvalue())

    def test_serve_mode_requires_valid_token_file(self):
        missing_token = self.root / "missing-token"
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = observation_cli.main(
                [
                    "--mission-dir",
                    str(self.out),
                    "--serve",
                    "--port",
                    "0",
                    "--token-file",
                    str(missing_token),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("pentx observe:", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_serve_mode_starts_server_with_cli_transport_options(self):
        token_path = self.root / "token"
        token_path.write_text("cli-test-token\n", encoding="utf-8")
        os.chmod(token_path, 0o600)
        fake_server = mock.Mock()
        fake_server.url = "http://127.0.0.1:8766"
        fake_server.token_path = token_path
        with mock.patch.object(
            observation_server, "ObservationServer", return_value=fake_server
        ) as server_cls, redirect_stderr(io.StringIO()):
            code = observation_cli.main(
                [
                    "--mission-dir",
                    str(self.out),
                    "--serve",
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--rate-limit",
                    "7",
                    "--token-file",
                    str(token_path),
                ]
            )
        self.assertEqual(code, 0)
        server_cls.assert_called_once_with(
            str(self.out),
            bind="127.0.0.1",
            port=0,
            rate_limit_per_minute=7,
            token_path=str(token_path),
        )
        fake_server.start.assert_called_once_with()
        fake_server.wait.assert_called_once_with()
        fake_server.stop.assert_called_once_with()

    def test_pentx_dispatches_observe_early_without_starting_mission(self):
        stdout = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "observe", "--mission-dir", str(self.out), "--json"],
        ), redirect_stdout(stdout), mock.patch.object(
            pentx, "run_mission"
        ) as run_mission, mock.patch.object(pentx, "run_pentx") as run_pentx:
            pentx.main()
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["mission"]["mission_id"], "mission-cli")
        run_mission.assert_not_called()
        run_pentx.assert_not_called()

    def test_pentx_help_mentions_observe(self):
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", ["pentx.py", "--help"]), redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as caught:
                pentx.main()
        self.assertEqual(caught.exception.code, 0)
        text = stdout.getvalue()
        self.assertIn("observe --mission-dir", text)
        self.assertIn("pentx.py observe", text)


if __name__ == "__main__":
    unittest.main()
