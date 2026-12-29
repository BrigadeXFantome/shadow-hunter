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
sys.path.insert(0, str(Path(__file__).resolve().parent))

import command_cli
import pentx
from _gate_fixtures import (
    FIXTURE_MISSION_ID,
    write_fixture_key,
    write_fixture_mandate,
)
from action_registry import ActionRegistry
from mission import MissionState
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, OperatorGrant, RiskGate
from test_branch_suspension import Clock, EmptyExecutor


def _snapshot_files(root):
    return {
        path.relative_to(root).as_posix(): (
            path.read_bytes(),
            path.stat().st_mtime_ns,
        )
        for path in root.rglob("*")
        if path.is_file()
    }


class CommandCliTests(unittest.TestCase):
    def setUp(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.root = Path(tempdir.name)
        self.clock = Clock()
        self.key_path = write_fixture_key(self.root / "mandate.key")
        self.mandate_path = self.root / "mandate.json"
        write_fixture_mandate(self.mandate_path)
        self.out = self.root / "out"
        self.mission_dir = self.out / "mission"
        self.make_suspended_mission()
        patcher = mock.patch.object(command_cli, "_utc_now", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_suspended_mission(self, *, branch_id="main"):
        from mission import MissionController
        from session import SessionStore

        gate = RiskGate(
            manager=RiskManager(),
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.out / "gate-audit.jsonl"),
            approval_ledger_path=str(self.mission_dir / "approvals.jsonl"),
            branch_id=branch_id,
            clock=self.clock,
            quick_approval_prompt=lambda request: True,
            mandate_path=str(self.mandate_path),
            mandate_key_path=str(self.key_path),
        )
        store = SessionStore(self.out / "sessions")
        session = store.create(
            "https://example.com",
            "RECON",
            workspace=self.out,
        )
        store.register(session)
        controller = MissionController(
            target="https://example.com",
            out_dir=self.out,
            goal="RECON",
            gate=gate,
            planner=Planner(ActionRegistry()),
            executor=EmptyExecutor(),
            interactive=False,
            max_iterations=1,
            approve_plan=True,
            session=session,
            session_root=store.root,
        )
        gate.circuit_breaker.sync_budget(
            {
                "requests_limit": 5,
                "requests_committed": 4,
                "requests_remaining": 1,
            },
            autonomy_mode="co_pilot",
            now=self.clock(),
        )
        state = controller._load_state()
        self.assertFalse(controller._sync_circuit_state(state))
        self.assertEqual(state.branch_id, branch_id)
        self.assertEqual(state.branch_state, "suspended")
        controller._save_state(state)
        return state

    def invoke(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = command_cli.run_command_cli(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def identity_args(self, *, branch="main", actor="operator-alice"):
        return [
            "--mission-dir",
            str(self.mission_dir),
            "--mission-id",
            FIXTURE_MISSION_ID,
            "--branch-id",
            branch,
            "--actor-id",
            actor,
        ]

    def run_resume_args(self, *, request_id="resume-1", actor="operator-alice"):
        return [
            "run",
            "branch.resume",
            *self.identity_args(actor=actor),
            "--request-id",
            request_id,
            "--reason",
            "operator reviewed suspension",
            "--mandate",
            str(self.mandate_path),
            "--mandate-key",
            str(self.key_path),
            "--json",
        ]

    def test_list_reports_closed_command_registry(self):
        code, stdout, stderr = self.invoke(
            ["list", "--mission-dir", str(self.mission_dir), "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["mission_id"], FIXTURE_MISSION_ID)
        self.assertEqual(
            [row["name"] for row in payload["commands"]], ["branch.resume"]
        )
        row = payload["commands"][0]
        self.assertEqual(row["module_id"], "mission-core")
        self.assertEqual(row["allowed_actor_kinds"], ["operator"])
        self.assertTrue(row["requires_lease"])
        self.assertEqual(
            [field["name"] for field in row["fields"]], ["reason"]
        )

        code, stdout, stderr = self.invoke(
            ["list", "--mission-dir", str(self.out)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("branch.resume [mission-core]", stdout)
        self.assertIn("actors=operator", stdout)
        self.assertIn("lease=required", stdout)
        self.assertIn("fields=reason", stdout)

    def test_leases_listing_is_read_only(self):
        before = {
            path.relative_to(self.out).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.stat().st_mtime_ns,
            )
            for path in self.out.rglob("*")
        }
        code, stdout, stderr = self.invoke(
            [
                "leases",
                "--mission-dir",
                str(self.out),
                "--mission-id",
                FIXTURE_MISSION_ID,
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "missing")
        self.assertEqual(payload["branches"], [])
        self.assertEqual(payload["active"], [])
        after = {
            path.relative_to(self.out).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.stat().st_mtime_ns,
            )
            for path in self.out.rglob("*")
        }
        self.assertEqual(after, before)
        self.assertFalse((self.mission_dir / "leases.jsonl").exists())
        self.assertFalse((self.mission_dir / "commands.jsonl").exists())

        code, stdout, stderr = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(stdout.strip(), "No leases.")

    def test_lease_acquire_list_and_release_lifecycle(self):
        code, stdout, stderr = self.invoke(
            [
                "lease",
                "acquire",
                *self.identity_args(),
                "--ttl-seconds",
                "120",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        acquired = json.loads(stdout)["lease"]
        self.assertEqual(acquired["mission_id"], FIXTURE_MISSION_ID)
        self.assertEqual(acquired["branch_id"], "main")
        self.assertEqual(acquired["actor_id"], "operator-alice")
        self.assertEqual(acquired["actor_kind"], "operator")
        self.assertEqual(acquired["epoch"], 1)
        self.assertIsNone(acquired["released_at"])

        code, stdout, stderr = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir), "--json"]
        )
        self.assertEqual(code, 0)
        leases = json.loads(stdout)
        self.assertEqual(leases["status"], "ok")
        self.assertEqual(len(leases["active"]), 1)
        self.assertEqual(leases["active"][0]["lease_id"], acquired["lease_id"])

        code, stdout, stderr = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir)]
        )
        self.assertEqual(code, 0)
        self.assertIn("state=active", stdout)
        self.assertIn(acquired["lease_id"], stdout)

        code, _, stderr = self.invoke(
            [
                "lease",
                "release",
                *self.identity_args(actor="operator-bob"),
                "--lease-id",
                acquired["lease_id"],
                "--epoch",
                "1",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("command_lease_invalid", stderr)
        self.assertNotIn("Traceback", stderr)

        code, stdout, stderr = self.invoke(
            [
                "lease",
                "release",
                *self.identity_args(),
                "--lease-id",
                acquired["lease_id"],
                "--epoch",
                "1",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        released = json.loads(stdout)
        self.assertTrue(released["released"])
        self.assertIsNotNone(released["lease"]["released_at"])

        code, stdout, _ = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir), "--json"]
        )
        rows = json.loads(stdout)["branches"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "released")
        self.assertEqual(rows[0]["epoch"], 1)

        code, _, stderr = self.invoke(
            [
                "lease",
                "release",
                *self.identity_args(),
                "--lease-id",
                acquired["lease_id"],
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("lease_conflict", stderr)

    def test_lease_acquire_conflict_and_expired_listing(self):
        args = [
            "lease",
            "acquire",
            *self.identity_args(),
            "--ttl-seconds",
            "10",
            "--json",
        ]
        code, stdout, _ = self.invoke(args)
        self.assertEqual(code, 0)
        first = json.loads(stdout)["lease"]
        code, _, stderr = self.invoke(args)
        self.assertEqual(code, 1)
        self.assertIn("lease_conflict", stderr)

        self.clock.now = self.clock.now.replace(second=11)
        code, stdout, _ = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir), "--json"]
        )
        self.assertEqual(json.loads(stdout)["branches"][0]["state"], "expired")

        code, stdout, stderr = self.invoke(args)
        self.assertEqual(code, 0)
        second = json.loads(stdout)["lease"]
        self.assertEqual(second["epoch"], first["epoch"] + 1)
        code, _, stderr = self.invoke(
            [
                "lease",
                "release",
                *self.identity_args(),
                "--lease-id",
                "lease_missing",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("lease_not_found", stderr)

    def test_run_branch_resume_mutates_through_gate_and_replays(self):
        initial = MissionState.load(self.mission_dir / "state.json")
        initial_notices = len(initial.operator_notices)
        argv = self.run_resume_args()
        code, stdout, stderr = self.invoke(argv)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertFalse(payload["replayed"])
        self.assertEqual(payload["command"], "branch.resume")
        self.assertEqual(payload["branch_id"], "main")
        self.assertEqual(payload["mission_id"], FIXTURE_MISSION_ID)
        self.assertEqual(payload["lease_epoch"], 1)
        self.assertEqual(payload["result"]["status"], "running")
        self.assertEqual(payload["result"]["branch_state"], "active")
        self.assertEqual(payload["result"]["circuit_state"], "closed")
        self.assertEqual(payload["result"]["reason_code"], "operator_resumed")

        persisted = MissionState.load(self.mission_dir / "state.json")
        self.assertEqual(persisted.status, "running")
        self.assertEqual(persisted.branch_state, "active")
        self.assertEqual(persisted.circuit_breaker["state"], "closed")
        notice_count = len(persisted.operator_notices)
        self.assertEqual(notice_count, initial_notices + 1)
        self.assertIn("operator_resumed", str(persisted.operator_notices[-1]))

        code, stdout, stderr = self.invoke(argv)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        replay = json.loads(stdout)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["result"], payload["result"])
        self.assertEqual(replay["lease_epoch"], 1)
        reloaded = MissionState.load(self.mission_dir / "state.json")
        self.assertEqual(len(reloaded.operator_notices), notice_count)

        code, stdout, _ = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir), "--json"]
        )
        rows = json.loads(stdout)["branches"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "released")
        self.assertEqual(rows[0]["epoch"], 2)
        audit_lines = (
            (self.mission_dir / "commands.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.assertEqual(len(audit_lines), 2)

        code, stdout, _ = self.invoke(
            [
                "run",
                "branch.resume",
                *self.identity_args(),
                "--request-id",
                "resume-text",
                "--reason",
                "operator reviewed suspension",
                "--mandate",
                str(self.mandate_path),
                "--mandate-key",
                str(self.key_path),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("Command branch.resume succeeded", stdout)
        self.assertIn("circuit_state=closed", stdout)

    def test_run_branch_resume_preserves_persisted_engagement_mode(self):
        initial = MissionState.load(self.mission_dir / "state.json")
        initial.engagement_mode = "lab"
        initial.save(self.mission_dir / "state.json")

        code, _, stderr = self.invoke(self.run_resume_args(request_id="resume-mode"))

        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        persisted = MissionState.load(self.mission_dir / "state.json")
        self.assertEqual(persisted.engagement_mode, "lab")

    def test_run_branch_resume_does_not_promote_legacy_engagement_mode(self):
        path = self.mission_dir / "state.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.pop("engagement_mode", None)
        path.write_text(json.dumps(raw), encoding="utf-8")

        code, _, stderr = self.invoke(
            self.run_resume_args(request_id="resume-legacy-mode")
        )

        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        persisted = MissionState.load(path)
        self.assertIsNone(persisted.engagement_mode)

    def test_replay_does_not_construct_controller_or_mutate_mission_files(self):
        argv = self.run_resume_args(request_id="resume-replay-regression")
        code, _, stderr = self.invoke(argv)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        before = _snapshot_files(self.out)
        with mock.patch.object(command_cli, "_controller") as controller:
            code, stdout, stderr = self.invoke(argv)
        controller.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertTrue(json.loads(stdout)["replayed"])
        after = _snapshot_files(self.out)
        before.pop("mission/leases.jsonl", None)
        after.pop("mission/leases.jsonl", None)
        self.assertEqual(after, before)

    def test_lease_conflict_does_not_construct_controller_or_touch_files(self):
        code, _, stderr = self.invoke(
            ["lease", "acquire", *self.identity_args(), "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        before = _snapshot_files(self.out)
        with mock.patch.object(command_cli, "_controller") as controller:
            code, stdout, stderr = self.invoke(
                self.run_resume_args(request_id="resume-conflict-regression")
            )
        controller.assert_not_called()
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("lease_conflict", stderr)
        self.assertEqual(_snapshot_files(self.out), before)

    def test_run_requires_free_branch_and_releases_on_handler_failure(self):
        code, stdout, _ = self.invoke(
            ["lease", "acquire", *self.identity_args(), "--json"]
        )
        self.assertEqual(code, 0)
        held = json.loads(stdout)["lease"]
        code, stdout, stderr = self.invoke(self.run_resume_args())
        self.assertEqual(code, 1)
        self.assertIn("lease_conflict", stderr)
        self.assertEqual(stdout, "")
        state = MissionState.load(self.mission_dir / "state.json")
        self.assertEqual(state.branch_state, "suspended")

        code, _, _ = self.invoke(
            [
                "lease",
                "release",
                *self.identity_args(),
                "--lease-id",
                held["lease_id"],
            ]
        )
        self.assertEqual(code, 0)
        approvals = self.mission_dir / "approvals.jsonl"
        approvals.write_text("not-json\n", encoding="utf-8")
        code, stdout, stderr = self.invoke(self.run_resume_args(request_id="fail-1"))
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("handler_error", stderr)
        self.assertNotIn("not-json", stderr)
        self.assertNotIn("approvals.jsonl", stderr)
        self.assertNotIn("Traceback", stderr)
        state = MissionState.load(self.mission_dir / "state.json")
        self.assertEqual(state.branch_state, "suspended")

        code, stdout, _ = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir), "--json"]
        )
        rows = json.loads(stdout)["branches"]
        self.assertEqual(rows[0]["state"], "released")
        events = [
            json.loads(line)
            for line in (self.mission_dir / "commands.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        self.assertIn("command_failed", {event["event_type"] for event in events})

    def test_run_rejects_mismatches_and_invalid_inputs(self):
        code, stdout, stderr = self.invoke(
            [
                "run",
                "branch.resume",
                "--mission-dir",
                str(self.mission_dir),
                "--mission-id",
                "mission-other",
                "--branch-id",
                "main",
                "--actor-id",
                "operator-alice",
                "--request-id",
                "mismatch-1",
                "--reason",
                "operator reviewed",
            ]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("mission_mismatch", stderr)

        code, _, stderr = self.invoke(
            [
                "run",
                "branch.resume",
                "--mission-dir",
                str(self.mission_dir),
                "--mission-id",
                FIXTURE_MISSION_ID,
                "--branch-id",
                "other",
                "--actor-id",
                "operator-alice",
                "--request-id",
                "mismatch-2",
                "--reason",
                "operator reviewed",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("branch_mismatch", stderr)

        code, _, stderr = self.invoke(
            [
                "lease",
                "acquire",
                "--mission-dir",
                str(self.out),
                "--mission-id",
                FIXTURE_MISSION_ID,
                "--branch-id",
                "main",
                "--actor-id",
                "bad actor",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("actor_invalid", stderr)
        self.assertFalse((self.mission_dir / "leases.jsonl").exists())

        code, _, stderr = self.invoke(
            ["leases", "--mission-dir", str(self.root / "missing")]
        )
        self.assertEqual(code, 1)
        self.assertIn("mission_state_unavailable", stderr)
        self.assertNotIn("Traceback", stderr)

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                command_cli.run_command_cli(
                    [
                        "run",
                        "branch.resume",
                        *self.identity_args(),
                        "--reason",
                        "operator reviewed",
                    ]
                )
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--request-id", stderr.getvalue())

    def test_integrity_errors_and_unreadable_state_fail_closed(self):
        (self.mission_dir / "leases.jsonl").write_text("not-json\n", encoding="utf-8")
        code, stdout, stderr = self.invoke(
            ["leases", "--mission-dir", str(self.mission_dir), "--json"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("command_integrity_error", stderr)
        self.assertNotIn("not-json", stderr)
        self.assertNotIn("Traceback", stderr)

        code, _, stderr = self.invoke(
            [
                "lease",
                "release",
                *self.identity_args(),
                "--lease-id",
                "lease_missing",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("command_integrity_error", stderr)

        for content in ("{", json.dumps({"target": "https://example.com"})):
            broken = self.root / "broken" / "mission"
            broken.mkdir(parents=True, exist_ok=True)
            (broken / "state.json").write_text(content, encoding="utf-8")
            code, _, stderr = self.invoke(["list", "--mission-dir", str(broken)])
            self.assertEqual(code, 1)
            self.assertIn("mission_state_unavailable", stderr)

        code, _, stderr = self.invoke(["leases", "--mission-dir", "bad\x00path"])
        self.assertEqual(code, 1)
        self.assertIn("mission_state_unavailable", stderr)

    def test_error_messages_never_echo_secrets(self):
        secret = "ghp_" + "A" * 20
        message = command_cli._safe_message(ValueError(secret))
        self.assertEqual(message, "redacted")
        self.assertEqual(
            command_cli._safe_message(ValueError("")), "request failed"
        )

    def test_pentx_dispatches_command_early_and_help_mentions_it(self):
        stdout = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            [
                "pentx.py",
                "command",
                "list",
                "--mission-dir",
                str(self.mission_dir),
                "--json",
            ],
        ), redirect_stdout(stdout), mock.patch.object(
            pentx, "run_mission"
        ) as run_mission:
            pentx.main()
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["commands"][0]["name"], "branch.resume")
        run_mission.assert_not_called()

        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", ["pentx.py", "--help"]), redirect_stdout(
            stdout
        ):
            with self.assertRaises(SystemExit) as caught:
                pentx.main()
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("pentx.py command", stdout.getvalue())

    def test_pentx_help_documents_command_and_observe(self):
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"COLUMNS": "80"}), mock.patch.object(
            sys, "argv", ["pentx.py", "--help"]
        ), redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as caught:
                pentx.main()
        self.assertEqual(caught.exception.code, 0)
        text = stdout.getvalue()
        self.assertIn(
            "python3 pentx.py command list|leases|lease acquire|lease release|run branch.resume",
            text,
        )
        self.assertIn(
            "python3 pentx.py observe --mission-dir DIR [--json] [--serve]",
            text,
        )
        self.assertIn("observe --mission-dir", text)


if __name__ == "__main__":
    unittest.main()
