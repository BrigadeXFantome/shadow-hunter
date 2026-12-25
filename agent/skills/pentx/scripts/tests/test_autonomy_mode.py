#!/usr/bin/env python3
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
import autonomy_mode
import mode_cli
import notifications
import pentx
from mandate import save_mandate
from observation_service import ObservationService


class MutableClock:
    def __init__(self):
        self.now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)


class AutonomyModeTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.out = self.root / "run"
        self.mission_dir = self.out / "mission"
        self.mission_dir.mkdir(parents=True)
        self.clock = MutableClock()
        self.state_path = self.mission_dir / "state.json"
        self.write_state()
        self.mandate = fixture_mandate(autonomy={"mode": "auto_pilot"})
        self.mandate_path = self.root / "mandate.json"
        self.key_path = self.root / "mandate.key"
        save_mandate(self.mandate, self.mandate_path)
        self.key_path.write_text(FIXTURE_KEY + "\n", encoding="utf-8")
        os.chmod(self.key_path, 0o600)

    def write_state(self, **overrides):
        state = {
            "mission_id": "msn_test_fixture",
            "target": "https://example.com",
            "goal": "RECON",
            "status": "running",
            "mandate_id": "mnd_test_fixture",
            "branch_id": "main",
            "iteration": 1,
        }
        state.update(overrides)
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def controller(self, mandate=None, **kwargs):
        return autonomy_mode.ModeController(
            self.mission_dir,
            mandate=self.mandate if mandate is None else mandate,
            mandate_key_path=self.key_path,
            clock=self.clock,
            **kwargs,
        )

    def prepare_auto(self):
        mode = self.controller()
        proposal = mode.prepare(
            "auto_pilot",
            actor="operator",
            reason="authorized switch",
            ttl_seconds=60,
        )
        return mode, proposal

    def test_prepare_analyze_commit_is_read_only_until_confirmed_and_single_use(self):
        state_before = self.state_path.read_bytes()
        mode, proposal = self.prepare_auto()
        digest = proposal["proposal_hash"]
        proposal_path = Path(proposal["proposal_path"])
        self.assertEqual(stat.S_IMODE(proposal_path.stat().st_mode), 0o600)
        self.assertFalse(mode.store.path.exists())
        envelope = json.loads(proposal_path.read_text(encoding="utf-8"))
        self.assertEqual(envelope["proposal_hash"], digest)
        self.assertNotIn("proposal_hash", envelope["proposal"])
        self.assertEqual(
            autonomy_mode.sha256_hex(envelope["proposal"]), digest
        )
        self.assertEqual(self.state_path.read_bytes(), state_before)

        analyzed = mode.analyze(digest)
        self.assertTrue(analyzed["valid"])
        self.assertTrue(analyzed["can_commit"])
        self.assertTrue(analyzed["read_only"])
        self.assertFalse(mode.store.path.exists())
        self.assertEqual(self.state_path.read_bytes(), state_before)

        with self.assertRaises(autonomy_mode.ModeUnauthorized):
            mode.prepare("auto_pilot", actor="agent")
        with self.assertRaises(autonomy_mode.ModeCommitRejected):
            mode.commit(digest, confirm="0" * 64, actor="operator")
        with self.assertRaises(autonomy_mode.ModeUnauthorized):
            mode.commit(digest, confirm=digest, actor="agent")

        committed = mode.commit(digest, confirm=digest, actor="operator")
        self.assertEqual(committed["status"], "committed")
        self.assertEqual(committed["from_mode"], "co_pilot")
        self.assertEqual(committed["to_mode"], "auto_pilot")
        self.assertTrue(mode.store.path.exists())
        self.assertEqual(mode.store.snapshot_readonly()["value"], "auto_pilot")
        events = mode.store.events_readonly()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["proposal_hash"], digest)
        rows, errors = notifications.inspect_notifications_readonly(
            notifications.default_notification_path(self.mission_dir),
            mission_id="msn_test_fixture",
        )
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["event_type"], "mode_changed")
        self.assertEqual(rows[0]["details"]["to_mode"], "auto_pilot")

        with self.assertRaises(autonomy_mode.ModeCommitRejected):
            mode.commit(digest, confirm=digest, actor="operator")
        self.assertFalse(mode.analyze(digest)["valid"])
        self.assertEqual(len(mode.store.events_readonly()), 1)

    def test_auto_requires_mandate_and_legacy_aliases_never_activate_it(self):
        with self.assertRaises(autonomy_mode.ModeUnauthorized):
            self.controller(mandate={"mission_id": "msn_test_fixture"}).prepare(
                "auto_pilot", actor="operator"
            )
        restrictive = fixture_mandate(autonomy={"mode": "co_pilot"})
        with self.assertRaises(autonomy_mode.ModeUnauthorized):
            self.controller(mandate=restrictive).prepare(
                "auto_pilot", actor="operator"
            )
        legacy = autonomy_mode.request_mode("full")
        self.assertEqual(legacy["mode"], "co_pilot")
        self.assertTrue(legacy["legacy"])
        self.assertIn("cannot activate Auto-Pilot", legacy["warning"])
        self.assertEqual(autonomy_mode.normalize_mode("full"), "auto_pilot")
        self.assertEqual(autonomy_mode.normalize_mode("adaptive"), "co_pilot")

    def test_expiry_and_state_change_invalidate_proposal(self):
        mode, proposal = self.prepare_auto()
        digest = proposal["proposal_hash"]
        self.clock.advance(61)
        analyzed = mode.analyze(digest)
        self.assertFalse(analyzed["valid"])
        self.assertTrue(any("expired" in item for item in analyzed["reasons"]))
        with self.assertRaises(autonomy_mode.ModeCommitRejected):
            mode.commit(digest, confirm=digest, actor="operator")
        self.assertFalse(mode.store.path.exists())

        self.clock.advance(-61)
        mode, proposal = self.prepare_auto()
        digest = proposal["proposal_hash"]
        self.write_state(target="https://changed.example")
        analyzed = mode.analyze(digest)
        self.assertFalse(analyzed["valid"])
        self.assertTrue(
            any("state changed" in item for item in analyzed["reasons"])
        )

    def test_safety_downgrade_is_journaled_once_and_notified(self):
        mode, proposal = self.prepare_auto()
        digest = proposal["proposal_hash"]
        mode.commit(digest, confirm=digest, actor="operator")
        first = mode.store.record_safety_downgrade(
            "budget_exhausted", "branch budget exhausted", action="main"
        )
        self.assertIsNotNone(first)
        self.assertEqual(mode.store.snapshot_readonly()["value"], "co_pilot")
        self.assertIsNone(
            mode.store.record_safety_downgrade(
                "budget_exhausted", "branch budget exhausted", action="main"
            )
        )
        rows, errors = notifications.inspect_notifications_readonly(
            notifications.default_notification_path(self.mission_dir),
            mission_id="msn_test_fixture",
        )
        self.assertEqual(errors, [])
        self.assertEqual(
            [row["event_type"] for row in rows],
            ["mode_changed", "mode_changed"],
        )
        self.assertEqual(rows[-1]["reason_code"], "budget_exhausted")
        observation = ObservationService(self.out, clock=self.clock).build_snapshot()
        self.assertEqual(observation["mode"]["value"], "co_pilot")
        self.assertEqual(observation["notifications"]["count"], 2)

    def test_effective_mode_downgrades_when_mission_state_is_suspended(self):
        mode, proposal = self.prepare_auto()
        digest = proposal["proposal_hash"]
        mode.commit(digest, confirm=digest, actor="operator")
        self.assertEqual(
            ObservationService(self.out, clock=self.clock).build_snapshot()[
                "mode"
            ]["value"],
            "auto_pilot",
        )
        self.write_state(status="suspended", branch_state="suspended")
        snapshot = ObservationService(self.out, clock=self.clock).build_snapshot()
        self.assertEqual(snapshot["mode"]["value"], "co_pilot")
        self.assertTrue(snapshot["mode"]["downgraded"])
        self.assertEqual(snapshot["mode"]["source"], "mode-ledger")
        self.assertIn("downgraded", snapshot["mode"]["warning"].lower())

    def test_cli_workflow_and_notifications_ack(self):
        def run(function, args):
            out = StringIO()
            err = StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = function(args)
            return code, out.getvalue(), err.getvalue()

        base = [
            "--mission-dir",
            str(self.mission_dir),
            "--mandate",
            str(self.mandate_path),
            "--mandate-key",
            str(self.key_path),
        ]
        operator = ["--actor", "operator"]
        code, out, err = run(
            pentx.run_mode_cli,
            ["prepare", "--mode", "auto_pilot", "--reason", "cli switch", "--json"]
            + base
            + operator,
        )
        self.assertEqual(code, 0, err)
        proposal = json.loads(out)
        digest = proposal["proposal_hash"]
        code, out, err = run(
            pentx.run_mode_cli, ["analyze", digest, "--json"] + base + operator
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["valid"])
        code, out, err = run(
            pentx.run_mode_cli,
            ["commit", digest, "--confirm", digest, "--json"] + base + operator,
        )
        self.assertEqual(code, 0, err)
        committed = json.loads(out)
        notification_id = committed["notification_id"]

        code, out, err = run(
            pentx.run_notifications_cli,
            ["list", "--mission-dir", str(self.mission_dir), "--json"],
        )
        self.assertEqual(code, 0, err)
        listing = json.loads(out)
        self.assertEqual(listing["count"], 1)
        self.assertEqual(listing["unacked"], 1)
        code, out, err = run(
            pentx.run_notifications_cli,
            [
                "ack",
                notification_id,
                "--mission-dir",
                str(self.mission_dir),
                "--actor",
                "operator",
                "--json",
            ],
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["count"], 1)
        code, out, err = run(
            pentx.run_notifications_cli,
            [
                "list",
                "--mission-dir",
                str(self.mission_dir),
                "--unacked",
                "--json",
            ],
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["count"], 0)

        code, out, err = run(
            mode_cli.run_mode_cli,
            ["prepare", "--mode", "auto_pilot", "--actor", "agent", "--json"]
            + base,
        )
        self.assertEqual(code, 1)
        self.assertIn("agent-originated", err)


if __name__ == "__main__":
    unittest.main()
