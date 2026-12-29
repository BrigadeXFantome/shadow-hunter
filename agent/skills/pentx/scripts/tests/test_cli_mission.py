#!/usr/bin/env python3
import io
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pentx
from session import SessionStore


class CliMissionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def test_default_cli_routes_to_mission_with_session(self):
        with mock.patch.object(sys, "argv", ["pentx.py", "https://example.com", str(self.out)]), \
             mock.patch.object(pentx, "build_gate", return_value=object()), \
             mock.patch.object(pentx, "run_mission", return_value="state") as run_mission:
            pentx.main()

        run_mission.assert_called_once()
        kwargs = run_mission.call_args.kwargs
        self.assertEqual(kwargs["approve_plan"], None)
        self.assertFalse(kwargs["wait_approval"])
        self.assertIsNone(kwargs["approval_id"])
        self.assertEqual(kwargs["autonomy"], "assisted")
        self.assertIsNotNone(kwargs["session"])
        self.assertEqual(kwargs["session_root"], self.out / "sessions")
        self.assertTrue(
            Path(kwargs["session"].workspace).is_dir()
        )

    def test_legacy_pipeline_flags_are_rejected(self):
        for extra in (["--phase", "1"], ["--legacy-pipeline"]):
            with self.subTest(extra=extra):
                stderr = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["pentx.py", "https://example.com", str(self.out), *extra],
                ), redirect_stderr(stderr), mock.patch.object(
                    pentx, "run_mission"
                ) as run_mission:
                    with self.assertRaises(SystemExit) as caught:
                        pentx.main()
                self.assertEqual(caught.exception.code, 2)
                run_mission.assert_not_called()

    def test_mission_cli_forwards_skip_nuclei(self):
        fake_session = SimpleNamespace(
            session_id="session-1", workspace=str(self.out)
        )
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "https://example.com", str(self.out), "--skip-nuclei"],
        ), mock.patch.object(
            pentx, "resolve_session", return_value=fake_session
        ), mock.patch.object(pentx, "build_gate", return_value=object()), \
             mock.patch.object(pentx, "run_mission") as run_mission:
            pentx.main()

        self.assertTrue(run_mission.call_args.kwargs["skip_nuclei"])

    def test_engagement_mode_cli_normalizes_case_and_forwards(self):
        fake_session = SimpleNamespace(
            session_id="session-1", workspace=str(self.out)
        )
        with mock.patch.object(
            sys,
            "argv",
            [
                "pentx.py",
                "https://example.com",
                str(self.out),
                "--engagement-mode",
                "LaB",
            ],
        ), mock.patch.object(
            pentx, "resolve_session", return_value=fake_session
        ), mock.patch.object(pentx, "build_gate", return_value=object()), \
             mock.patch.object(pentx, "run_mission") as run_mission:
            pentx.main()

        self.assertEqual(run_mission.call_args.kwargs["engagement_mode"], "lab")

    def test_engagement_mode_cli_rejects_invalid_and_removed_modes(self):
        for mode in ("internal", "adhoc", "bogus", ""):
            with self.subTest(mode=mode):
                stderr = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    [
                        "pentx.py",
                        "https://example.com",
                        str(self.out),
                        "--engagement-mode",
                        mode,
                    ],
                ), redirect_stderr(stderr), mock.patch.object(
                    pentx, "run_mission"
                ) as run_mission:
                    with self.assertRaises(SystemExit) as caught:
                        pentx.main()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("client, lab, ctf", stderr.getvalue())
                run_mission.assert_not_called()

    def test_impact_profile_alias_is_rejected(self):
        stderr = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            [
                "pentx.py",
                "https://example.com",
                str(self.out),
                "--impact-profile",
                "CTF",
            ],
        ), redirect_stderr(stderr), mock.patch.object(pentx, "run_mission") as run_mission:
            with self.assertRaises(SystemExit) as caught:
                pentx.main()

        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--impact-profile", stderr.getvalue())
        run_mission.assert_not_called()

    def test_run_mission_forwards_scope_and_approval_options(self):
        fake_controller = mock.Mock()
        fake_controller.run.return_value = "state"
        session = SimpleNamespace(session_id="session-1", workspace=str(self.out))
        with mock.patch("mission.MissionController", return_value=fake_controller) as cls:
            result = pentx.run_mission(
                "https://example.com",
                str(self.out),
                gate=object(),
                super_audit=True,
                data_policy="controlled_exfil",
                scope=["example.com"],
                excluded=["api.example.com"],
                ports=[8443],
                approve_plan=True,
                approve_actions=["EXPLOIT_OTHER"],
                autonomy="full",
                session=session,
                session_root=self.out / "sessions",
                session_name="lab",
                wait_approval=True,
                approval_timeout=42,
                approval_id="approval-123",
                skill_packs=["web"],
            )

        self.assertEqual(result, "state")
        kwargs = cls.call_args.kwargs
        self.assertEqual(kwargs["scope"], ["example.com"])
        self.assertEqual(kwargs["excluded"], ["api.example.com"])
        self.assertEqual(kwargs["ports"], [8443])
        self.assertEqual(kwargs["data_policy"], "controlled_exfil")
        self.assertTrue(kwargs["approve_plan"])
        self.assertEqual(kwargs["approve_actions"], ["EXPLOIT_OTHER"])
        self.assertEqual(kwargs["autonomy"], "full")
        self.assertIs(kwargs["session"], session)
        self.assertEqual(kwargs["session_root"], self.out / "sessions")
        self.assertEqual(kwargs["session_name"], "lab")
        self.assertTrue(kwargs["super_audit"])
        self.assertTrue(kwargs["wait_approval"])
        self.assertEqual(kwargs["approval_timeout"], 42)
        self.assertEqual(kwargs["approval_id"], "approval-123")
        self.assertEqual(kwargs["skill_packs"], ["web"])

    def test_list_sessions_exits_without_target(self):
        root = self.out / "sessions"
        store = SessionStore(root)
        record = store.create("https://example.com", "RECON", name="lab")
        store.register(record)

        output = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "--list-sessions", "--session-root", str(root)],
        ), redirect_stdout(output):
            pentx.main()

        self.assertIn(record.session_id, output.getvalue())

    def test_list_skill_packs_exits_without_target(self):
        output = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "--list-skill-packs"],
        ), redirect_stdout(output):
            pentx.main()

        text = output.getvalue()
        self.assertIn("core", text)
        self.assertIn("web", text)
        self.assertIn("cloud", text)

    def test_cli_approve_plan_and_action_propagation(self):
        fake_session = SimpleNamespace(
            session_id="session-1", workspace=str(self.out)
        )
        with mock.patch.object(
            sys,
            "argv",
            [
                "pentx.py",
                "https://example.com",
                str(self.out),
                "--session",
                "last",
                "--approve-plan",
                "--approve-action",
                "PERSISTENCE",
                "--autonomy",
                "full",
            ],
        ), mock.patch.object(pentx, "resolve_session", return_value=fake_session), \
             mock.patch.object(pentx, "build_gate", return_value=object()), \
             mock.patch.object(pentx, "run_mission") as run_mission:
            pentx.main()

        kwargs = run_mission.call_args.kwargs
        self.assertTrue(kwargs["approve_plan"])
        self.assertEqual(kwargs["approve_actions"], ["PERSISTENCE"])
        self.assertEqual(kwargs["autonomy"], "full")
        self.assertIs(kwargs["session"], fake_session)

    def _run_auth(self, home, *extra):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "auth", "init", *extra],
        ), mock.patch.dict(os.environ, {"HOME": str(home)}), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                pentx.main()
                code = 0
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_auth_init_creates_token_with_0600_permissions(self):
        home = self.out / "home"
        home.mkdir()
        token_path = home / ".pentx" / "token"
        code, stdout, stderr = self._run_auth(home)
        self.assertEqual(code, 0)
        self.assertTrue(token_path.is_file())
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(token_path.parent.stat().st_mode), 0o700)
        token = token_path.read_text().strip()
        self.assertGreaterEqual(len(token), 32)
        self.assertNotIn(token, stdout)
        self.assertNotIn(token, stderr)
        self.assertIn(str(token_path), stdout)

        code, _, stderr = self._run_auth(home)
        self.assertEqual(code, 1)
        self.assertIn("pentx auth init --rotate", stderr)
        self.assertNotIn(token, stderr)
        self.assertEqual(token_path.read_text().strip(), token)

    def test_auth_init_rotate_cli(self):
        home = self.out / "home-rotate"
        home.mkdir()
        token_path = home / ".pentx" / "token"
        code, _, _ = self._run_auth(home)
        self.assertEqual(code, 0)
        first = token_path.read_text().strip()
        code, stdout, stderr = self._run_auth(home, "--rotate")
        self.assertEqual(code, 0)
        second = token_path.read_text().strip()
        self.assertNotEqual(first, second)
        self.assertNotIn(first, stdout + stderr)
        self.assertNotIn(second, stdout + stderr)
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)

    def _run_mandate(self, home, *extra):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "mandate", "init", *extra],
        ), mock.patch.dict(os.environ, {"HOME": str(home)}), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                pentx.main()
                code = 0
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_mandate_init_creates_key_with_0600_permissions(self):
        home = self.out / "home-mandate"
        home.mkdir()
        key_path = home / ".pentx" / "mandate.key"
        code, stdout, stderr = self._run_mandate(home)
        self.assertEqual(code, 0)
        self.assertTrue(key_path.is_file())
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(key_path.parent.stat().st_mode), 0o700)
        key = key_path.read_text().strip()
        self.assertGreaterEqual(len(key), 32)
        self.assertNotIn(key, stdout)
        self.assertNotIn(key, stderr)
        self.assertIn(str(key_path), stdout)

        code, _, stderr = self._run_mandate(home)
        self.assertEqual(code, 1)
        self.assertIn("pentx mandate init --rotate", stderr)
        self.assertNotIn(key, stderr)
        self.assertEqual(key_path.read_text().strip(), key)

    def test_mandate_init_rotate_cli(self):
        home = self.out / "home-mandate-rotate"
        home.mkdir()
        key_path = home / ".pentx" / "mandate.key"
        code, _, _ = self._run_mandate(home)
        self.assertEqual(code, 0)
        first = key_path.read_text().strip()
        code, stdout, stderr = self._run_mandate(home, "--rotate")
        self.assertEqual(code, 0)
        second = key_path.read_text().strip()
        self.assertNotEqual(first, second)
        self.assertNotIn(first, stdout + stderr)
        self.assertNotIn(second, stdout + stderr)
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

    def test_cli_rejects_bad_session(self):
        with mock.patch.object(
            sys,
            "argv",
            ["pentx.py", "https://example.com", str(self.out), "--session", "missing"],
        ), mock.patch.object(pentx, "run_mission") as run_mission:
            with self.assertRaises(SystemExit):
                pentx.main()
        run_mission.assert_not_called()


if __name__ == "__main__":
    unittest.main()
