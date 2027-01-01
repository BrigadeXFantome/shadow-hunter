#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))
sys.path.insert(0, str(SCRIPTS / "tests"))

import network_policy
import execution_backend
from execution_backend import (
    ExecutionRequest,
    LocalConstrainedBackend,
    backend_for_selection,
    current_backend,
    execution_backend_scope,
    normalize_command,
    run_command,
    run_legacy_command,
)
from host_capabilities import (
    ASSURANCE_NON_SANDBOXED,
    ASSURANCE_OS_ISOLATED,
    EXECUTION_PROFILES,
    ExecutionProfileError,
    ExecutionProfileUnavailable,
    HostCapabilities,
    LOCAL_BACKEND_NAME,
    PROFILE_AUTO,
    PROFILE_ISOLATED,
    PROFILE_LOCAL_CONSTRAINED,
    PROFILE_REMOTE,
    probe_host_capabilities,
    select_execution_profile,
)
from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from action_registry import ActionRegistry
from action_executor import ActionResult
from mission import MissionController, MissionState
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, OperatorGrant, RiskGate


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class HostCapabilityTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def _executable(self, name: str) -> None:
        path = self.root / name
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)

    def test_probe_reports_local_only_without_spawning(self):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("spawned")):
            caps = probe_host_capabilities(
                environ={"PATH": ""}, platform="linux", search_path=""
            )
        self.assertTrue(caps.local_backend_available)
        self.assertFalse(caps.isolated_backend_available)
        self.assertFalse(caps.remote_backend_available)
        self.assertFalse(caps.termux)
        self.assertFalse(caps.proot)
        self.assertEqual(caps.container_runtime, "")
        self.assertIn("isolated execution", caps.reasons[0])
        self.assertIn("remote execution backend", caps.reasons[-1])

    def test_probe_detects_termux_proot_and_container_runtime(self):
        self._executable("proot")
        self._executable("docker")
        caps = probe_host_capabilities(
            environ={"PATH": str(self.root), "TERMUX_VERSION": "0.118"},
            platform="linux",
            search_path=str(self.root),
        )
        self.assertTrue(caps.termux)
        self.assertTrue(caps.proot)
        self.assertEqual(caps.container_runtime, "docker")
        self.assertFalse(caps.isolated_backend_available)
        self.assertIn("Termux/PRoot", caps.reasons[0])

        prefix = probe_host_capabilities(
            environ={"PREFIX": "/data/data/com.termux/files/usr"},
            platform="linux",
            search_path="",
        )
        self.assertTrue(prefix.termux)

    def test_probe_does_not_search_cwd_for_empty_path(self):
        self._executable("proot")
        previous = os.getcwd()
        try:
            os.chdir(self.root)
            caps = probe_host_capabilities(
                environ={"PATH": ""}, platform="linux", search_path=""
            )
        finally:
            os.chdir(previous)
        self.assertFalse(caps.proot)

    def test_selection_contracts_and_fail_closed_profiles(self):
        caps = HostCapabilities(
            platform="linux",
            termux=False,
            proot=False,
            container_runtime="",
            local_backend_available=True,
            isolated_backend_available=False,
            remote_backend_available=False,
            reasons=("isolated unavailable", "remote deferred"),
        )
        self.assertEqual(
            EXECUTION_PROFILES,
            (PROFILE_ISOLATED, PROFILE_LOCAL_CONSTRAINED, PROFILE_AUTO, PROFILE_REMOTE),
        )
        auto = select_execution_profile(PROFILE_AUTO, caps)
        self.assertEqual(auto.requested_profile, PROFILE_AUTO)
        self.assertEqual(auto.selected_profile, PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(auto.backend_name, LOCAL_BACKEND_NAME)
        self.assertEqual(auto.assurance, ASSURANCE_NON_SANDBOXED)
        self.assertFalse(auto.sandboxed)
        self.assertIn("non-sandboxed", auto.reason)

        local = select_execution_profile(PROFILE_LOCAL_CONSTRAINED, caps)
        self.assertEqual(local.selected_profile, PROFILE_LOCAL_CONSTRAINED)
        self.assertFalse(local.to_dict()["sandboxed"])

        with self.assertRaisesRegex(ExecutionProfileUnavailable, "refusing fallback"):
            select_execution_profile(PROFILE_ISOLATED, caps)
        with self.assertRaisesRegex(ExecutionProfileUnavailable, "deferred"):
            select_execution_profile(PROFILE_REMOTE, caps)
        with self.assertRaises(ExecutionProfileError):
            select_execution_profile("bogus", caps)

        unavailable_auto = HostCapabilities(
            platform="linux",
            termux=False,
            proot=False,
            container_runtime="",
            local_backend_available=False,
            isolated_backend_available=False,
            remote_backend_available=False,
            reasons=("nothing available",),
        )
        with self.assertRaises(ExecutionProfileUnavailable):
            select_execution_profile(PROFILE_AUTO, unavailable_auto)

    def test_auto_selects_isolated_only_when_available(self):
        caps = HostCapabilities(
            platform="linux",
            termux=False,
            proot=False,
            container_runtime="docker",
            local_backend_available=True,
            isolated_backend_available=True,
            remote_backend_available=False,
            reasons=(),
        )
        isolated = select_execution_profile(PROFILE_AUTO, caps)
        self.assertEqual(isolated.selected_profile, PROFILE_ISOLATED)
        self.assertEqual(isolated.assurance, ASSURANCE_OS_ISOLATED)
        self.assertTrue(isolated.sandboxed)

        with mock.patch.dict(
            os.environ,
            {"PENTX_ISOLATED_RUNTIME": "", "PENTX_ISOLATED_IMAGE": ""},
            clear=False,
        ):
            with self.assertRaisesRegex(
                ExecutionProfileUnavailable, "not approved"
            ):
                backend_for_selection(isolated)

    def test_backend_scope_and_selection_are_explicit(self):
        caps = HostCapabilities(
            platform="linux",
            termux=False,
            proot=False,
            container_runtime="",
            local_backend_available=True,
            isolated_backend_available=False,
            remote_backend_available=False,
            reasons=(),
        )
        local = select_execution_profile(PROFILE_LOCAL_CONSTRAINED, caps)
        backend = backend_for_selection(local)
        self.assertIsInstance(backend, LocalConstrainedBackend)
        self.assertEqual(backend.name, LOCAL_BACKEND_NAME)
        self.assertEqual(current_backend().name, LOCAL_BACKEND_NAME)
        with execution_backend_scope(local) as scoped:
            self.assertEqual(scoped.name, LOCAL_BACKEND_NAME)
            self.assertIsInstance(scoped, LocalConstrainedBackend)
        self.assertEqual(current_backend().name, LOCAL_BACKEND_NAME)


class ExecutionBackendTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def test_normalize_and_invalid_requests_fail_before_spawn(self):
        self.assertEqual(normalize_command("echo 'hello world'"), ("echo", "hello world"))
        self.assertEqual(normalize_command([Path("/bin/echo"), "hi"]), ("/bin/echo", "hi"))
        with mock.patch("subprocess.Popen", side_effect=AssertionError("spawned")):
            for command in ("", "   ", [], [""], ["echo", "\x00"], [123], {"a": "b"}):
                with self.subTest(command=command):
                    result = run_command(command)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("INVALID COMMAND", result.error)
                    self.assertFalse(result.ok)
            for kwargs in (
                {"timeout": 0},
                {"timeout": float("nan")},
                {"output_limit_bytes": 0},
                {"env": ["not", "mapping"]},
            ):
                with self.subTest(kwargs=kwargs):
                    result = run_command("echo hi", **kwargs)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("INVALID REQUEST", result.error)

    def test_policy_block_returns_126_without_execution(self):
        marker = self.root / "ran"
        for mode in (network_policy.OFFLINE, network_policy.LOOPBACK_ONLY):
            with self.subTest(mode=mode):
                with network_policy.network_policy(mode):
                    result = run_command(
                        [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"]
                    )
                self.assertEqual(result.returncode, 126)
                self.assertTrue(result.policy_blocked)
                self.assertFalse(result.ok)
                self.assertIn("forbids subprocess execution", result.stderr)
                self.assertFalse(marker.exists())

    def test_spawn_failure_and_missing_cwd_fail_closed(self):
        missing = self.root / "missing-tool-pentx"
        result = run_command([str(missing)])
        self.assertEqual(result.returncode, 1)
        self.assertIn("EXCEPTION:", result.stderr)
        self.assertFalse(result.ok)
        self.assertFalse(Path(result.workspace).exists())

        cwd = self.root / "does-not-exist"
        result = run_command([sys.executable, "-c", "print('never')"], cwd=cwd)
        self.assertEqual(result.returncode, 1)
        self.assertIn("working directory does not exist", result.error)
        self.assertFalse(Path(result.workspace).exists())

    def test_environment_is_sanitized_and_explicit_values_win(self):
        script = "import json, os; print(json.dumps(dict(os.environ)))"
        host_env = {
            "PATH": os.environ.get("PATH", ""),
            "HTTP_PROXY": "http://host-proxy.invalid:8080",
            "HTTPS_PROXY": "http://host-https.invalid:8443",
            "PENTX_HOST_SECRET": "must-not-leak",
            "LD_PRELOAD": "/tmp/must-not-leak.so",
            "PENTX_FAKE_FIXTURE": "visible",
        }
        with mock.patch.dict(os.environ, host_env, clear=True):
            result = run_command(
                [sys.executable, "-c", script],
                env={
                    "HTTP_PROXY": "http://explicit-proxy.invalid:3128",
                    "CUSTOM_VALUE": "explicit",
                },
                proxy_url="http://runtime-proxy.invalid:9000",
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        child_env = json.loads(result.stdout)
        self.assertEqual(child_env["CUSTOM_VALUE"], "explicit")
        self.assertEqual(child_env["PENTX_FAKE_FIXTURE"], "visible")
        self.assertNotIn("PENTX_HOST_SECRET", child_env)
        self.assertNotIn("LD_PRELOAD", child_env)
        self.assertEqual(child_env["HTTP_PROXY"], "http://runtime-proxy.invalid:9000")
        self.assertEqual(child_env["HTTPS_PROXY"], "http://runtime-proxy.invalid:9000")
        self.assertEqual(child_env["ALL_PROXY"], "http://runtime-proxy.invalid:9000")
        self.assertEqual(child_env["NO_PROXY"], "")
        self.assertEqual(child_env["PENTX_NETWORK_PROXY"], "http://runtime-proxy.invalid:9000")
        self.assertEqual(child_env["TMPDIR"], child_env["PENTX_EXECUTION_WORKSPACE"])
        self.assertEqual(child_env["TEMP"], child_env["TMPDIR"])
        self.assertEqual(child_env["TMP"], child_env["TMPDIR"])
        self.assertFalse(Path(result.workspace).exists())

    def test_explicit_proxy_env_beats_host_proxy(self):
        script = "import json, os; print(json.dumps(dict(os.environ)))"
        with mock.patch.dict(
            os.environ,
            {
                "PATH": os.environ.get("PATH", ""),
                "HTTPS_PROXY": "http://host-https.invalid:8443",
            },
            clear=True,
        ):
            result = run_command(
                [sys.executable, "-c", script],
                env={"HTTP_PROXY": "http://explicit.invalid:3128"},
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        child_env = json.loads(result.stdout)
        self.assertEqual(child_env["PENTX_NETWORK_PROXY"], "http://explicit.invalid:3128")

    def test_explicit_workspace_is_preserved_after_run(self):
        workspace = self.root / "explicit-workspace"
        result = run_command(
            [sys.executable, "-c", "import os; open(os.path.join(os.environ['PENTX_EXECUTION_WORKSPACE'], 'out.txt'), 'w').write('ok'); print(os.environ['TMPDIR'])"],
            workspace=workspace,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(Path(result.workspace), workspace)
        self.assertTrue(workspace.is_dir())
        self.assertEqual((workspace / "out.txt").read_text(), "ok")
        self.assertEqual(result.stdout.strip(), str(workspace))

    def test_output_is_bounded_while_pipes_are_drained(self):
        script = (
            "import sys; "
            "sys.stdout.write('a' * 300000); sys.stdout.flush(); "
            "sys.stderr.write('b' * 300000); sys.stderr.flush()"
        )
        result = run_command(
            [sys.executable, "-c", script], output_limit_bytes=128
        )
        self.assertEqual(result.returncode, 0, result.stderr[:200])
        self.assertTrue(result.ok)
        self.assertTrue(result.stdout_truncated)
        self.assertTrue(result.stderr_truncated)
        self.assertTrue(result.output_truncated)
        self.assertEqual(len(result.stdout.encode()), 128)
        self.assertEqual(len(result.stderr.encode()), 128)
        self.assertTrue(result.to_dict()["output_truncated"])

    def test_nonzero_exit_and_legacy_tuple_adapter(self):
        result = run_command([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(7)"])
        self.assertEqual(result.returncode, 7)
        self.assertFalse(result.ok)
        self.assertEqual(result.stdout.strip(), "out")
        self.assertEqual(result.stderr.strip(), "err")
        stdout, stderr, returncode = run_legacy_command(
            [sys.executable, "-c", "import sys; print('legacy'); sys.exit(3)"]
        )
        self.assertEqual(returncode, 3)
        self.assertEqual(stdout.strip(), "legacy")
        self.assertEqual(stderr, "")

    @unittest.skipUnless(os.name == "posix", "process-group semantics require POSIX")
    def test_timeout_escalates_to_kill_and_cleans_descendants(self):
        workspace = self.root / "timeout-workspace"
        child_code = (
            "import signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "grandchild = subprocess.Popen([sys.executable, '-c', "
            "\"import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)\"])\n"
            "import os\n"
            "path = os.path.join(os.environ['PENTX_EXECUTION_WORKSPACE'], 'pids.txt')\n"
            "open(path, 'w').write(f'{os.getpid()} {grandchild.pid}')\n"
            "print('ready', flush=True)\n"
            "time.sleep(30)\n"
        )
        result = run_command(
            [sys.executable, "-c", child_code],
            timeout=1.0,
            terminate_grace_seconds=0.15,
            workspace=str(workspace),
        )
        self.assertTrue(result.timed_out)
        self.assertEqual(result.returncode, 124)
        self.assertIn("TIMEOUT after 1s", result.stderr)
        self.assertTrue(result.terminated)
        self.assertTrue(result.killed)
        self.assertTrue(result.reaped)
        self.assertFalse(result.ok)
        self.assertEqual(Path(result.workspace), workspace)
        pids = [int(value) for value in (workspace / "pids.txt").read_text().split()]
        deadline = time.monotonic() + 2.0
        while any(_pid_alive(pid) for pid in pids) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(any(_pid_alive(pid) for pid in pids), pids)

    def test_execution_request_is_frozen_and_validated(self):
        request = ExecutionRequest.from_command(
            ["echo", "hi"], timeout=2, env={"A": "1"}
        )
        self.assertEqual(request.argv, ("echo", "hi"))
        self.assertEqual(request.env["A"], "1")
        with self.assertRaises(Exception):
            request.timeout = 3
        with self.assertRaises(Exception):
            request.env["A"] = "2"


class _FakeExecutor:
    def __init__(self):
        self.calls = []
        self.rows = []
        self.registry = None
        self.engagement_modes = []

    def set_registry(self, registry):
        self.registry = registry

    def set_engagement_mode(self, mode):
        self.engagement_modes.append(mode)

    def findings(self):
        return list(self.rows)

    def execute(self, spec):
        self.calls.append(spec.action_id)
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=0,
            findings_after=0,
        )


class MissionAdaptiveExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def gate(self):
        return RiskGate(
            manager=RiskManager(),
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.out / "gate-audit.jsonl"),
            approval_ledger_path=str(self.out / "mission" / "approvals.jsonl"),
            mandate=fixture_mandate(),
            mandate_key=FIXTURE_KEY,
        )

    def controller(self, **overrides):
        values = {
            "target": "https://example.com",
            "out_dir": self.out,
            "goal": "RECON",
            "gate": self.gate(),
            "planner": Planner(ActionRegistry()),
            "executor": _FakeExecutor(),
            "interactive": False,
            "max_iterations": 1,
            "approve_plan": True,
        }
        values.update(overrides)
        controller = MissionController(**values)
        if getattr(controller.executor, "out_dir", None) is None:
            controller.executor.out_dir = controller.out_dir
        return controller

    def test_mission_persists_and_exposes_execution_selection(self):
        controller = self.controller(execution_profile=PROFILE_LOCAL_CONSTRAINED)
        state = controller.run()
        execution = state.metadata["execution"]
        self.assertEqual(execution["requested_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(execution["selected_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(execution["backend_name"], LOCAL_BACKEND_NAME)
        self.assertEqual(execution["assurance"], ASSURANCE_NON_SANDBOXED)
        self.assertFalse(execution["sandboxed"])
        metadata = controller.context.execution_metadata()
        self.assertEqual(metadata["execution_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(metadata["execution_backend"], LOCAL_BACKEND_NAME)
        self.assertEqual(metadata["execution_assurance"], ASSURANCE_NON_SANDBOXED)
        self.assertIs(metadata["execution_sandboxed"], False)
        persisted = MissionState.load(controller.state_path)
        self.assertEqual(persisted.metadata["execution"]["selected_profile"], PROFILE_LOCAL_CONSTRAINED)

    def test_resume_requires_matching_requested_execution_profile(self):
        controller = self.controller(execution_profile=PROFILE_AUTO)
        controller.run()
        original = MissionState.load(controller.state_path)

        resumed = self.controller(session=controller.session)
        loaded = resumed._load_state()
        self.assertEqual(loaded.metadata["execution"]["requested_profile"], PROFILE_AUTO)
        self.assertEqual(
            loaded.metadata["execution"]["selected_profile"], PROFILE_LOCAL_CONSTRAINED
        )

        conflicting = self.controller(
            session=controller.session,
            execution_profile=PROFILE_LOCAL_CONSTRAINED,
        )
        with self.assertRaisesRegex(ValueError, "execution_profile conflict"):
            conflicting._load_state()
        self.assertEqual(
            MissionState.load(controller.state_path).metadata["execution"],
            original.metadata["execution"],
        )

    def test_legacy_state_without_execution_metadata_adopts_selection(self):
        controller = self.controller(execution_profile=PROFILE_LOCAL_CONSTRAINED)
        controller.run()
        raw = json.loads(controller.state_path.read_text(encoding="utf-8"))
        raw["metadata"].pop("execution", None)
        controller.state_path.write_text(json.dumps(raw), encoding="utf-8")

        resumed = self.controller(session=controller.session)
        loaded = resumed._load_state()
        execution = loaded.metadata["execution"]
        self.assertEqual(execution["selected_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(execution["backend_name"], LOCAL_BACKEND_NAME)
        metadata = resumed.context.execution_metadata()
        self.assertEqual(metadata["execution_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(metadata["execution_backend"], LOCAL_BACKEND_NAME)
        self.assertIs(metadata["execution_sandboxed"], False)

    def test_tampered_execution_metadata_fails_closed(self):
        for tamper in (
            {"selected_profile": "isolated"},
            {"backend_name": "local-process-group", "selected_profile": "remote"},
            {},
        ):
            with self.subTest(tamper=tamper):
                out = self.out / f"tamper-{len(str(tamper))}-{tamper.get('selected_profile', 'empty')}"
                out.mkdir()
                controller = self.controller(out_dir=out)
                controller.run()
                raw = json.loads(controller.state_path.read_text(encoding="utf-8"))
                raw["metadata"]["execution"] = tamper
                controller.state_path.write_text(json.dumps(raw), encoding="utf-8")
                resumed = self.controller(out_dir=out, session=controller.session)
                with self.assertRaisesRegex(ValueError, "execution_profile conflict"):
                    resumed._load_state()

    def test_resume_branch_with_provided_state_validates_and_applies_selection(self):
        controller = self.controller(execution_profile=PROFILE_LOCAL_CONSTRAINED)
        controller.run()
        original = MissionState.load(controller.state_path)

        tampered = MissionState.load(controller.state_path)
        tampered.metadata["execution"]["selected_profile"] = PROFILE_ISOLATED
        resumed = self.controller(
            session=controller.session,
            execution_profile=PROFILE_LOCAL_CONSTRAINED,
        )
        with self.assertRaisesRegex(ValueError, "execution_profile conflict"):
            resumed.resume_branch("alice", "reviewed suspension", state=tampered)
        self.assertEqual(
            MissionState.load(controller.state_path).metadata["execution"],
            original.metadata["execution"],
        )

        state = resumed.resume_branch(
            "alice", "reviewed suspension", state=original
        )
        self.assertEqual(
            state.metadata["execution"]["selected_profile"],
            PROFILE_LOCAL_CONSTRAINED,
        )
        metadata = resumed.context.execution_metadata()
        self.assertEqual(metadata["execution_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(metadata["execution_backend"], LOCAL_BACKEND_NAME)
        self.assertEqual(metadata["execution_assurance"], ASSURANCE_NON_SANDBOXED)
        self.assertIs(metadata["execution_sandboxed"], False)


class AdaptiveExecutionCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def test_cli_forwards_execution_profile_and_defaults_auto(self):
        import pentx
        from types import SimpleNamespace

        fake_session = SimpleNamespace(session_id="session-1", workspace=str(self.out))
        for argv, expected in (
            (["pentx.py", "https://example.com", str(self.out)], "auto"),
            (
                [
                    "pentx.py",
                    "https://example.com",
                    str(self.out),
                    "--execution-profile",
                    "local_constrained",
                ],
                "local_constrained",
            ),
        ):
            with self.subTest(argv=argv):
                with mock.patch.object(sys, "argv", argv), mock.patch.object(
                    pentx, "resolve_session", return_value=fake_session
                ), mock.patch.object(pentx, "build_gate", return_value=object()), mock.patch.object(
                    pentx, "run_mission"
                ) as run_mission:
                    pentx.main()
                self.assertEqual(
                    run_mission.call_args.kwargs["execution_profile"], expected
                )

    def test_cli_rejects_unknown_execution_profile(self):
        import io
        from contextlib import redirect_stderr
        import pentx

        stderr = io.StringIO()
        with mock.patch.object(
            sys,
            "argv",
            [
                "pentx.py",
                "https://example.com",
                str(self.out),
                "--execution-profile",
                "host",
            ],
        ), redirect_stderr(stderr), mock.patch.object(pentx, "run_mission") as run_mission:
            with self.assertRaises(SystemExit) as caught:
                pentx.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("execution-profile", stderr.getvalue())
        run_mission.assert_not_called()

    def test_run_mission_forwards_execution_profile_to_controller(self):
        import pentx
        from types import SimpleNamespace

        controller = mock.Mock()
        controller.run.return_value = "state"
        session = SimpleNamespace(session_id="session-1", workspace=str(self.out))
        with mock.patch("mission.MissionController", return_value=controller) as cls:
            result = pentx.run_mission(
                "https://example.com",
                str(self.out),
                gate=object(),
                session=session,
                session_root=self.out / "sessions",
                execution_profile="local_constrained",
            )
        self.assertEqual(result, "state")
        self.assertEqual(cls.call_args.kwargs["execution_profile"], "local_constrained")


if __name__ == "__main__":
    unittest.main()
