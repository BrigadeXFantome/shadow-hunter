#!/usr/bin/env python3
"""Tests for the strict isolated container execution backend (E3a.2)."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))

import container_backend
import execution_backend as eb
from container_backend import (
    ContainerCleanupError,
    IsolatedContainerBackend,
    RuntimeCommandResult,
    RuntimeVerificationError,
    cleanup_blocked,
    detect_host_lsm,
    parse_runtime_info,
    reset_cleanup_state,
)
from execution_backend import (
    ContainerLimits,
    ExecutionAuthority,
    ExecutionRequest,
    LocalConstrainedBackend,
    backend_for_selection,
    execution_authority_scope,
    run_command,
    validate_execution_authority,
)
from host_capabilities import (
    ASSURANCE_OS_ISOLATED,
    ISOLATED_BACKEND_NAME,
    ExecutionProfileUnavailable,
    PROFILE_ISOLATED,
    probe_host_capabilities,
    select_execution_profile,
)
from runtime_contracts import ActorRef, BranchLease, ExecutionContext
from traffic_proxy import LocalTrafficProxy, ProxyDecision

DIGEST = "sha256:" + "a" * 64
IMAGE = "registry.example/pentx/tool@" + DIGEST
PODMAN_INFO = {
    "host": {
        "cgroupVersion": "v2",
        "security": {
            "rootless": True,
            "seccompEnabled": True,
            "apparmorEnabled": True,
            "selinuxEnabled": False,
        },
    },
    "version": {"Version": "5.2.0"},
}
DOCKER_INFO = {
    "ServerVersion": "27.1.0",
    "SecurityOptions": [
        "name=seccomp,profile=builtin",
        "name=apparmor",
        "name=rootless",
    ],
    "CgroupVersion": "2",
}


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def make_authority(now: datetime | None = None, **lease_overrides):
    current = now or datetime.now(timezone.utc)
    actor = ActorRef("operator-1", "operator")
    context = ExecutionContext(
        request_id="req-1",
        mission_id="mission-1",
        branch_id="branch-1",
        actor=actor,
        session_ref="session-1",
        mandate_id="mandate-1",
    )
    lease_values = {
        "lease_id": "lease-1",
        "mission_id": "mission-1",
        "branch_id": "branch-1",
        "holder": actor,
        "epoch": 1,
        "acquired_at": _iso(current - timedelta(minutes=1)),
        "expires_at": _iso(current + timedelta(hours=1)),
    }
    lease_values.update(lease_overrides)
    lease = BranchLease(**lease_values)
    return context, lease, actor


def make_request(
    *,
    argv=("echo", "hello"),
    context=None,
    lease=None,
    actor=None,
    action_id="action-1",
    approvals=True,
    **kwargs,
):
    if context is None or lease is None or actor is None:
        context_a, lease_a, actor_a = make_authority()
        context = context if context is not None else context_a
        lease = lease if lease is not None else lease_a
        actor = actor if actor is not None else actor_a
    if "workspace" not in kwargs:
        kwargs["workspace"] = None
    return ExecutionRequest(
        argv=argv,
        context=context,
        lease=lease,
        actor=actor,
        action_id=action_id,
        mandate_approved=approvals,
        scope_approved=approvals,
        gate_approved=approvals,
        budget_approved=approvals,
        **kwargs,
    )


class FakeRuntime:
    def __init__(
        self,
        runtime="podman",
        *,
        info=None,
        info_result=None,
        wait_stdout="0\n",
        wait_timed_out=False,
        wait_rc=0,
        logs_stdout="hello\n",
        logs_stderr="",
        logs_rc=0,
        logs_timed_out=False,
        create_rc=0,
        create_stdout="a" * 64,
        create_timed_out=False,
        start_rc=0,
        start_timed_out=False,
        stop_rc=0,
        stop_timed_out=False,
        kill_rc=0,
        rm_failures=0,
        ps_stdout="",
        ps_rc=0,
        on_create=None,
        on_wait=None,
        on_logs=None,
    ):
        self.runtime = runtime
        self.info = info
        self.info_result = info_result
        self.wait_stdout = wait_stdout
        self.wait_timed_out = wait_timed_out
        self.wait_rc = wait_rc
        self.logs_stdout = logs_stdout
        self.logs_stderr = logs_stderr
        self.logs_rc = logs_rc
        self.logs_timed_out = logs_timed_out
        self.create_rc = create_rc
        self.create_stdout = create_stdout
        self.create_timed_out = create_timed_out
        self.start_rc = start_rc
        self.start_timed_out = start_timed_out
        self.stop_rc = stop_rc
        self.stop_timed_out = stop_timed_out
        self.kill_rc = kill_rc
        self.rm_failures = rm_failures
        self.ps_stdout = ps_stdout
        self.ps_rc = ps_rc
        self.on_create = on_create
        self.on_wait = on_wait
        self.on_logs = on_logs
        self.calls = []
        self.create_argv = []
        self.runtime_envs = []
        self.rm_count = 0

    def run(self, argv, *, timeout, env, output_limit_bytes=1024 * 1024):
        self.calls.append(list(argv))
        self.runtime_envs.append(dict(env))
        cmd = argv[1] if len(argv) > 1 else ""
        if cmd == "info":
            if self.info_result is not None:
                return self.info_result
            payload = self.info
            if payload is None:
                payload = (
                    PODMAN_INFO if self.runtime == "podman" else DOCKER_INFO
                )
            return RuntimeCommandResult(
                returncode=0, stdout=json.dumps(payload), stderr=""
            )
        if cmd == "ps":
            return RuntimeCommandResult(
                returncode=self.ps_rc,
                stdout=self.ps_stdout,
                stderr="" if self.ps_rc == 0 else "ps failed",
            )
        if cmd == "create":
            self.create_argv = list(argv)
            if self.on_create is not None:
                self.on_create(argv)
            return RuntimeCommandResult(
                returncode=self.create_rc,
                stdout=self.create_stdout,
                stderr="" if self.create_rc == 0 else "create failed",
                timed_out=self.create_timed_out,
            )
        if cmd == "start":
            return RuntimeCommandResult(
                returncode=self.start_rc,
                stderr="" if self.start_rc == 0 else "start failed",
                timed_out=self.start_timed_out,
            )
        if cmd == "wait":
            if self.on_wait is not None:
                self.on_wait(argv)
            return RuntimeCommandResult(
                returncode=self.wait_rc,
                stdout=self.wait_stdout,
                stderr="" if self.wait_rc == 0 else "wait failed",
                timed_out=self.wait_timed_out,
            )
        if cmd == "logs":
            if self.on_logs is not None:
                self.on_logs(argv)
            return RuntimeCommandResult(
                returncode=self.logs_rc,
                stdout=self.logs_stdout,
                stderr=self.logs_stderr,
                timed_out=self.logs_timed_out,
            )
        if cmd == "stop":
            return RuntimeCommandResult(
                returncode=self.stop_rc,
                stderr="" if self.stop_rc == 0 else "stop failed",
                timed_out=self.stop_timed_out,
            )
        if cmd == "kill":
            return RuntimeCommandResult(
                returncode=self.kill_rc,
                stderr="" if self.kill_rc == 0 else "kill failed",
            )
        if cmd == "rm":
            self.rm_count += 1
            if self.rm_failures > 0:
                self.rm_failures -= 1
                return RuntimeCommandResult(returncode=1, stderr="rm failed")
            return RuntimeCommandResult(returncode=0)
        return RuntimeCommandResult(returncode=1, stderr=f"unexpected: {cmd}")


def _workspace_from_create(argv):
    for index, item in enumerate(argv):
        if item == "--mount" and index + 1 < len(argv):
            spec = argv[index + 1]
            if "target=/workspace" in spec:
                for part in spec.split(","):
                    if part.startswith("source="):
                        return Path(part[len("source=") :])
    raise AssertionError("workspace mount not found")


class ProxyPreflightFixture:
    def __init__(self, root: Path):
        self.runtime_dir = root / "proxy-runtime"
        self.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)
        self.socket_path = self.runtime_dir / "proxy.sock"
        self.helper_path = self.runtime_dir / "proxy-relay"
        self.helper_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(self.helper_path, 0o700)
        self.helper_sha256 = hashlib.sha256(self.helper_path.read_bytes()).hexdigest()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        self._listener.listen(8)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                self._listener.settimeout(0.05)
                connection, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                connection.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)
        for path in (self.socket_path, self.helper_path):
            try:
                path.unlink()
            except OSError:
                pass

    def config(self):
        import proxy_preflight

        return proxy_preflight.ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=self.runtime_dir,
            proxy_socket_path=self.socket_path,
            relay_helper_path=self.helper_path,
            relay_helper_sha256=self.helper_sha256,
            interactive=False,
        )


class ContainerBackendTestBase(unittest.TestCase):
    def setUp(self):
        reset_cleanup_state()
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.addCleanup(reset_cleanup_state)
        self.proxy_fixture = ProxyPreflightFixture(self.root)
        self.addCleanup(self.proxy_fixture.close)

    def backend(self, runner=None, **kwargs):
        runner = runner or FakeRuntime()
        env = kwargs.pop("env", None)
        if env is None:
            env = {
                "PENTX_ISOLATED_RUNTIME": "podman",
                "PENTX_ISOLATED_IMAGE": IMAGE,
                "PATH": "/nonexistent",
                "SECRET_TOKEN": "host-secret-must-not-leak",
            }
        proxy_preflight = kwargs.pop("proxy_preflight", self.proxy_fixture.config())
        return IsolatedContainerBackend(
            runtime=kwargs.pop("runtime", "podman"),
            image=kwargs.pop("image", IMAGE),
            runner=runner,
            env=env,
            proxy_preflight=proxy_preflight,
            **kwargs,
        )


class RuntimeVerificationTests(ContainerBackendTestBase):
    def test_valid_podman_and_docker_profiles(self):
        self.assertEqual(parse_runtime_info(PODMAN_INFO, "podman")["rootless"], True)
        parsed = parse_runtime_info(DOCKER_INFO, "docker")
        self.assertEqual(parsed["cgroup_version"], "v2")
        self.assertTrue(parsed["apparmor"])

    def test_host_lsm_enablement_covers_rootless_runtime_reporting_gap(self):
        podman_info = {
            "host": {
                "cgroupVersion": "v2",
                "security": {
                    "rootless": True,
                    "seccompEnabled": True,
                    "apparmorEnabled": False,
                    "selinuxEnabled": False,
                },
            },
            "version": {"Version": "5.8.4"},
        }
        parsed = parse_runtime_info(
            podman_info, "podman", host_lsm={"apparmor": True, "selinux": False}
        )
        self.assertEqual(parsed["lsm_source"], "host")
        self.assertTrue(parsed["host_apparmor"])
        self.assertFalse(parsed["apparmor"])
        docker_info = {
            "SecurityOptions": ["name=rootless", "name=seccomp,profile=builtin"],
            "CgroupVersion": "2",
        }
        parsed = parse_runtime_info(
            docker_info, "docker", host_lsm={"apparmor": False, "selinux": True}
        )
        self.assertEqual(parsed["lsm_source"], "host")
        self.assertTrue(parsed["host_selinux"])
        with self.assertRaises(RuntimeVerificationError):
            parse_runtime_info(
                podman_info,
                "podman",
                host_lsm={"apparmor": False, "selinux": False},
            )
        with self.assertRaises(RuntimeVerificationError):
            parse_runtime_info(podman_info, "podman", host_lsm={"apparmor": "yes"})

    def test_detect_host_lsm_reads_kernel_facts(self):
        sys_root = self.root / "sys"
        apparmor_dir = sys_root / "module" / "apparmor" / "parameters"
        selinux_dir = sys_root / "fs" / "selinux"
        apparmor_dir.mkdir(parents=True)
        selinux_dir.mkdir(parents=True)
        (apparmor_dir / "enabled").write_text("Y\n", encoding="utf-8")
        (selinux_dir / "enforce").write_text("1\n", encoding="utf-8")
        self.assertEqual(
            detect_host_lsm(sys_root), {"apparmor": True, "selinux": True}
        )
        (apparmor_dir / "enabled").write_text("N\n", encoding="utf-8")
        (selinux_dir / "enforce").write_text("invalid\n", encoding="utf-8")
        self.assertEqual(
            detect_host_lsm(sys_root), {"apparmor": False, "selinux": False}
        )
        self.assertEqual(
            detect_host_lsm(self.root / "missing"),
            {"apparmor": False, "selinux": False},
        )

    def test_backend_uses_host_lsm_fallback_for_rootless_info(self):
        podman_info = {
            "host": {
                "cgroupVersion": "v2",
                "security": {
                    "rootless": True,
                    "seccompEnabled": True,
                    "apparmorEnabled": False,
                    "selinuxEnabled": False,
                },
            }
        }
        backend = self.backend(
            runner=FakeRuntime(info=podman_info),
            host_lsm={"apparmor": True, "selinux": False},
        )
        self.assertEqual(backend.runtime_info["lsm_source"], "host")
        with self.assertRaisesRegex(
            ExecutionProfileUnavailable, "AppArmor or SELinux"
        ):
            self.backend(
                runner=FakeRuntime(info=podman_info),
                host_lsm={"apparmor": False, "selinux": False},
            )
        with self.assertRaisesRegex(ValueError, "host_lsm must be a mapping"):
            self.backend(runner=FakeRuntime(), host_lsm=["apparmor"])

    def test_runtime_info_requirements_fail_closed(self):
        cases = [
            ("podman", {"host": {"security": {"rootless": False, "seccompEnabled": True, "apparmorEnabled": True}, "cgroupVersion": "v2"}}),
            ("podman", {"host": {"security": {"rootless": True, "seccompEnabled": False, "apparmorEnabled": True}, "cgroupVersion": "v2"}}),
            ("podman", {"host": {"security": {"rootless": True, "seccompEnabled": True, "apparmorEnabled": False, "selinuxEnabled": False}, "cgroupVersion": "v2"}}),
            ("podman", {"host": {"security": {"rootless": True, "seccompEnabled": True, "apparmorEnabled": True}, "cgroupVersion": "v1"}}),
            ("docker", {"SecurityOptions": ["name=seccomp,profile=builtin"], "CgroupVersion": "2"}),
        ]
        for runtime, info in cases:
            with self.subTest(runtime=runtime, info=info):
                with self.assertRaises(RuntimeVerificationError):
                    parse_runtime_info(info, runtime)

    def test_backend_requires_explicit_approval_and_digest(self):
        with self.assertRaisesRegex(ExecutionProfileUnavailable, "not approved"):
            IsolatedContainerBackend(
                runner=FakeRuntime(),
                env={"PATH": "/nonexistent"},
            )
        with self.assertRaisesRegex(ExecutionProfileUnavailable, "digest-pinned"):
            IsolatedContainerBackend(
                runner=FakeRuntime(),
                env={
                    "PENTX_ISOLATED_RUNTIME": "podman",
                    "PENTX_ISOLATED_IMAGE": "alpine:latest",
                },
            )
        with self.assertRaisesRegex(ExecutionProfileUnavailable, "not approved"):
            IsolatedContainerBackend(
                runner=FakeRuntime(),
                env={
                    "PENTX_ISOLATED_RUNTIME": "runc",
                    "PENTX_ISOLATED_IMAGE": IMAGE,
                },
            )

    def test_runtime_info_failure_raises_unavailable(self):
        runner = FakeRuntime(
            info_result=RuntimeCommandResult(returncode=1, stderr="daemon down")
        )
        with self.assertRaisesRegex(ExecutionProfileUnavailable, "verification failed"):
            self.backend(runner=runner)

    def test_default_runner_requires_runtime_executable(self):
        with self.assertRaisesRegex(ExecutionProfileUnavailable, "not found"):
            IsolatedContainerBackend(
                runtime="podman",
                image=IMAGE,
                env={
                    "PENTX_ISOLATED_RUNTIME": "podman",
                    "PENTX_ISOLATED_IMAGE": IMAGE,
                    "PATH": str(self.root),
                },
            )

    def test_approved_runtime_requires_verified_capabilities_in_probe(self):
        runtime_bin = self.root / "podman"
        runtime_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        runtime_bin.chmod(0o755)
        caps = probe_host_capabilities(
            environ={
                "PATH": str(self.root),
                "PENTX_ISOLATED_RUNTIME": "podman",
                "PENTX_ISOLATED_IMAGE": IMAGE,
            },
            platform="linux",
            search_path=str(self.root),
        )
        self.assertTrue(caps.isolated_backend_available)
        selection = select_execution_profile("auto", caps)
        self.assertEqual(selection.selected_profile, PROFILE_ISOLATED)
        self.assertEqual(selection.assurance, ASSURANCE_OS_ISOLATED)
        self.assertEqual(selection.backend_name, ISOLATED_BACKEND_NAME)

        termux_caps = probe_host_capabilities(
            environ={
                "PATH": str(self.root),
                "TERMUX_VERSION": "0.118",
                "PENTX_ISOLATED_RUNTIME": "podman",
                "PENTX_ISOLATED_IMAGE": IMAGE,
            },
            platform="linux",
            search_path=str(self.root),
        )
        self.assertFalse(termux_caps.isolated_backend_available)
        self.assertEqual(
            select_execution_profile("auto", termux_caps).selected_profile,
            "local_constrained",
        )


class IsolatedBackendRunTests(ContainerBackendTestBase):
    def test_strict_flags_labels_mounts_env_and_evidence(self):
        artifact_source = self.root / "input.txt"
        artifact_source.write_text("fixture", encoding="utf-8")
        workspace = self.root / "work"
        workspace.mkdir()
        runner = FakeRuntime(logs_stdout="hello out\n", logs_stderr="hello err\n")

        def on_create(argv):
            parsed = _workspace_from_create(argv)
            (parsed / "result.txt").write_text("artifact", encoding="utf-8")

        runner.on_create = on_create
        backend = self.backend(runner=runner)
        request = make_request(
            argv=("tool", "--flag", "value"),
            workspace=workspace,
            input_artifacts=[artifact_source],
            env={"CUSTOM_VALUE": "explicit", "PENTX_FAKE_FIXTURE": "visible"},
            limits=ContainerLimits(
                cpus=0.5,
                memory_bytes=64 * 1024 * 1024,
                pids_limit=32,
                cpu_timeout_seconds=10.0,
                open_files=64,
                artifact_count=4,
                artifact_bytes=1024,
            ),
        )
        result = backend.run(request)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.ok)
        self.assertEqual(result.backend, "isolated-container")
        self.assertEqual(result.profile, PROFILE_ISOLATED)
        self.assertEqual(result.assurance, "os-isolated")
        self.assertEqual(result.runtime, "podman")
        self.assertEqual(result.image_digest, DIGEST)
        self.assertEqual(result.container_id, "a" * 64)
        self.assertTrue(result.cleanup_ok)
        self.assertFalse(result.incomplete)
        self.assertEqual(result.stdout, "hello out\n")
        self.assertEqual(result.stderr, "hello err\n")
        self.assertEqual(result.artifact_count, 1)
        self.assertEqual(result.artifact_bytes, len("artifact"))
        self.assertRegex(result.evidence_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(result.correlation["mission_id"], "mission-1")
        self.assertEqual(result.correlation["lease_epoch"], 1)
        self.assertEqual(result.to_dict()["image_digest"], DIGEST)

        create = runner.create_argv
        self.assertEqual(create[0], "podman")
        self.assertEqual(create[1], "create")
        for flag in (
            "--pull=never",
            "--read-only",
            "--network=none",
            "--cap-drop=ALL",
        ):
            self.assertIn(flag, create)
        self.assertEqual(
            create[create.index("--security-opt") + 1],
            "no-new-privileges:true",
        )
        user = create[create.index("--user") + 1]
        self.assertFalse(user in ("0", "0:0"))
        self.assertEqual(create[create.index("--pids-limit") + 1], "32")
        self.assertEqual(create[create.index("--memory") + 1], str(64 * 1024 * 1024))
        self.assertEqual(create[create.index("--cpus") + 1], "0.5")
        self.assertIn("nofile=64:64", create)
        self.assertTrue(
            create[create.index("--tmpfs") + 1].startswith("/tmp:rw,noexec,nosuid,nodev,size=")
        )
        self.assertEqual(
            create[create.index("--entrypoint") + 1],
            "/run/pentx/proxy-relay",
        )
        mounts = [
            create[index + 1]
            for index, value in enumerate(create)
            if value == "--mount"
        ]
        self.assertIn(f"type=bind,source={workspace.resolve()},target=/workspace", mounts)
        self.assertIn(
            f"type=bind,source={artifact_source.resolve()},target=/inputs/0,readonly",
            mounts,
        )
        self.assertIn(
            f"type=bind,source={self.proxy_fixture.socket_path.resolve()},"
            "target=/run/pentx/proxy.sock,readonly",
            mounts,
        )
        self.assertIn(
            f"type=bind,source={self.proxy_fixture.helper_path.resolve()},"
            "target=/run/pentx/proxy-relay,readonly",
            mounts,
        )
        labels = [
            create[index + 1]
            for index, value in enumerate(create)
            if value == "--label"
        ]
        self.assertIn("pentx.managed=true", labels)
        self.assertIn("pentx.mission_id=mission-1", labels)
        self.assertIn("pentx.branch_id=branch-1", labels)
        self.assertIn("pentx.actor_id=operator-1", labels)
        self.assertIn("pentx.action_id=action-1", labels)
        self.assertIn("pentx.lease_id=lease-1", labels)
        self.assertIn("pentx.lease_epoch=1", labels)
        self.assertIn("pentx.image=" + DIGEST, labels)
        envs = [
            create[index + 1]
            for index, value in enumerate(create)
            if value == "--env"
        ]
        self.assertIn("CUSTOM_VALUE=explicit", envs)
        self.assertIn("PENTX_FAKE_FIXTURE=visible", envs)
        self.assertIn("HOME=/tmp", envs)
        self.assertIn("HTTPS_PROXY=http://127.0.0.1:18080", envs)
        self.assertIn("ALL_PROXY=http://127.0.0.1:18080", envs)
        self.assertIn("PENTX_NETWORK_PROXY=http://127.0.0.1:18080", envs)
        self.assertIn("NO_PROXY=", envs)
        self.assertIn("no_proxy=", envs)
        self.assertNotIn("SECRET_TOKEN=host-secret-must-not-leak", envs)
        self.assertTrue(any(value.startswith("HOME=") for value in envs))
        self.assertIn(IMAGE, create)
        image_index = create.index(IMAGE)
        self.assertEqual(
            create[image_index + 1 :],
            [
                "--bind",
                "127.0.0.1",
                "--port",
                "18080",
                "--unix-socket",
                "/run/pentx/proxy.sock",
                "--idle-timeout",
                "11",
                "--failure-exit-code",
                "125",
                "--",
                "tool",
                "--flag",
                "value",
            ],
        )
        self.assertEqual(runner.rm_count, 1)
        for runtime_env in runner.runtime_envs:
            self.assertNotIn("SECRET_TOKEN", runtime_env)
        self.assertEqual(runner.calls[-1][1], "rm")

    def test_preflight_without_relay_materials_fails_closed(self):
        class AllowedPreflight:
            action = "use_existing"
            allowed = True
            selected_profile = PROFILE_ISOLATED
            proxy_socket = ""
            relay_helper = ""
            relay_helper_sha256 = ""

            def evaluate(self, **kwargs):
                return self

        runner = FakeRuntime()
        result = self.backend(runner=runner, proxy_preflight=AllowedPreflight()).run(
            make_request()
        )
        self.assertEqual(result.returncode, 126)
        self.assertTrue(result.policy_blocked)
        self.assertTrue(result.cleanup_ok)
        self.assertIn("relay", result.error)
        self.assertEqual(runner.create_argv, [])

    def test_relay_failure_marker_fails_closed(self):
        runner = FakeRuntime(
            wait_stdout="125\n",
            logs_stderr=(
                "PENTX_PROXY_RELAY_FAILURE: unix_socket_lost: "
                "host proxy socket unavailable (ConnectionRefusedError)\n"
            ),
        )
        result = self.backend(runner=runner).run(make_request())
        self.assertEqual(result.returncode, 125)
        self.assertTrue(result.policy_blocked)
        self.assertTrue(result.incomplete)
        self.assertFalse(result.ok)
        self.assertIn("proxy relay failed closed", result.error)
        self.assertTrue(result.cleanup_ok)
        self.assertEqual(runner.calls[-1][1], "rm")

    def test_lease_expiry_during_wait_stops_container(self):
        class BlockingWaitRuntime(FakeRuntime):
            def run(self, argv, *, timeout, env, output_limit_bytes=1024 * 1024):
                if len(argv) > 1 and argv[1] == "wait":
                    self.calls.append(list(argv))
                    self.runtime_envs.append(dict(env))
                    time.sleep(min(float(timeout), 0.3))
                    return RuntimeCommandResult(
                        returncode=1,
                        stderr="wait timed out",
                        timed_out=True,
                    )
                return super().run(
                    argv,
                    timeout=timeout,
                    env=env,
                    output_limit_bytes=output_limit_bytes,
                )

        runner = BlockingWaitRuntime()
        current = datetime.now(timezone.utc)
        context, actor = make_authority()[0], make_authority()[2]
        short_lease = BranchLease(
            lease_id="lease-short",
            mission_id="mission-1",
            branch_id="branch-1",
            holder=actor,
            epoch=1,
            acquired_at=_iso(current - timedelta(minutes=1)),
            expires_at=_iso(current + timedelta(milliseconds=350)),
        )
        result = self.backend(runner=runner).run(
            make_request(
                context=context,
                lease=short_lease,
                actor=actor,
                timeout=3.0,
                limits=ContainerLimits(cpu_timeout_seconds=3.0),
            )
        )
        self.assertEqual(result.returncode, 126)
        self.assertTrue(result.policy_blocked)
        self.assertTrue(result.incomplete)
        self.assertTrue(result.terminated)
        self.assertFalse(result.timed_out)
        self.assertIn("during execution", result.error)
        self.assertIn("stop", [call[1] for call in runner.calls])
        self.assertTrue(result.cleanup_ok)
        self.assertEqual(runner.calls[-1][1], "rm")

    def test_requires_complete_active_authority_before_create(self):
        runner = FakeRuntime()
        backend = self.backend(runner=runner)

        missing = ExecutionRequest(argv=("echo", "ok"))
        result = backend.run(missing)
        self.assertEqual(result.returncode, 126)
        self.assertTrue(result.policy_blocked)
        self.assertIn("authority", result.error)
        self.assertEqual(runner.create_argv, [])

        context, lease, actor = make_authority()
        expired_lease = BranchLease(
            lease_id="lease-old",
            mission_id="mission-1",
            branch_id="branch-1",
            holder=actor,
            epoch=1,
            acquired_at=_iso(datetime.now(timezone.utc) - timedelta(hours=2)),
            expires_at=_iso(datetime.now(timezone.utc) - timedelta(hours=1)),
        )
        expired = ExecutionRequest(
            argv=("echo", "ok"),
            context=context,
            lease=expired_lease,
            actor=actor,
            action_id="action-1",
            mandate_approved=True,
            scope_approved=True,
            gate_approved=True,
            budget_approved=True,
        )
        result = backend.run(expired)
        self.assertEqual(result.returncode, 126)
        self.assertTrue(result.policy_blocked)
        self.assertIn("expired", result.error)
        self.assertEqual(runner.create_argv, [])

        no_approval = make_request(approvals=False)
        result = backend.run(no_approval)
        self.assertEqual(result.returncode, 126)
        self.assertTrue(result.policy_blocked)
        self.assertIn("approved", result.error)
        self.assertEqual(runner.create_argv, [])

    def test_authority_shape_mismatch_is_rejected(self):
        context, lease, actor = make_authority()
        with self.assertRaises(ValueError):
            ExecutionRequest(
                argv=("echo", "ok"),
                context=context,
                lease=lease,
                actor=ActorRef("other-actor", "operator"),
                action_id="action-1",
            )
        with self.assertRaises(ValueError):
            validate_execution_authority(make_request(action_id="bad action"))
        with self.assertRaises(ValueError):
            make_request(action_id="bad action")

    def test_authority_is_revalidated_near_completion(self):
        context, lease, actor = make_authority()
        backend = self.backend(runner=FakeRuntime())
        current = datetime.now(timezone.utc)
        context_expiring = ExecutionContext(
            request_id="req-1",
            mission_id="mission-1",
            branch_id="branch-1",
            actor=actor,
            session_ref="session-1",
            mandate_id="mandate-1",
        )
        short_lease = BranchLease(
            lease_id="lease-short",
            mission_id="mission-1",
            branch_id="branch-1",
            holder=actor,
            epoch=1,
            acquired_at=_iso(current - timedelta(minutes=1)),
            expires_at=_iso(current + timedelta(hours=1)),
        )
        times = [
            current,
            current,
            current + timedelta(hours=2),
        ]

        def clock():
            return times.pop(0) if times else current + timedelta(hours=2)

        backend._clock = clock
        request = make_request(
            context=context_expiring,
            lease=short_lease,
            actor=actor,
        )
        result = backend.run(request)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.ok)
        self.assertTrue(result.incomplete)
        self.assertIn("authority", result.error)
        self.assertIn("completion", result.error)
        self.assertTrue(result.cleanup_ok)

    def test_timeout_stops_then_kills_when_stop_fails(self):
        runner = FakeRuntime(wait_timed_out=True, stop_rc=1, kill_rc=0)
        backend = self.backend(runner=runner)
        request = make_request(
            timeout=1.0,
            terminate_grace_seconds=0.2,
            limits=ContainerLimits(cpu_timeout_seconds=1.0),
        )
        result = backend.run(request)
        self.assertEqual(result.returncode, 124)
        self.assertTrue(result.timed_out)
        self.assertTrue(result.terminated)
        self.assertTrue(result.killed)
        self.assertIn("TIMEOUT", result.stderr)
        commands = [call[1] for call in runner.calls]
        self.assertIn("stop", commands)
        self.assertIn("kill", commands)
        self.assertEqual(runner.calls[-1][1], "rm")
        self.assertTrue(result.cleanup_ok)

    def test_timeout_stop_success_does_not_kill(self):
        runner = FakeRuntime(wait_timed_out=True, stop_rc=0)
        backend = self.backend(runner=runner)
        result = backend.run(
            make_request(timeout=1.0, limits=ContainerLimits(cpu_timeout_seconds=1.0))
        )
        self.assertEqual(result.returncode, 124)
        self.assertTrue(result.terminated)
        self.assertFalse(result.killed)
        self.assertNotIn("kill", [call[1] for call in runner.calls])

    def test_cleanup_failure_blocks_new_starts_until_reset(self):
        runner = FakeRuntime(rm_failures=1)
        backend = self.backend(runner=runner)
        first = backend.run(make_request())
        self.assertEqual(first.returncode, 0)
        self.assertFalse(first.ok)
        self.assertFalse(first.cleanup_ok)
        self.assertTrue(first.incomplete)
        self.assertIn("cleanup", first.error)
        self.assertTrue(cleanup_blocked())

        second = backend.run(make_request())
        self.assertEqual(second.returncode, 126)
        self.assertTrue(second.policy_blocked)
        self.assertIn("cleanup failure", second.error)
        self.assertEqual(len(runner.calls), len(runner.calls))
        self.assertEqual(
            [call[1] for call in runner.calls].count("create"), 1
        )

        reset_cleanup_state()
        self.assertFalse(cleanup_blocked())
        third = backend.run(make_request())
        self.assertTrue(third.ok)

    def test_startup_reconciliation_removes_orphans_but_not_active(self):
        old_pid = 99999999
        runner = FakeRuntime(
            ps_stdout=(
                f"orphan111|pentx.managed=true,pentx.owner_pid={old_pid}\n"
                f"live222|pentx.managed=true,pentx.owner_pid={os.getpid()}\n"
            )
        )
        backend = self.backend(runner=runner)
        result = backend.run(make_request())
        self.assertTrue(result.ok, result.error)
        rm_calls = [call for call in runner.calls if call[1] == "rm"]
        self.assertTrue(any("orphan111" in call for call in rm_calls))
        self.assertFalse(any("live222" in call for call in rm_calls))
        self.assertTrue(any("orphan111" in call for call in rm_calls))
        self.assertIn("a" * 64, rm_calls[-1])

    def test_reconciliation_failure_fails_closed(self):
        runner = FakeRuntime(ps_rc=1)
        backend = self.backend(runner=runner)
        result = backend.run(make_request())
        self.assertEqual(result.returncode, 1)
        self.assertTrue(result.incomplete)
        self.assertIn("reconciliation", result.error)
        self.assertNotIn("create", [call[1] for call in runner.calls])

    def test_orphan_cleanup_failure_blocks_new_starts(self):
        runner = FakeRuntime(
            ps_stdout="orphan111|pentx.managed=true\n",
            rm_failures=1,
        )
        backend = self.backend(runner=runner)
        result = backend.run(make_request())
        self.assertEqual(result.returncode, 1)
        self.assertTrue(cleanup_blocked())
        self.assertNotIn("create", [call[1] for call in runner.calls])

    def test_sensitive_env_and_host_env_are_blocked_or_excluded(self):
        runner = FakeRuntime()
        backend = self.backend(runner=runner)
        for env in (
            {"AWS_SECRET_ACCESS_KEY": "value"},
            {"CUSTOM_VALUE": "password=supersecret"},
        ):
            with self.subTest(env=env):
                result = backend.run(make_request(env=env))
                self.assertEqual(result.returncode, 126)
                self.assertTrue(result.policy_blocked)
                self.assertEqual(runner.create_argv, [])
        self.assertNotIn("host-secret-must-not-leak", str(runner.calls))

    def test_sensitive_and_traversing_artifacts_are_rejected(self):
        runner = FakeRuntime()
        backend = self.backend(runner=runner)
        link = self.root / "link.txt"
        link.symlink_to("/etc/hosts")
        outside = self.root / "outside.txt"
        outside.write_text("x", encoding="utf-8")
        workspace = self.root / "work"
        workspace.mkdir()
        for artifacts in (
            ["relative/path.txt"],
            [str(self.root / ".." / "outside.txt")],
        ):
            with self.subTest(artifacts=artifacts):
                with self.assertRaises(ValueError):
                    make_request(
                        workspace=workspace,
                        input_artifacts=artifacts,
                    )
        for artifacts in (["/etc/hosts"], [str(link)]):
            with self.subTest(artifacts=artifacts):
                result = backend.run(
                    make_request(
                        workspace=workspace,
                        input_artifacts=artifacts,
                    )
                )
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.cleanup_ok)
                self.assertEqual(runner.create_argv, [])
        result = backend.run(make_request(workspace=workspace))
        self.assertTrue(result.ok)

    def test_workspace_and_cwd_must_stay_inside_workspace(self):
        runner = FakeRuntime()
        backend = self.backend(runner=runner)
        result = backend.run(make_request(workspace="/"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("root", result.error)
        workspace = self.root / "work"
        workspace.mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        result = backend.run(
            make_request(workspace=workspace, cwd=str(outside))
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("cwd", result.error)
        nested = workspace / "nested"
        nested.mkdir()
        other = FakeRuntime()
        result = self.backend(runner=other).run(
            make_request(workspace=workspace, cwd=str(nested))
        )
        self.assertTrue(result.ok)
        self.assertIn(
            f"type=bind,source={workspace.resolve()},target=/workspace",
            other.create_argv,
        )
        self.assertIn("/workspace/nested", other.create_argv)

    def test_artifact_limits_fail_closed(self):
        workspace = self.root / "work"
        workspace.mkdir()
        runner = FakeRuntime()

        def on_create(argv):
            path = _workspace_from_create(argv)
            (path / "a.txt").write_text("x", encoding="utf-8")
            (path / "b.txt").write_text("y", encoding="utf-8")

        runner.on_create = on_create
        backend = self.backend(runner=runner)
        result = backend.run(
            make_request(
                workspace=workspace,
                limits=ContainerLimits(artifact_count=1, artifact_bytes=100),
            )
        )
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.ok)
        self.assertTrue(result.limit_exceeded)
        self.assertTrue(result.incomplete)
        self.assertIn("artifact", result.error)
        self.assertTrue(result.cleanup_ok)

    def test_artifact_symlink_is_rejected(self):
        workspace = self.root / "work"
        workspace.mkdir()
        runner = FakeRuntime()

        def on_create(argv):
            path = _workspace_from_create(argv)
            (path / "escape").symlink_to("/etc/hosts")

        runner.on_create = on_create
        result = self.backend(runner=runner).run(
            make_request(workspace=workspace)
        )
        self.assertTrue(result.limit_exceeded)
        self.assertIn("symlinks", result.error)

    def test_outputs_are_redacted_and_bounded(self):
        secret = "password=supersecret-value"
        runner = FakeRuntime(
            logs_stdout=secret + "\n" + "a" * 500,
            logs_stderr="token=ghp_" + "x" * 36 + "\n" + "b" * 200,
        )
        backend = self.backend(runner=runner)
        result = backend.run(make_request(output_limit_bytes=64))
        self.assertNotIn("supersecret-value", result.stdout)
        self.assertNotIn("ghp_", result.stderr)
        self.assertIn("[REDACTED]", result.stdout)
        self.assertLessEqual(len(result.stdout.encode()), 64)
        self.assertLessEqual(len(result.stderr.encode()), 64)
        self.assertTrue(result.stdout_truncated)
        self.assertTrue(result.stderr_truncated)
        self.assertTrue(result.redaction_applied)
        self.assertTrue(result.ok)

    def test_logs_failure_is_incomplete_but_still_cleans_up(self):
        runner = FakeRuntime(logs_rc=1)
        result = self.backend(runner=runner).run(make_request())
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.ok)
        self.assertTrue(result.incomplete)
        self.assertIn("logs", result.error)
        self.assertEqual(runner.calls[-1][1], "rm")
        self.assertTrue(result.cleanup_ok)

    def test_run_command_authority_scope_and_isolation(self):
        runner = FakeRuntime(logs_stdout="scoped\n")
        backend = self.backend(runner=runner)
        context, lease, actor = make_authority()
        token = eb._ACTIVE_BACKEND.set(backend)
        try:
            authority = ExecutionAuthority(
                context=context,
                lease=lease,
                actor=actor,
                action_id="action-1",
                mandate_approved=True,
                scope_approved=True,
                gate_approved=True,
                budget_approved=True,
            )
            with execution_authority_scope(authority):
                result = run_command(("echo", "scoped"))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.stdout, "scoped\n")
            second = run_command(("echo", "explicit"), authority=authority)
            self.assertTrue(second.ok, second.error)
        finally:
            eb._ACTIVE_BACKEND.reset(token)
        self.assertEqual([call[1] for call in runner.calls].count("create"), 2)

    def test_local_backend_is_unchanged_for_auto_unavailable(self):
        local = LocalConstrainedBackend()
        self.assertEqual(local.profile, "local_constrained")
        self.assertEqual(local.assurance, "non-sandboxed")


class _IntegrationTargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = ("relay-target:" + self.path).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class _IntegrationTargetServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _IntegrationRelayPolicy:
    def __init__(self, allowed_port: int):
        self.allowed_port = int(allowed_port)

    def evaluate(self, request):
        allowed = (
            request.host == "127.0.0.1"
            and int(request.port) == self.allowed_port
            and str(request.protocol).lower() == "http"
            and str(request.method).upper() in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
        )
        return ProxyDecision(
            allowed=allowed,
            canonical_host=request.host,
            pinned_ip="127.0.0.1" if allowed else "",
            reason_code="scope_allowed" if allowed else "out_of_scope",
            reason=(
                "target is inside the integration allowlist"
                if allowed
                else "target is outside the integration allowlist"
            ),
            scope_version=1,
            scope_version_hash="a" * 64,
            scope_policy_hash="b" * 64,
            policy_hash="c" * 64,
            mission_id="mission-1",
            branch_id="branch-1",
            action_id=str(getattr(request, "action_id", "") or "action-1"),
            request_id=str(getattr(request, "request_id", "") or "req-1"),
            actor=str(request.actor or "operator-1"),
        )

    def recheck(self, decision):
        return True


@unittest.skipUnless(
    os.environ.get("PENTX_CONTAINER_TESTS") == "1",
    "set PENTX_CONTAINER_TESTS=1 with a verified rootless runtime and pinned image",
)
class ContainerIntegrationTests(ContainerBackendTestBase):
    """Opt-in tests against a real verified rootless Podman/Docker runtime."""

    def setUp(self):
        super().setUp()
        self.runtime_name = os.environ.get("PENTX_ISOLATED_RUNTIME", "").strip()
        self.image_ref = os.environ.get("PENTX_ISOLATED_IMAGE", "").strip()
        if self.runtime_name not in ("podman", "docker") or not self.image_ref:
            self.skipTest(
                "PENTX_ISOLATED_RUNTIME and PENTX_ISOLATED_IMAGE are required"
            )
        workspace = tempfile.mkdtemp(prefix="pentx-container-it-")
        self.addCleanup(lambda: __import__("shutil").rmtree(workspace, ignore_errors=True))
        self.workspace = Path(workspace)
        self.relay_runtime_dir = self.root / "relay-runtime"
        self.relay_runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.relay_runtime_dir, 0o700)
        self.relay_socket_path = self.relay_runtime_dir / "proxy.sock"
        configured_helper = os.environ.get("PENTX_PROXY_RELAY_HELPER", "").strip()
        self.relay_helper_path = (
            Path(configured_helper)
            if configured_helper
            else SCRIPTS / "lib" / "container_proxy_relay.py"
        )
        self.assertTrue(
            self.relay_helper_path.is_file(),
            "relay helper is missing",
        )
        actual_pin = hashlib.sha256(
            self.relay_helper_path.read_bytes()
        ).hexdigest()
        expected_pin = os.environ.get("PENTX_PROXY_RELAY_SHA256", "").strip().lower()
        if expected_pin.startswith("sha256:"):
            expected_pin = expected_pin[len("sha256:") :]
        if expected_pin:
            self.assertEqual(
                expected_pin,
                actual_pin,
                "relay helper does not match PENTX_PROXY_RELAY_SHA256 pin",
            )
        self.relay_helper_sha256 = expected_pin or actual_pin
        self.relay_evidence_path = self.root / "relay-evidence" / "network.jsonl"
        self.target_server = _IntegrationTargetServer(
            ("127.0.0.1", 0), _IntegrationTargetHandler
        )
        self.target_port = int(self.target_server.server_address[1])
        self.target_thread = threading.Thread(
            target=self.target_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.target_thread.start()

        def stop_target():
            self.target_server.shutdown()
            self.target_server.server_close()
            self.target_thread.join(timeout=2.0)

        self.addCleanup(stop_target)
        self.real_proxy = LocalTrafficProxy(
            self.relay_evidence_path,
            mission_id="mission-1",
            branch_id="branch-1",
            policy=_IntegrationRelayPolicy(self.target_port),
            actor="operator-1",
            action_id="action-1",
            request_id="req-1",
            scope_version=1,
            scope_version_hash="a" * 64,
            rate_limit_per_second=1000.0,
            rate_burst=100,
            max_concurrency=8,
            connect_timeout=2.0,
            io_timeout=5.0,
            unix_socket_path=self.relay_socket_path,
        )
        self.real_proxy.start()

        def stop_proxy():
            try:
                self.real_proxy.stop()
            except Exception:
                pass

        self.addCleanup(stop_proxy)
        import proxy_preflight

        self.real_preflight = proxy_preflight.ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=self.relay_runtime_dir,
            proxy_socket_path=self.relay_socket_path,
            relay_helper_path=self.relay_helper_path,
            relay_helper_sha256=self.relay_helper_sha256,
            interactive=False,
        )
        self.real_backend = IsolatedContainerBackend(
            env=os.environ,
            proxy_preflight=self.real_preflight,
        )

    def _real_request(self, argv, **kwargs):
        kwargs.setdefault("workspace", self.workspace)
        return make_request(argv=argv, **kwargs)

    def _managed_containers(self):
        result = self.real_backend._call_runtime(
            [
                self.real_backend.runtime,
                "ps",
                "-a",
                "--filter",
                "label=pentx.managed=true",
                "--format",
                "{{.ID}}",
            ],
            timeout=10.0,
            output_limit=65536,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in result.stdout.splitlines() if line.strip()]

    def _evidence_records(self):
        if not self.relay_evidence_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.relay_evidence_path.read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip()
        ]

    def _wait_for_decisions(self, *, expected_decision, count, timeout=3.0):
        deadline = time.monotonic() + timeout
        records = []
        while time.monotonic() < deadline:
            records = [
                record
                for record in self._evidence_records()
                if record.get("event_type") == "decision"
                and record.get("decision") == expected_decision
            ]
            if len(records) >= count:
                return records
            time.sleep(0.05)
        return records

    def _relay_probe_code(self, requests, *, secret=""):
        lines = [
            "import os, socket",
            "proxy = os.environ.get('PENTX_NETWORK_PROXY', '')",
            "assert proxy == 'http://127.0.0.1:18080', proxy",
            "for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):",
            "    assert os.environ.get(key) == proxy, (key, os.environ.get(key))",
            "assert os.environ.get('NO_PROXY') == '', repr(os.environ.get('NO_PROXY'))",
            "assert os.environ.get('no_proxy') == '', repr(os.environ.get('no_proxy'))",
            "host, port = proxy[len('http://'):].rsplit(':', 1)",
            "def request(path, host_port):",
            "    sock = socket.create_connection((host, int(port)), timeout=5)",
            "    lines = [",
            "        'GET http://127.0.0.1:' + host_port + path + ' HTTP/1.1',",
            "        'Host: 127.0.0.1:' + host_port,",
            "        'X-Probe: ' + " + repr(secret) + ",",
            "        'Connection: close',",
            r"        '',",
            r"        '',",
            "    ]",
            r"    sock.sendall('\r\n'.join(lines).encode())",
            "    data = b''",
            "    while True:",
            "        chunk = sock.recv(4096)",
            "        if not chunk:",
            "            break",
            "        data += chunk",
            "    sock.close()",
            "    return data.decode('latin1')",
        ]
        for index, request in enumerate(requests):
            path = request["path"]
            host_port = str(request["port"])
            lines.extend(
                [
                    f"response_{index} = request({path!r}, {host_port!r})",
                    rf"print('RESPONSE_{index}=' + response_{index}.replace('\r\n', '|'))",
                ]
            )
        if requests:
            first_path = requests[0]["path"]
            lines.append(
                f"assert 'HTTP/1.1 200 OK' in response_0 and 'relay-target:{first_path}' in response_0, response_0"
            )
        return "\n".join(lines)

    def test_real_backend_selection_and_rootless_readonly_rootfs(self):
        caps = probe_host_capabilities(environ=os.environ)
        self.assertTrue(caps.isolated_backend_available, caps.reasons)
        selection = select_execution_profile(PROFILE_ISOLATED, caps)
        selected = backend_for_selection(selection)
        self.assertIsInstance(selected, IsolatedContainerBackend)
        self.assertEqual(selected.profile, PROFILE_ISOLATED)
        self.assertEqual(selected.assurance, "os-isolated")

        result = self.real_backend.run(
            self._real_request(
                (
                    "/bin/sh",
                    "-c",
                    "set -e; "
                    "if [ \"$(id -u)\" = \"0\" ]; then "
                    "[ \"$(awk 'NR == 1 {print $2}' /proc/self/uid_map)\" != \"0\" ]; "
                    "fi; "
                    "echo ok > /workspace/out.txt; cat /workspace/out.txt; "
                    "if touch /readonly-probe 2>/dev/null; then exit 9; fi",
                )
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.stdout, "ok\n")
        self.assertTrue(result.cleanup_ok)
        self.assertEqual(result.artifact_count, 1)
        self.assertEqual(result.artifacts[0]["path"], "out.txt")
        self.assertEqual(
            result.artifacts[0]["sha256"],
            __import__("hashlib").sha256(b"ok\n").hexdigest(),
        )
        self.assertRegex(result.evidence_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(self._managed_containers(), [])

    def test_input_artifact_is_readonly_and_direct_egress_is_blocked(self):
        source = self.root / "input.txt"
        source.write_text("fixture-data", encoding="utf-8")
        result = self.real_backend.run(
            self._real_request(
                (
                    "/bin/sh",
                    "-c",
                    "set -e; cat /inputs/0; "
                    "if (echo x >> /inputs/0) 2>/dev/null; then exit 9; fi",
                ),
                input_artifacts=[source],
            )
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.stdout, "fixture-data")

        probe_code = (
            "import socket, sys\n"
            "sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "sock.settimeout(1.5)\n"
            "code = sock.connect_ex(('192.0.2.1', 80))\n"
            "sock.close()\n"
            "print('DIRECT_RC=' + str(code))\n"
            "sys.exit(0 if code != 0 else 9)\n"
        )
        egress = self.real_backend.run(
            self._real_request(
                ("python3", "-c", probe_code),
                timeout=10.0,
                limits=ContainerLimits(cpu_timeout_seconds=10.0),
            )
        )
        self.assertEqual(egress.returncode, 0, egress.stderr)
        self.assertTrue(egress.ok, egress.error)
        self.assertIn("DIRECT_RC=", egress.stdout)
        self.assertNotIn("DIRECT_RC=0", egress.stdout)
        self.assertEqual(self._managed_containers(), [])

    def test_relay_forwards_allowed_request_and_records_metadata_only_evidence(self):
        secret = "integration-secret-value-should-not-appear"
        code = self._relay_probe_code(
            [
                {"path": "/allowed-one", "port": self.target_port},
                {"path": "/allowed-two", "port": self.target_port},
            ],
            secret=secret,
        )
        result = self.real_backend.run(
            self._real_request(
                ("python3", "-c", code),
                timeout=15.0,
                limits=ContainerLimits(cpu_timeout_seconds=15.0),
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.ok, result.error)
        self.assertIn("RESPONSE_0=", result.stdout)
        self.assertIn("relay-target:/allowed-one", result.stdout)
        self.assertIn("relay-target:/allowed-two", result.stdout)
        self.assertEqual(self._managed_containers(), [])
        decisions = self._wait_for_decisions(
            expected_decision="allow", count=2
        )
        self.assertGreaterEqual(len(decisions), 2)
        attempt_ids = [record["attempt_id"] for record in decisions]
        self.assertEqual(len(attempt_ids), len(set(attempt_ids)))
        raw_evidence = self.relay_evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw_evidence)
        for record in decisions:
            self.assertEqual(record.get("mission_id"), "mission-1")
            self.assertEqual(record.get("branch_id"), "branch-1")
            for forbidden_key in (
                "request_body",
                "response_body",
                "payload",
                "headers",
                "authorization",
                "cookie",
            ):
                self.assertNotIn(forbidden_key, record)
        self.assertEqual(self.real_proxy.snapshot().requests_allowed, 2)

    def test_relay_denies_out_of_scope_target(self):
        secret = "out-of-scope-secret-should-not-appear"
        denied_port = self.target_port + 1
        target = "http://127.0.0.1:%d/denied" % denied_port
        lines = [
            "import os, socket",
            "proxy = os.environ.get('PENTX_NETWORK_PROXY', '')",
            "assert proxy == 'http://127.0.0.1:18080', proxy",
            "host, port = proxy[len('http://'):].rsplit(':', 1)",
            "sock = socket.create_connection((host, int(port)), timeout=5)",
            f"target = {target!r}",
            "request = (",
            r"    'GET ' + target + ' HTTP/1.1\r\n'",
            f"    'Host: 127.0.0.1:{denied_port}\\r\\n'",
            f"    'X-Probe: {secret}\\r\\n'",
            r"    'Connection: close\r\n\r\n'",
            ")",
            "sock.sendall(request.encode())",
            "data = b''",
            "while True:",
            "    chunk = sock.recv(4096)",
            "    if not chunk:",
            "        break",
            "    data += chunk",
            "sock.close()",
            "text = data.decode('latin1')",
            r"print('DENIED_RESPONSE=' + text.replace('\r\n', '|'))",
            "assert '403' in text, text",
        ]
        code = "\n".join(lines)
        result = self.real_backend.run(
            self._real_request(
                ("python3", "-c", code),
                timeout=15.0,
                limits=ContainerLimits(cpu_timeout_seconds=15.0),
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.ok, result.error)
        self.assertIn("DENIED_RESPONSE=", result.stdout)
        decisions = self._wait_for_decisions(
            expected_decision="deny", count=1
        )
        self.assertTrue(decisions)
        self.assertEqual(decisions[-1]["reason_code"], "out_of_scope")
        raw_evidence = self.relay_evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw_evidence)
        self.assertEqual(self._managed_containers(), [])

    def test_proxy_loss_stops_container_fail_closed(self):
        result_holder = []

        def run_backend():
            result_holder.append(
                self.real_backend.run(
                    self._real_request(
                        ("python3", "-c", "import time; time.sleep(30)"),
                        timeout=20.0,
                        terminate_grace_seconds=1.0,
                        limits=ContainerLimits(cpu_timeout_seconds=20.0),
                    )
                )
            )

        worker = threading.Thread(target=run_backend, daemon=True)
        worker.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self._managed_containers():
                break
            if not worker.is_alive():
                break
            time.sleep(0.1)
        self.assertTrue(self._managed_containers(), "container did not start")
        time.sleep(1.0)
        self.real_proxy.stop()
        worker.join(timeout=20.0)
        self.assertFalse(worker.is_alive(), "container did not stop after proxy loss")
        self.assertTrue(result_holder)
        result = result_holder[0]
        self.assertEqual(result.returncode, 125)
        self.assertTrue(result.policy_blocked)
        self.assertTrue(result.incomplete)
        self.assertFalse(result.ok)
        self.assertIn("proxy relay failed closed", result.error)
        self.assertTrue(result.cleanup_ok, result.error)
        self.assertEqual(self._managed_containers(), [])

    def test_lease_expiry_stops_container_fail_closed(self):
        current = datetime.now(timezone.utc)
        context, _lease, actor = make_authority(now=current)
        lease = BranchLease(
            lease_id="lease-short",
            mission_id="mission-1",
            branch_id="branch-1",
            holder=actor,
            epoch=1,
            acquired_at=_iso(current - timedelta(minutes=1)),
            expires_at=_iso(current + timedelta(seconds=4)),
        )
        result = self.real_backend.run(
            self._real_request(
                ("python3", "-c", "import time; time.sleep(30)"),
                context=context,
                lease=lease,
                actor=actor,
                timeout=20.0,
                terminate_grace_seconds=1.0,
                limits=ContainerLimits(cpu_timeout_seconds=20.0),
            )
        )
        self.assertEqual(result.returncode, 126)
        self.assertTrue(result.policy_blocked)
        self.assertTrue(result.incomplete)
        self.assertTrue(result.terminated)
        self.assertFalse(result.ok)
        self.assertIn("authority", result.error)
        self.assertTrue(result.cleanup_ok, result.error)
        self.assertEqual(self._managed_containers(), [])

    def test_timeout_and_cleanup_remove_container(self):
        result = self.real_backend.run(
            self._real_request(
                ("/bin/sh", "-c", "sleep 30"),
                timeout=3.0,
                terminate_grace_seconds=0.5,
                limits=ContainerLimits(cpu_timeout_seconds=3.0),
            )
        )
        self.assertEqual(result.returncode, 124)
        self.assertTrue(result.timed_out)
        self.assertTrue(result.terminated)
        self.assertTrue(result.cleanup_ok, result.error)
        self.assertIn("TIMEOUT", result.stderr)
        self.assertEqual(self._managed_containers(), [])


if __name__ == "__main__":
    unittest.main()
