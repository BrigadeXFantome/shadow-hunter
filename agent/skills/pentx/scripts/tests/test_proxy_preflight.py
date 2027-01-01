#!/usr/bin/env python3
"""Tests for explicit proxy preflight decisions and fail-closed backend gates."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))

from audit_journal import EvidenceAuditJournal
from container_backend import IsolatedContainerBackend, RuntimeCommandResult
from execution_backend import ExecutionRequest, LocalConstrainedBackend
from host_capabilities import PROFILE_ISOLATED, PROFILE_LOCAL_CONSTRAINED
from proxy_preflight import (
    ACTION_CANCEL,
    ACTION_CONTINUE_WITHOUT_PROXY,
    ACTION_REFUSE,
    ACTION_SELECT_ENDPOINT,
    ACTION_START_PROXY,
    ACTION_SWITCH_PROFILE,
    ACTION_USE_EXISTING,
    ProxyPreflight,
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


class SequenceInput:
    def __init__(self, values):
        self.values = list(values)
        self.calls = 0

    def __call__(self, prompt):
        self.calls += 1
        if not self.values:
            raise EOFError()
        return self.values.pop(0)


class ListeningProxyFixture:
    def __init__(
        self,
        root: Path,
        *,
        name: str = "proxy-runtime",
        create_socket: bool = True,
        create_helper: bool = True,
        socket_mode: int = 0o600,
        dir_mode: int = 0o700,
    ):
        self.runtime_dir = root / name
        self.runtime_dir.mkdir(mode=dir_mode, parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, dir_mode)
        self.socket_path = self.runtime_dir / "proxy.sock"
        self.helper_path = self.runtime_dir / "proxy-relay"
        self.helper_sha256 = ""
        if create_helper:
            self.helper_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(self.helper_path, 0o700)
            self.helper_sha256 = hashlib.sha256(
                self.helper_path.read_bytes()
            ).hexdigest()
        self._listener = None
        self._thread = None
        self._stop = threading.Event()
        if create_socket:
            self.start_socket(socket_mode=socket_mode)

    def start_socket(self, *, socket_mode: int = 0o600):
        self._stop.clear()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(self.socket_path))
        os.chmod(self.socket_path, socket_mode)
        self._listener.listen(8)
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
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        for path in (self.socket_path, self.helper_path):
            try:
                path.unlink()
            except OSError:
                pass


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def make_authority():
    current = datetime.now(timezone.utc)
    actor = ActorRef("operator-1", "operator")
    context = ExecutionContext(
        request_id="req-1",
        mission_id="mission-1",
        branch_id="branch-1",
        actor=actor,
        session_ref="session-1",
        mandate_id="mandate-1",
    )
    lease = BranchLease(
        lease_id="lease-1",
        mission_id="mission-1",
        branch_id="branch-1",
        holder=actor,
        epoch=1,
        acquired_at=_iso(current - timedelta(minutes=1)),
        expires_at=_iso(current + timedelta(hours=1)),
    )
    return context, lease, actor


def make_request(argv=("echo", "hello"), **kwargs):
    context, lease, actor = make_authority()
    return ExecutionRequest(
        argv=argv,
        context=context,
        lease=lease,
        actor=actor,
        action_id="action-1",
        mandate_approved=True,
        scope_approved=True,
        gate_approved=True,
        budget_approved=True,
        **kwargs,
    )


def isolated_request():
    return make_request(workspace=None)


class StubRuntime:
    def __init__(self):
        self.calls = []

    def run(self, argv, *, timeout, env, output_limit_bytes=1024 * 1024):
        self.calls.append(list(argv))
        command = argv[1] if len(argv) > 1 else ""
        if command == "info":
            return RuntimeCommandResult(
                returncode=0,
                stdout=json.dumps(PODMAN_INFO),
                stderr="",
            )
        if command == "ps":
            return RuntimeCommandResult(returncode=0, stdout="", stderr="")
        if command == "create":
            return RuntimeCommandResult(returncode=0, stdout="a" * 64, stderr="")
        if command == "wait":
            return RuntimeCommandResult(returncode=0, stdout="0\n", stderr="")
        if command in ("start", "rm", "logs"):
            return RuntimeCommandResult(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected runtime call: {argv}")


class ProxyPreflightTestBase(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.journal_path = self.root / "proxy-preflight.jsonl"

    def fixture(self, **kwargs):
        fixture = ListeningProxyFixture(self.root, **kwargs)
        self.addCleanup(fixture.close)
        return fixture

    def events(self):
        journal = EvidenceAuditJournal(self.journal_path)
        self.assertTrue(journal.verify_chain())
        return journal.read_events()


class IsolatedProxyPreflightTests(ProxyPreflightTestBase):
    def config(self, fixture, **overrides):
        values = {
            "profile": PROFILE_ISOLATED,
            "runtime_dir": fixture.runtime_dir,
            "proxy_socket_path": fixture.socket_path,
            "relay_helper_path": fixture.helper_path,
            "relay_helper_sha256": fixture.helper_sha256,
            "interactive": False,
        }
        values.update(overrides)
        return ProxyPreflight(**values)

    def test_ready_proxy_and_relay_passes_without_prompt(self):
        fixture = self.fixture()
        reader = SequenceInput([])
        preflight = self.config(fixture, input_fn=reader)
        result = preflight.evaluate(correlation={"mission_id": "mission-1"})
        self.assertTrue(result.allowed)
        self.assertFalse(result.policy_blocked)
        self.assertEqual(result.action, ACTION_USE_EXISTING)
        self.assertEqual(result.proxy_socket, str(fixture.socket_path))
        self.assertEqual(result.relay_helper, str(fixture.helper_path))
        self.assertEqual(reader.calls, 0)

    def test_missing_proxy_noninteractive_fails_closed_with_actionable_error(self):
        runtime_dir = self.root / "missing-runtime"
        runtime_dir.mkdir(mode=0o700)
        reader = SequenceInput([])
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=runtime_dir,
            proxy_socket_path=runtime_dir / "proxy.sock",
            relay_helper_path=runtime_dir / "proxy-relay",
            relay_helper_sha256="",
            interactive=False,
            input_fn=reader,
        )
        result = preflight.evaluate()
        self.assertFalse(result.allowed)
        self.assertTrue(result.policy_blocked)
        self.assertEqual(result.action, ACTION_REFUSE)
        self.assertEqual(reader.calls, 0)
        self.assertIn("non-interactive", result.error)
        self.assertIn("proxy socket is missing", result.error)
        self.assertIn("static relay helper is missing", result.error)
        self.assertIn("PENTX_PROXY_START_COMMAND", result.error)
        self.assertIn("proxy_socket", result.missing)
        self.assertIn("relay_helper", result.missing)

    def test_noninteractive_reads_no_input_even_with_handler(self):
        fixture = self.fixture(create_socket=False, create_helper=False)
        reader = SequenceInput(["1"])
        preflight = self.config(
            fixture,
            relay_helper_sha256="a" * 64,
            interactive=False,
            input_fn=reader,
        )
        result = preflight.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(reader.calls, 0)
        self.assertIn("non-interactive", result.error)

    def test_socket_permissions_and_helper_hash_are_validated(self):
        wide = self.fixture(name="wide-socket", socket_mode=0o666)
        wide_result = self.config(wide).evaluate()
        self.assertFalse(wide_result.allowed)
        self.assertIn("permissions must be private", wide_result.error)

        fixture = self.fixture(name="hash-mismatch")
        mismatch = self.config(fixture, relay_helper_sha256="0" * 64).evaluate()
        self.assertFalse(mismatch.allowed)
        self.assertIn("SHA-256 mismatch", mismatch.error)

    def test_interactive_option1_starts_host_proxy_with_policy_scope_and_reruns(self):
        fixture = self.fixture(create_socket=False)
        policy = {"id": "policy-1", "secret": "must-not-be-traced"}
        scope = {"version": 3}
        started = []

        def starter(given_policy, given_scope):
            started.append((given_policy, given_scope))
            fixture.start_socket()

        preflight = self.config(
            fixture,
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
            start_host_proxy=starter,
            evidence_path=self.journal_path,
            mission_policy=policy,
            mission_scope=scope,
            correlation={
                "mission_id": "mission-1",
                "branch_id": "branch-1",
                "request_id": "req-1",
                "action_id": "action-1",
            },
        )
        result = preflight.evaluate()
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_START_PROXY)
        self.assertEqual(result.proxy_socket, str(fixture.socket_path))
        self.assertEqual(started, [(policy, scope)])
        events = self.events()
        self.assertEqual(len(events), 1)
        details = events[0]["details"]
        self.assertEqual(details["decision"], ACTION_START_PROXY)
        self.assertTrue(details["interactive"])
        self.assertTrue(details["mission_policy_configured"])
        self.assertTrue(details["mission_scope_configured"])
        self.assertEqual(details["correlation"]["mission_id"], "mission-1")
        raw = self.journal_path.read_text(encoding="utf-8")
        self.assertNotIn("must-not-be-traced", raw)

    def test_interactive_option1_without_starter_fails_closed(self):
        fixture = self.fixture(create_socket=False)
        preflight = self.config(
            fixture,
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
        )
        result = preflight.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(result.action, ACTION_REFUSE)
        self.assertEqual(result.reason_code, "proxy_start_unavailable")
        self.assertIn("no start callback", result.error)

    def test_interactive_option2_selects_authorized_endpoint(self):
        fixture = self.fixture(name="approved-endpoint")
        missing = self.root / "missing-select-runtime"
        missing.mkdir(mode=0o700)
        outputs = []
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=missing,
            proxy_socket_path=missing / "proxy.sock",
            relay_helper_path=missing / "proxy-relay",
            relay_helper_sha256="",
            allowed_endpoints={
                "approved": {
                    "socket_path": fixture.socket_path,
                    "relay_helper_path": fixture.helper_path,
                    "helper_sha256": fixture.helper_sha256,
                },
                "unapproved": {"validated": False, "socket_path": fixture.socket_path},
            },
            interactive=True,
            input_fn=SequenceInput(["2", "1"]),
            output_fn=outputs.append,
            evidence_path=self.journal_path,
        )
        result = preflight.evaluate()
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_SELECT_ENDPOINT)
        self.assertEqual(result.proxy_socket, str(fixture.socket_path))
        self.assertEqual(result.dropped_endpoints, ("unapproved",))
        details = self.events()[-1]["details"]
        self.assertEqual(details["decision"], ACTION_SELECT_ENDPOINT)
        self.assertEqual(details["endpoint_name"], "approved")
        self.assertEqual(details["dropped_endpoints"], ["unapproved"])

    def test_interactive_invalid_endpoint_does_not_silently_fallback(self):
        fixture = self.fixture(name="valid-but-not-selected")
        missing = self.root / "missing-select-runtime-2"
        missing.mkdir(mode=0o700)
        outputs = []
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=missing,
            proxy_socket_path=missing / "proxy.sock",
            relay_helper_path=missing / "proxy-relay",
            relay_helper_sha256="",
            allowed_endpoints={"blocked": {"validated": False}},
            interactive=True,
            input_fn=SequenceInput(["2", "blocked", "4"]),
            output_fn=outputs.append,
            evidence_path=self.journal_path,
        )
        result = preflight.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(result.action, ACTION_CANCEL)
        self.assertNotEqual(result.proxy_socket, str(fixture.socket_path))
        self.assertTrue(any("not active or valid" in line for line in outputs))
        details = self.events()[-1]["details"]
        self.assertEqual(details["decision"], ACTION_CANCEL)

    def test_profile_switch_requires_explicit_confirmation_and_is_traced(self):
        fixture = self.fixture(create_socket=False)
        outputs = []
        preflight = self.config(
            fixture,
            interactive=True,
            input_fn=SequenceInput(["3", "no", "3", "yes"]),
            output_fn=outputs.append,
            evidence_path=self.journal_path,
        )
        result = preflight.evaluate(correlation={"action_id": "switch-action"})
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_SWITCH_PROFILE)
        self.assertEqual(result.profile, PROFILE_ISOLATED)
        self.assertEqual(result.selected_profile, PROFILE_LOCAL_CONSTRAINED)
        self.assertTrue(any("not confirmed" in line for line in outputs))
        details = self.events()[-1]["details"]
        self.assertEqual(details["decision"], ACTION_SWITCH_PROFILE)
        self.assertEqual(details["from_profile"], PROFILE_ISOLATED)
        self.assertEqual(details["to_profile"], PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(details["source"], "operator")
        self.assertEqual(details["correlation"]["action_id"], "switch-action")

    def test_profile_switch_can_be_declined_and_cancelled(self):
        fixture = self.fixture(create_socket=False)
        preflight = self.config(
            fixture,
            interactive=True,
            input_fn=SequenceInput(["3", "no", "4"]),
            output_fn=lambda _text: None,
        )
        result = preflight.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(result.action, ACTION_CANCEL)

    def test_trace_write_failure_blocks_otherwise_valid_preflight(self):
        fixture = self.fixture(name="trace-failure")
        bad_journal = self.root / "journal-as-directory"
        bad_journal.mkdir()
        result = self.config(
            fixture,
            evidence_path=bad_journal,
        ).evaluate()
        self.assertFalse(result.allowed)
        self.assertTrue(result.policy_blocked)
        self.assertEqual(result.action, ACTION_REFUSE)
        self.assertEqual(result.reason_code, "trace_write_failed")
        self.assertIn("could not be traced", result.error)


class LocalProxyPreflightTests(ProxyPreflightTestBase):
    def test_existing_local_proxy_is_used_without_prompt(self):
        reader = SequenceInput([])
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            interactive=False,
            input_fn=reader,
            evidence_path=self.journal_path,
        )
        env = {"HTTPS_PROXY": "http://local-proxy.invalid:8080"}
        with mock.patch.dict(os.environ, env, clear=True):
            result = preflight.evaluate()
        self.assertTrue(result.allowed)
        self.assertEqual(result.action, ACTION_USE_EXISTING)
        self.assertEqual(result.proxy_url, "http://local-proxy.invalid:8080")
        self.assertEqual(reader.calls, 0)
        details = self.events()[-1]["details"]
        self.assertEqual(details["decision"], ACTION_USE_EXISTING)
        self.assertTrue(details["proxy_url_present"])

    def test_noninteractive_without_proxy_requires_mission_policy_authorization(self):
        blocked = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=False,
            evidence_path=self.journal_path,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            result = blocked.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(result.action, ACTION_REFUSE)
        self.assertEqual(result.reason_code, "local_proxy_required")
        self.assertIn("mission policy", result.error)
        self.assertIn("HTTP_PROXY/HTTPS_PROXY", result.error)
        self.assertEqual(self.events()[-1]["details"]["decision"], ACTION_REFUSE)

        allowed = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=True,
            interactive=False,
            evidence_path=self.journal_path,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            allowed_result = allowed.evaluate()
        self.assertTrue(allowed_result.allowed)
        self.assertEqual(allowed_result.action, ACTION_CONTINUE_WITHOUT_PROXY)
        self.assertEqual(
            self.events()[-1]["details"]["decision"],
            ACTION_CONTINUE_WITHOUT_PROXY,
        )

    def test_interactive_continue_without_proxy_obeys_policy(self):
        outputs = []
        blocked = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=True,
            input_fn=SequenceInput(["2", "3"]),
            output_fn=outputs.append,
            evidence_path=self.journal_path,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            result = blocked.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(result.action, ACTION_CANCEL)
        self.assertTrue(any("not authorized by mission policy" in line for line in outputs))

        allowed = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=True,
            interactive=True,
            input_fn=SequenceInput(["2"]),
            output_fn=lambda _text: None,
            evidence_path=self.journal_path,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            allowed_result = allowed.evaluate()
        self.assertTrue(allowed_result.allowed)
        self.assertEqual(
            allowed_result.action, ACTION_CONTINUE_WITHOUT_PROXY
        )
        self.assertEqual(self.events()[-1]["details"]["source"], "operator")

    def test_interactive_option1_accepts_approved_proxy_url(self):
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=True,
            input_fn=SequenceInput(["1", "http://127.0.0.1:8888"]),
            output_fn=lambda _text: None,
            evidence_path=self.journal_path,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            result = preflight.evaluate()
        self.assertTrue(result.allowed)
        self.assertEqual(result.action, ACTION_START_PROXY)
        self.assertEqual(result.proxy_url, "http://127.0.0.1:8888")
        self.assertEqual(self.events()[-1]["details"]["decision"], ACTION_START_PROXY)

    def test_interactive_option1_uses_callback_and_cancel(self):
        started = []
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
            start_local_proxy=lambda: started.append(True) or {
                "proxy_url": "http://127.0.0.1:9999"
            },
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            result = preflight.evaluate()
        self.assertTrue(result.allowed)
        self.assertEqual(result.action, ACTION_START_PROXY)
        self.assertEqual(result.proxy_url, "http://127.0.0.1:9999")
        self.assertEqual(started, [True])

        cancel = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=True,
            input_fn=SequenceInput(["1", ""]),
            output_fn=lambda _text: None,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            cancelled = cancel.evaluate()
        self.assertFalse(cancelled.allowed)
        self.assertEqual(cancelled.action, ACTION_CANCEL)

    def test_authenticated_proxy_url_is_used_without_leaking_secret_trace(self):
        secret = "supersecrettoken"
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=True,
            interactive=False,
            evidence_path=self.journal_path,
        )
        env = {"HTTP_PROXY": f"http://user:{secret}@127.0.0.1:8080"}
        with mock.patch.dict(os.environ, env, clear=True):
            result = preflight.evaluate()
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_USE_EXISTING)
        self.assertEqual(result.proxy_url, f"http://user:{secret}@127.0.0.1:8080")
        raw = self.journal_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertTrue(EvidenceAuditJournal(self.journal_path).verify_chain())

    def test_invalid_proxy_url_fails_closed_without_secret_trace(self):
        secret = "supersecrettoken"
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=True,
            interactive=False,
            evidence_path=self.journal_path,
        )
        env = {"HTTP_PROXY": f"ftp://user:{secret}@127.0.0.1:8080"}
        with mock.patch.dict(os.environ, env, clear=True):
            result = preflight.evaluate()
        self.assertFalse(result.allowed)
        self.assertEqual(result.action, ACTION_REFUSE)
        self.assertEqual(result.reason_code, "invalid_local_proxy_url")
        self.assertIn("http:// or https://", result.error)
        self.assertNotIn(secret, result.error)
        raw = self.journal_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertTrue(EvidenceAuditJournal(self.journal_path).verify_chain())

    def test_local_backend_blocks_when_policy_forbids_proxy_less_execution(self):
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=False,
            evidence_path=self.journal_path,
        )
        backend = LocalConstrainedBackend(proxy_preflight=preflight)
        marker = self.root / "must-not-run"
        request = ExecutionRequest(
            argv=(
                sys.executable,
                "-c",
                f"open({str(marker)!r}, 'w').write('x')",
            )
        )
        with mock.patch.dict(os.environ, {"PATH": os.environ.get("PATH", "")}, clear=True):
            result = backend.run(request)
        self.assertTrue(result.policy_blocked)
        self.assertEqual(result.returncode, 126)
        self.assertIn("BLOCKED:", result.stderr)
        self.assertFalse(marker.exists())
        details = self.events()[-1]["details"]
        self.assertEqual(details["decision"], ACTION_REFUSE)
        self.assertEqual(details["reason_code"], "local_proxy_required")

    def test_local_backend_uses_interactively_configured_proxy_for_child(self):
        preflight = ProxyPreflight(
            profile=PROFILE_LOCAL_CONSTRAINED,
            allow_local_without_proxy=False,
            interactive=True,
            input_fn=SequenceInput(["1", "http://127.0.0.1:8765"]),
            output_fn=lambda _text: None,
            evidence_path=self.journal_path,
        )
        backend = LocalConstrainedBackend(proxy_preflight=preflight)
        request = ExecutionRequest(
            argv=(
                sys.executable,
                "-c",
                "import os; print(os.environ.get('HTTP_PROXY')); "
                "print(os.environ.get('PENTX_NETWORK_PROXY'))",
            )
        )
        with mock.patch.dict(os.environ, {"PATH": os.environ.get("PATH", "")}, clear=True):
            result = backend.run(request)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(
            result.stdout.splitlines(),
            ["http://127.0.0.1:8765", "http://127.0.0.1:8765"],
        )


class BackendPreflightIntegrationTests(ProxyPreflightTestBase):
    def backend(self, runner, **kwargs):
        env = {
            "PENTX_ISOLATED_RUNTIME": "podman",
            "PENTX_ISOLATED_IMAGE": IMAGE,
            "PATH": "/nonexistent",
        }
        return IsolatedContainerBackend(
            runtime="podman",
            image=IMAGE,
            runner=runner,
            env=env,
            **kwargs,
        )

    def test_isolated_backend_blocks_before_container_create_when_proxy_missing(self):
        runner = StubRuntime()
        reader = SequenceInput(["1"])
        backend = self.backend(runner, interactive=False, input_fn=reader)
        result = backend.run(isolated_request())
        self.assertFalse(result.ok)
        self.assertTrue(result.policy_blocked)
        self.assertEqual(result.returncode, 126)
        self.assertIn("BLOCKED:", result.stderr)
        self.assertIn("proxy preflight failed", result.error)
        self.assertIn("PENTX_PROXY_START_COMMAND", result.error)
        self.assertEqual(reader.calls, 0)
        commands = [call[1] for call in runner.calls if len(call) > 1]
        self.assertEqual(commands, ["info"])

    def test_isolated_backend_profile_switch_is_explicit_and_never_creates_container(self):
        runner = StubRuntime()
        fixture = self.fixture(create_socket=False)
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=fixture.runtime_dir,
            proxy_socket_path=fixture.socket_path,
            relay_helper_path=fixture.helper_path,
            relay_helper_sha256=fixture.helper_sha256,
            allow_local_without_proxy=True,
            interactive=True,
            input_fn=SequenceInput(["3", "yes", "2"]),
            output_fn=lambda _text: None,
            evidence_path=self.journal_path,
        )
        backend = self.backend(runner, proxy_preflight=preflight)
        request = make_request(
            argv=(sys.executable, "-c", "print('local-ok')"),
            env={"PATH": os.environ.get("PATH", "")},
            workspace=None,
        )
        with mock.patch.dict(os.environ, {"PATH": os.environ.get("PATH", "")}, clear=True):
            result = backend.run(request)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.backend, "local-process-group")
        self.assertEqual(result.profile, PROFILE_LOCAL_CONSTRAINED)
        self.assertEqual(result.stdout.strip(), "local-ok")
        commands = [call[1] for call in runner.calls if len(call) > 1]
        self.assertEqual(commands, ["info"])
        events = self.events()
        decisions = [event["details"]["decision"] for event in events]
        self.assertEqual(decisions, [ACTION_SWITCH_PROFILE, ACTION_CONTINUE_WITHOUT_PROXY])
        self.assertEqual(events[0]["details"]["from_profile"], PROFILE_ISOLATED)
        self.assertEqual(events[0]["details"]["to_profile"], PROFILE_LOCAL_CONSTRAINED)

    def test_isolated_backend_valid_fixture_allows_existing_proxy_path(self):
        runner = StubRuntime()
        fixture = self.fixture(name="allowed-runtime")
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=fixture.runtime_dir,
            proxy_socket_path=fixture.socket_path,
            relay_helper_path=fixture.helper_path,
            relay_helper_sha256=fixture.helper_sha256,
            interactive=False,
        )
        backend = self.backend(runner, proxy_preflight=preflight)
        result = backend.run(isolated_request())
        self.assertFalse(result.policy_blocked)
        commands = [call[1] for call in runner.calls if len(call) > 1]
        self.assertIn("create", commands)


class HostProxyUnixSocketTests(ProxyPreflightTestBase):
    def test_host_proxy_serves_loopback_and_unix_socket_and_removes_socket_on_stop(self):
        runtime_dir = self.root / "host-proxy-runtime"
        runtime_dir.mkdir(mode=0o700)
        socket_path = runtime_dir / "proxy.sock"
        target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        target.bind(("127.0.0.1", 0))
        target.listen(4)
        target_port = target.getsockname()[1]
        stop_target = threading.Event()

        def serve_target():
            while not stop_target.is_set():
                try:
                    target.settimeout(0.1)
                    conn, _ = target.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(2.0)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        b"Connection: close\r\n\r\nok"
                    )
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        target_thread = threading.Thread(target=serve_target, daemon=True)
        target_thread.start()
        self.addCleanup(
            lambda: (
                stop_target.set(),
                target.close(),
                target_thread.join(timeout=1.0),
            )
        )

        class AllowPolicy:
            def evaluate(self, request):
                return ProxyDecision(
                    allowed=True,
                    canonical_host=request.host,
                    pinned_ip="127.0.0.1",
                    reason_code="allowed",
                    reason="fixture allow",
                    scope_version=1,
                    scope_version_hash="a" * 64,
                    scope_policy_hash="a" * 64,
                    policy_hash="a" * 64,
                    mission_id="mission-1",
                    branch_id="branch-1",
                    actor="operator-1",
                )

        proxy = LocalTrafficProxy(
            self.root / "network-evidence.jsonl",
            mission_id="mission-1",
            branch_id="branch-1",
            policy=AllowPolicy(),
            action_id="action-1",
            request_id="req-1",
            scope_version=1,
            scope_version_hash="a" * 64,
            connector=lambda _ip, _port: socket.create_connection(
                ("127.0.0.1", target_port), timeout=2
            ),
            rate_limit_per_second=1000.0,
            unix_socket_path=socket_path,
        )
        proxy.start()
        self.addCleanup(proxy.stop)
        self.assertEqual(proxy.snapshot().unix_socket_path, str(socket_path))
        self.assertEqual(os.stat(socket_path).st_mode & 0o777, 0o600)
        self.assertEqual(runtime_dir.stat().st_mode & 0o777, 0o700)
        self.assertTrue(proxy.url.startswith("http://127.0.0.1:"))

        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.settimeout(3.0)
            client.connect(str(socket_path))
            client.sendall(
                b"GET http://example.test:80/ HTTP/1.1\r\n"
                b"Host: example.test\r\nConnection: close\r\n\r\n"
            )
            chunks = []
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            client.close()
        response = b"".join(chunks)
        self.assertIn(b"200 OK", response)
        self.assertTrue(response.endswith(b"ok"))

        proxy.stop()
        self.assertFalse(socket_path.exists())
        self.assertEqual(proxy.snapshot().unix_socket_path, "")


if __name__ == "__main__":
    unittest.main()
