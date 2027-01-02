#!/usr/bin/env python3
"""Tests for explicit proxy preflight decisions and fail-closed backend gates."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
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
    ProxyPreflightError,
    run_isolated_proxy_preflight,
    run_local_proxy_preflight,
)
from runtime_contracts import ActorRef, BranchLease, ExecutionContext
from traffic_proxy import LocalTrafficProxy, ProxyDecision, ProxyStartupError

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

_SHORT_TMP_BASE_LIMIT_BYTES = 48


def _short_tempdir() -> tempfile.TemporaryDirectory:
    """Create a private short temp root for AF_UNIX socket fixtures.

    A wrapped Termux environment has a long TMPDIR, and AF_UNIX paths are
    limited to 103 bytes by the runtime. Keep this test-only root short while
    retaining private 0700 directories and refusing symlinked bases.
    """
    candidates = [
        Path("/tmp"),
        Path("/var/tmp"),
        Path(tempfile.gettempdir()),
    ]
    candidates.sort(key=lambda path: len(os.fsencode(str(path))))
    seen = set()
    for base in candidates:
        raw = str(base)
        if raw in seen:
            continue
        seen.add(raw)
        if len(os.fsencode(raw)) > _SHORT_TMP_BASE_LIMIT_BYTES:
            continue
        try:
            info = base.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            continue
        if not os.access(base, os.W_OK | os.X_OK):
            continue
        tempdir = None
        try:
            tempdir = tempfile.TemporaryDirectory(prefix="ptx-", dir=raw)
            root_info = Path(tempdir.name).lstat()
            if (
                stat.S_ISLNK(root_info.st_mode)
                or not stat.S_ISDIR(root_info.st_mode)
            ):
                tempdir.cleanup()
                continue
            os.chmod(tempdir.name, 0o700)
            if stat.S_IMODE(Path(tempdir.name).lstat().st_mode) != 0o700:
                tempdir.cleanup()
                continue
        except OSError:
            if tempdir is not None:
                tempdir.cleanup()
            continue
        return tempdir
    raise RuntimeError(
        "no short writable temporary directory available for AF_UNIX tests"
    )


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
        self.tempdir = _short_tempdir()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.assertFalse(self.root.is_symlink())
        self.assertEqual(stat.S_IMODE(self.root.lstat().st_mode), 0o700)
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


class ProxyPreflightConfigurationTests(ProxyPreflightTestBase):
    def isolated_config(self, fixture, **overrides):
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

    def test_from_mapping_from_environment_and_run_wrappers(self):
        fixture = self.fixture(name="env-runtime")
        env = {
            "PENTX_PROXY_RUNTIME_DIR": str(fixture.runtime_dir),
            "PENTX_PROXY_RELAY_SHA256": fixture.helper_sha256,
            "PENTX_PROXY_PREFLIGHT_EVIDENCE": str(self.journal_path),
            "PENTX_PROXY_PREFLIGHT_INTERACTIVE": "on",
            "PENTX_PROXY_ALLOWED_ENDPOINTS": json.dumps(
                {"approved": {"proxy_url": "http://127.0.0.1:8888"}}
            ),
        }
        preflight = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env=env,
        )
        self.assertEqual(preflight.runtime_dir, fixture.runtime_dir)
        self.assertEqual(preflight.proxy_socket_path, fixture.socket_path)
        self.assertEqual(preflight.relay_helper_path, fixture.helper_path)
        self.assertEqual(preflight.evidence_path, self.journal_path)
        self.assertIs(preflight.interactive, True)
        self.assertEqual(
            preflight.allowed_endpoints["approved"]["proxy_url"],
            "http://127.0.0.1:8888",
        )
        result = preflight.evaluate()
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_USE_EXISTING)
        self.assertEqual(len(self.events()), 1)

        xdg = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env={"XDG_RUNTIME_DIR": "/tmp/pentx-xdg-test"},
            interactive=False,
        )
        expected_runtime = Path("/tmp/pentx-xdg-test") / "pentx"
        self.assertEqual(xdg.runtime_dir, expected_runtime)
        self.assertEqual(xdg.proxy_socket_path, expected_runtime / "proxy.sock")
        self.assertEqual(xdg.relay_helper_path, expected_runtime / "proxy-relay")

        with self.assertRaises(ProxyPreflightError):
            ProxyPreflight.from_environment(
                PROFILE_ISOLATED,
                source_env={"PENTX_PROXY_ALLOWED_ENDPOINTS": "{not-json"},
                interactive=False,
            )

        reader = SequenceInput([])
        writer = lambda _text: None
        mapped = ProxyPreflight.from_mapping(
            {
                "runtime_dir": fixture.runtime_dir,
                "relay_helper_sha256": fixture.helper_sha256,
            },
            profile=PROFILE_ISOLATED,
            interactive=False,
            input_fn=reader,
            output_fn=writer,
            evidence_path=self.journal_path,
        )
        self.assertIs(mapped.input_fn, reader)
        self.assertIs(mapped.output_fn, writer)
        self.assertEqual(mapped.profile, PROFILE_ISOLATED)
        self.assertFalse(mapped.interactive)
        self.assertTrue(mapped.evaluate().allowed)
        with self.assertRaises(ProxyPreflightError):
            ProxyPreflight.from_mapping([])
        with self.assertRaises(ProxyPreflightError):
            ProxyPreflight.from_mapping({"unknown_key": True})

        wrapper_env = {
            "PENTX_PROXY_RUNTIME_DIR": str(fixture.runtime_dir),
            "PENTX_PROXY_RELAY_SHA256": fixture.helper_sha256,
        }
        isolated_wrapper = run_isolated_proxy_preflight(
            source_env=wrapper_env,
            interactive=False,
        )
        self.assertTrue(isolated_wrapper.allowed, isolated_wrapper.error)
        self.assertEqual(isolated_wrapper.action, ACTION_USE_EXISTING)
        with mock.patch.dict(os.environ, {}, clear=True):
            local_wrapper = run_local_proxy_preflight(
                source_env={"PENTX_PROXY_ALLOW_LOCAL_WITHOUT_PROXY": "1"},
                interactive=False,
            )
        self.assertTrue(local_wrapper.allowed, local_wrapper.error)
        self.assertEqual(local_wrapper.action, ACTION_CONTINUE_WITHOUT_PROXY)

    def test_environment_start_commands_validate_and_report_errors(self):
        host = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env={
                "PENTX_PROXY_START_COMMAND": f"{sys.executable} -c pass",
            },
            interactive=False,
        )
        self.assertTrue(host.start_host_proxy())
        local = ProxyPreflight.from_environment(
            PROFILE_LOCAL_CONSTRAINED,
            source_env={
                "PENTX_LOCAL_PROXY_START_COMMAND": f"{sys.executable} -c pass",
            },
            interactive=False,
        )
        self.assertTrue(local.start_local_proxy())

        absent = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env={"PENTX_PROXY_START_COMMAND": "   "},
            interactive=False,
        )
        self.assertIsNone(absent.start_host_proxy)

        failing = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env={
                "PENTX_PROXY_START_COMMAND": (
                    f"{sys.executable} -c 'import sys; sys.exit(4)'"
                ),
            },
            interactive=False,
        )
        with self.assertRaises(ProxyPreflightError):
            failing.start_host_proxy()

        malformed = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env={"PENTX_PROXY_START_COMMAND": "'unterminated"},
            interactive=False,
        )
        with self.assertRaises(ProxyPreflightError):
            malformed.start_host_proxy()

        missing = ProxyPreflight.from_environment(
            PROFILE_ISOLATED,
            source_env={
                "PENTX_PROXY_START_COMMAND": str(self.root / "missing-starter"),
            },
            interactive=False,
        )
        with self.assertRaises(ProxyPreflightError):
            missing.start_host_proxy()

    def test_socket_and_helper_validation_reports_specific_failures(self):
        wide_dir = self.fixture(name="wide-dir", dir_mode=0o755)
        wide_result = self.isolated_config(wide_dir).evaluate()
        self.assertFalse(wide_result.allowed)
        self.assertIn("must be private (0700)", wide_result.error)

        stale = self.fixture(name="stale-socket", create_socket=False)
        stale_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale_sock.bind(str(stale.socket_path))
        stale_sock.close()
        os.chmod(stale.socket_path, 0o600)
        stale_result = self.isolated_config(stale).evaluate()
        self.assertFalse(stale_result.allowed)
        self.assertIn("is not active", stale_result.error)

        regular = self.fixture(name="regular-socket", create_socket=False)
        regular.socket_path.write_text("not-a-socket", encoding="utf-8")
        os.chmod(regular.socket_path, 0o600)
        regular_result = self.isolated_config(regular).evaluate()
        self.assertFalse(regular_result.allowed)
        self.assertIn("not a Unix socket", regular_result.error)

        linked = self.fixture(name="linked-socket", create_socket=False)
        target = self.root / "socket-target"
        target.write_text("target", encoding="utf-8")
        os.symlink(target, linked.socket_path)
        linked_result = self.isolated_config(linked).evaluate()
        self.assertFalse(linked_result.allowed)
        self.assertIn("must not be a symlink", linked_result.error)

        helper_cases = []

        symlink_helper = self.fixture(name="helper-symlink")
        target_helper = self.root / "helper-target"
        target_helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(target_helper, 0o700)
        symlink_helper.helper_path.unlink()
        os.symlink(target_helper, symlink_helper.helper_path)
        helper_cases.append((symlink_helper, symlink_helper.helper_sha256, "must not be a symlink"))

        directory_helper = self.fixture(name="helper-dir")
        directory_helper.helper_path.unlink()
        directory_helper.helper_path.mkdir()
        helper_cases.append((directory_helper, directory_helper.helper_sha256, "not a regular file"))

        nonexec_helper = self.fixture(name="helper-nonexec")
        os.chmod(nonexec_helper.helper_path, 0o600)
        helper_cases.append((nonexec_helper, nonexec_helper.helper_sha256, "not executable"))

        empty_helper = self.fixture(name="helper-empty")
        empty_helper.helper_path.write_text("", encoding="utf-8")
        os.chmod(empty_helper.helper_path, 0o700)
        helper_cases.append((empty_helper, empty_helper.helper_sha256, "invalid size"))

        missing_pin = self.fixture(name="helper-no-pin")
        malformed_pin = self.fixture(name="helper-bad-pin")

        for fixture, sha, expected in helper_cases:
            with self.subTest(fixture=fixture.runtime_dir.name):
                result = self.isolated_config(
                    fixture, relay_helper_sha256=sha
                ).evaluate()
                self.assertFalse(result.allowed)
                self.assertIn(expected, result.error)
                fixture.close()

        mocked_writable = self.fixture(name="helper-writable")
        real_lstat = Path.lstat

        def writable_helper_lstat(path_self):
            if path_self == mocked_writable.helper_path:
                mode = stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR | stat.S_IWGRP
                return os.stat_result(
                    (
                        mode,
                        0,
                        0,
                        1,
                        os.getuid(),
                        os.getgid(),
                        32,
                        0,
                        0,
                        0,
                    )
                )
            return real_lstat(path_self)

        with mock.patch.object(Path, "lstat", writable_helper_lstat):
            writable_result = self.isolated_config(mocked_writable).evaluate()
        self.assertFalse(writable_result.allowed)
        self.assertIn("group/world writable", writable_result.error)

        no_pin_result = self.isolated_config(
            missing_pin, relay_helper_sha256=""
        ).evaluate()
        self.assertFalse(no_pin_result.allowed)
        self.assertIn("SHA-256 pin is missing", no_pin_result.error)
        self.assertIn("relay_helper_sha256", no_pin_result.missing)

        bad_pin_result = self.isolated_config(
            malformed_pin, relay_helper_sha256="not-a-sha"
        ).evaluate()
        self.assertFalse(bad_pin_result.allowed)
        self.assertIn("SHA-256 pin is malformed", bad_pin_result.error)

    def test_allowed_endpoint_normalization_accepts_supported_forms_and_rejects_invalid(self):
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            allowed_endpoints=[
                "http://127.0.0.1:8888",
                "/tmp/pentx-endpoint.sock",
                "unix:///tmp/pentx-unix.sock",
                {"name": "named", "proxy_url": "http://127.0.0.1:9999"},
            ],
        )
        self.assertEqual(
            preflight.allowed_endpoints["0"],
            {"proxy_url": "http://127.0.0.1:8888"},
        )
        self.assertEqual(
            preflight.allowed_endpoints["1"],
            {"socket_path": "/tmp/pentx-endpoint.sock"},
        )
        self.assertEqual(
            preflight.allowed_endpoints["2"],
            {"socket_path": "/tmp/pentx-unix.sock"},
        )
        self.assertEqual(
            preflight.allowed_endpoints["named"]["proxy_url"],
            "http://127.0.0.1:9999",
        )
        invalid_inputs = [
            42,
            [123],
            {"": {"proxy_url": "http://127.0.0.1:8080"}},
            {
                "first": {"name": "duplicate", "proxy_url": "http://127.0.0.1:8080"},
                "second": {"name": "duplicate", "proxy_url": "http://127.0.0.1:8081"},
            },
        ]
        for invalid in invalid_inputs:
            with self.subTest(invalid=invalid):
                with self.assertRaises(ProxyPreflightError):
                    ProxyPreflight(profile=PROFILE_ISOLATED, allowed_endpoints=invalid)

    def test_endpoint_descriptor_validation_branches_in_interactive_selection(self):
        fixture = self.fixture(name="descriptor-valid")
        missing = self.root / "missing-descriptor-runtime"
        missing.mkdir(mode=0o700)
        outputs = []
        endpoints = {
            "inactive": {
                "active": False,
                "socket_path": str(fixture.socket_path),
            },
            "validator-false": {
                "validator": lambda: False,
                "socket_path": str(fixture.socket_path),
            },
            "validator-raises": {
                "validator": lambda: 1 / 0,
                "socket_path": str(fixture.socket_path),
            },
            "url-only": {"proxy_url": "http://127.0.0.1:8080"},
            "no-socket": {"name": "no-socket"},
            "valid-with-url": {
                "proxy_url": "http://127.0.0.1:8080",
                "socket_path": str(fixture.socket_path),
                "relay_helper": str(fixture.helper_path),
                "helper_sha256": fixture.helper_sha256,
            },
        }
        choices = ["2"]
        for name in (
            "inactive",
            "validator-false",
            "validator-raises",
            "url-only",
            "no-socket",
            "valid-with-url",
        ):
            choices.extend([name, "2"] if name != "valid-with-url" else [name])
        preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=missing,
            proxy_socket_path=missing / "proxy.sock",
            relay_helper_path=missing / "proxy-relay",
            relay_helper_sha256="",
            allowed_endpoints=endpoints,
            interactive=True,
            input_fn=SequenceInput(choices),
            output_fn=outputs.append,
        )
        result = preflight.evaluate()
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_SELECT_ENDPOINT)
        self.assertEqual(result.proxy_socket, str(fixture.socket_path))
        joined = "\n".join(outputs)
        self.assertIn("not active", joined)
        self.assertIn("failed validation", joined)
        self.assertIn("must provide a Unix socket", joined)
        self.assertIn("does not provide a proxy socket", joined)

    def test_host_proxy_starter_signatures_results_and_failures(self):
        fixture = self.fixture(name="starter-runtime", create_socket=False)
        captured = []

        def one_argument_starter(config):
            captured.append(config)
            fixture.start_socket()
            return {
                "proxy_socket": fixture.socket_path,
                "relay_helper": fixture.helper_path,
                "helper_sha256": fixture.helper_sha256,
            }

        preflight = self.isolated_config(
            fixture,
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
            start_host_proxy=one_argument_starter,
            mission_policy={"id": "policy-1"},
            mission_scope={"version": 2},
            correlation={"mission_id": "mission-1"},
        )
        result = preflight.evaluate()
        self.assertTrue(result.allowed, result.error)
        self.assertEqual(result.action, ACTION_START_PROXY)
        self.assertEqual(captured[0]["mission_policy"], {"id": "policy-1"})
        self.assertEqual(captured[0]["mission_scope"], {"version": 2})
        self.assertEqual(captured[0]["correlation"], {"mission_id": "mission-1"})

        valid = self.fixture(name="starter-path-valid")
        missing = self.fixture(name="starter-path-missing", create_socket=False)
        path_preflight = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=missing.runtime_dir,
            proxy_socket_path=missing.socket_path,
            relay_helper_path=valid.helper_path,
            relay_helper_sha256=valid.helper_sha256,
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
            start_host_proxy=lambda: str(valid.socket_path),
        )
        self.assertTrue(path_preflight.evaluate().allowed)

        raising = self.isolated_config(
            fixture,
            proxy_socket_path=fixture.runtime_dir / "absent.sock",
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
            start_host_proxy=lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        raised_result = raising.evaluate()
        self.assertFalse(raised_result.allowed)
        self.assertEqual(raised_result.action, ACTION_REFUSE)
        self.assertEqual(raised_result.reason_code, "proxy_start_failed")
        self.assertIn("boom", raised_result.error)

        revalidation = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            runtime_dir=missing.runtime_dir,
            proxy_socket_path=missing.socket_path,
            relay_helper_path=missing.helper_path,
            relay_helper_sha256=missing.helper_sha256,
            interactive=True,
            input_fn=SequenceInput(["1"]),
            output_fn=lambda _text: None,
            start_host_proxy=lambda: {},
        )
        revalidation_result = revalidation.evaluate()
        self.assertFalse(revalidation_result.allowed)
        self.assertEqual(revalidation_result.action, ACTION_REFUSE)
        self.assertEqual(
            revalidation_result.reason_code,
            "proxy_start_revalidation_failed",
        )

        no_callback = self.isolated_config(
            fixture,
            proxy_socket_path=fixture.runtime_dir / "absent.sock",
        )
        with self.assertRaises(ProxyPreflightError):
            no_callback._invoke_host_starter()

    def test_interactive_eof_invalid_selection_limits_and_implicit_io(self):
        fixture = self.fixture(name="eof-runtime", create_socket=False)
        eof = self.isolated_config(
            fixture,
            interactive=True,
            input_fn=SequenceInput([]),
            output_fn=lambda _text: None,
        )
        eof_result = eof.evaluate()
        self.assertFalse(eof_result.allowed)
        self.assertEqual(eof_result.action, ACTION_CANCEL)
        self.assertEqual(eof_result.reason_code, "operator_cancelled_eof")

        implicit = self.isolated_config(
            fixture,
            interactive=True,
        )
        with mock.patch("builtins.input", return_value="4") as input_mock:
            with mock.patch("builtins.print") as print_mock:
                implicit_result = implicit.evaluate()
        self.assertEqual(input_mock.call_count, 1)
        self.assertTrue(print_mock.called)
        self.assertEqual(implicit_result.action, ACTION_CANCEL)
        self.assertEqual(implicit_result.reason_code, "operator_cancelled")

        invalid = self.isolated_config(
            fixture,
            interactive=True,
            input_fn=SequenceInput(["invalid"] * 8),
            output_fn=lambda _text: None,
        )
        invalid_result = invalid.evaluate()
        self.assertFalse(invalid_result.allowed)
        self.assertEqual(invalid_result.reason_code, "invalid_selection_limit")

        with mock.patch.dict(os.environ, {}, clear=True):
            local_eof = ProxyPreflight(
                profile=PROFILE_LOCAL_CONSTRAINED,
                allow_local_without_proxy=True,
                interactive=True,
                input_fn=SequenceInput([]),
                output_fn=lambda _text: None,
            )
            local_eof_result = local_eof.evaluate()
            self.assertEqual(local_eof_result.action, ACTION_CANCEL)
            self.assertEqual(
                local_eof_result.reason_code,
                "operator_cancelled_eof",
            )
            local_invalid = ProxyPreflight(
                profile=PROFILE_LOCAL_CONSTRAINED,
                allow_local_without_proxy=False,
                interactive=True,
                input_fn=SequenceInput(["invalid"] * 8),
                output_fn=lambda _text: None,
            )
            local_invalid_result = local_invalid.evaluate()
            self.assertEqual(local_invalid_result.action, ACTION_CANCEL)
            self.assertEqual(
                local_invalid_result.reason_code,
                "invalid_selection_limit",
            )

    def test_local_start_proxy_branches_cover_failure_fallback_and_validation(self):
        def raising_starter():
            raise RuntimeError("local boom")

        with mock.patch.dict(os.environ, {}, clear=True):
            raising = ProxyPreflight(
                profile=PROFILE_LOCAL_CONSTRAINED,
                allow_local_without_proxy=False,
                interactive=True,
                input_fn=SequenceInput(["1"]),
                output_fn=lambda _text: None,
                start_local_proxy=raising_starter,
            )
            raised = raising.evaluate()
            self.assertFalse(raised.allowed)
            self.assertEqual(raised.action, ACTION_REFUSE)
            self.assertEqual(raised.reason_code, "local_proxy_start_failed")
            self.assertIn("local boom", raised.error)

            no_url = ProxyPreflight(
                profile=PROFILE_LOCAL_CONSTRAINED,
                allow_local_without_proxy=False,
                interactive=True,
                input_fn=SequenceInput(["1"]),
                output_fn=lambda _text: None,
                start_local_proxy=lambda: None,
            )
            missing = no_url.evaluate()
            self.assertFalse(missing.allowed)
            self.assertEqual(missing.action, ACTION_REFUSE)
            self.assertEqual(missing.reason_code, "local_proxy_url_missing")

            invalid_url = ProxyPreflight(
                profile=PROFILE_LOCAL_CONSTRAINED,
                allow_local_without_proxy=False,
                interactive=True,
                input_fn=SequenceInput(["1"]),
                output_fn=lambda _text: None,
                start_local_proxy=lambda: "ftp://127.0.0.1:8080",
            )
            invalid = invalid_url.evaluate()
            self.assertFalse(invalid.allowed)
            self.assertEqual(invalid.action, ACTION_REFUSE)
            self.assertEqual(invalid.reason_code, "invalid_local_proxy_url")

        def configure_environment_proxy():
            os.environ["HTTP_PROXY"] = "http://127.0.0.1:8888"
            return None

        with mock.patch.dict(os.environ, {}, clear=True):
            fallback = ProxyPreflight(
                profile=PROFILE_LOCAL_CONSTRAINED,
                allow_local_without_proxy=False,
                interactive=True,
                input_fn=SequenceInput(["1"]),
                output_fn=lambda _text: None,
                start_local_proxy=configure_environment_proxy,
            )
            fallback_result = fallback.evaluate()
            self.assertTrue(fallback_result.allowed, fallback_result.error)
            self.assertEqual(fallback_result.action, ACTION_START_PROXY)
            self.assertEqual(
                fallback_result.proxy_url,
                "http://127.0.0.1:8888",
            )

    def test_default_effective_paths_invalid_profile_and_interactive_fallback(self):
        preflight = ProxyPreflight(profile=PROFILE_ISOLATED, interactive=False)
        self.assertEqual(
            preflight._effective_runtime_dir,
            Path(tempfile.gettempdir()) / "pentx-proxy",
        )
        self.assertEqual(
            preflight._effective_proxy_socket,
            preflight._effective_runtime_dir / "proxy.sock",
        )
        self.assertEqual(
            preflight._effective_relay_helper,
            preflight._effective_runtime_dir / "proxy-relay",
        )
        socket_only = ProxyPreflight(
            profile=PROFILE_ISOLATED,
            proxy_socket_path="/tmp/pentx-effective/proxy.sock",
        )
        self.assertEqual(
            socket_only._effective_runtime_dir,
            Path("/tmp/pentx-effective"),
        )
        self.assertEqual(
            socket_only._effective_relay_helper,
            Path("/tmp/pentx-effective/proxy-relay"),
        )
        preflight.profile = "unsupported"
        with self.assertRaises(ProxyPreflightError):
            preflight.evaluate()
        with mock.patch("sys.stdin") as stdin, mock.patch("sys.stdout") as stdout:
            stdin.isatty.side_effect = OSError("closed")
            stdout.isatty.return_value = True
            self.assertFalse(preflight._is_interactive(None))


class HostProxyUnixSocketTests(ProxyPreflightTestBase):
    def test_unix_socket_path_over_byte_limit_is_rejected(self):
        runtime_dir = self.root / "limit-runtime"
        runtime_dir.mkdir(mode=0o700)
        filename = "s" * (
            104 - len(os.fsencode(str(runtime_dir))) - 1
        )
        socket_path = runtime_dir / filename
        self.assertEqual(len(os.fsencode(str(socket_path))), 104)
        proxy = LocalTrafficProxy(
            self.root / "network-evidence.jsonl",
            mission_id="mission-1",
            branch_id="branch-1",
            policy=object(),
            unix_socket_path=socket_path,
        )
        self.addCleanup(proxy.stop)

        with self.assertRaisesRegex(
            ProxyStartupError, "unix proxy socket path is too long"
        ):
            proxy.start()
        self.assertFalse(socket_path.exists())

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
