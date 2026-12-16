#!/usr/bin/env python3
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import approval_api
from approval_api import (
    ApprovalApiServer,
    ApprovalAuthError,
    _validate_transport,
    init_token,
    is_loopback,
    load_token,
)
from approval_client import ApprovalApiClient, ApprovalApiError
from approvals import ApprovalLedger, ApprovalRequest, ApprovalStatus
import approval_cli


class ApprovalApiTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.token_path = self.root / ".pentx" / "token"
        init_token(self.token_path)
        self.token = load_token(self.token_path)
        self.ledger = ApprovalLedger(self.root / "approvals.jsonl")
        self.request = self.ledger.create(
            ApprovalRequest.create(
                "EXPLOIT_OTHER",
                "https://example.com/path",
                mission_id="mission-api",
                goal="RECON",
                ttl_seconds=300,
            )
        )
        self.server = ApprovalApiServer(
            self.ledger,
            port=0,
            operator="api-tester",
            source="unittest",
            token_path=self.token_path,
        )
        self.server.start()
        self.addCleanup(self.server.stop)

    def call(
        self,
        method,
        path,
        payload=None,
        *,
        token="__default__",
        authorization=None,
    ):
        body = None
        headers = {}
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if authorization is not None:
            headers["Authorization"] = authorization
        elif token == "__default__":
            headers["Authorization"] = f"Bearer {self.token}"
        elif token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(
            self.server.url + path,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read())
            finally:
                exc.close()

    def test_health_is_public_and_reports_bearer_auth(self):
        status, payload = self.call("GET", "/v1/health", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["auth"], "bearer")

    def test_approval_read_and_mutation_routes_require_valid_token(self):
        routes = (
            ("GET", "/v1/approvals", None),
            ("GET", f"/v1/approvals/{self.request.approval_id}", None),
            (
                "POST",
                f"/v1/approvals/{self.request.approval_id}/decision",
                {"decision": "approve"},
            ),
            (
                "POST",
                f"/v1/approvals/{self.request.approval_id}/revoke",
                {"reason": "test"},
            ),
        )
        for method, path, payload in routes:
            status, body = self.call(method, path, payload, token=None)
            self.assertEqual(status, 401)
            self.assertNotIn(self.token, json.dumps(body))
            status, body = self.call(method, path, payload, token="invalid-token")
            self.assertEqual(status, 401)
            self.assertNotIn("invalid-token", json.dumps(body))
            status, body = self.call(
                method, path, payload, authorization=f"Basic {self.token}"
            )
            self.assertEqual(status, 401)
            self.assertNotIn(self.token, json.dumps(body))
        self.assertEqual(
            self.ledger.get(self.request.approval_id).status,
            ApprovalStatus.PENDING.value,
        )

        request = Request(
            self.server.url + "/v1/approvals",
            headers={},
            method="GET",
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 401)
        self.assertIn("Bearer", caught.exception.headers.get("WWW-Authenticate", ""))
        caught.exception.close()

    def test_tokens_are_never_logged_or_reflected(self):
        marker = "secret-marker-token-value"
        log = io.StringIO()
        with mock.patch.object(approval_api.sys, "stderr", log):
            status, payload = self.call(
                "GET",
                "/v1/approvals",
                token=marker,
            )
            self.assertEqual(status, 401)
            self.assertNotIn(marker, json.dumps(payload))
            status, _ = self.call("GET", "/v1/approvals")
            self.assertEqual(status, 200)
        output = log.getvalue()
        self.assertNotIn(marker, output)
        self.assertNotIn(self.token, output)

    def test_list_and_get_approval(self):
        status, payload = self.call("GET", "/v1/approvals?status=pending")
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["approvals"][0]["approval_id"], self.request.approval_id)

        status, payload = self.call("GET", f"/v1/approvals/{self.request.approval_id}")
        self.assertEqual(status, 200)
        self.assertEqual(payload["approval"]["target"], "example.com")

    def test_approve_decision_is_persisted_with_api_operator(self):
        status, payload = self.call(
            "POST",
            f"/v1/approvals/{self.request.approval_id}/decision",
            {"decision": "approve", "reason": "validated by operator"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], ApprovalStatus.APPROVED.value)

        stored = self.ledger.get(self.request.approval_id)
        self.assertEqual(stored.status, ApprovalStatus.APPROVED.value)
        self.assertTrue(stored.decision_id)
        self.assertIn('"actor":"api-tester"', self.ledger.path.read_text())

    def test_payload_operator_overrides_server_default(self):
        status, _ = self.call(
            "POST",
            f"/v1/approvals/{self.request.approval_id}/decision",
            {"decision": "approve", "operator": "alice"},
        )
        self.assertEqual(status, 200)
        self.assertIn('"actor":"alice"', self.ledger.path.read_text())

    def test_consumed_approval_rejects_later_human_decisions(self):
        self.call(
            "POST",
            f"/v1/approvals/{self.request.approval_id}/decision",
            {"decision": "approve"},
        )
        self.ledger.consume(
            self.request.approval_id,
            action="EXPLOIT_OTHER",
            target="example.com",
            mission_id="mission-api",
            goal="RECON",
        )

        for path, payload in (
            (f"/v1/approvals/{self.request.approval_id}/decision", {"decision": "deny"}),
            (f"/v1/approvals/{self.request.approval_id}/decision", {"decision": "approve"}),
            (f"/v1/approvals/{self.request.approval_id}/revoke", {"reason": "late"}),
        ):
            status, body = self.call("POST", path, payload)
            self.assertEqual(status, 409)
            self.assertIn("consumed", body["error"])
        stored = self.ledger.get(self.request.approval_id)
        self.assertEqual(stored.effective_status(self.ledger.clock()), "consumed")
        self.assertEqual(self.ledger.verify_chain(), [])

    def test_expired_pending_approval_cannot_be_approved_via_api(self):
        expired = self.ledger.create(
            ApprovalRequest.create(
                "EXPLOIT_OTHER",
                "example.com",
                mission_id="mission-api",
                goal="RECON",
                expires_at="2000-01-01T00:00:00Z",
            )
        )
        status, payload = self.call(
            "POST",
            f"/v1/approvals/{expired.approval_id}/decision",
            {"decision": "approve"},
        )
        self.assertEqual(status, 400)
        self.assertIn("expired", payload["error"])
        self.assertEqual(
            self.ledger.get(expired.approval_id).effective_status(
                self.ledger.clock()
            ),
            "expired",
        )

    def test_tampered_ledger_reports_integrity_error_over_api(self):
        path = self.ledger.path
        rows = path.read_text().splitlines()
        first = json.loads(rows[0])
        first["request"]["tier"] = "Critical"
        rows[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        path.write_text("\n".join(rows) + "\n")

        status, payload = self.call("GET", "/v1/approvals")
        self.assertEqual(status, 500)
        self.assertIn("Integrity-Error", payload["error"])
        status, payload = self.call(
            "POST",
            f"/v1/approvals/{self.request.approval_id}/decision",
            {"decision": "approve"},
        )
        self.assertEqual(status, 500)
        self.assertIn("Integrity-Error", payload["error"])
        self.assertIn('"tier":"Critical"', path.read_text())

    def test_revoke_endpoint(self):
        status, payload = self.call(
            "POST",
            f"/v1/approvals/{self.request.approval_id}/revoke",
            {"reason": "scope changed"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], ApprovalStatus.REVOKED.value)

    def test_invalid_decision_and_malformed_json_are_rejected(self):
        status, payload = self.call(
            "POST",
            f"/v1/approvals/{self.request.approval_id}/decision",
            {"decision": "maybe"},
        )
        self.assertEqual(status, 400)
        self.assertIn("decision", payload["error"])

        request = Request(
            self.server.url + f"/v1/approvals/{self.request.approval_id}/decision",
            data=b"{not-json",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
            },
            method="POST",
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

    def test_operator_cli_lists_and_approves_with_token(self):
        base = ["--url", self.server.url, "--token-file", str(self.token_path)]

        output = io.StringIO()
        with redirect_stdout(output):
            code = approval_cli.main(base + ["list", "--status", "pending"])
        self.assertEqual(code, 0)
        self.assertIn(self.request.approval_id, output.getvalue())

        output = io.StringIO()
        with redirect_stdout(output):
            code = approval_cli.main(
                base + ["approve", self.request.approval_id, "--reason", "cli"]
            )
        self.assertEqual(code, 0)
        self.assertIn("approved", output.getvalue())
        self.assertEqual(
            self.ledger.get(self.request.approval_id).status,
            ApprovalStatus.APPROVED.value,
        )

    def test_operator_cli_missing_token_prints_init_command(self):
        missing = self.root / "missing-token"
        error = io.StringIO()
        with redirect_stderr(error):
            code = approval_cli.main(
                [
                    "--url",
                    self.server.url,
                    "--token-file",
                    str(missing),
                    "list",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("pentx auth init", error.getvalue())
        self.assertNotIn(self.token, error.getvalue())

        empty_home = self.root / "empty-home"
        empty_home.mkdir()
        error = io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(empty_home)}), \
                redirect_stderr(error):
            code = approval_cli.main(["--url", self.server.url, "list"])
        self.assertEqual(code, 1)
        self.assertIn("pentx auth init", error.getvalue())
        self.assertFalse((empty_home / ".pentx" / "token").exists())

    def test_operator_cli_confirm_shows_and_approves(self):
        second = self.ledger.create(
            ApprovalRequest.create(
                "EXPLOIT_RCE",
                "https://example.com/admin",
                mission_id="mission-confirm",
                goal="LATERAL",
                ttl_seconds=300,
                metadata={"impact_class": "irreversible", "mode": "operator_decision"},
            )
        )
        output = io.StringIO()
        with redirect_stdout(output):
            code = approval_cli.main(
                [
                    "--url",
                    self.server.url,
                    "--token-file",
                    str(self.token_path),
                    "confirm",
                    second.approval_id,
                    "--yes",
                    "--reason",
                    "confirmed in test",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("EXPLOIT_RCE", output.getvalue())
        self.assertIn("irreversible", output.getvalue())
        self.assertEqual(
            self.ledger.get(second.approval_id).status,
            ApprovalStatus.APPROVED.value,
        )

    def test_loopback_only_transport(self):
        self.assertTrue(is_loopback("127.0.0.1"))
        self.assertTrue(is_loopback("::1"))
        self.assertTrue(is_loopback("localhost"))
        self.assertFalse(is_loopback("0.0.0.0"))
        self.assertFalse(is_loopback("example.com"))

        with self.assertRaises(ValueError):
            ApprovalApiServer(
                self.ledger,
                bind="0.0.0.0",
                port=0,
                token_path=self.token_path,
            )
        with self.assertRaises(ValueError):
            _validate_transport(Namespace(bind="0.0.0.0"))
        _validate_transport(Namespace(bind="127.0.0.1"))

    def test_rate_limit_returns_429(self):
        limited = ApprovalApiServer(
            self.ledger,
            port=0,
            rate_limit_per_minute=2,
            token_path=self.token_path,
        )
        limited.start()
        self.addCleanup(limited.stop)
        original = self.server
        self.server = limited
        try:
            first, _ = self.call("GET", "/v1/health", token=None)
            second, _ = self.call("GET", "/v1/health", token=None)
            third, payload = self.call("GET", "/v1/health", token=None)
        finally:
            self.server = original
        self.assertEqual((first, second, third), (200, 200, 429))
        self.assertIn("rate limit", payload["error"])

    def test_client_lists_decides_and_reports_api_errors(self):
        client = ApprovalApiClient(self.server.url, token_path=self.token_path)
        rows = client.list(status="pending")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["approval_id"], self.request.approval_id)

        approved = client.approve(
            self.request.approval_id, reason="client test", operator="bob"
        )
        self.assertEqual(approved["status"], ApprovalStatus.APPROVED.value)

        with self.assertRaises(ApprovalApiError) as caught:
            client.deny(self.request.approval_id, reason="too late")
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("approved", str(caught.exception).lower())

        with self.assertRaises(ApprovalApiError) as caught:
            client.get("missing-approval")
        self.assertEqual(caught.exception.status, 404)

    def test_client_missing_token_raises_actionable_error(self):
        client = ApprovalApiClient(
            self.server.url,
            token_path=self.root / "missing-token",
        )
        with self.assertRaises(ApprovalAuthError) as caught:
            client.list()
        self.assertIn("pentx auth init", str(caught.exception))

    def test_client_invalid_token_reports_unauthorized(self):
        client = ApprovalApiClient(self.server.url, token_path=self.token_path)
        with mock.patch(
            "approval_client.load_token",
            return_value="wrong-token",
        ):
            with self.assertRaises(ApprovalApiError) as caught:
                client.list()
        self.assertEqual(caught.exception.status, 401)
        self.assertIn("pentx auth init", str(caught.exception))

    def test_rotated_token_invalidates_old_token_live(self):
        old_token = self.token
        init_token(self.token_path, rotate=True)
        new_token = load_token(self.token_path)
        self.assertNotEqual(old_token, new_token)
        status, _ = self.call("GET", "/v1/approvals", token=old_token)
        self.assertEqual(status, 401)
        status, payload = self.call("GET", "/v1/approvals", token=new_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 1)
        self.token = new_token

    def test_server_cli_missing_token_prints_init_command(self):
        error = io.StringIO()
        with redirect_stderr(error):
            code = approval_api.main(
                [
                    "--ledger",
                    str(self.root / "missing-token-ledger.jsonl"),
                    "--port",
                    "0",
                    "--token-file",
                    str(self.root / "missing-token"),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("pentx auth init", error.getvalue())

    def test_unknown_approval_returns_404(self):
        status, _ = self.call("GET", "/v1/approvals/does-not-exist")
        self.assertEqual(status, 404)
        status, _ = self.call(
            "POST",
            "/v1/approvals/does-not-exist/decision",
            {"decision": "approve"},
        )
        self.assertEqual(status, 404)


class ApprovalTokenTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def test_token_creation_rotation_and_permissions(self):
        token_path = self.root / ".pentx" / "token"
        created = init_token(token_path)
        self.assertEqual(created, token_path)
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(token_path.parent.stat().st_mode), 0o700)
        first = load_token(token_path)
        self.assertGreaterEqual(len(first), 32)

        with self.assertRaises(ApprovalAuthError) as caught:
            init_token(token_path)
        self.assertIn("pentx auth init --rotate", str(caught.exception))
        self.assertEqual(load_token(token_path), first)

        init_token(token_path, rotate=True)
        second = load_token(token_path)
        self.assertNotEqual(first, second)
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)

    def test_load_token_rejects_missing_loose_and_symlink_files(self):
        missing = self.root / "missing-token"
        with self.assertRaises(ApprovalAuthError) as caught:
            load_token(missing)
        self.assertIn("pentx auth init", str(caught.exception))

        loose = self.root / "loose-token"
        loose.write_text("token-value\n")
        fake_stat = mock.Mock(st_mode=stat.S_IFREG | 0o640)
        with mock.patch("pathlib.Path.lstat", return_value=fake_stat):
            with self.assertRaises(ApprovalAuthError) as caught:
                load_token(loose)
        self.assertIn("0600", str(caught.exception))

        good = self.root / ".pentx" / "token"
        init_token(good)
        link = self.root / "linked-token"
        link.symlink_to(good)
        with self.assertRaises(ApprovalAuthError) as caught:
            load_token(link)
        self.assertIn("regular file", str(caught.exception))

        empty = self.root / "empty-token"
        empty.write_text("\n")
        os.chmod(empty, 0o600)
        with self.assertRaises(ApprovalAuthError) as caught:
            load_token(empty)
        self.assertIn("pentx auth init --rotate", str(caught.exception))

    def test_server_refuses_to_start_without_valid_token(self):
        ledger = ApprovalLedger(self.root / "approvals.jsonl")
        server = ApprovalApiServer(
            ledger,
            port=0,
            token_path=self.root / "missing-token",
        )
        with self.assertRaises(ApprovalAuthError) as caught:
            server.start()
        self.assertIn("pentx auth init", str(caught.exception))
        self.assertIsNone(server.httpd)


if __name__ == "__main__":
    unittest.main()
