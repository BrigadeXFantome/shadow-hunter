#!/usr/bin/env python3
import io
import json
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from approval_api import (
    ApprovalApiServer,
    _validate_transport,
    is_loopback,
)
from approval_client import ApprovalApiClient, ApprovalApiError
from approvals import ApprovalLedger, ApprovalRequest, ApprovalStatus
import approval_cli


class ApprovalApiTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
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
        )
        self.server.start()
        self.addCleanup(self.server.stop)

    def call(self, method, path, payload=None):
        body = None
        headers = {}
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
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

    def test_health_and_list_need_no_transport_auth(self):
        status, payload = self.call("GET", "/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertIn("none", payload["auth"])

        status, payload = self.call("GET", "/v1/approvals")
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 1)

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
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

    def test_operator_cli_lists_and_approves_without_token(self):
        base = ["--url", self.server.url]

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
            ApprovalApiServer(self.ledger, bind="0.0.0.0", port=0)
        with self.assertRaises(ValueError):
            _validate_transport(Namespace(bind="0.0.0.0"))
        _validate_transport(Namespace(bind="127.0.0.1"))

    def test_rate_limit_returns_429(self):
        limited = ApprovalApiServer(
            self.ledger,
            port=0,
            rate_limit_per_minute=2,
        )
        limited.start()
        self.addCleanup(limited.stop)
        original = self.server
        self.server = limited
        try:
            first, _ = self.call("GET", "/v1/health")
            second, _ = self.call("GET", "/v1/health")
            third, payload = self.call("GET", "/v1/health")
        finally:
            self.server = original
        self.assertEqual((first, second, third), (200, 200, 429))
        self.assertIn("rate limit", payload["error"])

    def test_client_lists_decides_and_reports_api_errors(self):
        client = ApprovalApiClient(self.server.url)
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

    def test_unknown_approval_returns_404(self):
        status, _ = self.call("GET", "/v1/approvals/does-not-exist")
        self.assertEqual(status, 404)
        status, _ = self.call(
            "POST",
            "/v1/approvals/does-not-exist/decision",
            {"decision": "approve"},
        )
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
