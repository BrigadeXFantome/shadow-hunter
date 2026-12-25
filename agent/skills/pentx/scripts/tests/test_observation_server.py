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
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import observation_server
from approval_api import ApprovalAuthError, init_token, load_token
from observation_server import APP_CSP, ObservationServer, REPORT_CSP


class ObservationServerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.out = self.root / "run"
        self.mission_dir = self.out / "mission"
        self.mission_dir.mkdir(parents=True)
        self.state_path = self.mission_dir / "state.json"
        self.write_state()
        self.token_path = self.root / ".pentx" / "token"
        init_token(self.token_path)
        self.token = load_token(self.token_path)
        (self.out / "report.html").write_text(
            "<html><body><h1>Report</h1></body></html>",
            encoding="utf-8",
        )
        (self.out / "findings.csv").write_text(
            "key,name\nexample,SQLi\n",
            encoding="utf-8",
        )
        (self.out / "exec-summary.md").write_text(
            "# Summary\n",
            encoding="utf-8",
        )
        (self.out / "secret.txt").write_text(
            "not an allowed report",
            encoding="utf-8",
        )
        os.symlink(
            self.out / "report.html",
            self.out / "exec-summary.html",
        )
        self.log = io.StringIO()
        log_patch = mock.patch.object(observation_server.sys, "stderr", self.log)
        log_patch.start()
        self.addCleanup(log_patch.stop)
        self.server = ObservationServer(
            self.out,
            port=0,
            rate_limit_per_minute=1000,
            token_path=self.token_path,
        )
        self.server.start()
        self.addCleanup(self.server.stop)

    def write_state(self, **overrides):
        raw = {
            "mission_id": "mission-web",
            "target": "https://example.com",
            "goal": "RECON",
            "out_dir": str(self.out),
            "status": "running",
            "iteration": 1,
            "metadata": {"mode": "assisted"},
        }
        raw.update(overrides)
        self.state_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    def call(
        self,
        method,
        path,
        *,
        token="__default__",
        authorization=None,
        server=None,
        body=None,
        extra_headers=None,
    ):
        target = server or self.server
        headers = dict(extra_headers or {})
        if authorization is not None:
            headers["Authorization"] = authorization
        elif token == "__default__":
            headers["Authorization"] = f"Bearer {self.token}"
        elif token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(
            target.url + path,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read()
        except HTTPError as exc:
            try:
                return exc.code, dict(exc.headers), exc.read()
            finally:
                exc.close()

    def test_health_static_assets_are_public_and_hardened(self):
        status, headers, body = self.call("GET", "/health", token=None)
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(
            payload,
            {
                "status": "ok",
                "service": "pentx-observatory",
                "version": "1",
                "auth": "bearer",
                "read_only": True,
            },
        )
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(headers["Content-Security-Policy"], APP_CSP)
        self.assertNotIn("Set-Cookie", headers)
        self.assertNotIn("mission-web", body.decode())

        expected = {
            "/": ("text/html", ["<script src=\"/app.js\"", "sessionStorage", "Lecture seule"]),
            "/app.js": ("text/javascript", ["sessionStorage", "/api/snapshot"]),
            "/style.css": ("text/css", [".tone-active", ".tone-contextual", ".tone-risk"]),
        }
        for path, (content_type, needles) in expected.items():
            status, headers, body = self.call("GET", path, token=None)
            self.assertEqual(status, 200, path)
            text = body.decode("utf-8")
            self.assertTrue(headers["Content-Type"].startswith(content_type))
            self.assertEqual(headers["Content-Security-Policy"], APP_CSP)
            for needle in needles:
                self.assertIn(needle, text)
            self.assertNotIn(self.token, text)
            self.assertNotIn("mission-web", text)
        index = self.call("GET", "/", token=None)[2].decode("utf-8")
        self.assertNotIn("<script>", index)
        self.assertNotIn("onclick=", index)
        self.assertNotIn("onerror=", index)
        self.assertNotIn("style=", index)
        app = self.call("GET", "/app.js", token=None)[2].decode("utf-8")
        self.assertNotIn("innerHTML", app)
        self.assertNotIn("eval(", app)
        self.assertNotIn("new Function", app)
        self.assertNotIn("document.write", app)
        self.assertNotIn("localStorage", app)
        self.assertIn("Authorization", app)
        self.assertEqual(index.count("<script"), 1)
        self.assertIn("<script src=\"/app.js\" defer></script>", index)

    def test_snapshot_requires_bearer_token_and_rotates_live(self):
        status, headers, body = self.call("GET", "/api/snapshot", token=None)
        self.assertEqual(status, 401)
        self.assertIn("Bearer", headers["WWW-Authenticate"])
        self.assertEqual(json.loads(body), {"error": "unauthorized"})
        self.assertNotIn(self.token, self.log.getvalue())

        for authorization in (
            "Bearer invalid-token",
            "Basic dXNlcjpwYXNz",
            "Bearer",
            f"bearer {self.token} extra",
            self.token,
        ):
            status, _, body = self.call(
                "GET", "/api/snapshot", authorization=authorization
            )
            self.assertEqual(status, 401, authorization)
            self.assertNotIn(self.token, body.decode())
            self.assertNotIn("invalid-token", body.decode())

        status, _, body = self.call("GET", f"/api/snapshot?token={self.token}", token=None)
        self.assertEqual(status, 401)
        self.assertNotIn(self.token, body.decode())
        self.assertNotIn(self.token, self.log.getvalue())

        status, headers, body = self.call("GET", "/api/snapshot")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Security-Policy"], APP_CSP)
        self.assertEqual(headers["Cache-Control"], "no-store")
        payload = json.loads(body)
        self.assertEqual(payload["schema_version"], "1.1")
        self.assertEqual(payload["mission"]["mission_id"], "mission-web")
        self.assertTrue(payload["read_only"])
        self.assertEqual(payload["mode"]["value"], "co_pilot")
        self.assertNotIn(self.token, body.decode())

        old_token = self.token
        init_token(self.token_path, rotate=True)
        new_token = load_token(self.token_path)
        self.assertNotEqual(old_token, new_token)
        status, _, _ = self.call("GET", "/api/snapshot", token=old_token)
        self.assertEqual(status, 401)
        status, _, body = self.call("GET", "/api/snapshot", token=new_token)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["mission"]["mission_id"], "mission-web")

    def test_reports_use_allowlist_auth_and_report_csp(self):
        status, _, _ = self.call("GET", "/reports/report.html", token=None)
        self.assertEqual(status, 401)
        status, _, _ = self.call("GET", "/reports/secret.txt")
        self.assertEqual(status, 404)
        status, _, _ = self.call("GET", "/reports/exec-summary.html")
        self.assertEqual(status, 404)
        status, _, _ = self.call("GET", "/reports/..%2Fsecret.txt")
        self.assertEqual(status, 404)

        status, headers, body = self.call("GET", "/reports/report.html")
        self.assertEqual(status, 200)
        self.assertIn("Report", body.decode())
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        self.assertEqual(headers["Content-Security-Policy"], REPORT_CSP)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertIn("style-src 'unsafe-inline'", headers["Content-Security-Policy"])
        self.assertIn("form-action 'none'", headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn('filename="report.html"', headers["Content-Disposition"])

        status, headers, body = self.call("GET", "/reports/findings.csv")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/csv"))
        self.assertIn("SQLi", body.decode())

        status, headers, body = self.call("GET", "/reports/exec-summary.md")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/markdown"))
        self.assertIn("Summary", body.decode())

        status, _, _ = self.call("GET", "/reports/missing.html")
        self.assertEqual(status, 404)

    def test_destructive_methods_are_405_even_without_auth(self):
        before = {
            path.relative_to(self.out).as_posix(): path.read_bytes()
            if path.is_file()
            else None
            for path in self.out.rglob("*")
        }
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"):
            status, headers, body = self.call(
                method,
                "/api/snapshot",
                token=None,
                body=b"{}" if method in ("POST", "PUT", "PATCH") else None,
            )
            self.assertEqual(status, 405, method)
            self.assertEqual(headers["Allow"], "GET")
            if method == "HEAD":
                self.assertEqual(body, b"")
            else:
                self.assertEqual(json.loads(body), {"error": "method not allowed"})
        after = {
            path.relative_to(self.out).as_posix(): path.read_bytes()
            if path.is_file()
            else None
            for path in self.out.rglob("*")
        }
        self.assertEqual(after, before)

    def test_rate_limit_returns_429(self):
        limited = ObservationServer(
            self.out,
            port=0,
            rate_limit_per_minute=2,
            token_path=self.token_path,
        )
        limited.start()
        self.addCleanup(limited.stop)
        first = self.call("GET", "/health", token=None, server=limited)[0]
        second = self.call("GET", "/health", token=None, server=limited)[0]
        third, _, body = self.call("GET", "/health", token=None, server=limited)
        self.assertEqual((first, second, third), (200, 200, 429))
        self.assertEqual(json.loads(body), {"error": "rate limit exceeded"})

    def test_loopback_only_transport_and_start_errors(self):
        for bind in ("0.0.0.0", "192.168.1.10", "example.com", "::"):
            with self.assertRaises(ValueError):
                ObservationServer(
                    self.out,
                    bind=bind,
                    port=0,
                    token_path=self.token_path,
                )
        with self.assertRaisesRegex(ApprovalAuthError, "token missing"):
            ObservationServer(
                self.out,
                port=0,
                token_path=self.root / "missing-token",
            ).start()
        with self.assertRaisesRegex(RuntimeError, "already started"):
            self.server.start()

    def test_cli_main_reports_missing_token_and_missing_mission(self):
        stderr = io.StringIO()
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = observation_server.main(
                [
                    "--mission-dir",
                    str(self.out),
                    "--port",
                    "0",
                    "--token-file",
                    str(self.root / "missing-token"),
                ]
            )
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("token missing", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            code = observation_server.main(
                [
                    "--mission-dir",
                    str(self.root / "missing-mission"),
                    "--port",
                    "0",
                    "--token-file",
                    str(self.token_path),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("mission state not found", stderr.getvalue())

    def test_tokens_and_snapshot_failures_never_leak_logs_or_tracebacks(self):
        marker = "secret-marker-token-value"
        self.call("GET", "/api/snapshot", token=marker)
        self.call("GET", f"/health?token={marker}", token=None)
        self.call("GET", "/api/snapshot")
        log = self.log.getvalue()
        self.assertNotIn(marker, log)
        self.assertNotIn(self.token, log)
        self.assertIn("GET /api/snapshot", log)
        self.assertNotIn("GET /health?token", log)

        missing = ObservationServer(
            self.root / "missing-mission",
            port=0,
            token_path=self.token_path,
        )
        missing.start()
        self.addCleanup(missing.stop)
        status, headers, body = self.call(
            "GET", "/api/snapshot", server=missing
        )
        self.assertEqual(status, 404)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn(b"Traceback", body)
        self.assertIn("mission state not found", json.loads(body)["error"])

        self.state_path.write_text(
            json.dumps(
                {
                    "mission_id": "mission-web",
                    "target": "https://example.com",
                    "metadata": [],
                }
            ),
            encoding="utf-8",
        )
        status, _, body = self.call("GET", "/api/snapshot")
        self.assertEqual(status, 500)
        self.assertEqual(
            json.loads(body),
            {"error": "mission state metadata must be an object"},
        )
        self.assertNotIn(b"Traceback", body)

    def test_server_snapshot_endpoint_is_read_only(self):
        before = {
            path.relative_to(self.out).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.lstat().st_mtime_ns,
                path.lstat().st_mode,
            )
            for path in self.out.rglob("*")
        }
        for _ in range(3):
            status, _, _ = self.call("GET", "/api/snapshot")
            self.assertEqual(status, 200)
        after = {
            path.relative_to(self.out).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.lstat().st_mtime_ns,
                path.lstat().st_mode,
            )
            for path in self.out.rglob("*")
        }
        self.assertEqual(after, before)
        self.assertEqual(
            sorted(path.name for path in self.out.iterdir()),
            sorted(["mission", "report.html", "findings.csv", "exec-summary.md", "secret.txt", "exec-summary.html"]),
        )


if __name__ == "__main__":
    unittest.main()
