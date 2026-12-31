#!/usr/bin/env python3
import ast
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parents[3]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))

import pentx
import phase_recon
import phase_scan
import phase_vuln
import owscan_wrapper
import tool_manager
from pentx_common import FindingsStore, run_cmd


class SecurityHygieneTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)
        self.payload = f"example.com; touch {self.out / 'pwned'}"

    def _assert_no_shell_call(self, run_mock):
        for call in run_mock.call_args_list:
            self.assertNotIn("shell", call.kwargs)
            self.assertIsInstance(call.args[0], list)

    def test_production_code_has_no_shell_true(self):
        files = [SCRIPTS / "pentx.py", *sorted((SCRIPTS / "lib").glob("*.py"))]
        for path in files:
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                for keyword in node.keywords:
                    if (
                        keyword.arg == "shell"
                        and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is True
                    ):
                        self.fail(f"shell execution enabled in {path}")

    def test_run_cmd_treats_metacharacters_as_data(self):
        marker = self.out / "pwned"
        payload = f"example.com; touch {marker}"
        out, stderr, code = run_cmd(
            [sys.executable, "-c", "import sys; print(sys.argv[1])", payload]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(out.strip(), payload)
        self.assertFalse(marker.exists())

    def test_run_cmd_string_does_not_interpret_shell_metacharacters(self):
        marker = self.out / "pwned-string"
        payload = f"example.com; touch {marker}"
        code = (
            "import sys; print(sys.argv[1])"
        )
        command = (
            f"{shlex.quote(sys.executable)} -c {shlex.quote(code)} "
            f"{shlex.quote(payload)}"
        )
        out, stderr, rc = run_cmd(command)
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(out.strip(), payload)
        self.assertFalse(marker.exists())

    def test_models_config_has_no_hardcoded_key(self):
        models_path = REPO / "agent" / "models.json"
        raw = models_path.read_text()
        data = json.loads(raw)
        self.assertEqual(
            data["providers"]["9router"]["apiKey"],
            "REPLACE_WITH_LOCAL_CONFIG",
        )
        needle = "9router" + "-local"
        for root, dirs, files in os.walk(REPO):
            dirs[:] = [
                d for d in dirs
                if d not in {".git", ".venv", "node_modules", "__pycache__"}
            ]
            for name in files:
                path = Path(root) / name
                try:
                    text = path.read_text(errors="ignore")
                except OSError:
                    continue
                self.assertNotIn(needle, text, f"hardcoded key in {path}")
        self.assertIn(
            "agent/models.local.json",
            (REPO / ".gitignore").read_text(),
        )

    def test_swarm_flag_fails_explicitly(self):
        stderr = io.StringIO()
        with mock.patch.object(
            sys, "argv", ["pentx.py", "--swarm", "https://example.com"]
        ), mock.patch.object(pentx, "run_mission") as run_mission, \
                redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pentx.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--swarm is unavailable", stderr.getvalue())
        run_mission.assert_not_called()

    def test_obscura_flag_fails_explicitly(self):
        stderr = io.StringIO()
        with mock.patch.object(
            sys, "argv", ["pentx.py", "--obscura", "https://example.com"]
        ), mock.patch.object(pentx, "run_mission") as run_mission, \
                redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pentx.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--obscura is unavailable", stderr.getvalue())
        run_mission.assert_not_called()

    def test_nmap_uses_argument_list_without_shell(self):
        with mock.patch.object(phase_scan, "have", return_value=True), \
                mock.patch.object(phase_scan, "run_cmd", return_value=("", "", 0)) as run:
            phase_scan.nmap_scan(self.payload, "80,443", self.out)
        self._assert_no_shell_call(run)
        command = run.call_args.args[0]
        self.assertEqual(command[0], "nmap")
        self.assertEqual(command[-1], self.payload)
        self.assertIn("--", command)

    def test_ffuf_uses_argument_list_without_shell(self):
        store = FindingsStore(self.out)
        url = f"http://{self.payload}"
        with mock.patch.object(phase_scan, "have", return_value=True), \
                mock.patch.object(phase_scan, "run_cmd", return_value=("", "", 0)) as run:
            phase_scan.ffuf_scan(url, self.out, store)
        self._assert_no_shell_call(run)
        command = run.call_args.args[0]
        self.assertEqual(command[0], "ffuf")
        self.assertEqual(command[command.index("-u") + 1], f"{url}/FUZZ")

    def test_sqlmap_uses_argument_list_without_shell(self):
        url = f"http://{self.payload}"
        with mock.patch.object(phase_vuln, "have", return_value=True), \
                mock.patch.object(phase_vuln, "run_cmd", return_value=("clean", "", 0)) as run:
            phase_vuln.sqli_check(url, self.out)
        self._assert_no_shell_call(run)
        command = run.call_args.args[0]
        self.assertEqual(command[0], "sqlmap")
        self.assertEqual(command[command.index("-u") + 1], url)

    def test_httpx_and_nuclei_use_argument_lists_without_shell(self):
        (self.out / "assets.txt").write_text("example.com\n")
        with mock.patch.object(
            phase_recon, "have", side_effect=lambda t: t in {"httpx", "nuclei"}
        ), mock.patch.object(phase_recon, "run_cmd", return_value=("", "", 0)) as run:
            phase_recon.enhanced_httpx_probes(self.out, {"example.com"}, "http://example.com")
        self._assert_no_shell_call(run)
        tools = [call.args[0][0] for call in run.call_args_list]
        self.assertIn("httpx", tools)
        self.assertIn("nuclei", tools)

    def test_owscan_uses_argument_list_without_shell(self):
        script = self.out / "owscan.php"
        script.write_text("<?php")
        fake_php = self.out / "php"
        fake_php.write_text("")
        with mock.patch.object(owscan_wrapper, "OWSCAN_PHP", script), \
                mock.patch.object(owscan_wrapper, "OWSCAN_EXE", self.out / "missing"), \
                mock.patch.object(owscan_wrapper, "_which", return_value=True), \
                mock.patch.object(owscan_wrapper.shutil, "which", return_value=str(fake_php)), \
                mock.patch.object(owscan_wrapper, "run_command") as run:
            run.return_value = mock.Mock(
                stdout="clean", stderr="", returncode=0,
                timed_out=False, error="",
            )
            owscan_wrapper.run_owscan(self.payload, str(self.out))
        command = run.call_args.args[0]
        self.assertEqual(command[:3], [str(fake_php), str(script), "-u"])
        self.assertEqual(command[3], self.payload)
        self.assertNotIn("shell", run.call_args.kwargs)

    def test_onex_install_uses_cwd_instead_of_cd(self):
        package = "nmap; touch pwned"
        with mock.patch.object(tool_manager, "onex_available", return_value=True), \
                mock.patch.object(tool_manager, "have", return_value=True), \
                mock.patch.object(tool_manager, "run_cmd", return_value=("", "", 0)) as run:
            ok, _ = tool_manager.onex_install(package)
        self.assertTrue(ok)
        command = run.call_args.args[0]
        self.assertEqual(command[:3], ["sh", str(tool_manager.ONEX_BIN), "install"])
        self.assertEqual(command[3], package)
        self.assertEqual(run.call_args.kwargs["cwd"], str(tool_manager.ONEX_DIR))
        self.assertNotIn("shell", run.call_args.kwargs)

    def test_onex_install_rejects_rc_zero_when_tool_is_missing(self):
        with mock.patch.object(tool_manager, "onex_available", return_value=True), \
                mock.patch.object(tool_manager, "have", return_value=False), \
                mock.patch.object(tool_manager, "run_cmd", return_value=("", "", 0)):
            ok, msg = tool_manager.onex_install("nmap")
        self.assertFalse(ok)
        self.assertIn("not available in PATH", msg)

    def test_pentx_tools_status_invokes_tool_manager_main(self):
        status = {
            "nmap": {"required": True, "installed": True, "onex_pkg": "nmap"},
        }
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["pentx.py", "--tools", "status"]), \
                mock.patch.object(tool_manager, "check_pentx_tools", return_value=status), \
                redirect_stdout(out):
            pentx.main()
        self.assertIn("=== Pentx Tool Status ===", out.getvalue())
        self.assertIn("1/1 tools installed", out.getvalue())

    def test_tool_manager_main_rejects_unknown_command(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(tool_manager.main(["unknown"]), 1)
        self.assertIn("Unknown command: unknown", out.getvalue())

    def test_secret_scan_redacts_values_in_store_and_output(self):
        scan_dir = self.out / "phase2-scan"
        scan_dir.mkdir()
        recon_dir = self.out / "phase1-recon"
        recon_dir.mkdir()
        (recon_dir / "live.txt").write_text("http://example.test/\n")
        store = FindingsStore(self.out)
        secret = "Sup3rS3cretValue!"
        response = f"HTTP/1.1 200 OK\r\n\r\n<p>password={secret}</p>"
        with mock.patch.object(
            phase_scan,
            "http_request",
            return_value=("GET / HTTP/1.1", response, 200),
        ):
            phase_scan.credential_exposure_scan(
                store, scan_dir, "example.test", "http://example.test"
            )
        secrets_json = (scan_dir / "credentials" / "secrets.json").read_text()
        self.assertNotIn(secret, secrets_json)
        self.assertIn("[REDACTED]", secrets_json)
        self.assertNotIn(secret, json.dumps(store.get_all()))

    def test_open_redirect_requires_location_host_match(self):
        store = FindingsStore(self.out)

        def fake_http(method, url, **kwargs):
            if "redirect=" in url:
                return (
                    "GET /?redirect=...",
                    "HTTP/1.1 302 Found\r\nLocation: //evil.example.com/poc\r\n",
                    302,
                )
            return ("GET /", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", 200)

        with mock.patch.object(phase_vuln, "http_request", side_effect=fake_http) as request:
            phase_vuln._weak_auth_checks("http://example.test/", store)
        self.assertIn("open-redirect", json.dumps(store.get_all()))
        redirect_calls = [
            call for call in request.call_args_list if "redirect=" in call.args[1]
        ]
        self.assertTrue(redirect_calls)
        self.assertFalse(redirect_calls[0].kwargs["allow_redirects"])


if __name__ == "__main__":
    unittest.main()
