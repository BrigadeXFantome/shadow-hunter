#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import quasi_real_validation as q


def _passing_report() -> dict:
    report = q._initial_report("flag")
    report["loopback_only"] = True
    report["target"] = {
        "base_url": "http://localhost:8080",
        "scope_root": "localhost",
        "bind_host": "127.0.0.1",
        "port": 8080,
    }
    report["safety"].update(
        {
            "child_path": ["/tmp/ws/bin"],
            "path_tools": ["ffuf", "nikto", "nmap"],
            "nuclei_absent_from_path": True,
        }
    )
    report["mandate"].update({"verified": True, "mode_secure": True})
    report["pentx"]["returncode"] = 0
    report["pentx"]["timed_out"] = False
    report["pentx"]["mission_markers"] = {
        "recon_completed": True,
        "scan_completed": True,
        "vuln_completed": True,
        "report_completed": True,
        "exploit_not_run": True,
        "mission_done": True,
    }
    report["gate"].update(
        {
            "scope_all_allowed": True,
            "mandate_id_matches": True,
            "scan_allowed": True,
            "validate_allowed": True,
        }
    )
    report["lab"].update(
        {
            "ready": True,
            "server_stopped": True,
            "requests_total": 5,
            "status_counts": {"200": 5},
        }
    )
    report["tools"].update(
        {
            "invoked": {"nmap": 1, "ffuf": 1, "nikto": 1},
            "rejections": 0,
        }
    )
    report["guard"].update({"guard_initialized": True, "blocked_total": 1})
    report["core_integrity"]["unchanged"] = True
    report["cleanup"]["cleanup_ok"] = True
    return report


class QuasiRealValidationHelpersTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_opt_in_cli_default_disabled_and_resolution(self):
        report_path = self.root / "nested" / "report.json"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = q.run_cli(["--report", str(report_path)], env={})
        self.assertEqual(code, 2)
        self.assertIn("--opt-in", stderr.getvalue())
        self.assertIn(q.OPT_IN_ENV, stderr.getvalue())
        self.assertFalse(report_path.exists())
        self.assertFalse(report_path.parent.exists())

        parser = q.build_parser()
        self.assertEqual(q.resolve_opt_in(parser.parse_args(["--opt-in"]), env={}), "flag")
        self.assertEqual(
            q.resolve_opt_in(parser.parse_args([]), env={q.OPT_IN_ENV: "1"}),
            "env",
        )
        for env in ({}, {q.OPT_IN_ENV: ""}, {q.OPT_IN_ENV: "true"}, {q.OPT_IN_ENV: "0"}):
            self.assertEqual(q.resolve_opt_in(parser.parse_args([]), env=env), "")

        with self.assertRaises(q.OptInRequiredError):
            q.run_validation(report_path=report_path, opt_in=False, opt_in_source="")
        self.assertFalse(report_path.exists())

    def test_loopback_host_and_url_validation(self):
        self.assertTrue(q._is_loopback_host("localhost"))
        self.assertTrue(q._is_loopback_host("127.0.0.1"))
        self.assertTrue(q._is_loopback_host("::1"))
        self.assertTrue(q._is_loopback_host("[::1]"))
        self.assertTrue(q._is_loopback_host("::ffff:127.0.0.1"))
        self.assertTrue(q._is_loopback_host(None))
        self.assertFalse(q._is_loopback_host("example.com"))
        self.assertFalse(q._is_loopback_host("localhost.example.com"))

        self.assertTrue(q._is_loopback_url("http://localhost:8080", port=8080))
        self.assertTrue(q._is_loopback_url("http://127.0.0.1:1/"))
        self.assertTrue(q._is_loopback_url("http://[::1]:8443/path"))
        for url in (
            "http://example.com:80/",
            "https://localhost:443/",
            "http://localhost/",
            "http://user:pass@localhost:8080/",
            "http://localhost:notaport/",
            "file:///etc/passwd",
            "http://localhost:8080/",
        ):
            port = 8081 if url == "http://localhost:8080/" else None
            with self.subTest(url=url):
                self.assertFalse(q._is_loopback_url(url, port=port))

    def test_workspace_paths_and_mandate_files_are_secure(self):
        workspace = self.root / "ws"
        workspace.mkdir(mode=0o700)
        paths = q._workspace_paths(workspace)
        for key in (
            "safe_bin",
            "site_dir",
            "mission_dir",
            "output_dir",
            "logs_dir",
            "home",
            "tmp",
            "lab_dir",
        ):
            self.assertTrue(paths[key].is_dir())
        for key in ("guard_log", "tool_log", "lab_log", "lab_stdout", "lab_stderr"):
            self.assertTrue(paths[key].is_file())
            self.assertEqual(stat.S_IMODE(paths[key].stat().st_mode), 0o600)

        mandate = q._create_mandate_files(paths)
        self.assertTrue(mandate["verified"])
        self.assertEqual(mandate["mandate_id"], "mnd_quasi_real_loopback")
        self.assertEqual(mandate["mission_id"], "msn_quasi_real_loopback")
        self.assertEqual(mandate["operator"], "quasi-real-validation")
        self.assertEqual(mandate["goal"], "RECON")
        self.assertEqual(mandate["scope_roots"][0]["value"], "localhost")
        self.assertEqual(mandate["scope_roots"][0]["mode"], "active")
        self.assertEqual(mandate["tier_limits"]["max_tier"], 1)
        self.assertEqual(mandate["key_mode"], "0600")
        self.assertEqual(mandate["mandate_mode"], "0600")
        self.assertTrue(mandate["mode_secure"])
        self.assertEqual(
            stat.S_IMODE(Path(mandate["key_path"]).stat().st_mode), 0o600
        )
        self.assertEqual(
            stat.S_IMODE(Path(mandate["path"]).stat().st_mode), 0o600
        )

    def test_bs4_shim_parses_title_and_forms(self):
        namespace: dict = {}
        exec(compile(q.BS4_SHIM_SOURCE, "bs4.py", "exec"), namespace)
        soup = namespace["BeautifulSoup"](
            "<html><head><title> Lab </title></head><body>"
            "<form method='post' action='/login'>"
            "<input name='username'><input name='csrf_token'></form></body></html>",
            "html.parser",
        )
        self.assertEqual(soup.title.string, "Lab")
        forms = soup.find_all("form")
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0].get("method"), "post")
        self.assertEqual(forms[0].get("action"), "/login")
        tokens = forms[0].find_all(
            ["input"],
            attrs={"name": lambda value: value and ("csrf" in value or "token" in value)},
        )
        self.assertEqual([item.get("name") for item in tokens], ["csrf_token"])

    def test_guard_blocks_external_dns_and_process_and_allows_loopback(self):
        workspace = self.root / "guard-ws"
        workspace.mkdir(mode=0o700)
        paths = q._workspace_paths(workspace)
        real = workspace / "real-tool"
        real.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        real.chmod(0o755)
        guard = q._guard_source(
            paths["guard_log"],
            paths["safe_bin"],
            workspace,
            {name: str(real) for name in q.ALLOWED_TOOLS},
        )
        q._write_text(paths["site_dir"] / "sitecustomize.py", guard)
        code = (
            "import os, socket\n"
            "info = socket.getaddrinfo('127.0.0.1', 80)\n"
            "print('LOOP', info[0][4][0])\n"
            "try:\n"
            "    socket.getaddrinfo('example.com', 80)\n"
            "except OSError as exc:\n"
            "    print('DNS_BLOCKED', type(exc).__name__)\n"
            "try:\n"
            "    os.system('true')\n"
            "except OSError as exc:\n"
            "    print('PROC_BLOCKED', type(exc).__name__)\n"
        )
        env = {
            "PYTHONPATH": str(paths["site_dir"]),
            "PATH": str(paths["safe_bin"]),
            "HOME": str(paths["home"]),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(workspace),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("LOOP 127.0.0.1", proc.stdout)
        self.assertIn("DNS_BLOCKED OSError", proc.stdout)
        self.assertIn("PROC_BLOCKED OSError", proc.stdout)
        summary = q._summarize_guard(paths["guard_log"])
        self.assertTrue(summary["guard_initialized"])
        self.assertEqual(summary["by_kind"], {"dns": 1, "process": 1})
        targets = {(item["kind"], item["target"]) for item in summary["blocked"]}
        self.assertIn(("dns", "example.com"), targets)
        self.assertIn(("process", "system"), targets)

    def test_generated_wrappers_rewrite_loopback_targets_and_reject_external(self):
        workspace = self.root / "wrapper-ws"
        workspace.mkdir(mode=0o700)
        paths = q._workspace_paths(workspace)
        fake_tool = workspace / "fake-tool.py"
        captured = workspace / "captured.json"
        fake_tool.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"Path({str(captured)!r}).write_text(json.dumps(sys.argv), encoding='utf-8')\n",
            encoding="utf-8",
        )
        fake_tool.chmod(0o755)
        wordlist = workspace / "words.txt"
        wordlist.write_text("admin\n.env\n", encoding="utf-8")
        port = 45678
        for tool in q.ALLOWED_TOOLS:
            wrapper = paths["safe_bin"] / tool
            q._write_text(
                wrapper,
                q._wrapper_source(
                    tool,
                    str(fake_tool),
                    workspace,
                    paths["tool_log"],
                    port,
                    sys.executable,
                ),
                mode=0o700,
            )

        def run_tool(tool: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(paths["safe_bin"] / tool), *args],
                cwd=str(workspace),
                capture_output=True,
                text=True,
                timeout=10,
            )

        ffuf_out = workspace / "ffuf.json"
        proc = run_tool(
            "ffuf",
            [
                "-u",
                f"http://localhost:{port}/FUZZ",
                "-w",
                str(wordlist),
                "-o",
                str(ffuf_out),
                "-of",
                "json",
                "-mc",
                "200,404",
                "-t",
                "5",
                "-rate",
                "10",
                "-H",
                "User-Agent: Fixture",
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        argv = json.loads(captured.read_text(encoding="utf-8"))
        self.assertEqual(argv[1:3], ["-u", f"http://127.0.0.1:{port}/FUZZ"])
        self.assertIn("-mc", argv)
        self.assertIn("User-Agent: Fixture", argv)

        nmap_out = workspace / "nmap.xml"
        proc = run_tool(
            "nmap",
            [
                "-sV",
                "-p",
                "80,443",
                "--host-timeout",
                "10s",
                "-oX",
                str(nmap_out),
                "localhost",
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        argv = json.loads(captured.read_text(encoding="utf-8"))
        self.assertIn("-n", argv)
        self.assertEqual(argv[-2:], ["--", "127.0.0.1"])

        nikto_out = workspace / "nikto.txt"
        proc = run_tool(
            "nikto",
            [
                "-h",
                f"http://localhost:{port}",
                "-Tuning",
                "123",
                "-output",
                str(nikto_out),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        argv = json.loads(captured.read_text(encoding="utf-8"))
        self.assertEqual(argv[1:3], ["-h", f"http://127.0.0.1:{port}/"])
        self.assertIn("-maxtime", argv)
        self.assertIn("60s", argv)

        for tool, args in (
            ("ffuf", ["-u", "http://example.com:80/FUZZ", "-w", str(wordlist), "-o", str(ffuf_out)]),
            ("nmap", ["example.com"]),
            ("nikto", ["-h", f"http://example.com:{port}"]),
        ):
            proc = run_tool(tool, args)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("rejected", proc.stderr)

    def test_summarizers_and_mission_markers(self):
        guard_log = self.root / "guard.jsonl"
        guard_log.write_text(
            "\n".join(
                [
                    json.dumps({"event": "init", "pid": 1, "kind": "guard"}),
                    json.dumps({"event": "init", "pid": 1, "kind": "guard"}),
                    json.dumps(
                        {
                            "event": "blocked",
                            "kind": "dns",
                            "target": "web.archive.org",
                            "reason": "non-loopback host",
                        }
                    ),
                    json.dumps(
                        {
                            "event": "blocked",
                            "kind": "dns",
                            "target": "web.archive.org",
                            "reason": "non-loopback host",
                        }
                    ),
                    "{malformed",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        guard = q._summarize_guard(guard_log)
        self.assertTrue(guard["guard_initialized"])
        self.assertEqual(guard["init_count"], 1)
        self.assertEqual(guard["blocked_total"], 2)
        self.assertEqual(guard["by_kind"], {"dns": 2})
        self.assertEqual(guard["blocked"][0]["count"], 2)
        self.assertEqual(guard["malformed_lines"], 1)

        tool_log = self.root / "tools.jsonl"
        tool_log.write_text(
            "\n".join(
                [
                    json.dumps({"event": "invoke", "tool": "nmap", "target": "127.0.0.1"}),
                    json.dumps({"event": "invoke", "tool": "ffuf", "target": "http://127.0.0.1"}),
                    json.dumps({"event": "reject", "tool": "nikto", "target": "example.com"}),
                    json.dumps({"event": "invoke", "tool": "unknown", "target": "x"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        tools = q._summarize_tools(tool_log)
        self.assertEqual(tools["invoked"], {"nmap": 1, "ffuf": 1, "nikto": 0})
        self.assertEqual(tools["rejections"], 1)
        self.assertEqual(tools["unexpected_invocations"], 1)
        self.assertEqual(len(tools["invocations"]), 3)

        lab_log = self.root / "lab.jsonl"
        lab_log.write_text(
            "\n".join(
                [
                    json.dumps({"status": 200, "path": "/", "host_rejected": False}),
                    json.dumps({"status": 200, "path": "/", "host_rejected": False}),
                    json.dumps({"status": 421, "path": "/", "host_rejected": True}),
                    json.dumps({"status": 404, "path": "/missing", "host_rejected": False}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        lab = q._summarize_lab(lab_log)
        self.assertEqual(lab["requests_total"], 4)
        self.assertEqual(lab["status_counts"], {"200": 2, "404": 1, "421": 1})
        self.assertEqual(lab["host_rejected"], 1)
        self.assertEqual(lab["path_counts"][0], {"path": "/", "count": 3})

        gate_log = self.root / "gate.jsonl"
        gate_log.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "type": "scope_decision",
                            "action": "SCAN",
                            "target": "http://localhost:8080",
                            "mandate_id": "mnd_x",
                            "scope": {
                                "allowed": True,
                                "reason_code": "allowed",
                                "matched_root": "localhost",
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "action": "SCAN",
                            "status": "allowed",
                            "allowed": True,
                            "tier": "Low",
                            "authorization_tier": 1,
                            "mandate_id": "mnd_x",
                            "reason_code": "allowed",
                            "reasons": [],
                        }
                    ),
                    json.dumps(
                        {
                            "action": "VALIDATE",
                            "status": "allowed",
                            "allowed": True,
                            "tier": "High",
                            "mandate_id": "mnd_x",
                            "reason_code": "allowed",
                            "reasons": [],
                        }
                    ),
                    json.dumps({"ignored": True}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        gate = q._summarize_gate(gate_log, "mnd_x")
        self.assertTrue(gate["scope_all_allowed"])
        self.assertTrue(gate["mandate_id_matches"])
        self.assertTrue(gate["scan_allowed"])
        self.assertTrue(gate["validate_allowed"])
        self.assertEqual(gate["ignored_records"], 1)
        self.assertEqual(gate["decision_count"], 2)
        self.assertEqual(gate["scope_decision_count"], 1)
        self.assertFalse(q._summarize_gate(gate_log, "mnd_other")["mandate_id_matches"])

        markers = q._mission_markers(
            "x" * 25000
            + "\n  [OODA 1] recon.surface: resisted (+1 finding(s), 10 ms)\n"
            + "  [OODA 2] scan.discovery: completed (+1 finding(s), 20 ms)\n"
            + "  [OODA 3] vuln.assess: adapted (+0 finding(s), 30 ms)\n"
            + "  [OODA 4] report.generate: completed (+0 finding(s), 40 ms)\n"
            + "  [MISSION] done after 4 iteration(s); findings=1\n"
        )
        self.assertTrue(markers["recon_completed"])
        self.assertTrue(markers["scan_completed"])
        self.assertTrue(markers["vuln_completed"])
        self.assertTrue(markers["report_completed"])
        self.assertTrue(markers["exploit_not_run"])
        self.assertTrue(markers["mission_done"])

        exploit_markers = q._mission_markers(
            "  [OODA 1] exploit.validate: blocked (denied)\n"
        )
        self.assertFalse(exploit_markers["exploit_not_run"])
        self.assertFalse(exploit_markers["mission_done"])
        self.assertFalse(
            q._mission_markers(
                "  [OODA 1] recon.surface: error (failed)\n"
            )["recon_completed"]
        )

        marker_file = self.root / "stdout.log"
        marker_file.write_text("y" * 25000 + "\n[OODA 2] scan.discovery: completed\n", encoding="utf-8")
        self.assertTrue(q._read_log_text(marker_file).endswith("scan.discovery: completed\n"))

    def test_acceptance_checks_cover_all_conditions(self):
        report = _passing_report()
        acceptance = q._acceptance_checks(report)
        self.assertEqual(len(acceptance), 24)
        self.assertTrue(all(acceptance.values()), report)

        mutations = (
            ("opt_in", lambda item: item.__setitem__("opt_in", False)),
            (
                "loopback_target",
                lambda item: item["target"].__setitem__("base_url", "http://example.com:8080"),
            ),
            ("lab_ready", lambda item: item["lab"].__setitem__("ready", False)),
            ("lab_exercised", lambda item: item["lab"].__setitem__("requests_total", 0)),
            ("lab_stopped", lambda item: item["lab"].__setitem__("server_stopped", False)),
            (
                "guard_initialized",
                lambda item: item["guard"].__setitem__("guard_initialized", False),
            ),
            (
                "external_attempts_blocked",
                lambda item: item["guard"].__setitem__("blocked_total", 0),
            ),
            (
                "child_path_restricted",
                lambda item: item["safety"].__setitem__("child_path", ["/usr/bin"]),
            ),
            (
                "tools_invoked",
                lambda item: item["tools"].__setitem__("invoked", {"nmap": 0, "ffuf": 0, "nikto": 0}),
            ),
            ("no_tool_rejections", lambda item: item["tools"].__setitem__("rejections", 1)),
            ("pentx_completed", lambda item: item["pentx"].__setitem__("timed_out", True)),
            (
                "recon_completed",
                lambda item: item["pentx"]["mission_markers"].__setitem__(
                    "recon_completed", False
                ),
            ),
            (
                "scan_completed",
                lambda item: item["pentx"]["mission_markers"].__setitem__(
                    "scan_completed", False
                ),
            ),
            (
                "vuln_completed",
                lambda item: item["pentx"]["mission_markers"].__setitem__(
                    "vuln_completed", False
                ),
            ),
            (
                "report_completed",
                lambda item: item["pentx"]["mission_markers"].__setitem__(
                    "report_completed", False
                ),
            ),
            (
                "exploit_not_run",
                lambda item: item["pentx"]["mission_markers"].__setitem__(
                    "exploit_not_run", False
                ),
            ),
            (
                "mission_done",
                lambda item: item["pentx"]["mission_markers"].__setitem__(
                    "mission_done", False
                ),
            ),
            (
                "gate_scan_allowed",
                lambda item: item["gate"].__setitem__("scan_allowed", False),
            ),
            (
                "gate_validate_allowed",
                lambda item: item["gate"].__setitem__("validate_allowed", False),
            ),
            (
                "gate_scope_allowed",
                lambda item: item["gate"].__setitem__("scope_all_allowed", False),
            ),
            (
                "gate_mandate_matches",
                lambda item: item["gate"].__setitem__("mandate_id_matches", False),
            ),
            (
                "mandate_secure",
                lambda item: item["mandate"].__setitem__("verified", False),
            ),
            (
                "core_unchanged",
                lambda item: item["core_integrity"].__setitem__("unchanged", False),
            ),
            (
                "cleanup_ok",
                lambda item: item["cleanup"].__setitem__("cleanup_ok", False),
            ),
        )
        for check_name, mutate in mutations:
            with self.subTest(check=check_name):
                candidate = _passing_report()
                mutate(candidate)
                self.assertFalse(q._acceptance_checks(candidate)[check_name])

    def test_stop_process_and_failed_startup_reports_cleanup(self):
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        self.assertTrue(q._stop_process(proc, grace_seconds=2.0))
        self.assertIsNotNone(proc.poll())

        report_path = self.root / "fail-report.json"
        with mock.patch.object(
            q,
            "_resolve_tool_paths",
            return_value={"nmap": "/n", "ffuf": "/f", "nikto": "/k"},
        ), mock.patch.object(q, "_resolve_executable", return_value=sys.executable), mock.patch.object(
            q, "_start_lab", side_effect=q.QuasiRealValidationError("fixture lab failure")
        ):
            report = q.run_validation(
                report_path=report_path,
                opt_in=True,
                opt_in_source="flag",
                pentx_timeout_seconds=5.0,
            )
        self.assertEqual(report["status"], "fail")
        self.assertIn("fixture lab failure", " ".join(report["errors"]))
        self.assertTrue(report["cleanup"]["temp_workspace_removed"])
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertTrue(report_path.exists())
        persisted = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["status"], "fail")
        self.assertEqual(persisted["core_integrity"]["before"], persisted["core_integrity"]["files"])
        self.assertTrue(persisted["core_integrity"]["unchanged"])

    @unittest.skipUnless(shutil.which("node"), "node runtime is required")
    def test_real_run_remains_opt_in_and_rejects_when_tools_missing(self):
        empty_path = self.root / "empty-bin"
        empty_path.mkdir()
        env = dict(os.environ)
        env["PATH"] = str(empty_path)
        env.pop(q.OPT_IN_ENV, None)
        report_path = self.root / "missing-tools.json"
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "quasi_real_validation.py"), "--opt-in", "--report", str(report_path)],
            cwd=str(SCRIPTS),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("required tool not found in PATH", proc.stderr)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "fail")
        self.assertTrue(report["cleanup"]["cleanup_ok"])
        self.assertTrue(report["core_integrity"]["unchanged"])


if __name__ == "__main__":
    unittest.main()
