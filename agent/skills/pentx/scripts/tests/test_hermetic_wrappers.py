#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _hermetic_harness import HermeticHarness
from risk_gate import GateBlocked

import owscan_wrapper
import tool_manager


def _quiet():
    return contextlib.redirect_stdout(io.StringIO())


class OwscanWrapperHermeticTests(unittest.TestCase):
    def _prepare_owscan(self, harness: HermeticHarness) -> tuple[Path, Path]:
        assert harness.root is not None
        tool_dir = harness.root / "tools" / "owscan"
        tool_dir.mkdir(parents=True, exist_ok=True)
        script = tool_dir / "owscan.php"
        script.write_text("<?php echo 'fixture'; ?>\n", encoding="utf-8")
        return tool_dir, script

    def test_owscan_unavailable_without_script_or_executable(self):
        with HermeticHarness() as harness:
            assert harness.root is not None
            missing = harness.root / "missing-owscan"
            with patch.object(owscan_wrapper, "OWSCAN_DIR", missing), patch.object(
                owscan_wrapper, "OWSCAN_PHP", missing / "owscan.php"
            ), patch.object(owscan_wrapper, "OWSCAN_EXE", missing / "owscan.exe"):
                self.assertFalse(owscan_wrapper.owscan_available())
                result = owscan_wrapper.run_owscan("http://localhost", str(harness.out))
            self.assertIn("error", result)
            self.assertEqual(result["error"], "owscan not available")
            self.assertEqual(result["findings"], [])
            self.assertEqual(harness.subprocess_calls, [])

    def test_owscan_php_success_parses_findings_and_writes_log(self):
        with HermeticHarness() as harness:
            tool_dir, script = self._prepare_owscan(harness)
            out_dir = harness.out / "owscan-out"
            with patch.object(owscan_wrapper, "OWSCAN_DIR", tool_dir), patch.object(
                owscan_wrapper, "OWSCAN_PHP", script
            ), patch.object(owscan_wrapper, "OWSCAN_EXE", tool_dir / "owscan.exe"):
                self.assertTrue(owscan_wrapper.owscan_available())
                result = owscan_wrapper.run_owscan(
                    harness.base_url,
                    str(out_dir),
                    timeout=5,
                )
            self.assertNotIn("error", result)
            self.assertEqual(len(result["findings"]), 3)
            names = {finding["name"] for finding in result["findings"]}
            self.assertIn("SQL Injection", names)
            self.assertIn("Fixture Header", names)
            self.assertIn("CVE-2026-0001", names)
            for finding in result["findings"]:
                self.assertEqual(finding["status"], "Potential")
                self.assertEqual(finding["host"], "localhost")
                self.assertEqual(finding["port"], 80)
                self.assertTrue(finding["poc_request"] == "")
            sql_finding = next(f for f in result["findings"] if f["name"] == "SQL Injection")
            self.assertEqual(sql_finding["severity"], "High")
            self.assertEqual(sql_finding["cvss"], 7.5)
            self.assertIn("parameterized", sql_finding["remediation"].lower())
            log_file = out_dir / "owscan_log.txt"
            self.assertTrue(log_file.exists())
            self.assertIn("OWScan fixture banner", log_file.read_text())
            self.assertTrue(result["output_file"].endswith("owscan_log.txt"))
            command = harness.subprocess_calls[-1]
            self.assertTrue(command[0].endswith("php"))
            self.assertIn("-u", command)
            self.assertIn(harness.base_url, command)
            self.assertTrue(any(part.startswith("--output=") for part in command))

    def test_owscan_timeout_nonzero_and_missing_runtime_paths(self):
        with HermeticHarness() as harness:
            tool_dir, script = self._prepare_owscan(harness)
            out_dir = harness.out / "owscan-errors"
            with patch.object(owscan_wrapper, "OWSCAN_DIR", tool_dir), patch.object(
                owscan_wrapper, "OWSCAN_PHP", script
            ), patch.object(owscan_wrapper, "OWSCAN_EXE", tool_dir / "owscan.exe"):
                with patch.dict(os.environ, {"PENTX_FAKE_PHP_MODE": "timeout"}):
                    timed_out = owscan_wrapper.run_owscan(
                        harness.base_url,
                        str(out_dir),
                        timeout=1,
                    )
                self.assertEqual(timed_out["error"], "owscan timed out")
                self.assertEqual(timed_out["findings"], [])

                with patch.dict(os.environ, {"PENTX_FAKE_PHP_MODE": "error"}):
                    failed = owscan_wrapper.run_owscan(
                        harness.base_url,
                        str(out_dir),
                        timeout=5,
                    )
                self.assertNotIn("error", failed)
                self.assertEqual(failed["findings"], [])
                self.assertIn("fixture php failure", failed["raw_output"])
                self.assertTrue((out_dir / "owscan_log.txt").exists())

            with patch.object(owscan_wrapper, "owscan_available", return_value=True), patch.object(
                owscan_wrapper, "OWSCAN_PHP", script
            ), patch.object(
                owscan_wrapper.shutil, "which", return_value=None
            ):
                missing_php = owscan_wrapper.run_owscan(harness.base_url, str(out_dir))
            self.assertEqual(missing_php["error"], "php not found")

            with patch.object(owscan_wrapper, "owscan_available", return_value=True), patch.object(
                owscan_wrapper, "OWSCAN_PHP", tool_dir / "missing.php"
            ), patch.object(owscan_wrapper, "OWSCAN_EXE", tool_dir / "missing.exe"):
                missing_binary = owscan_wrapper.run_owscan(harness.base_url, str(out_dir))
            self.assertEqual(missing_binary["error"], "owscan binary not found")

    def test_owscan_executable_branch_and_parser_edge_cases(self):
        with HermeticHarness() as harness:
            assert harness.root is not None
            tool_dir = harness.root / "tools" / "owscan"
            tool_dir.mkdir(parents=True, exist_ok=True)
            exe = harness.write_script(
                "owscan.exe",
                "print('[Low] Fixture Executable: fixture executable signal')\n",
            )
            with patch.object(owscan_wrapper, "OWSCAN_DIR", tool_dir), patch.object(
                owscan_wrapper, "OWSCAN_PHP", tool_dir / "missing.php"
            ), patch.object(owscan_wrapper, "OWSCAN_EXE", exe):
                self.assertTrue(owscan_wrapper.owscan_available())
                result = owscan_wrapper.run_owscan(harness.base_url, str(harness.out / "exe"), timeout=5)
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(result["findings"][0]["name"], "Fixture Executable")
            self.assertEqual(harness.subprocess_calls[-1][0], str(exe))

            deduped = owscan_wrapper._parse_owscan_output(
                "[Critical] CVE-2026-9999: fixture critical\n"
                "[Info] Fixture Info: fixture info\n"
                "random malformed line\n",
                "http://localhost",
            )
            names = [finding["name"] for finding in deduped]
            self.assertEqual(names.count("CVE-2026-9999"), 1)
            self.assertIn("Fixture Info", names)
            self.assertEqual(owscan_wrapper._cvss_for_severity("Critical"), 9.5)
            self.assertEqual(owscan_wrapper._cvss_for_severity("Info"), 0.0)
            self.assertEqual(owscan_wrapper._cvss_for_severity("Unknown"), 3.0)
            for keyword, expected in (
                ("sql injection", "parameterized"),
                ("xss", "encoding"),
                ("csrf", "csrf"),
                ("header", "hsts"),
                ("directory listing", "directory listing"),
                ("file inclusion", "file paths"),
                ("authentication", "authentication"),
                ("tls", "tls"),
                ("other", "review"),
            ):
                self.assertIn(
                    expected,
                    owscan_wrapper._suggest_remediation(keyword, "fixture").lower(),
                )

    def test_owscan_caller_gate_boundary_is_fail_closed(self):
        with HermeticHarness() as harness:
            tool_dir, script = self._prepare_owscan(harness)
            gate = harness.make_gate(
                mandate_overrides={"tier_limits": {"max_tier": 0}},
                tag="owscan-deny",
            )
            with patch.object(owscan_wrapper, "OWSCAN_DIR", tool_dir), patch.object(
                owscan_wrapper, "OWSCAN_PHP", script
            ), patch.object(owscan_wrapper, "OWSCAN_EXE", tool_dir / "owscan.exe"):
                with self.assertRaises(GateBlocked):
                    gate.require("SCAN", "RECON", [], target=harness.base_url)
            self.assertEqual(harness.subprocess_calls, [])
            self.assertEqual(harness.request_count(), 0)


class ToolManagerHermeticTests(unittest.TestCase):
    def _prepare_onex(self, harness: HermeticHarness) -> tuple[Path, Path]:
        assert harness.root is not None
        onex_dir = harness.root / "tools" / "onex"
        data_dir = onex_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        onex_bin = onex_dir / "onex"
        onex_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        onex_bin.chmod(0o755)
        (data_dir / "tools.dat").write_text(
            "nmap|recon|network|fixture desc|https://fixture.invalid|nmap\n"
            "nikto|web|scanner|fixture desc|https://fixture.invalid|nikto\n"
            "malformed line without enough fields\n",
            encoding="utf-8",
        )
        return onex_dir, onex_bin

    def test_run_cmd_validation_and_timeout_paths(self):
        with HermeticHarness() as harness:
            stdout, stderr, rc = tool_manager.run_cmd(["nmap", "--version"], timeout=5)
            self.assertEqual(rc, 0)
            self.assertIn("fixture", stdout)
            self.assertEqual(stderr, "")
            self.assertEqual(tool_manager.run_cmd("'unterminated")[2], 2)
            self.assertEqual(tool_manager.run_cmd([])[2], 2)
            with patch.dict(os.environ, {"PENTX_FAKE_SH_MODE": "timeout"}):
                stdout, stderr, rc = tool_manager.run_cmd(["sh"], timeout=1)
            self.assertEqual(rc, 124)
            self.assertIn("TIMEOUT after 1s", stderr)
            self.assertTrue(tool_manager.have("nmap"))
            self.assertFalse(tool_manager.have("not-a-fixture-tool"))
            self.assertFalse(tool_manager.have(None))

    def test_onex_detection_tools_dat_and_status(self):
        with HermeticHarness() as harness:
            onex_dir, onex_bin = self._prepare_onex(harness)
            with patch.object(tool_manager, "ONEX_DIR", onex_dir), patch.object(
                tool_manager, "ONEX_BIN", onex_bin
            ):
                self.assertTrue(tool_manager.onex_available())
                listed = tool_manager.list_available_tools()
                self.assertEqual([item["name"] for item in listed], ["nmap", "nikto"])
                self.assertTrue(all(item["installed"] for item in listed))
                status = tool_manager.check_pentx_tools()
                self.assertTrue(status["nmap"]["required"])
                self.assertTrue(status["nmap"]["installed"])
                self.assertFalse(status["gobuster"]["installed"])
                self.assertEqual(status["nmap"]["onex_pkg"], "nmap")

                missing_dir = onex_dir / "empty"
                with patch.object(tool_manager, "ONEX_DIR", missing_dir), patch.object(
                    tool_manager, "ONEX_BIN", missing_dir / "onex"
                ):
                    self.assertEqual(tool_manager.list_available_tools(), [])
                    self.assertFalse(tool_manager.onex_available())

    def test_onex_install_success_failure_mapping_and_aggregates(self):
        with HermeticHarness() as harness:
            onex_dir, onex_bin = self._prepare_onex(harness)
            with patch.object(tool_manager, "ONEX_DIR", onex_dir), patch.object(
                tool_manager, "ONEX_BIN", onex_bin
            ):
                self.assertFalse(tool_manager.have("wpscan"))
                with patch.dict(
                    os.environ,
                    {
                        "PENTX_FAKE_SH_MODE": "install",
                        "PENTX_FAKE_SH_INSTALL_TOOL": "wpscan",
                    },
                ):
                    success, message = tool_manager.onex_install("wpscan")
                self.assertTrue(success)
                self.assertIn("Installed wpscan", message)
                self.assertTrue(tool_manager.have("wpscan"))
                self.assertEqual(
                    harness.subprocess_calls[-1],
                    ["sh", str(onex_bin), "install", "wpscan"],
                )
                self.assertTrue((harness.fakebin / "wpscan").exists())

                with patch.dict(os.environ, {"PENTX_FAKE_SH_MODE": "ok"}):
                    mapped_ok, mapped_message = tool_manager.onex_install("zaproxy")
                self.assertFalse(mapped_ok)
                self.assertIn("binary is not available", mapped_message)
                self.assertEqual(harness.subprocess_calls[-1][-1], "owasp-zap")

                with patch.dict(os.environ, {"PENTX_FAKE_SH_MODE": "error"}):
                    fail_ok, fail_message = tool_manager.onex_install("hydra")
                self.assertFalse(fail_ok)
                self.assertIn("Failed to install hydra", fail_message)

                with patch.dict(
                    os.environ,
                    {
                        "PENTX_FAKE_SH_MODE": "install",
                        "PENTX_FAKE_SH_INSTALL_TOOL": "gobuster",
                    },
                ):
                    results = tool_manager.install_missing(["nmap", "gobuster"])
                self.assertEqual(results["nmap"], (True, "already installed"))
                self.assertTrue(results["gobuster"][0])

                with patch.object(tool_manager, "have", return_value=False), patch.object(
                    tool_manager,
                    "onex_install",
                    side_effect=[(True, "ok"), (False, "nope")],
                ), patch.object(tool_manager, "PENTX_REQUIRED", ["a", "b"]), patch.object(
                    tool_manager, "PENTX_OPTIONAL", []
                ):
                    installed, failed, messages = tool_manager.auto_install_missing()
                self.assertEqual((installed, failed), (1, 1))
                self.assertEqual(len(messages), 2)
                self.assertIn("[OK] a: ok", messages[0])
                self.assertIn("[FAIL] b: nope", messages[1])

            missing_dir = harness.root / "missing-onex"
            with patch.object(tool_manager, "ONEX_DIR", missing_dir), patch.object(
                tool_manager, "ONEX_BIN", missing_dir / "onex"
            ):
                ok, message = tool_manager.onex_install("nmap")
            self.assertFalse(ok)
            self.assertIn("onex not found", message)

    def test_tool_manager_cli_commands_and_unknown_commands(self):
        with HermeticHarness() as harness:
            onex_dir, onex_bin = self._prepare_onex(harness)
            with patch.object(tool_manager, "ONEX_DIR", onex_dir), patch.object(
                tool_manager, "ONEX_BIN", onex_bin
            ):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(tool_manager.main([]), 1)
                    self.assertEqual(tool_manager.main(["unknown"]), 1)
                    self.assertEqual(tool_manager.main(["status"]), 0)
                    self.assertEqual(tool_manager.main(["install"]), 1)
                    self.assertEqual(tool_manager.main(["list"]), 0)
                    with patch.dict(
                        os.environ,
                        {
                            "PENTX_FAKE_SH_MODE": "install",
                            "PENTX_FAKE_SH_INSTALL_TOOL": "wpscan",
                        },
                    ):
                        self.assertEqual(tool_manager.main(["install", "wpscan"]), 0)
                    with patch.object(
                        tool_manager,
                        "auto_install_missing",
                        return_value=(1, 0, ["fixture message"]),
                    ):
                        self.assertEqual(tool_manager.main(["auto"]), 0)
                text = output.getvalue()
                self.assertIn("=== Pentx Tool Status ===", text)
                self.assertIn("=== Onex Tools", text)
                self.assertIn("Installed wpscan", text)
                self.assertIn("1 installed, 0 failed", text)


if __name__ == "__main__":
    unittest.main()
