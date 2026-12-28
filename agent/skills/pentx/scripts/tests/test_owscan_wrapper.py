#!/usr/bin/env python3
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import owscan_wrapper


class OwscanDirectContractTests(unittest.TestCase):
    def test_availability_requires_php_or_executable_bit(self):
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            script = root / "owscan.php"
            script.write_text("<?php", encoding="utf-8")
            exe = root / "owscan.exe"
            with mock.patch.object(owscan_wrapper, "OWSCAN_PHP", script), \
                    mock.patch.object(owscan_wrapper, "OWSCAN_EXE", exe), \
                    mock.patch.object(owscan_wrapper, "_which", return_value=True):
                self.assertTrue(owscan_wrapper.owscan_available())
            with mock.patch.object(owscan_wrapper, "OWSCAN_PHP", script), \
                    mock.patch.object(owscan_wrapper, "OWSCAN_EXE", exe), \
                    mock.patch.object(owscan_wrapper, "_which", return_value=False):
                self.assertFalse(owscan_wrapper.owscan_available())

            script.unlink()
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            with mock.patch.object(owscan_wrapper, "OWSCAN_PHP", script), \
                    mock.patch.object(owscan_wrapper, "OWSCAN_EXE", exe):
                self.assertFalse(owscan_wrapper.owscan_available())
                exe.chmod(0o755)
                self.assertTrue(owscan_wrapper.owscan_available())

    def test_run_owscan_wraps_unexpected_subprocess_failure(self):
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            script = root / "owscan.php"
            script.write_text("<?php", encoding="utf-8")
            out_dir = root / "out" / "owscan"
            with mock.patch.object(owscan_wrapper, "OWSCAN_PHP", script), \
                    mock.patch.object(owscan_wrapper, "OWSCAN_EXE", root / "missing.exe"), \
                    mock.patch.object(
                        owscan_wrapper.shutil, "which", return_value="/fixture/php"
                    ), \
                    mock.patch.object(
                        owscan_wrapper.subprocess,
                        "run",
                        side_effect=OSError("fixture exec failure"),
                    ):
                result = owscan_wrapper.run_owscan(
                    "http://localhost:8080", str(out_dir), timeout=2
                )
            self.assertEqual(result["error"], "fixture exec failure")
            self.assertEqual(result["findings"], [])
            self.assertTrue(out_dir.is_dir())

    def test_parser_handles_warning_cves_truncation_and_unknown_host(self):
        output = "\n".join(
            [
                "OWScan started",
                "[warning] Reflected XSS: fixture warning",
                "CVE-2026-1234 detected without severity",
                "[Info] Details: duplicate CVE-2026-1234 mention",
                f"[High] {'A' * 70}: long fixture name",
                "random malformed line",
            ]
        )
        findings = owscan_wrapper._parse_owscan_output(output, "")
        names = [finding["name"] for finding in findings]

        self.assertEqual(
            names,
            ["Reflected XSS", "CVE-2026-1234", "Details", "A" * 60],
        )
        warning = findings[0]
        self.assertEqual(warning["host"], "unknown")
        self.assertEqual(warning["severity"], "Medium")
        self.assertEqual(warning["cvss"], 5.0)
        self.assertIn("encoding", warning["remediation"].lower())
        self.assertEqual(warning["key"], "unknown:80:owscan:Reflected XSS")
        cve = findings[1]
        self.assertEqual(cve["severity"], "High")
        self.assertEqual(cve["cvss"], 7.5)
        self.assertEqual(
            cve["references"],
            ["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-1234"],
        )

    def test_remediation_and_cvss_mappings(self):
        cases = (
            ("SQL injection", "parameterized"),
            ("Cross-site scripting", "encoding"),
            ("CSRF token missing", "csrf"),
            ("Header policy", "hsts"),
            ("Directory listing", "directory listing"),
            ("File inclusion", "file paths"),
            ("Login form", "authentication"),
            ("TLS version", "tls"),
            ("Other issue", "review"),
        )
        for name, expected in cases:
            with self.subTest(name=name):
                self.assertIn(
                    expected,
                    owscan_wrapper._suggest_remediation(name, "fixture").lower(),
                )
        self.assertEqual(owscan_wrapper._cvss_for_severity("Critical"), 9.5)
        self.assertEqual(owscan_wrapper._cvss_for_severity("Low"), 3.0)
        self.assertEqual(owscan_wrapper._cvss_for_severity("Unknown"), 3.0)


if __name__ == "__main__":
    unittest.main()
