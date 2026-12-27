#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import technique_actions
from action_executor import ActionExecutor
from action_registry import ActionSpec
from pentx_common import FindingsStore
from skill_pack import SkillPackRegistry


class TechniqueActionTests(unittest.TestCase):
    def test_all_pack_actions_have_handlers(self):
        actions = SkillPackRegistry().actions_for(["all"])

        self.assertEqual(len(actions), 9)
        self.assertTrue(
            {action.action_id for action in actions}.issubset(
                set(technique_actions.supported_actions())
            )
        )

    def test_unknown_action_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                technique_actions.run_technique(
                    "unknown.action",
                    "https://example.com",
                    tmp,
                    "https://example.com",
                )

    def test_executor_dispatches_pack_action(self):
        calls = []

        def fake_handler(target, out_dir, base_url, context):
            calls.append((target, Path(out_dir), base_url))

        original = technique_actions._HANDLERS["web.http_surface"]
        technique_actions._HANDLERS["web.http_surface"] = fake_handler
        self.addCleanup(
            technique_actions._HANDLERS.__setitem__,
            "web.http_surface",
            original,
        )
        with tempfile.TemporaryDirectory() as tmp:
            executor = ActionExecutor(
                "https://example.com",
                tmp,
                "https://example.com",
                SimpleNamespace(),
                technique_actions={"web.http_surface"},
            )
            executor._run_phase(
                ActionSpec(
                    "web.http_surface",
                    3,
                    "VALIDATE",
                    "HTTP surface review",
                )
            )

        self.assertEqual(
            calls,
            [("https://example.com", Path(tmp), "https://example.com")],
        )

    def test_core_checks_are_skipped_for_applicable_pack_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            executor = ActionExecutor(
                "https://example.com",
                tmp,
                "https://example.com",
                SimpleNamespace(),
                technique_actions={
                    "web.http_surface",
                    "web.tls_posture",
                    "web.auth_flow",
                    "api.authz",
                },
            )

        self.assertEqual(
            executor._skip_checks(),
            {
                "security_headers",
                "weak_auth",
                "auth_bypass",
                "tls",
                "jwt",
                "token",
                "csrf",
                "privilege",
                "graphql",
            },
        )

    def test_api_schema_records_discovered_endpoints(self):
        def fake_discovery(d, base_url, assets):
            (Path(d) / "api-endpoints.txt").write_text("/api/v1/users\n")

        import phase_recon

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                phase_recon, "api_discovery", side_effect=fake_discovery
            ):
                technique_actions.run_technique(
                    "api.schema", "https://example.com", tmp, "https://example.com"
                )
            findings = FindingsStore(Path(tmp) / "phase1-recon").get_all()

        self.assertEqual(
            [finding["name"] for finding in findings],
            ["api-endpoints-discovered"],
        )
        self.assertEqual(findings[0]["source_action"], "api.schema")
        self.assertEqual(findings[0]["evidence"]["count"], 1)

    def test_cloud_metadata_flags_sensitive_metadata_response(self):
        import phase_recon

        def fake_metadata(d, assets, base_url):
            (Path(d) / "cloud-metadata.txt").write_text(
                json.dumps([{"host": "example.com", "path": "/metadata", "code": 200}])
            )

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                phase_recon, "cloud_metadata", side_effect=fake_metadata
            ):
                technique_actions.run_technique(
                    "cloud.metadata", "https://example.com", tmp, "https://example.com"
                )
            findings = FindingsStore(Path(tmp) / "phase1-recon").get_all()

        self.assertEqual(findings[0]["severity"], "High")
        self.assertEqual(findings[0]["source_action"], "cloud.metadata")

    def test_cloud_storage_flags_public_bucket(self):
        def fake_http(method, url, **kwargs):
            return "GET / HTTP/1.1", "bucket objects", 200

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                technique_actions, "http_request", side_effect=fake_http
            ):
                technique_actions.run_technique(
                    "cloud.storage", "https://example.com", tmp, "https://example.com"
                )
            findings = FindingsStore(Path(tmp) / "phase2-scan").get_all()
            observed = json.loads(
                (Path(tmp) / "phase2-scan" / "cloud-storage.json").read_text()
            )

        self.assertEqual(len(observed), 4)
        self.assertTrue(all(finding["severity"] == "High" for finding in findings))
        self.assertEqual(findings[0]["source_action"], "cloud.storage")

    def test_infra_actions_use_nmap_and_parse_xml(self):
        import phase_scan

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                phase_scan, "nmap_scan", return_value=Path(tmp) / "nmap.xml"
            ) as scan, mock.patch.object(phase_scan, "parse_nmap") as parse:
                technique_actions.run_technique(
                    "infra.network_services",
                    "https://example.com",
                    tmp,
                    "https://example.com",
                )
                technique_actions.run_technique(
                    "infra.remote_access",
                    "https://example.com",
                    tmp,
                    "https://example.com",
                )

        self.assertEqual(scan.call_count, 2)
        self.assertEqual(parse.call_count, 2)
        self.assertEqual(scan.call_args_list[0].args[1], phase_scan.DEFAULT_PORT_RANGE)
        self.assertEqual(scan.call_args_list[1].args[1], "22,445,3389,5985,5900")

    def test_infra_actions_respect_nmap_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            executor = ActionExecutor(
                "https://example.com",
                tmp,
                "https://example.com",
                SimpleNamespace(),
                skip_nmap=True,
            )

        spec = ActionSpec(
            "infra.network_services",
            2,
            "SCAN",
            "Network service inventory",
        )
        self.assertIn("nmap", executor._skip_reason(spec))

    def test_recon_surface_propagates_skip_nuclei(self):
        import phase_recon

        with tempfile.TemporaryDirectory() as tmp:
            context = mock.Mock()
            context.for_phase.return_value = object()
            executor = ActionExecutor(
                "https://example.com",
                tmp,
                "https://example.com",
                context,
                skip_nuclei=True,
            )
            spec = ActionSpec("recon.surface", 1, "SCAN", "Initial reconnaissance")
            with mock.patch.object(
                phase_recon, "run", return_value="recon-result"
            ) as run:
                result = executor._run_phase(spec)

        self.assertEqual(result, "recon-result")
        self.assertTrue(run.call_args.kwargs["skip_nuclei"])
        context.for_phase.assert_called_once_with(1)


if __name__ == "__main__":
    unittest.main()
