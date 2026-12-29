#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS / "lib"))
sys.path.insert(0, str(SCRIPTS))

import findings_schema
import phase_vuln
import pentx
from pentx_common import FindingsStore
from run_context import RunContext


class FakeEvidenceContext:
    def __init__(self, mission_id="m-42", action_id="DATA_ACCESS"):
        self.metadata = {
            "mission_id": mission_id,
            "action_id": action_id,
        }

    def execution_metadata(self):
        return dict(self.metadata)


class FakeRuntimeProfile:
    tier = "High"
    concurrency = 2
    rate_limit = 5.0
    timeout = 30

    def to_dict(self):
        return {}


class EvidencedStoreContractTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.d = Path(self.tempdir.name)
        self.store = FindingsStore(self.d)

    def _context(self):
        return FakeEvidenceContext()

    def _use_http_defaults(self, ctx=None, **kwargs):
        self.store.set_evidence_context(
            ctx or self._context(),
            target="https://example.com",
            tool="curl",
            tool_version="8.1.0",
            command="curl -sS https://example.com",
            **kwargs,
        )

    def test_confirmed_without_valid_artifact_is_downgraded_with_reason(self):
        self.store.add(
            "example.com", 443, "web", "missing", "High", "Confirmed",
            {"x": 1}, "missing artifact", poc_response="body",
        )
        missing = [f for f in self.store.get_all() if f["name"] == "missing"][0]
        self.assertEqual(missing["status"], "Suspected")
        self.assertEqual(
            missing["status_reason"],
            findings_schema.STATUS_REASON_ARTIFACT_MISSING,
        )
        self.assertLessEqual(missing["confidence"], 0.5)

        self.store.add(
            "example.com", 443, "web", "invalid", "High", "Confirmed",
            {"x": 1}, "invalid artifact", poc_response="body",
            evidence_artifact={"tool": "curl", "raw_output": "body"},
        )
        invalid = [f for f in self.store.get_all() if f["name"] == "invalid"][0]
        self.assertEqual(invalid["status"], "Suspected")
        self.assertEqual(
            invalid["status_reason"],
            findings_schema.STATUS_REASON_ARTIFACT_INVALID,
        )

    def test_context_builds_redacted_artifact_and_auto_command(self):
        self.store.set_evidence_context(
            self._context(),
            target="https://example.com",
            tool="curl",
            tool_version="8.1.0",
            auto_command_from_poc=True,
        )
        self.store.add(
            "example.com", 443, "web", "sqli", "Critical", "Confirmed",
            {"parameter": "id"},
            "SQLi",
            poc_request="GET /?id=1' HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n",
            poc_response="password=hunter2\nquery ok",
        )
        finding = self.store.get_all()[-1]
        self.assertEqual(finding["status"], "Confirmed")
        artifact = finding["evidence_artifact"]
        self.assertEqual(artifact["mission_id"], "m-42")
        self.assertEqual(artifact["action_id"], "DATA_ACCESS")
        self.assertEqual(artifact["tool"], "curl")
        self.assertEqual(artifact["tool_version"], "8.1.0")
        self.assertEqual(artifact["target"], "https://example.com")
        self.assertEqual(artifact["command"], "GET /?id=1' HTTP/1.1")
        self.assertNotIn("raw_output", artifact)
        raw_file = self.d / artifact["artifact_path"]
        content = raw_file.read_text()
        self.assertNotIn("topsecret", content)
        self.assertNotIn("hunter2", content)
        self.assertIn("[REDACTED]", content)
        persist = self.store.path.read_text()
        self.assertNotIn("topsecret", persist)
        self.assertNotIn("hunter2", persist)

    def test_artifact_truncation_metadata_and_hash(self):
        raw = "x" * 100
        artifact = findings_schema.make_evidence_artifact(
            raw,
            tool="nmap",
            tool_version="7.94",
            command="nmap -sV target",
            target="target",
            mission_id="m-1",
            action_id="a-1",
            max_raw_chars=16,
        )
        self.assertEqual(artifact["raw_output"], "x" * 16)
        self.assertTrue(artifact["output_truncated"])
        self.assertEqual(artifact["output_original_length"], 100)
        self.assertEqual(artifact["output_max_chars"], 16)
        self.assertEqual(
            artifact["sha256"], findings_schema.sha256_hex("x" * 16)
        )
        self.assertEqual(
            artifact["artifact_sha256"], f"sha256:{artifact['sha256']}"
        )
        self.assertEqual(artifact["output_truncated"], True)
        with self.assertRaises(ValueError):
            findings_schema.make_evidence_artifact(
                raw, tool="nmap", tool_version="7.94", command="nm",
                target="target", max_raw_chars=0,
            )

    def test_set_poc_refreshes_artifact_with_metadata(self):
        self._use_http_defaults()
        key = self.store.add(
            "example.com", 443, "web", "xss", "High", "Confirmed",
            {"parameter": "q"}, "xss",
            poc_request="GET /?q=old HTTP/1.1\r\nHost: example.com\r\n\r\n",
            poc_response="old",
        )
        before = self.store.get_all()[0]["evidence_artifact"]["sha256"]
        self.store.set_poc(
            key,
            "GET /?q=new HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "new response token=secretvalue",
        )
        finding = self.store.get_all()[0]
        self.assertEqual(finding["status"], "Confirmed")
        artifact = finding["evidence_artifact"]
        self.assertNotEqual(artifact["sha256"], before)
        self.assertEqual(artifact["tool"], "curl")
        self.assertEqual(artifact["mission_id"], "m-42")
        content = (self.d / artifact["artifact_path"]).read_text()
        self.assertIn("new response", content)
        self.assertNotIn("secretvalue", content)

    def test_set_poc_with_missing_metadata_downgrades_and_clears_artifact(self):
        raw = "GET / HTTP/1.1\nbody"
        artifact = findings_schema.make_evidence_artifact(
            raw,
            tool="curl",
            tool_version="8.1.0",
            command="curl https://example.com",
            target="https://example.com",
            mission_id="m-1",
            action_id="a-1",
        )
        key = self.store.add(
            "example.com", 443, "web", "broken", "High", "Confirmed",
            {"x": 1}, "broken", evidence_artifact=artifact,
        )
        self.assertEqual(self.store.get_all()[0]["status"], "Confirmed")
        self.store._by_key[key]["evidence_artifact"].pop("target")
        self.store.set_poc(key, "GET / HTTP/1.1", "new body")
        finding = self.store.get_all()[0]
        self.assertEqual(finding["status"], "Suspected")
        self.assertEqual(
            finding["status_reason"],
            findings_schema.STATUS_REASON_ARTIFACT_MISSING,
        )
        self.assertIsNone(finding.get("evidence_artifact"))

    def test_set_poc_is_idempotent_for_unchanged_content(self):
        self._use_http_defaults()
        key = self.store.add(
            "example.com", 443, "web", "xss", "High", "Confirmed",
            {"parameter": "q"}, "xss",
            poc_request="GET /?q=stable HTTP/1.1\r\nHost: example.com\r\n\r\n",
            poc_response="stable body",
        )
        artifact = dict(self.store._by_key[key]["evidence_artifact"])
        artifact["timestamp"] = "2020-01-01T00:00:00Z"
        artifact["captured_at"] = "2020-01-01T00:00:00Z"
        self.store._save({key: {"evidence_artifact": artifact}})
        with patch.object(self.store, "_save", wraps=self.store._save) as save:
            self.store.set_poc(
                key,
                "GET /?q=stable HTTP/1.1\r\nHost: example.com\r\n\r\n",
                "stable body",
            )
        save.assert_not_called()
        current = self.store.get_all()[0]["evidence_artifact"]
        self.assertEqual(current, artifact)

    def test_set_poc_regenerates_timestamps_when_content_changes(self):
        self._use_http_defaults()
        key = self.store.add(
            "example.com", 443, "web", "xss", "High", "Confirmed",
            {"parameter": "q"}, "xss",
            poc_request="GET /?q=old HTTP/1.1\r\nHost: example.com\r\n\r\n",
            poc_response="old body",
        )
        artifact = self.store._by_key[key]["evidence_artifact"]
        artifact["timestamp"] = "2020-01-01T00:00:00Z"
        artifact["captured_at"] = "2020-01-01T00:00:00Z"
        self.store._save({key: {"evidence_artifact": artifact}})
        old_hash = artifact["sha256"]
        with patch.object(
            findings_schema,
            "utc_now",
            return_value="2026-12-29T12:34:56Z",
        ):
            self.store.set_poc(
                key,
                "GET /?q=new HTTP/1.1\r\nHost: example.com\r\n\r\n",
                "new body",
            )
        refreshed = self.store.get_all()[0]["evidence_artifact"]
        self.assertNotEqual(refreshed["sha256"], old_hash)
        self.assertEqual(refreshed["timestamp"], "2026-12-29T12:34:56Z")
        self.assertEqual(refreshed["captured_at"], "2026-12-29T12:34:56Z")
        self.assertTrue(
            findings_schema._is_utc_timestamp(refreshed["timestamp"])
        )
        for forbidden in (
            "previous_digest",
            "previous_sha256",
            "chain",
            "chain_truncated",
            "pruned_count",
        ):
            self.assertNotIn(forbidden, refreshed)

    def test_set_poc_compares_truncated_stored_content(self):
        self._use_http_defaults()
        common_http = "GET /?q=stable HTTP/1.1\r\nHost: example.com\r\n\r\n"
        common_body = "A" * 9000
        key = self.store.add(
            "example.com", 443, "web", "xss", "High", "Confirmed",
            {"parameter": "q"}, "xss",
            poc_request=common_http,
            poc_response=common_body + "tail-one",
        )
        artifact = self.store._by_key[key]["evidence_artifact"]
        artifact["timestamp"] = "2020-01-01T00:00:00Z"
        artifact["captured_at"] = "2020-01-01T00:00:00Z"
        self.store._save({key: {"evidence_artifact": artifact}})
        before_hash = artifact["sha256"]
        with patch.object(
            self.store, "_store_artifact", wraps=self.store._store_artifact
        ) as store_artifact:
            self.store.set_poc(key, common_http, common_body + "tail-two")
        store_artifact.assert_not_called()
        stored = self.store.get_all()[0]
        self.assertEqual(stored["evidence_artifact"]["sha256"], before_hash)
        self.assertEqual(
            stored["evidence_artifact"]["timestamp"], "2020-01-01T00:00:00Z"
        )
        self.assertEqual(
            stored["evidence_artifact"]["captured_at"], "2020-01-01T00:00:00Z"
        )
        self.assertTrue(stored["poc_response"].endswith("tail-two"))

    def test_set_poc_preserves_timestamps_on_metadata_only_change(self):
        self._use_http_defaults()
        key = self.store.add(
            "example.com", 443, "web", "xss", "High", "Confirmed",
            {"parameter": "q"}, "xss",
            poc_request="GET /?q=stable HTTP/1.1\r\nHost: example.com\r\n\r\n",
            poc_response="stable body",
        )
        artifact = self.store._by_key[key]["evidence_artifact"]
        artifact["timestamp"] = "2020-01-01T00:00:00Z"
        artifact["captured_at"] = "2020-01-01T00:00:00Z"
        artifact["redaction"]["patterns"] = ["obsolete_pattern"]
        self.store._save({key: {"evidence_artifact": artifact}})
        with patch.object(
            findings_schema,
            "utc_now",
            side_effect=AssertionError("timestamp must be preserved"),
        ):
            self.store.set_poc(
                key,
                "GET /?q=stable HTTP/1.1\r\nHost: example.com\r\n\r\n",
                "stable body",
            )
        refreshed = self.store.get_all()[0]["evidence_artifact"]
        self.assertEqual(refreshed["timestamp"], "2020-01-01T00:00:00Z")
        self.assertEqual(refreshed["captured_at"], "2020-01-01T00:00:00Z")
        self.assertEqual(refreshed["redaction"]["patterns"], [])

    def test_set_poc_preserves_unverified_redaction_marker(self):
        self._use_http_defaults()
        key = self.store.add(
            "example.com", 443, "web", "xss", "High", "Confirmed",
            {"parameter": "q"}, "xss",
            poc_request="GET /?q=old HTTP/1.1\r\nHost: example.com\r\n\r\n",
            poc_response="old body",
        )
        self.store._by_key[key]["redaction"] = {
            "applied": False,
            "patterns": [],
        }
        self.store.set_poc(
            key,
            "GET /?token=secretvalue123 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "password=hunter2",
        )
        finding = self.store.get_all()[0]
        self.assertIs(finding["redaction"]["applied"], False)
        patterns = finding["redaction"]["patterns"]
        self.assertEqual(patterns, sorted(set(patterns)))
        self.assertIn("secret_assignment", patterns)
        persisted = self.store.path.read_text()
        self.assertNotIn("secretvalue123", persisted)
        self.assertNotIn("hunter2", persisted)

    def test_placeholder_and_simulated_status_reasons(self):
        artifact = findings_schema.make_evidence_artifact(
            "body", tool="curl", tool_version="8",
            command="curl target", target="target",
            mission_id="m", action_id="a",
        )
        placeholder = dict(artifact, placeholder=True)
        finding = findings_schema.migrate_finding({
            "host": "x", "port": 443, "category": "web", "name": "p",
            "severity": "High", "status": "Confirmed",
            "evidence": {}, "evidence_artifact": placeholder,
        })
        self.assertEqual(finding["status"], "Suspected")
        self.assertEqual(
            finding["status_reason"],
            findings_schema.STATUS_REASON_PLACEHOLDER,
        )
        simulated = dict(artifact, simulated=True)
        finding = findings_schema.migrate_finding({
            "host": "x", "port": 443, "category": "web", "name": "s",
            "severity": "High", "status": "Confirmed",
            "evidence": {}, "evidence_artifact": simulated,
        })
        self.assertEqual(finding["status"], "Simulated")
        self.assertEqual(
            finding["status_reason"],
            findings_schema.STATUS_REASON_SIMULATED,
        )


class RunContextAndPhaseContractTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.d = Path(self.tempdir.name)

    def test_intrusive_grant_is_shared_across_phase_context_and_cleared(self):
        ctx = RunContext(
            "https://example.com", self.d, scope=["https://example.com"]
        )
        ctx.set_execution_metadata(
            mission_id="m-1", action_id="DATA_ACCESS",
            engagement_mode="lab", target="https://example.com",
            scope=["https://example.com"],
        )
        child = ctx.for_phase(4)
        self.assertIsNone(child.intrusive_authorization())
        ctx.grant_intrusive_authorization(
            action_id="DATA_ACCESS", mode="engagement_mode",
            engagement_mode="lab", mission_id="m-1",
            target="https://example.com", scope=["https://example.com"],
        )
        grant = child.intrusive_authorization()
        self.assertTrue(grant["granted"])
        self.assertEqual(grant["mode"], "engagement_mode")
        self.assertEqual(grant["engagement_mode"], "lab")
        self.assertEqual(grant["scope"], ["https://example.com"])
        ctx.clear_intrusive_authorization()
        self.assertIsNone(child.intrusive_authorization())

    def test_correlate_does_not_promote_without_valid_artifact(self):
        store = FindingsStore(self.d)
        store.add(
            "example.com", 443, "web", "potential", "High", "Potential",
            {"payload": "x"}, "potential", poc_response="x",
        )
        phase_vuln._correlate(store, self.d)
        self.assertEqual(store.get_all()[0]["status"], "Potential")

        ctx = FakeEvidenceContext()
        store.set_evidence_context(
            ctx, target="https://example.com", tool="curl",
            tool_version="8", command="curl https://example.com",
        )
        artifact = findings_schema.make_evidence_artifact(
            "HTTP/1.1 200 OK\npayload", tool="curl", tool_version="8",
            command="curl https://example.com",
            target="https://example.com", mission_id="m-42",
            action_id="DATA_ACCESS",
        )
        store.add(
            "example.com", 443, "web", "potential-valid", "High",
            "Potential", {"payload": "x"}, "potential",
            poc_request="GET /?x HTTP/1.1", poc_response="payload",
            evidence_artifact=artifact,
        )
        phase_vuln._correlate(store, self.d)
        valid = [f for f in store.get_all() if f["name"] == "potential-valid"][0]
        self.assertEqual(valid["status"], "Confirmed")

    def test_sqli_check_uses_real_output_and_emits_evidenced_finding(self):
        output = "sqlmap 1.7.2\nParameter: (id)\nis vulnerable to boolean SQLi\n"
        with patch.object(phase_vuln, "have", return_value=True), \
             patch.object(
                 phase_vuln, "run_cmd", return_value=(output, "", 0)
             ):
            phase_vuln.sqli_check(
                "https://example.com/search", self.d,
                context=FakeEvidenceContext(),
            )
        store = FindingsStore(self.d)
        finding = [
            f for f in store.get_all() if f["name"] == "sqli"
        ][0]
        self.assertEqual(finding["status"], "Confirmed")
        artifact = finding["evidence_artifact"]
        self.assertEqual(artifact["tool"], "sqlmap")
        self.assertEqual(artifact["tool_version"], "1.7.2")
        self.assertEqual(artifact["mission_id"], "m-42")
        self.assertEqual(artifact["action_id"], "DATA_ACCESS")
        content = (self.d / artifact["artifact_path"]).read_text()
        self.assertIn("is vulnerable to boolean SQLi", content)


class CliCompensationPlanContractTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.d = Path(self.tempdir.name)

    def test_load_single_plan_wraps_by_action_id(self):
        path = self.d / "plan.json"
        plan = {"compensation_id": "c-1", "action_id": "exploit.validate"}
        path.write_text(json.dumps(plan))
        loaded = pentx.load_compensation_plan_file(path)
        self.assertEqual(loaded, {"EXPLOIT.VALIDATE": plan})

    def test_load_mapping_and_plans_wrapper(self):
        path = self.d / "plans.json"
        path.write_text(json.dumps({"maps": {"DATA_ACCESS": {"x": 1}}}))
        self.assertEqual(
            pentx.load_compensation_plan_file(path),
            {"maps": {"DATA_ACCESS": {"x": 1}}},
        )
        path.write_text(json.dumps({"plans": {"DATA_ACCESS": {"x": 1}}}))
        self.assertEqual(
            pentx.load_compensation_plan_file(path),
            {"DATA_ACCESS": {"x": 1}},
        )

    def test_load_invalid_plan_file_fails(self):
        path = self.d / "bad.json"
        path.write_text("[1, 2]")
        with self.assertRaises(ValueError):
            pentx.load_compensation_plan_file(path)
        path.write_text("{bad json")
        with self.assertRaises(ValueError):
            pentx.load_compensation_plan_file(path)
        with self.assertRaises(FileNotFoundError):
            pentx.load_compensation_plan_file(self.d / "missing.json")


if __name__ == "__main__":
    unittest.main()
