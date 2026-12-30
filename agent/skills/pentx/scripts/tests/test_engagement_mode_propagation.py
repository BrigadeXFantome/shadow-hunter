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
import phase_exploit
import technique_actions
from action_executor import ActionExecutor
from pentx_common import FindingsStore, make_evidence_artifact
from run_context import RunContext


def artifact(mode=None):
    return make_evidence_artifact(
        "HTTP/1.1 200 OK\nbody",
        tool="curl",
        tool_version="8.1.0",
        command="curl https://example.com",
        target="https://example.com",
        mission_id="m-1",
        action_id="a-1",
        engagement_mode=mode,
    )


def finding(**overrides):
    row = {
        "key": "example.com:443:web:x",
        "host": "example.com",
        "port": 443,
        "category": "web",
        "name": "x",
        "severity": "High",
        "status": "Potential",
        "evidence": {"parameter": "q"},
        "description": "desc",
        "remediation": "fix",
        "cvss": 5.0,
        "references": [],
        "poc_request": "",
        "poc_response": "",
    }
    row.update(overrides)
    return row


def context(mode):
    metadata = {
        "mission_id": "m-1",
        "action_id": "a-1",
        "engagement_mode": mode,
    }
    return SimpleNamespace(execution_metadata=lambda: dict(metadata))


class EngagementModeSchemaTests(unittest.TestCase):
    def test_normalization_and_artifact_encoding(self):
        self.assertEqual(findings_schema.normalize_engagement_mode(" LAB "), "lab")
        self.assertIsNone(findings_schema.normalize_engagement_mode(None))
        self.assertIsNone(findings_schema.normalize_engagement_mode(""))
        with self.assertRaises(findings_schema.EngagementModeError):
            findings_schema.normalize_engagement_mode("bogus")
        with self.assertRaises(ValueError):
            findings_schema.normalize_engagement_mode(123)

        with_mode = artifact("CTF")
        self.assertEqual(with_mode["engagement_mode"], "ctf")
        without_mode = artifact()
        self.assertNotIn("engagement_mode", without_mode)
        with self.assertRaises(ValueError):
            artifact("bogus")

    def test_migrate_normalizes_and_propagates_without_inventing(self):
        legacy = findings_schema.migrate_finding(finding())
        self.assertNotIn("engagement_mode", legacy)

        migrated = findings_schema.migrate_finding(
            finding(evidence_artifact=artifact("LAB"), status="Confirmed")
        )
        self.assertEqual(migrated["status"], "Confirmed")
        self.assertEqual(migrated["engagement_mode"], "lab")
        self.assertEqual(migrated["evidence_artifact"]["engagement_mode"], "lab")

        raw_artifact = artifact()
        raw_artifact["engagement_mode"] = " LAB "
        normalized = findings_schema.migrate_finding(
            finding(evidence_artifact=raw_artifact, status="Confirmed")
        )
        self.assertEqual(normalized["evidence_artifact"]["engagement_mode"], "lab")
        self.assertEqual(normalized["engagement_mode"], "lab")

        preserved = findings_schema.migrate_finding(
            finding(engagement_mode="BOGUS", evidence_artifact=artifact("lab"))
        )
        self.assertEqual(preserved["engagement_mode"], "BOGUS")
        self.assertEqual(preserved["evidence_artifact"]["engagement_mode"], "lab")

    def test_merge_propagates_and_detects_conflicts(self):
        merged = findings_schema.merge_findings(
            finding(engagement_mode="lab"),
            finding(status="Confirmed", evidence_artifact=artifact()),
        )
        self.assertEqual(merged["engagement_mode"], "lab")
        self.assertEqual(merged["evidence_artifact"]["engagement_mode"], "lab")

        with self.assertRaises(ValueError) as raised:
            findings_schema.merge_findings(
                finding(engagement_mode="lab"),
                finding(engagement_mode="client"),
            )
        self.assertIn("engagement_mode conflict", str(raised.exception))


class EngagementModeStoreTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def _set_context(self, store, mode):
        store.set_evidence_context(
            context(mode),
            target="https://example.com",
            tool="curl",
            tool_version="8.1.0",
            command="curl https://example.com",
        )

    def test_add_propagates_context_to_finding_and_generated_artifact(self):
        store = FindingsStore(self.root)
        self._set_context(store, "LAB")
        key = store.add(
            "example.com", 443, "web", "x", "High", "Confirmed", {},
            poc_request="GET / HTTP/1.1", poc_response="body",
        )
        finding_row = store.get_all()[0]
        self.assertEqual(finding_row["key"], key)
        self.assertEqual(finding_row["schema_version"], 3)
        self.assertEqual(finding_row["engagement_mode"], "lab")
        self.assertEqual(
            finding_row["evidence_artifact"]["engagement_mode"], "lab"
        )
        self.assertEqual(FindingsStore(self.root).get_all()[0]["engagement_mode"], "lab")
        self.assertEqual(store.validate(), [])

    def test_add_priority_and_input_immutability(self):
        store = FindingsStore(self.root)
        self._set_context(store, "client")
        supplied = artifact()
        store.add(
            "example.com", 443, "web", "x", "High", "Potential", {},
            evidence_artifact=supplied,
        )
        stored = store.get_all()[0]
        self.assertEqual(stored["engagement_mode"], "client")
        self.assertEqual(stored["evidence_artifact"]["engagement_mode"], "client")
        self.assertNotIn("engagement_mode", supplied)

        store.add(
            "example.com", 443, "web", "winner", "High", "Potential", {},
            evidence_artifact=artifact("lab"),
        )
        winner = [
            item for item in store.get_all() if item["name"] == "winner"
        ][0]
        self.assertEqual(winner["engagement_mode"], "lab")
        self.assertEqual(winner["evidence_artifact"]["engagement_mode"], "lab")

        store.add(
            "example.com", 443, "web", "explicit", "High", "Potential", {},
            engagement_mode="CTF",
        )
        explicit = [
            item for item in store.get_all() if item["name"] == "explicit"
        ][0]
        self.assertEqual(explicit["engagement_mode"], "ctf")

    def test_add_rejects_conflicts_and_invalid_modes(self):
        store = FindingsStore(self.root)
        with self.assertRaises(ValueError) as raised:
            store.add(
                "example.com", 443, "web", "x", "High", "Potential", {},
                evidence_artifact=artifact("lab"),
                engagement_mode="client",
            )
        self.assertIn("engagement_mode conflict", str(raised.exception))
        with self.assertRaises(ValueError):
            store.add(
                "example.com", 443, "web", "x", "High", "Potential", {},
                engagement_mode="bogus",
            )

    def test_legacy_add_stays_without_mode(self):
        store = FindingsStore(self.root)
        store.add(
            "example.com", 443, "web", "x", "High", "Confirmed", {},
            evidence_artifact=artifact(),
        )
        stored = store.get_all()[0]
        self.assertEqual(stored["schema_version"], 2)
        self.assertEqual(stored["status"], "Confirmed")
        self.assertNotIn("engagement_mode", stored)
        self.assertNotIn("engagement_mode", stored["evidence_artifact"])

    def test_store_artifact_preserves_and_conflicts_modes(self):
        store = FindingsStore(self.root)
        raw = artifact()
        raw["engagement_mode"] = " LAB "
        stored = store._store_artifact(raw)
        self.assertEqual(stored["engagement_mode"], "lab")
        self.assertNotIn("raw_output", stored)

        stored = store._store_artifact(artifact(), engagement_mode="CTF")
        self.assertEqual(stored["engagement_mode"], "ctf")

        with self.assertRaises(ValueError) as raised:
            store._store_artifact(artifact("lab"), engagement_mode="client")
        self.assertIn("engagement_mode conflict", str(raised.exception))

    def test_set_poc_preserves_existing_and_honors_explicit_override(self):
        store = FindingsStore(self.root)
        self._set_context(store, "ctf")
        key = store.add(
            "example.com", 443, "web", "x", "High", "Confirmed", {},
            evidence_artifact=artifact("client"),
            poc_request="GET / HTTP/1.1", poc_response="old",
        )
        initial = store.get_all()[0]
        self.assertEqual(initial["engagement_mode"], "client")
        self.assertEqual(initial["evidence_artifact"]["engagement_mode"], "client")

        store.set_poc(key, "GET / HTTP/1.1", "new")
        preserved = store.get_all()[0]
        self.assertEqual(preserved["engagement_mode"], "client")
        self.assertEqual(preserved["evidence_artifact"]["engagement_mode"], "client")

        store.set_poc(key, "GET / HTTP/1.1", "new", engagement_mode="LAB")
        overridden = store.get_all()[0]
        self.assertEqual(overridden["status"], "Confirmed")
        self.assertEqual(overridden["engagement_mode"], "lab")
        self.assertEqual(overridden["evidence_artifact"]["engagement_mode"], "lab")

        with patch.object(store, "_save", wraps=store._save) as save:
            store.set_poc(key, "GET / HTTP/1.1", "new", engagement_mode="LAB")
        save.assert_not_called()

    def test_set_poc_falls_back_to_context_only_when_unset(self):
        store = FindingsStore(self.root)
        key = store.add(
            "example.com", 443, "web", "x", "High", "Confirmed", {},
            evidence_artifact=artifact(),
            poc_request="GET / HTTP/1.1", poc_response="old",
        )
        self.assertNotIn("engagement_mode", store.get_all()[0])
        self._set_context(store, "CTF")
        store.set_poc(key, "GET / HTTP/1.1", "new")
        stored = store.get_all()[0]
        self.assertEqual(stored["status"], "Confirmed")
        self.assertEqual(stored["engagement_mode"], "ctf")
        self.assertEqual(stored["evidence_artifact"]["engagement_mode"], "ctf")

    def test_merge_dirs_fills_copies_without_writing(self):
        legacy_dir = self.root / "legacy"
        legacy_dir.mkdir()
        path = legacy_dir / "findings.jsonl"
        path.write_text(
            json.dumps(finding(evidence_artifact=artifact())) + "\n"
        )
        before = path.read_text()

        merged = FindingsStore.merge_dirs([legacy_dir], engagement_mode="LAB")
        self.assertEqual(merged[0]["schema_version"], 3)
        self.assertEqual(merged[0]["engagement_mode"], "lab")
        self.assertEqual(merged[0]["evidence_artifact"]["engagement_mode"], "lab")
        self.assertEqual(path.read_text(), before)

        merged = FindingsStore.merge_dirs(
            [legacy_dir], context=context("CTF")
        )
        self.assertEqual(merged[0]["schema_version"], 3)
        self.assertEqual(merged[0]["engagement_mode"], "ctf")
        self.assertEqual(merged[0]["evidence_artifact"]["engagement_mode"], "ctf")

        legacy_merged = FindingsStore.merge_dirs([legacy_dir])
        self.assertEqual(legacy_merged[0]["schema_version"], 2)
        self.assertNotIn("engagement_mode", legacy_merged[0])
        self.assertNotIn(
            "engagement_mode", legacy_merged[0]["evidence_artifact"]
        )

    def test_merge_dirs_rejects_conflicting_modes(self):
        lab_dir = self.root / "lab"
        store = FindingsStore(lab_dir)
        self._set_context(store, "lab")
        store.add(
            "example.com", 443, "web", "x", "High", "Potential", {},
            evidence_artifact=artifact(),
        )
        with self.assertRaises(ValueError) as raised:
            FindingsStore.merge_dirs([lab_dir], engagement_mode="client")
        self.assertIn("engagement_mode conflict", str(raised.exception))


class EngagementModeContextTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def test_run_context_normalizes_and_validates_mode(self):
        ctx = RunContext("https://example.com", self.root)
        ctx.set_execution_metadata(engagement_mode=" LAB ")
        self.assertEqual(ctx.execution_metadata()["engagement_mode"], "lab")
        ctx.set_execution_metadata(mission_id="m-1")
        self.assertEqual(ctx.execution_metadata()["engagement_mode"], "lab")
        ctx.set_execution_metadata(engagement_mode="  ")
        self.assertEqual(ctx.execution_metadata()["engagement_mode"], "")
        with self.assertRaises(findings_schema.EngagementModeError):
            ctx.set_execution_metadata(engagement_mode="bogus")

    def test_action_executor_findings_propagates_valid_mode_and_tolerates_invalid(self):
        phase_dir = self.root / "phase1-recon"
        phase_dir.mkdir()
        row = finding(evidence_artifact=artifact())
        (phase_dir / "findings.jsonl").write_text(json.dumps(row) + "\n")

        context_value = SimpleNamespace(execution_metadata=lambda: {})
        executor = ActionExecutor(
            "https://example.com",
            self.root,
            "https://example.com",
            context_value,
            engagement_mode=" LAB ",
        )
        merged = executor.findings()
        self.assertEqual(merged[0]["engagement_mode"], "lab")
        self.assertEqual(merged[0]["evidence_artifact"]["engagement_mode"], "lab")

        invalid = ActionExecutor(
            "https://example.com",
            self.root,
            "https://example.com",
            SimpleNamespace(
                execution_metadata=lambda: {"engagement_mode": "bogus"}
            ),
            engagement_mode="bogus",
        )
        self.assertEqual(len(invalid.findings()), 1)

    def test_technique_actions_propagate_context_mode(self):
        import phase_recon

        def fake_discovery(d, base_url, assets):
            (Path(d) / "api-endpoints.txt").write_text("/api/v1/users\n")

        with patch.object(
            phase_recon, "api_discovery", side_effect=fake_discovery
        ):
            technique_actions.run_technique(
                "api.schema",
                "https://example.com",
                self.root,
                "https://example.com",
                context=context("CTF"),
            )
        rows = FindingsStore(self.root / "phase1-recon").get_all()
        self.assertEqual(rows[0]["engagement_mode"], "ctf")

    def test_recapture_pocs_applies_context_mode(self):
        store = FindingsStore(self.root)
        store.add(
            "example.com", 443, "web", "x", "High", "Potential", {},
            poc_request="", poc_response="",
        )
        ctx = SimpleNamespace(
            execution_metadata=lambda: {
                "mission_id": "m-1",
                "action_id": "a-1",
                "engagement_mode": "LAB",
            },
            runtime_profile=lambda: None,
        )
        with patch.object(
            phase_exploit,
            "_probe_finding",
            return_value=("GET / HTTP/1.1", "body", 200),
        ):
            phase_exploit.recapture_pocs(
                store,
                self.root,
                target="https://example.com",
                context=ctx,
            )
        stored = store.get_all()[0]
        self.assertEqual(stored["engagement_mode"], "lab")
        self.assertIn("GET / HTTP/1.1", stored["poc_request"])


if __name__ == "__main__":
    unittest.main()
