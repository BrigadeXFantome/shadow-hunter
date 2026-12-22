#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_executor import ActionResult
from action_registry import ActionRegistry
from graph_events import (
    GRAPH_EVENTS_FILENAME,
    GraphIntegrityError,
    GraphReadOnlyError,
)
from graph_ingest import (
    GraphIngestor,
    business_asset_node_id,
    collect_mission_inputs,
    data_node_id,
    edge_id,
    endpoint_node_id,
    evidence_node_id,
    finding_node_id,
    host_node_id,
    identity_node_id,
    read_live_hosts,
    service_node_id,
)
from graph_loader import DEFAULT_SNAPSHOT_FILENAME, GraphLoader
from mission import MissionController
from pentx_common import FindingsStore
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, OperatorGrant, RiskGate

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _gate_fixtures import FIXTURE_KEY, fixture_mandate

MISSION = "mission-ingest-test"
TS = "2026-12-21T12:00:00Z"
DIGEST = "a" * 64


def rich_finding(**overrides):
    finding = {
        "key": "example.com:443:sqli:SQLi",
        "host": "example.com",
        "port": 443,
        "scheme": "https",
        "url": "https://example.com/login.php?id=1",
        "category": "sqli",
        "name": "SQL Injection",
        "severity": "High",
        "status": "Confirmed",
        "confidence": 0.92,
        "trust": 0.8,
        "cvss": 8.8,
        "capability": "sqli",
        "source_action": "vuln.assess",
        "tool": "sqlmap",
        "source": "sqlmap",
        "observed_at": "2026-12-20T10:00:00+00:00",
        "evidence": {
            "identity": "app_user",
            "data": "users",
            "business_asset": "customer database",
            "artifact_path": "/tmp/sqlmap.out",
            "artifact_sha256": DIGEST,
            "tool": "sqlmap",
            "action_id": "vuln.assess",
        },
        "effects": ["data_read", "asset_control"],
    }
    finding.update(overrides)
    return finding


def sparse_finding(**overrides):
    finding = {
        "key": "sparse.test:0:info:Notice",
        "host": "sparse.test",
        "port": 0,
        "category": "info",
        "name": "Notice",
        "severity": "Info",
        "status": "Suspected",
        "confidence": 0.2,
        "evidence": {"output": "observed"},
    }
    finding.update(overrides)
    return finding


class GraphMissionExecutor:
    def __init__(self, out_dir=None, findings=None):
        self.out_dir = out_dir
        self.rows = list(findings or [])
        self.calls = []
        self.technique_actions = set()
        self.registry = None

    def set_registry(self, registry):
        self.registry = registry

    def set_technique_actions(self, action_ids):
        self.technique_actions = set(action_ids or ())

    def findings(self):
        return list(self.rows)

    def execute(self, spec):
        self.calls.append(spec.action_id)
        before = len(self.rows)
        new_findings = 0
        if spec.action_id == "vuln.assess":
            self.rows = [rich_finding()]
            new_findings = max(0, len(self.rows) - before)
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=before,
            findings_after=len(self.rows),
            new_findings=new_findings,
        )


class GraphIngestTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.events_path = self.root / "graph" / GRAPH_EVENTS_FILENAME
        self.snapshot_path = self.root / "graph" / DEFAULT_SNAPSHOT_FILENAME

    def make_loader(self, *, mission_id=MISSION, snapshot_path=None):
        path = snapshot_path if snapshot_path is not None else self.snapshot_path
        return GraphLoader(self.events_path, path, mission_id=mission_id)

    def make_ingestor(self, **kwargs):
        loader = self.make_loader(**kwargs)
        return GraphIngestor(loader, clock=lambda: TS)

    def test_end_to_end_correlations_snapshot_and_replay(self):
        ingestor = self.make_ingestor()
        finding = rich_finding()
        live_hosts = [
            "example.com",
            "https://example.com/admin",
            "example.com:443",
            "example.com",
        ]
        delta = ingestor.sync(
            [finding],
            live_hosts=live_hosts,
            timestamp=TS,
            snapshot=True,
        )

        self.assertEqual(delta.mission_id, MISSION)
        self.assertEqual(delta.started_version, 0)
        self.assertGreater(delta.ending_version, 0)
        self.assertEqual(delta.events_appended, delta.ending_version)
        self.assertTrue(delta.changed)
        self.assertEqual(delta.warnings, [])
        self.assertEqual(delta.missing_correlations, [])
        self.assertEqual(delta.uncertainties, [])
        self.assertEqual(
            delta.new_finding_ids, [finding_node_id(finding["key"])]
        )
        self.assertEqual(delta.new_evidence_ids, [evidence_node_id(DIGEST)])
        self.assertEqual(len(delta.evidence_links_added), 2)

        graph = ingestor.graph
        host_id = host_node_id("example.com")
        service_id = service_node_id("example.com", 443)
        endpoint_id = endpoint_node_id(
            "example.com", 443, "/login.php?id=1"
        )
        admin_id = endpoint_node_id("example.com", 443, "/admin")
        identity_id = identity_node_id("app_user")
        data_id = data_node_id("users")
        asset_id = business_asset_node_id("customer database")
        finding_id = finding_node_id(finding["key"])
        evidence_id = evidence_node_id(DIGEST)

        for node_id in (
            host_id,
            service_id,
            endpoint_id,
            admin_id,
            identity_id,
            data_id,
            asset_id,
            finding_id,
            evidence_id,
        ):
            self.assertIsNotNone(graph.get_node(node_id), node_id)

        self.assertEqual(
            {node_type: len(graph.nodes(node_type)) for node_type in (
                "Host",
                "Service",
                "Endpoint",
                "Identity",
                "Data",
                "BusinessAsset",
                "Finding",
                "Evidence",
            )},
            {
                "Host": 1,
                "Service": 1,
                "Endpoint": 3,
                "Identity": 1,
                "Data": 1,
                "BusinessAsset": 1,
                "Finding": 1,
                "Evidence": 1,
            },
        )

        edge_pairs = {
            (edge.type, edge.from_id, edge.to_id) for edge in graph.edges()
        }
        expected_edges = {
            ("hosts", host_id, service_id),
            ("exposes", service_id, endpoint_id),
            ("exposes", service_id, admin_id),
            ("resolves_to", endpoint_id, host_id),
            ("authenticates", identity_id, endpoint_id),
            ("observed_on", finding_id, endpoint_id),
            ("observed_on", finding_id, data_id),
            ("reads", identity_id, data_id),
            ("writes", identity_id, data_id),
            ("impacts", finding_id, asset_id),
        }
        self.assertTrue(expected_edges.issubset(edge_pairs))
        self.assertEqual(len(edge_pairs), len(graph.edges()))

        finding_node = graph.get_node(finding_id)
        self.assertEqual(finding_node.properties["status"], "Confirmed")
        self.assertEqual(finding_node.confidence, 0.92)
        self.assertEqual(finding_node.trust, 0.8)
        self.assertEqual(
            finding_node.observed_at, "2026-12-20T10:00:00Z"
        )
        self.assertEqual(finding_node.conflict_state, "none")
        self.assertEqual(finding_node.provenance[0]["source"], "sqlmap")
        self.assertEqual(
            finding_node.provenance[0]["artifact"], f"sha256:{DIGEST}"
        )
        self.assertIn(
            {
                "type": "finding",
                "status": "Confirmed",
                "confidence": 0.92,
                "severity": "High",
                "capability": "sqli",
                "category": "sqli",
                "source": "sqlmap",
            },
            [dict(signal) for signal in finding_node.signals],
        )

        evidence_node = graph.get_node(evidence_id)
        self.assertEqual(evidence_node.properties["sha256"], DIGEST)
        self.assertEqual(evidence_node.properties["kind"], "artifact")
        self.assertIn(evidence_id, finding_node.evidence_ids)
        self.assertIn(
            evidence_id, graph.get_node(endpoint_id).evidence_ids
        )
        self.assertEqual(
            set(finding_node.evidence_ids), {evidence_id}
        )

        host_node = graph.get_node(host_id)
        provenance_sources = {
            item.get("source") for item in host_node.provenance
        }
        self.assertIn("sqlmap", provenance_sources)
        self.assertIn("recon.live", provenance_sources)

        self.assertIsNotNone(delta.snapshot)
        self.assertEqual(delta.snapshot["graph_version"], delta.ending_version)
        self.assertTrue(self.snapshot_path.exists())
        lines = self.events_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), delta.events_appended)

        replay = self.make_loader(
            snapshot_path=self.root / "graph" / "replay.sqlite3"
        )
        replayed = replay.load()
        self.assertEqual(replayed.to_dict(), graph.to_dict())

        summary = delta.summary(limit=2)
        self.assertEqual(summary["events_appended"], delta.events_appended)
        self.assertEqual(summary["new_findings"], 1)
        self.assertEqual(summary["new_nodes"], len(delta.new_node_ids))
        self.assertLessEqual(len(summary["new_node_ids"]), 2)
        self.assertLessEqual(len(summary["evidence_links_added_ids"]), 2)
        self.assertIn("snapshot", delta.to_dict())

    def test_second_sync_is_idempotent(self):
        ingestor = self.make_ingestor()
        finding = rich_finding()
        live = ["example.com", "https://example.com/admin"]
        first = ingestor.sync([finding], live_hosts=live, timestamp=TS)
        first_state = ingestor.graph.to_dict()
        first_bytes = self.events_path.read_bytes()
        finding_node = ingestor.graph.get_node(
            finding_node_id(finding["key"])
        )
        first_version = finding_node.version
        first_provenance = len(finding_node.provenance)

        second = ingestor.sync([finding], live_hosts=live, timestamp=TS)

        self.assertEqual(second.started_version, first.ending_version)
        self.assertEqual(second.ending_version, first.ending_version)
        self.assertEqual(second.events_appended, 0)
        self.assertFalse(second.changed)
        self.assertEqual(second.new_node_ids, [])
        self.assertEqual(second.updated_node_ids, [])
        self.assertEqual(second.new_edge_ids, [])
        self.assertEqual(second.updated_edge_ids, [])
        self.assertEqual(second.evidence_links_added, [])
        self.assertEqual(self.events_path.read_bytes(), first_bytes)
        self.assertEqual(ingestor.graph.to_dict(), first_state)
        currentNode = ingestor.graph.get_node(
            finding_node_id(finding["key"])
        )
        self.assertEqual(currentNode.version, first_version)
        self.assertEqual(len(currentNode.provenance), first_provenance)
        self.assertFalse(second.summary()["changed"])

    def test_evidence_dedup_artifact_digest_and_fallback(self):
        ingestor = self.make_ingestor()
        shared_digest = "b" * 64
        first = rich_finding(
            key="example.com:443:sqli:SQLi-A",
            name="SQLi A",
            source="s1",
            evidence={
                "artifact_sha256": shared_digest,
                "identity": "alice",
                "data": "orders",
            },
        )
        second = rich_finding(
            key="example.com:443:sqli:SQLi-B",
            name="SQLi B",
            source="s2",
            evidence={
                "artifact_sha256": shared_digest,
                "identity": "alice",
                "data": "orders",
            },
        )
        delta = ingestor.sync([first, second], timestamp=TS)

        shared_id = evidence_node_id(shared_digest)
        self.assertEqual(delta.new_evidence_ids, [shared_id])
        self.assertEqual(len(delta.evidence_links_added), 3)
        shared = ingestor.graph.get_node(shared_id)
        self.assertEqual(
            {item.get("source") for item in shared.provenance}, {"s1", "s2"}
        )
        self.assertEqual(shared.confidence, 0.92)
        self.assertEqual(len(ingestor.graph.nodes("Evidence")), 1)
        for target_id in (
            finding_node_id(first["key"]),
            finding_node_id(second["key"]),
            endpoint_node_id("example.com", 443, "/login.php?id=1"),
        ):
            self.assertIn(
                shared_id,
                ingestor.graph.get_node(target_id).evidence_ids,
            )

        raw_content = "raw response body"
        fallback = rich_finding(
            key="example.com:8080:other:Raw",
            name="Raw artifact",
            port=8080,
            url="http://example.com:8080/raw",
            source="raw-tool",
            evidence={
                "artifact": {
                    "raw_output": raw_content,
                    "identity": "bob",
                    "data": "logs",
                }
            },
            confidence=0.8,
            status="Confirmed",
        )
        raw_delta = ingestor.sync([fallback], timestamp=TS)
        from findings_schema import sha256_hex

        expected_digest = sha256_hex(raw_content)
        self.assertEqual(
            raw_delta.new_evidence_ids, [evidence_node_id(expected_digest)]
        )
        raw_node = ingestor.graph.get_node(
            evidence_node_id(expected_digest)
        )
        self.assertEqual(raw_node.properties["sha256"], expected_digest)
        self.assertEqual(raw_node.properties["kind"], "artifact")

        no_artifact = sparse_finding(
            key="sparse.test:0:info:Digest",
            evidence={"output": "plain"},
        )
        digest_delta = ingestor.sync([no_artifact], timestamp=TS)
        self.assertEqual(len(digest_delta.new_evidence_ids), 1)
        fallback_node = ingestor.graph.get_node(
            digest_delta.new_evidence_ids[0]
        )
        self.assertEqual(
            fallback_node.properties["kind"], "finding_digest"
        )
        repeat = ingestor.sync([no_artifact], timestamp=TS)
        self.assertEqual(repeat.events_appended, 0)

    def test_status_conflict_preserves_raw_signals_and_highest_status(self):
        ingestor = self.make_ingestor()
        suspected = rich_finding(
            status="Suspected",
            confidence=0.4,
            source="scanner-a",
            trust=0.4,
        )
        confirmed = rich_finding(
            status="Confirmed",
            confidence=0.9,
            source="scanner-b",
            trust=0.8,
        )
        delta = ingestor.sync([suspected, confirmed], timestamp=TS)
        finding_id = finding_node_id(confirmed["key"])
        node = ingestor.graph.get_node(finding_id)

        self.assertEqual(node.properties["status"], "Confirmed")
        self.assertEqual(node.conflict_state, "conflict")
        self.assertEqual(node.confidence, 0.9)
        self.assertEqual(node.trust, 0.8)
        signals = [dict(signal) for signal in node.signals]
        self.assertIn(
            {
                "type": "conflict",
                "field": "status",
                "values": ["Confirmed", "Suspected"],
            },
            [
                {
                    key: list(value) if isinstance(value, tuple) else value
                    for key, value in signal.items()
                }
                for signal in signals
            ],
        )
        finding_signals = [s for s in signals if s.get("type") == "finding"]
        self.assertEqual(
            {s["status"] for s in finding_signals}, {"Suspected", "Confirmed"}
        )
        self.assertIn(
            f"{finding_id}:status=Suspected", delta.uncertainties
        )
        self.assertIn(
            f"{finding_id}:low_confidence=0.40", delta.uncertainties
        )

        repeat = ingestor.sync([suspected, confirmed], timestamp=TS)
        self.assertEqual(repeat.events_appended, 0)

        denied = rich_finding(
            status="Denied",
            confidence=0.2,
            source="scanner-c",
            trust=0.2,
        )
        updated = ingestor.sync([denied], timestamp=TS)
        node = ingestor.graph.get_node(finding_id)
        self.assertEqual(node.properties["status"], "Confirmed")
        self.assertEqual(node.conflict_state, "conflict")
        self.assertEqual(node.confidence, 0.9)
        self.assertIn(finding_id, updated.updated_node_ids)
        self.assertGreater(updated.events_appended, 0)
        finding_signals = [
            dict(s) for s in node.signals if s.get("type") == "finding"
        ]
        self.assertIn("Denied", {s["status"] for s in finding_signals})
        self.assertEqual(
            ingestor.sync([denied], timestamp=TS).events_appended, 0
        )

    def test_sparse_finding_reports_missing_correlations_and_uncertainty(self):
        ingestor = self.make_ingestor()
        delta = ingestor.sync([sparse_finding()], timestamp=TS)
        finding_id = finding_node_id("sparse.test:0:info:Notice")
        self.assertEqual(
            set(delta.missing_correlations),
            {
                f"{finding_id}:endpoint",
                f"{finding_id}:service",
                f"{finding_id}:identity",
                f"{finding_id}:data",
            },
        )
        self.assertIn(f"{finding_id}:status=Suspected", delta.uncertainties)
        self.assertIn(
            f"{finding_id}:low_confidence=0.20", delta.uncertainties
        )
        node = ingestor.graph.get_node(finding_id)
        self.assertEqual(node.properties["status"], "Suspected")
        self.assertEqual(node.confidence, 0.2)

    def test_live_host_parser_collect_inputs_and_malformed_lines(self):
        phase1 = self.root / "phase1-recon"
        phase1.mkdir(parents=True)
        (phase1 / "live.txt").write_text(
            "# comment\nexample.com\n\n example.com \n"
            "https://example.com:8443/admin\nexample.com\n",
            encoding="utf-8",
        )
        self.assertEqual(
            read_live_hosts(self.root),
            ["example.com", "https://example.com:8443/admin"],
        )
        store = FindingsStore(phase1)
        store.add(
            "example.com",
            443,
            "sqli",
            "SQLi",
            "High",
            "Confirmed",
            {"artifact_sha256": DIGEST},
            confidence=0.9,
        )
        findings, live = collect_mission_inputs(self.root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["host"], "example.com")
        self.assertEqual(len(live), 2)

        ingestor = self.make_ingestor()
        delta = ingestor.sync(
            findings,
            live_hosts=live
            + ["#ignored", "example.com:notaport", "bad://:x"],
            timestamp=TS,
        )
        self.assertTrue(
            any(w.startswith("live_host_line_skipped:") for w in delta.warnings)
        )
        self.assertIsNotNone(
            ingestor.graph.get_node(endpoint_node_id("example.com", 8443, "/admin"))
        )
        self.assertIsNotNone(
            ingestor.graph.get_node(service_node_id("example.com", 443))
        )

    def test_malformed_findings_are_skipped_without_mutating_graph(self):
        ingestor = self.make_ingestor()
        delta = ingestor.sync(
            [
                "not-a-finding",
                {"category": "x"},
                rich_finding(host="", url="not a url"),
            ],
            timestamp=TS,
        )
        self.assertEqual(delta.events_appended, 0)
        self.assertEqual(len(delta.skipped_findings), 3)
        self.assertTrue(
            delta.skipped_findings[0].startswith("finding_skipped:0:")
        )
        self.assertTrue(
            delta.skipped_findings[1].startswith("finding_skipped:1:")
        )
        self.assertEqual(ingestor.graph.graph_version, 0)
        self.assertFalse(self.events_path.exists())

    def test_secret_redaction_and_no_raw_artifacts_in_log_or_snapshot(self):
        ingestor = self.make_ingestor()
        secret = "hunter2-super-secret-value"
        token = "ghp_" + "A" * 24
        finding = rich_finding(
            key=f"example.com:443:secret:Token-{token}",
            name=f"Exposed token {token}",
            source="scanner",
            evidence={
                "identity": "svc_user",
                "data": "config",
                "artifact": {
                    "raw_output": f"password={secret}\ntoken={token}",
                    "tool": "scanner",
                },
            },
        )
        delta = ingestor.sync([finding], timestamp=TS, snapshot=True)
        self.assertGreater(delta.events_appended, 0)

        events_text = self.events_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, events_text)
        self.assertNotIn(token, events_text)
        self.assertNotIn('"password"', events_text)
        self.assertNotIn('"raw_output"', events_text)
        snapshot_bytes = self.snapshot_path.read_bytes()
        self.assertNotIn(secret.encode(), snapshot_bytes)
        self.assertNotIn(token.encode(), snapshot_bytes)
        for node in ingestor.graph.nodes():
            for key in node.properties:
                self.assertNotEqual(key.lower(), "password")
                self.assertNotIn(secret, str(node.properties[key]))
                self.assertNotIn(token, str(node.properties[key]))
            for signal in node.signals:
                self.assertNotIn(secret, str(dict(signal)))
                self.assertNotIn(token, str(dict(signal)))

    def test_corrupt_event_log_fails_closed(self):
        ingestor = self.make_ingestor()
        ingestor.sync([rich_finding()], timestamp=TS, snapshot=True)
        original = self.events_path.read_text(encoding="utf-8")
        lines = original.splitlines()
        tampered = json.loads(lines[-1])
        tampered["actor"] = "attacker"
        self.events_path.write_text(
            "\n".join(lines[:-1] + [json.dumps(tampered)]) + "\n",
            encoding="utf-8",
        )

        reopened = self.make_ingestor()
        with self.assertRaises(GraphIntegrityError):
            reopened.sync([sparse_finding()], timestamp=TS)
        self.assertTrue(reopened.graph.read_only)
        self.assertTrue(self.events_path.read_bytes())

    def test_truncated_tail_refuses_mutation_until_repaired(self):
        ingestor = self.make_ingestor()
        ingestor.sync([rich_finding()], timestamp=TS)
        valid = self.events_path.read_bytes()
        tail = b'{"incomplete":'
        self.events_path.write_bytes(valid + tail)

        reopened = self.make_ingestor()
        with self.assertRaises(GraphReadOnlyError) as context:
            reopened.sync([sparse_finding()], timestamp=TS)
        self.assertIn("Integrity-Error", str(context.exception))
        self.assertTrue(reopened.graph.read_only)
        self.assertEqual(self.events_path.read_bytes(), valid + tail)
        self.assertTrue(reopened.loader.truncated_tail)

    def test_corrupt_snapshot_falls_back_to_replay_without_data_loss(self):
        ingestor = self.make_ingestor()
        delta = ingestor.sync([rich_finding()], timestamp=TS, snapshot=True)
        expected = ingestor.graph.to_dict()
        self.snapshot_path.write_bytes(b"not a sqlite database")

        reopened = self.make_ingestor()
        reopened.sync([rich_finding()], timestamp=TS)
        self.assertTrue(reopened.loader.snapshot_fallback)
        self.assertEqual(reopened.loader.snapshot_status, "fallback")
        self.assertIn("Integrity-Error", reopened.loader.snapshot_error or "")
        self.assertEqual(reopened.graph.to_dict(), expected)
        self.assertEqual(reopened.last_delta.events_appended, 0)
        self.assertEqual(reopened.graph.graph_version, delta.ending_version)
        self.assertFalse(reopened.graph.read_only)

    def test_ingest_helpers_and_delta_serialization(self):
        self.assertEqual(
            host_node_id("EXAMPLE.COM."), "host:example.com"
        )
        self.assertEqual(
            service_node_id("example.com", 443), "service:example.com:443"
        )
        self.assertEqual(
            endpoint_node_id("example.com", 443, "login"),
            "endpoint:example.com:443:/login",
        )
        self.assertEqual(
            edge_id("hosts", "host:example.com", "service:example.com:443"),
            "hosts:host:example.com->service:example.com:443",
        )
        ingestor = self.make_ingestor()
        delta = ingestor.ingest_findings(
            [rich_finding(), sparse_finding()],
            observed_at="2026-12-21T11:00:00Z",
            timestamp=TS,
        )
        payload = delta.to_dict()
        self.assertEqual(payload["events_appended"], delta.events_appended)
        self.assertEqual(payload["graph_version"], delta.ending_version)
        self.assertIsInstance(payload["new_node_ids"], list)
        self.assertIsNone(payload["snapshot"])
        live_delta = ingestor.ingest_live_hosts(
            ["live.test"], timestamp=TS
        )
        self.assertIn(
            host_node_id("live.test"), live_delta.new_node_ids
        )
        snapshot = ingestor.write_snapshot()
        self.assertEqual(snapshot["path"], str(self.snapshot_path))
        self.assertGreaterEqual(snapshot["graph_version"], 1)
        self.assertTrue(self.snapshot_path.exists())


class GraphMissionIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.manager = RiskManager()

    def gate(self):
        return RiskGate(
            manager=self.manager,
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.out / "gate-audit.jsonl"),
            approval_ledger_path=str(self.out / "mission" / "approvals.jsonl"),
            mandate=fixture_mandate(),
            mandate_key=FIXTURE_KEY,
        )

    def controller(self, executor=None):
        executor = executor or GraphMissionExecutor()
        controller = MissionController(
            target="https://example.com",
            out_dir=self.out,
            goal="RECON",
            gate=self.gate(),
            planner=Planner(ActionRegistry()),
            executor=executor,
            interactive=False,
            max_iterations=8,
            approve_plan=True,
        )
        if getattr(controller.executor, "out_dir", None) is None:
            controller.executor.out_dir = controller.out_dir
        return controller

    def test_mission_ingests_graph_snapshots_and_reports(self):
        controller = self.controller()
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertIn("vuln.assess", controller.executor.calls)
        self.assertIsNotNone(state.finished_at)
        graph_meta = state.metadata["graph"]
        self.assertEqual(graph_meta["status"], "ok")
        self.assertGreaterEqual(graph_meta["graph_version"], 1)
        self.assertGreaterEqual(graph_meta["finding_nodes"], 1)
        self.assertGreaterEqual(graph_meta["evidence_nodes"], 1)
        self.assertGreater(graph_meta["edges"], 0)
        self.assertEqual(graph_meta["last_delta"]["events_appended"], 0)
        self.assertTrue(controller.graph_events_path.exists())
        self.assertTrue(controller.graph_snapshot_path.exists())
        self.assertEqual(graph_meta["snapshot"]["status"], "written")
        self.assertGreaterEqual(graph_meta["snapshot"]["phase"], 3)

        execution = json.loads(controller.execution_path.read_text())
        self.assertEqual(execution["graph"]["graph_version"],
                         graph_meta["graph_version"])
        self.assertEqual(execution["graph"]["status"], "ok")
        report_text = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("## Asset Graph", report_text)
        self.assertIn("Graph version", report_text)

        loader = GraphLoader(
            controller.graph_events_path,
            controller.graph_snapshot_path,
            mission_id=state.mission_id,
        )
        loader.load()
        self.assertEqual(
            loader.graph.graph_version, graph_meta["graph_version"]
        )
        self.assertIsNotNone(
            loader.graph.get_node(finding_node_id(rich_finding()["key"]))
        )

    def test_corrupt_graph_halts_mission_before_executor_runs(self):
        executor = GraphMissionExecutor()
        controller = self.controller(executor)
        controller.graph_events_path.parent.mkdir(parents=True, exist_ok=True)
        corrupt = b'{"bad":\n'
        controller.graph_events_path.write_bytes(corrupt)

        state = controller.run()

        self.assertEqual(state.status, "halted")
        self.assertTrue(state.safe_mode)
        self.assertIn("Integrity-Error", state.stop_reason)
        self.assertEqual(executor.calls, [])
        self.assertEqual(controller.graph_events_path.read_bytes(), corrupt)
        self.assertFalse(controller.graph_snapshot_path.exists())
        graph_meta = state.metadata["graph"]
        self.assertEqual(graph_meta["status"], "read_only")
        self.assertTrue(graph_meta["degraded"])
        self.assertIn("Integrity-Error", graph_meta["error"])
        self.assertTrue(
            any(
                notice.get("reason_code") == "graph_integrity_error"
                for notice in state.operator_notices
            )
        )
        execution = json.loads(controller.execution_path.read_text())
        self.assertEqual(execution["status"], "halted")
        self.assertEqual(execution["graph"]["status"], "read_only")
        summary_text = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("## Asset Graph", summary_text)
        self.assertIn("read_only", summary_text)

    def test_snapshot_fallback_marks_mission_degraded(self):
        controller = self.controller()
        controller.graph_events_path.parent.mkdir(
            parents=True, exist_ok=True
        )
        loader = GraphLoader(
            controller.graph_events_path,
            controller.graph_snapshot_path,
            mission_id="msn_test_fixture",
        )
        loader.load()
        loader.append_event(
            "node_upserted",
            {
                "node": {
                    "id": "host:preexisting.test",
                    "type": "Host",
                    "confidence": 0.8,
                    "source": "seed",
                    "properties": {"hostname": "preexisting.test"},
                }
            },
            event_id="seed-1",
            timestamp=TS,
        )
        loader.write_snapshot()
        snapshot_path = loader.snapshot_path
        snapshot_path.write_bytes(b"corrupted snapshot")

        state = controller.run()

        self.assertEqual(state.status, "done")
        graph_meta = state.metadata["graph"]
        self.assertEqual(graph_meta["status"], "degraded")
        self.assertTrue(graph_meta["degraded"])
        self.assertTrue(
            any(
                notice.get("reason_code") == "graph_snapshot_fallback"
                for notice in state.operator_notices
            )
        )
        self.assertTrue(
            any(
                n.id == "host:preexisting.test"
                for n in controller.graph_loader.graph.nodes()
            )
        )
        self.assertGreaterEqual(graph_meta["graph_version"], 2)


if __name__ == "__main__":
    unittest.main()
