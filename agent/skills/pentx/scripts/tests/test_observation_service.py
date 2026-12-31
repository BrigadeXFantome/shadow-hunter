#!/usr/bin/env python3
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import findings_schema
from action_journal import ActionJournal
from approvals import ApprovalLedger, ApprovalRequest
from decision_rationale import DecisionRationale, RejectedAlternative
from network_evidence import EVIDENCE_FILENAME, NetworkEvidenceLog
from observation_service import (
    ObservationError,
    ObservationService,
    build_snapshot,
    resolve_mission_layout,
)


NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def clock():
    return NOW


def tree_state(root):
    state = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        if path.is_symlink():
            state[relative] = ("link", os.readlink(path))
        elif path.is_dir():
            state[relative] = ("dir", stat.S_IMODE(info.st_mode))
        else:
            state[relative] = (
                "file",
                path.read_bytes(),
                stat.S_IMODE(info.st_mode),
                info.st_mtime_ns,
            )
    return state


def make_artifact(raw="HTTP/1.1 200 OK\nSQL syntax error"):
    return findings_schema.make_evidence_artifact(
        raw,
        tool="sqlmap",
        tool_version="1.7.2",
        command="sqlmap -u https://example.com/?id=1 --batch",
        target="https://example.com/?id=1",
        mission_id="mission-obs",
        action_id="EXPLOIT_SQLI",
        timestamp="2026-01-01T11:55:00Z",
    )


def make_finding(**overrides):
    row = {
        "key": "example.com:443:sqli:SQLi",
        "host": "example.com",
        "port": 443,
        "category": "sqli",
        "name": "SQLi",
        "severity": "High",
        "status": "Confirmed",
        "confidence": 0.95,
        "capability": "sqli",
        "source_action": "EXPLOIT_SQLI",
        "phases": ["phase3"],
        "evidence": {"parameter": "id"},
        "evidence_artifact": make_artifact(),
        "description": "SQL injection",
        "remediation": "Use prepared statements",
        "references": ["https://example.test/advisory"],
        "poc_request": "GET /?id=1 HTTP/1.1\nAuthorization: Bearer topsecret-token-123456",
        "poc_response": "HTTP/1.1 200 OK\nSQL syntax error",
    }
    row.update(overrides)
    return row


def make_rationale(action_id="RECON_SURFACE", **overrides):
    values = {
        "action_id": action_id,
        "target": "https://example.com",
        "expected_cost": 1.0,
        "expected_value": 5.0,
        "tier": 1,
        "min_confidence": 0.2,
        "reservation": {"requests": 1},
        "alternatives": (
            RejectedAlternative(
                action_id="EXPLOIT_OTHER",
                reason="lower_expected_value",
                target="https://example.com",
                expected_cost=1.0,
                expected_value=1.0,
                tier=2,
                min_confidence=0.2,
            ),
        ),
        "rationale": "surface recon first",
        "policy_version": "1.0",
        "graph_version": "7",
    }
    values.update(overrides)
    return DecisionRationale(**values).to_dict()


class ObservationServiceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name) / "run"
        self.mission_dir = self.out / "mission"
        self.mission_dir.mkdir(parents=True)
        self.state_path = self.mission_dir / "state.json"

    def write_state(self, **overrides):
        raw = {
            "mission_id": "mission-obs",
            "target": "https://example.com",
            "goal": "RECON",
            "out_dir": str(self.out),
            "status": "running",
            "iteration": 2,
            "safe_mode": False,
            "no_exploit": False,
            "metadata": {},
        }
        raw.update(overrides)
        self.state_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        return raw

    def snapshot(self, path=None, **kwargs):
        return ObservationService(path or self.out, clock=kwargs.pop("clock", clock), **kwargs).build_snapshot()

    def write_network_evidence(self, *, mission_id="mission-obs", path=None):
        target = path or (self.mission_dir / EVIDENCE_FILENAME)
        log = NetworkEvidenceLog(target, mission_id=mission_id, branch_id="main")
        digest = "sha256:" + "a" * 64
        decision = log.append_decision(
            {
                "mission_id": mission_id,
                "branch_id": "main",
                "actor": "agent:mission-controller",
                "request_id": "req_obs_1",
                "action_id": "act_obs_1",
                "scope_version": 1,
                "scope_version_hash": digest,
                "scope_policy_hash": digest,
                "policy_hash": digest,
                "canonical_host": "example.com",
                "port": 80,
                "protocol": "http",
                "pinned_ip": "127.0.0.1",
                "decision": "allow",
                "reason_code": "allowed",
                "reason": "fixture allow",
                "rate_limit_outcome": "allowed",
                "budget_outcome": "not_configured",
                "budget_reservation_id": "",
                "request_header_names": ["Host", "Authorization"],
            }
        )
        log.append_outcome(
            decision["attempt_id"],
            outcome="completed",
            status_code=200,
            bytes_sent=10,
            bytes_received=20,
            duration_ms=1.5,
            response_header_names=["Content-Type"],
        )
        return target

    def test_missing_or_invalid_state_fails_closed(self):
        with self.assertRaisesRegex(ObservationError, "not found"):
            self.snapshot()
        self.state_path.write_text("{not json", encoding="utf-8")
        with self.assertRaisesRegex(ObservationError, "not valid JSON"):
            self.snapshot()
        self.state_path.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(ObservationError, "JSON object"):
            self.snapshot()
        self.write_state(mission_id="")
        with self.assertRaisesRegex(ObservationError, "missing mission_id"):
            self.snapshot()
        self.write_state(metadata=[])
        with self.assertRaisesRegex(ObservationError, "metadata must be an object"):
            self.snapshot()

    def test_minimal_snapshot_has_stable_shape_defaults_and_never_mutates(self):
        self.write_state()
        before = tree_state(self.out)

        payload = self.snapshot()

        self.assertEqual(tree_state(self.out), before)
        self.assertEqual(
            set(payload),
            {
                "schema_version",
                "generated_at",
                "read_only",
                "mission",
                "mode",
                "actor",
                "agent",
                "knowledge_refs",
                "branches",
                "commands",
                "leases",
                "modules",
                "agents",
                "bindings",
                "plan",
                "budget",
                "detection",
                "circuit_breaker",
                "graph",
                "findings",
                "heuristics",
                "reports",
                "notifications",
                "queue",
                "recent_actions",
                "integrity",
            },
        )
        self.assertEqual(payload["schema_version"], "1.3")
        self.assertEqual(payload["generated_at"], "2026-01-01T12:00:00Z")
        self.assertTrue(payload["read_only"])
        self.assertEqual(payload["mission"]["mission_id"], "mission-obs")
        self.assertEqual(payload["mission"]["target"], "https://example.com")
        self.assertEqual(payload["mode"]["value"], "co_pilot")
        self.assertEqual(payload["mode"]["label"], "Co-Pilot")
        self.assertFalse(payload["mode"]["recorded"])
        self.assertEqual(payload["mode"]["source"], "default")
        self.assertFalse(payload["mode"]["downgraded"])
        self.assertEqual(payload["notifications"], {
            "count": 0,
            "unacked": 0,
            "events": [],
        })
        self.assertIsNone(payload["actor"])
        self.assertIsNone(payload["agent"])
        self.assertEqual(payload["knowledge_refs"], [])
        self.assertEqual(payload["branches"], [])
        self.assertEqual(
            payload["commands"],
            {
                "status": "missing",
                "total": 0,
                "completed": 0,
                "failed": 0,
                "in_progress": 0,
                "recent": [],
            },
        )
        self.assertEqual(
            payload["leases"],
            {"status": "missing", "active": [], "branches": []},
        )
        self.assertEqual(payload["modules"]["status"], "ok")
        self.assertEqual(payload["modules"]["total"], 1)
        self.assertEqual(
            payload["modules"]["items"][0]["module_id"], "mission-core"
        )
        self.assertEqual(payload["agents"]["status"], "ok")
        self.assertEqual(payload["agents"]["total"], 1)
        self.assertEqual(
            payload["agents"]["items"][0]["agent_id"], "mission-operator"
        )
        self.assertEqual(
            payload["bindings"],
            {
                "status": "ok",
                "total": 1,
                "items": [
                    {
                        "module_id": "mission-core",
                        "command": "branch.resume",
                    }
                ],
            },
        )
        self.assertFalse(payload["plan"]["recorded"])
        self.assertEqual(payload["plan"]["status"], "unknown")
        self.assertIsNone(payload["plan"]["tier"])
        self.assertIsNone(payload["plan"]["expected_cost"])
        self.assertFalse(payload["budget"]["recorded"])
        self.assertIsNone(payload["budget"]["requests_remaining"])
        self.assertFalse(payload["detection"]["recorded"])
        self.assertFalse(payload["circuit_breaker"]["recorded"])
        self.assertFalse(payload["graph"]["recorded"])
        self.assertEqual(payload["findings"]["total"], 0)
        self.assertEqual(payload["findings"]["confirmed"], 0)
        self.assertFalse(payload["heuristics"]["available"])
        self.assertEqual(payload["reports"], [])
        self.assertEqual(payload["queue"], [])
        self.assertEqual(payload["recent_actions"], [])
        self.assertEqual(
            payload["integrity"],
            {"status": "ok", "issues": []},
        )

    def test_invalid_module_catalog_is_reported_without_mutating_files(self):
        self.write_state()
        bad_catalog = self.out / "bad-modules.json"
        bad_catalog.write_text('{"schema_version": "9.9"}', encoding="utf-8")
        before = tree_state(self.out)

        payload = self.snapshot(module_catalog_path=bad_catalog)

        self.assertEqual(tree_state(self.out), before)
        self.assertEqual(payload["schema_version"], "1.3")
        self.assertEqual(
            payload["modules"],
            {"status": "error", "total": 0, "items": []},
        )
        self.assertEqual(
            payload["agents"],
            {"status": "error", "total": 0, "items": []},
        )
        self.assertEqual(
            payload["bindings"],
            {"status": "error", "total": 0, "items": []},
        )
        self.assertEqual(payload["integrity"]["status"], "error")
        self.assertTrue(
            any(
                issue["source"] == "modules"
                and "module registry integrity error" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )
        self.assertFalse(
            any(
                issue["source"] == "bindings"
                for issue in payload["integrity"]["issues"]
            )
        )

    def test_invalid_module_binding_plan_is_reported_readonly(self):
        self.write_state()
        before = tree_state(self.out)

        payload = self.snapshot(module_binding_plan=())

        self.assertEqual(tree_state(self.out), before)
        self.assertEqual(payload["schema_version"], "1.3")
        self.assertEqual(payload["modules"]["status"], "ok")
        self.assertEqual(payload["agents"]["status"], "ok")
        self.assertEqual(
            payload["bindings"],
            {"status": "error", "total": 0, "items": []},
        )
        self.assertEqual(payload["integrity"]["status"], "error")
        self.assertTrue(
            any(
                issue["source"] == "bindings"
                and "module binding integrity error" in issue["message"]
                and "branch.resume" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )

    def test_layout_resolves_output_root_mission_dir_and_state_file(self):
        self.write_state()
        self.assertEqual(resolve_mission_layout(self.out), (self.mission_dir, self.out))
        self.assertEqual(
            resolve_mission_layout(self.mission_dir),
            (self.mission_dir, self.out),
        )
        self.assertEqual(
            resolve_mission_layout(self.state_path),
            (self.mission_dir, self.out),
        )
        self.assertEqual(self.snapshot(self.mission_dir)["mission"]["mission_id"], "mission-obs")
        self.assertEqual(self.snapshot(self.state_path)["mission"]["mission_id"], "mission-obs")

    def test_mode_metadata_audit_fallback_and_integrity_warnings(self):
        from autonomy_mode import ModeController

        self.write_state(metadata={"mode": {"value": "assisted"}})
        mode = self.snapshot()["mode"]
        self.assertEqual(mode["value"], "co_pilot")
        self.assertEqual(mode["source"], "default")
        self.assertFalse(mode["recorded"])

        self.write_state(metadata={"mode": "full"})
        mode = self.snapshot()["mode"]
        self.assertEqual(mode["value"], "co_pilot")
        self.assertEqual(mode["label"], "Co-Pilot")

        self.write_state(metadata={"mode": "not-a-mode"})
        audit = self.out / "gate-audit.jsonl"
        audit.write_text(
            "\n".join(
                [
                    json.dumps({"operator_grant": {"autonomy": "assisted"}}),
                    "not json",
                    json.dumps([1, 2]),
                    json.dumps({"operator_grant": {"autonomy": "full"}}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        payload = self.snapshot()
        self.assertEqual(payload["mode"]["value"], "co_pilot")
        self.assertEqual(payload["mode"]["source"], "default")
        messages = [issue["message"] for issue in payload["integrity"]["issues"]]
        self.assertTrue(any("metadata.mode" in item for item in messages))
        self.assertTrue(any("malformed JSON" in item for item in messages))
        self.assertTrue(any("non-object" in item for item in messages))
        self.assertEqual(payload["integrity"]["status"], "warning")

    def test_plan_from_trace_rationale_alternatives_and_pending_approval(self):
        self.write_state(
            pending_approval_id="approval-123",
            pending_action="EXPLOIT_SQLI",
        )
        rationale = make_rationale()
        plan = {
            "action_id": "RECON_SURFACE",
            "target": "https://example.com",
            "tier": 1,
            "expected_cost": 1.25,
            "expected_value": 5.5,
            "min_confidence": 0.2,
            "rationale": "surface recon first",
            "degraded": False,
            "graph_degraded": False,
            "policy_version": "1.0",
            "action": {
                "action_id": "RECON_SURFACE",
                "phase": 1,
                "risk_action": "RECON",
                "terminal": False,
            },
            "decision_rationale": rationale,
        }
        trace = self.mission_dir / "trace.jsonl"
        trace.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "version": 1,
                            "event": "header",
                            "target": "https://example.com",
                            "goal": "RECON",
                        }
                    ),
                    json.dumps(
                        {
                            "version": 1,
                            "event": "decision",
                            "iteration": 2,
                            "plan": plan,
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        payload = self.snapshot()
        projected = payload["plan"]
        self.assertTrue(projected["recorded"])
        self.assertEqual(projected["source"], "trace")
        self.assertEqual(projected["status"], "awaiting_approval")
        self.assertEqual(projected["action_id"], "RECON_SURFACE")
        self.assertEqual(projected["action"]["phase"], 1)
        self.assertFalse(projected["action"]["terminal"])
        self.assertEqual(projected["expected_cost"], 1.25)
        self.assertEqual(projected["expected_value"], 5.5)
        self.assertEqual(projected["tier"], 1)
        self.assertEqual(projected["decision_rationale"]["version"], "1.2")
        self.assertEqual(projected["alternatives"][0]["action_id"], "EXPLOIT_OTHER")
        self.assertEqual(
            projected["alternatives"][0]["reason_rejected"],
            "lower_expected_value",
        )
        self.assertEqual(projected["pending_approval_id"], "approval-123")
        self.assertEqual(projected["pending_action"], "EXPLOIT_SQLI")

    def test_plan_falls_back_to_action_journal_rationale(self):
        self.write_state()
        rationale = make_rationale(action_id="SCAN_DISCOVERY")
        journal = ActionJournal(
            self.mission_dir / "actions.jsonl",
            mission_id="mission-obs",
        )
        journal.record_decision(
            action_id="SCAN_DISCOVERY",
            decision="allow",
            tier="Medium",
            target="https://example.com",
            action_fingerprint="fp",
            details={"decision_rationale": rationale},
        )
        payload = self.snapshot()
        self.assertEqual(payload["plan"]["source"], "action_journal")
        self.assertEqual(payload["plan"]["action_id"], "SCAN_DISCOVERY")
        self.assertEqual(payload["plan"]["status"], "planned")
        self.assertEqual(payload["plan"]["decision_rationale"]["graph_version"], "7")
        self.assertEqual(payload["integrity"]["status"], "ok")

    def test_plan_from_pending_state_only_does_not_invent_action_fields(self):
        self.write_state(
            pending_approval_id="approval-9",
            pending_action="PERSISTENCE",
        )
        projected = self.snapshot()["plan"]
        self.assertTrue(projected["recorded"])
        self.assertEqual(projected["source"], "state.pending")
        self.assertEqual(projected["action_id"], "PERSISTENCE")
        self.assertEqual(projected["status"], "awaiting_approval")
        self.assertIsNone(projected["tier"])
        self.assertIsNone(projected["expected_cost"])
        self.assertEqual(projected["alternatives"], [])

    def test_budget_detection_breaker_branches_and_graph_projection(self):
        self.write_state(
            budget_seconds=1800,
            branch_id="main",
            branch_state="suspended",
            circuit_breaker={
                "state": "suspended",
                "reason_code": "DETECTION_CEILING",
                "reason": "score exceeded",
                "action_required": "operator resume",
                "scope": "branch",
                "detection_score": 0.8,
                "detection_ceiling": 0.6,
                "probe_in_flight": False,
                "request_remaining": 99,
                "policy_version": "cb-policy-1",
                "warnings": ["a", "b"],
            },
            suspension={"branch_id": "main", "state": "suspended", "reason": "dup"},
            metadata={
                "actor": "operator-7",
                "agent": "agent-2",
                "graph": {
                    "status": "degraded",
                    "graph_version": 4,
                    "nodes": 9,
                    "edges": 12,
                    "degraded": True,
                    "warnings": ["w1", "w2", "w3"],
                    "uncertainties": ["u1"],
                    "missing_correlations": [],
                    "confidence": {
                        "policy_version": "conf-1",
                        "stale_nodes": 2,
                        "conflict_edges": 1,
                    },
                    "snapshot": {
                        "status": "degraded",
                        "fallback": True,
                        "loaded_version": 3,
                        "written_version": 4,
                    },
                    "performance": {
                        "mode": "degraded",
                        "graph_load_ms": 2.5,
                        "reasons": ["budget"],
                    },
                    "export": {"status": "ok"},
                },
            },
        )
        (self.out / "gate-audit.jsonl").write_text(
            json.dumps(
                {
                    "budget": {
                        "requests_remaining": 7,
                        "requests_limit": 20,
                        "requests_committed": 3,
                        "concurrency_limit": 2,
                        "concurrency_available": 1,
                        "budget_ratio": 0.35,
                        "epoch": 2,
                        "policy_version": "budget-policy-1",
                    },
                    "circuit_breaker": {
                        "detection_score": 0.99,
                        "detection_ceiling": 0.99,
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )

        payload = self.snapshot()

        self.assertEqual(payload["actor"], "operator-7")
        self.assertEqual(payload["agent"], "agent-2")
        budget = payload["budget"]
        self.assertTrue(budget["recorded"])
        self.assertEqual(budget["source"], "gate-audit")
        self.assertEqual(budget["requests_remaining"], 7)
        self.assertEqual(budget["requests_limit"], 20)
        self.assertEqual(budget["requests_committed"], 3)
        self.assertEqual(budget["concurrency_available"], 1)
        self.assertEqual(budget["budget_ratio"], 0.35)
        self.assertEqual(budget["epoch"], 2)
        self.assertEqual(budget["policy_version"], "budget-policy-1")
        self.assertIsNone(budget["destructive_limit"])
        self.assertEqual(budget["mission_budget_seconds"], 1800)

        detection = payload["detection"]
        self.assertTrue(detection["recorded"])
        self.assertEqual(detection["source"], "state.circuit_breaker")
        self.assertEqual(detection["score"], 0.8)
        self.assertEqual(detection["ceiling"], 0.6)
        self.assertEqual(detection["policy_version"], "cb-policy-1")

        breaker = payload["circuit_breaker"]
        self.assertTrue(breaker["recorded"])
        self.assertEqual(breaker["state"], "suspended")
        self.assertEqual(breaker["tone"], "contextual")
        self.assertTrue(breaker["suspended"])
        self.assertEqual(breaker["reason_code"], "DETECTION_CEILING")
        self.assertEqual(breaker["action_required"], "operator resume")
        self.assertFalse(breaker["probe_in_flight"])
        self.assertNotIn("request_remaining", breaker)

        self.assertEqual(
            payload["branches"],
            [
                {
                    "branch_id": "main",
                    "state": "suspended",
                    "tone": "contextual",
                    "suspended": True,
                }
            ],
        )
        graph = payload["graph"]
        self.assertTrue(graph["recorded"])
        self.assertEqual(graph["status"], "degraded")
        self.assertEqual(graph["graph_version"], 4)
        self.assertEqual(graph["nodes"], 9)
        self.assertEqual(graph["edges"], 12)
        self.assertTrue(graph["degraded"])
        self.assertEqual(graph["warnings_count"], 3)
        self.assertEqual(graph["uncertainties_count"], 1)
        self.assertEqual(graph["missing_correlations_count"], 0)
        self.assertEqual(graph["confidence"]["stale_nodes"], 2)
        self.assertEqual(graph["snapshot"]["loaded_version"], 3)
        self.assertEqual(graph["performance"]["graph_load_ms"], 2.5)
        self.assertEqual(graph["export_status"], "ok")
        self.assertEqual(payload["integrity"]["status"], "ok")

    def test_invalid_graph_metadata_is_ignored_with_warning(self):
        self.write_state(metadata={"graph": ["not", "a", "graph"]})
        payload = self.snapshot()
        self.assertFalse(payload["graph"]["recorded"])
        self.assertEqual(payload["integrity"]["status"], "warning")
        self.assertTrue(
            any(
                issue["source"] == "state.graph"
                and "not an object" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )

    def test_findings_require_replayable_confirmation_and_strip_raw_content(self):
        self.write_state()
        phase = self.out / "phase3-vuln"
        phase.mkdir()
        invalid_confirmed = make_finding(
            key="example.com:443:xss:XSS",
            name="XSS",
            capability="xss",
            source_action="EXPLOIT_XSS",
            evidence_artifact={
                **make_artifact(),
                "sha256": "0" * 64,
            },
        )
        suspected = make_finding(
            key="example.com:443:lfi:LFI",
            name="LFI",
            severity="Medium",
            status="Suspected",
            capability="lfi",
            source_action="EXPLOIT_LFI",
        )
        suspected.pop("evidence_artifact", None)
        rows = [
            make_finding(),
            invalid_confirmed,
            suspected,
        ]
        (phase / "findings.jsonl").write_text(
            "\n".join(json.dumps(row) for row in rows) + "\n",
            encoding="utf-8",
        )

        payload = self.snapshot()
        findings = payload["findings"]
        self.assertEqual(findings["total"], 3)
        self.assertEqual(findings["confirmed"], 1)
        self.assertEqual(findings["by_status"]["Confirmed"], 1)
        self.assertEqual(findings["by_status"]["Suspected"], 2)
        self.assertEqual(findings["by_severity"]["High"], 2)
        self.assertEqual(findings["by_severity"]["Medium"], 1)
        by_key = {item["key"]: item for item in findings["items"]}
        confirmed = by_key["example.com:443:sqli:SQLi"]
        self.assertTrue(confirmed["confirmed"])
        self.assertEqual(confirmed["status"], "Confirmed")
        self.assertTrue(confirmed["evidence"]["replayable"])
        self.assertEqual(
            confirmed["evidence"]["artifact"]["tool"],
            "sqlmap",
        )
        digest = confirmed["evidence"]["artifact"]["sha256"]
        self.assertTrue(digest.startswith("sha256:"))
        self.assertEqual(len(digest), len("sha256:") + 64)
        downgraded = by_key["example.com:443:xss:XSS"]
        self.assertFalse(downgraded["confirmed"])
        self.assertEqual(downgraded["status"], "Suspected")
        self.assertFalse(downgraded["evidence"]["replayable"])
        self.assertEqual(
            downgraded["status_note"],
            "Confirmed downgraded: no replayable artifact",
        )
        self.assertTrue(
            any(
                issue["source"] == "findings"
                and "downgraded" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )
        serialized = json.dumps(payload, sort_keys=True)
        self.assertNotIn("poc_request", serialized)
        self.assertNotIn("poc_response", serialized)
        self.assertNotIn("topsecret-token-123456", serialized)
        self.assertNotIn("raw_output", serialized)

    def test_findings_parse_errors_are_reported_without_crashing(self):
        self.write_state()
        phase = self.out / "phase3-vuln"
        phase.mkdir()
        (phase / "findings.jsonl").write_text(
            "not json\n"
            + json.dumps([1, 2])
            + "\n"
            + json.dumps({"name": "no key"})
            + "\n",
            encoding="utf-8",
        )
        payload = self.snapshot()
        self.assertEqual(payload["findings"]["total"], 0)
        self.assertEqual(payload["integrity"]["status"], "error")
        messages = [issue["message"] for issue in payload["integrity"]["issues"]]
        self.assertTrue(any("line 1" in message for message in messages))
        self.assertTrue(any("line 2" in message for message in messages))
        self.assertTrue(any("line 3" in message for message in messages))

    def test_phase4_heuristics_are_counts_only_and_never_confirmed(self):
        self.write_state()
        phase = self.out / "phase4-exploit"
        phase.mkdir()
        (phase / "post-exploit.json").write_text(
            json.dumps([{"secret": "one"}, {"secret": "two"}]),
            encoding="utf-8",
        )
        (phase / "lateral-movement.json").write_text(
            json.dumps({"hosts": ["a", "b"], "reached": True, "blocked": False}),
            encoding="utf-8",
        )
        (phase / "persistence.json").write_text("{broken", encoding="utf-8")
        payload = self.snapshot()
        heuristics = payload["heuristics"]
        self.assertTrue(heuristics["available"])
        self.assertEqual(heuristics["total"], 5)
        self.assertEqual(len(heuristics["items"]), 2)
        for item in heuristics["items"]:
            self.assertEqual(item["label"], "Heuristic")
            self.assertEqual(item["status"], "Suspected")
            self.assertFalse(item["confirmed"])
        by_kind = {item["kind"]: item for item in heuristics["items"]}
        self.assertEqual(by_kind["post_exploit"]["count"], 2)
        self.assertEqual(by_kind["lateral_movement"]["count"], 3)
        self.assertEqual(payload["findings"]["confirmed"], 0)
        serialized = json.dumps(payload, sort_keys=True)
        self.assertNotIn("secret", serialized)
        self.assertNotIn('"hosts"', serialized)
        self.assertTrue(
            any(
                issue["source"] == "heuristics"
                and "persistence.json" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )

    def test_reports_only_allowlisted_regular_files_and_skip_symlinks(self):
        self.write_state()
        (self.out / "report.html").write_text("<html>ok</html>", encoding="utf-8")
        (self.out / "findings.csv").write_text("key,name\n", encoding="utf-8")
        (self.out / "secret.txt").write_text("not allowed", encoding="utf-8")
        os.symlink(
            self.out / "report.html",
            self.out / "exec-summary.html",
        )
        reports = self.snapshot()["reports"]
        self.assertEqual(
            [row["name"] for row in reports],
            ["report.html", "findings.csv"],
        )
        for row in reports:
            self.assertEqual(row["href"], f"/reports/{row['name']}")
        self.assertNotIn("secret.txt", json.dumps(reports))

    def test_queue_merges_pending_approvals_with_suspension_without_locks(self):
        self.write_state(
            branch_id="main",
            branch_state="suspended",
            suspension={
                "branch_id": "main",
                "state": "suspended",
                "reason": "operator hold",
                "reason_code": "MANUAL",
                "action_required": "review",
                "suspended_at": "2026-01-01T11:00:00Z",
            },
        )
        ledger_path = self.mission_dir / "approvals.jsonl"
        ledger = ApprovalLedger(ledger_path, clock=clock)
        first_pending = None
        second_pending = None
        for index, (mission_id, ttl) in enumerate(
            [("mission-obs", 300.0), ("other-mission", 300.0), ("mission-obs", 60.0)]
        ):
            request = ApprovalRequest.create(
                "EXPLOIT_OTHER",
                f"https://example.com/{index}",
                mission_id=mission_id,
                goal="RECON",
                tier="Critical",
                composite=0.8,
                ttl_seconds=ttl,
                reason=f"reason-{index}",
                now=NOW + timedelta(seconds=index),
            )
            ledger.create(request)
            if mission_id == "mission-obs" and index == 0:
                first_pending = request
            elif mission_id == "mission-obs":
                second_pending = request
        lock_path = ledger_path.with_name(ledger_path.name + ".lock")
        if lock_path.exists():
            lock_path.unlink()
        before = tree_state(self.out)

        payload = self.snapshot()

        self.assertEqual(tree_state(self.out), before)
        self.assertFalse(lock_path.exists())
        queue = payload["queue"]
        self.assertEqual(
            [row["kind"] for row in queue],
            ["suspension", "approval", "approval"],
        )
        self.assertEqual(queue[0]["queue_id"], "suspension:main")
        self.assertEqual(queue[0]["status"], "suspended")
        self.assertEqual(queue[0]["reason"], "operator hold")
        self.assertEqual(queue[0]["action_required"], "review")
        self.assertEqual(queue[1]["queue_id"], f"approval:{first_pending.approval_id}")
        self.assertEqual(queue[1]["action"], "EXPLOIT_OTHER")
        self.assertEqual(queue[1]["tier"], "Critical")
        self.assertEqual(queue[1]["composite"], 0.8)
        self.assertEqual(queue[2]["queue_id"], f"approval:{second_pending.approval_id}")
        self.assertNotEqual(queue[1]["queue_id"], queue[2]["queue_id"])
        self.assertTrue(all(row["status"] != "expired" for row in queue))

    def test_expired_or_corrupt_approval_ledger_is_not_pending(self):
        self.write_state()
        ledger_path = self.mission_dir / "approvals.jsonl"
        ledger = ApprovalLedger(ledger_path, clock=clock)
        expired = ApprovalRequest.create(
            "EXPLOIT_OTHER",
            "https://example.com/expired",
            mission_id="mission-obs",
            ttl_seconds=10,
            now=NOW - timedelta(minutes=5),
        )
        ledger.create(expired)
        payload = self.snapshot()
        self.assertEqual(payload["queue"], [])
        self.assertEqual(payload["integrity"]["status"], "ok")

        ledger_path.write_text(
            ledger_path.read_text(encoding="utf-8") + "{broken\n",
            encoding="utf-8",
        )
        payload = self.snapshot()
        self.assertEqual(payload["queue"], [])
        self.assertEqual(payload["integrity"]["status"], "error")
        self.assertTrue(
            any(
                issue["source"] == "approvals"
                and "integrity error" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )

    def test_corrupt_journal_and_trace_are_omitted_with_integrity_issues(self):
        self.write_state()
        (self.mission_dir / "trace.jsonl").write_text(
            "{broken\n",
            encoding="utf-8",
        )
        (self.mission_dir / "actions.jsonl").write_text(
            "{broken\n",
            encoding="utf-8",
        )
        payload = self.snapshot()
        self.assertFalse(payload["plan"]["recorded"])
        sources = {issue["source"] for issue in payload["integrity"]["issues"]}
        self.assertIn("trace", sources)
        self.assertIn("actions", sources)
        self.assertEqual(payload["integrity"]["status"], "error")

    def test_recent_actions_are_bounded_sanitized_and_do_not_invent_zero(self):
        history = [
            {
                "action_id": f"act-{index}",
                "status": "executed",
                "outcome": "success",
                "duration_ms": None if index == 11 else 10,
                "reason": "Authorization: Bearer topsecret-token-123456",
            }
            for index in range(12)
        ]
        self.write_state(action_history=history)
        rows = self.snapshot()["recent_actions"]
        self.assertEqual(len(rows), 10)
        self.assertEqual(rows[0]["action_id"], "act-2")
        self.assertIsNone(rows[-1]["duration_ms"])
        self.assertNotIn("topsecret-token-123456", json.dumps(rows))

    def test_snapshot_is_byte_and_permission_stable_with_all_artifacts(self):
        self.write_state(
            pending_approval_id="approval-1",
            pending_action="RECON_SURFACE",
        )
        phase = self.out / "phase3-vuln"
        phase.mkdir()
        (phase / "findings.jsonl").write_text(
            json.dumps(make_finding()) + "\n",
            encoding="utf-8",
        )
        (self.out / "report.html").write_text("<html>ok</html>", encoding="utf-8")
        (self.out / "gate-audit.jsonl").write_text(
            json.dumps({"operator_grant": {"autonomy": "assisted"}}) + "\n",
            encoding="utf-8",
        )
        before = tree_state(self.out)
        first = self.snapshot()
        second = self.snapshot()
        self.assertEqual(tree_state(self.out), before)
        self.assertEqual(first, second)

    def test_network_section_is_optional_read_only_and_replays_evidence(self):
        self.write_state()
        self.assertNotIn("network", self.snapshot())
        self.write_network_evidence()
        before = tree_state(self.out)
        payload = self.snapshot()
        self.assertEqual(tree_state(self.out), before)
        network = payload["network"]
        self.assertEqual(network["status"], "ok")
        self.assertEqual(network["total"], 1)
        self.assertEqual(network["records"], 2)
        self.assertEqual(network["errors"], [])
        self.assertEqual(network["recent"][0]["target"], "http://example.com:80")
        self.assertEqual(network["recent"][0]["outcome"], "completed")
        self.assertEqual(payload["integrity"]["status"], "ok")

    def test_network_tamper_is_reported_without_mutating_evidence(self):
        self.write_state()
        target = self.write_network_evidence()
        original = target.read_text(encoding="utf-8")
        target.write_text(
            original.replace("fixture allow", "tampered allow"),
            encoding="utf-8",
        )
        before = tree_state(self.out)
        payload = self.snapshot()
        self.assertEqual(tree_state(self.out), before)
        self.assertEqual(payload["network"]["status"], "error")
        self.assertTrue(payload["network"]["errors"])
        self.assertEqual(payload["integrity"]["status"], "error")
        self.assertTrue(
            any(
                issue["source"] == "network"
                and "integrity error" in issue["message"]
                for issue in payload["integrity"]["issues"]
            )
        )

    def test_network_symlink_and_mission_mismatch_fail_closed(self):
        self.write_state()
        external = Path(self.tempdir.name) / "external-network-evidence.jsonl"
        self.write_network_evidence(path=external)
        target = self.mission_dir / EVIDENCE_FILENAME
        target.symlink_to(external)
        before = tree_state(self.out)
        payload = self.snapshot()
        self.assertEqual(tree_state(self.out), before)
        self.assertEqual(payload["network"]["status"], "error")
        self.assertTrue(
            any("symlink" in error for error in payload["network"]["errors"])
        )
        target.unlink()
        self.write_network_evidence(mission_id="mission-other")
        mismatch = self.snapshot()
        self.assertEqual(mismatch["network"]["status"], "error")
        self.assertTrue(
            any(
                "mission_id does not match" in error
                for error in mismatch["network"]["errors"]
            )
        )
        self.assertTrue(mismatch["network"]["recent"])

    def test_module_level_build_snapshot_helper(self):
        self.write_state()
        payload = build_snapshot(self.out, clock=clock)
        self.assertEqual(payload["mission"]["mission_id"], "mission-obs")


if __name__ == "__main__":
    unittest.main()
