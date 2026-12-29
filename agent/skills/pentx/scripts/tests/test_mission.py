#!/usr/bin/env python3
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_executor import ActionResult
from action_journal import ActionJournal, SUSPENDED
from action_registry import ActionRegistry, ActionSpec
from approval_api import ApprovalApiServer, init_token
from approval_client import ApprovalApiClient
from approvals import ApprovalIntegrityError, ApprovalLedger
from compensation import CompensationError
from coverage_matrix import CoverageEntry, CoverageMatrix
from graph_loader import GraphLoader
from baseline_calibration import (
    CalibrationResult,
    CalibrationSample,
)
from mission import MissionController, MissionState
from autonomy_mode import ModeController, ModeStore
import notifications
from planner import Planner
from risk_engine import RiskManager
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate
from session import SESSION_FILENAME, SessionStore


def critical_findings(host="example.com"):
    return [
        {
            "key": f"{host}:443:sqli:SQLi",
            "host": host,
            "port": 443,
            "category": "sqli",
            "name": "SQLi",
            "severity": "Critical",
            "status": "Confirmed",
            "evidence": {},
            "cvss": 9.8,
            "capability": "sqli",
        }
    ]


class FakeExecutor:
    def __init__(self, add_finding=True, out_dir=None, target="https://example.com"):
        self.add_finding = add_finding
        self.out_dir = out_dir
        self.target = target
        self.rows = []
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
        if spec.action_id == "report.generate" and self.out_dir is not None:
            import report_gen

            report_gen.run(out_dir=self.out_dir, target=self.target)
        if spec.action_id == "vuln.assess" and self.add_finding:
            self.rows = critical_findings("example.com")
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=0,
            findings_after=len(self.rows),
            new_findings=1 if spec.action_id == "vuln.assess" and self.add_finding else 0,
        )


class ModeRecordingExecutor(FakeExecutor):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.engagement_modes = []

    def set_engagement_mode(self, engagement_mode):
        self.engagement_modes.append(engagement_mode)


class ActionGateExecutor(FakeExecutor):
    def __init__(self, gate, risk_action="EXPLOIT_SQLI", **kwargs):
        super().__init__(**kwargs)
        self.gate = gate
        self.risk_action = risk_action

    def execute(self, spec):
        if spec.action_id != "exploit.validate":
            return super().execute(spec)
        self.calls.append(spec.action_id)
        decision = self.gate.evaluate(
            self.risk_action,
            "DATA_READ",
            critical_findings(),
            target="example.com",
            interactive=False,
        )
        if not decision.allowed:
            return ActionResult(
                action_id=spec.action_id,
                status="blocked",
                reason="; ".join(decision.reasons),
                decision=decision,
            )
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=len(self.rows),
            findings_after=len(self.rows),
        )


class MissionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)
        self.manager = RiskManager()

    def gate(self, ledger_root=None, auto_pilot=False):
        root = Path(ledger_root) if ledger_root is not None else self.out
        mandate = fixture_mandate(
            **({"autonomy": {"mode": "auto_pilot"}} if auto_pilot else {})
        )
        return RiskGate(
            manager=self.manager,
            operator_grant=OperatorGrant(),
            audit=GateAudit(root / "gate-audit.jsonl"),
            approval_ledger_path=str(root / "mission" / "approvals.jsonl"),
            mandate=mandate,
            mandate_key=FIXTURE_KEY,
        )

    def activate_auto(self, controller):
        controller._save_state(controller._load_state())
        mode = ModeController(
            controller.mission_dir,
            mandate=controller.gate.mandate,
            clock=controller.gate.clock,
        )
        proposal = mode.prepare(
            "auto_pilot", actor="operator", reason="unit test switch"
        )
        mode.commit(
            proposal["proposal_hash"],
            confirm=proposal["proposal_hash"],
            actor="operator",
        )
        return proposal

    @staticmethod
    def persistence_registry():
        registry = ActionRegistry()
        registry.register(
            ActionSpec(
                "exploit.validate",
                4,
                "EXPLOIT_SQLI",
                "Validate exploit capability",
                requires_confirmed=True,
            )
        )
        return registry

    def controller(self, **overrides):
        values = {
            "target": "https://example.com",
            "out_dir": self.out,
            "goal": "RECON",
            "gate": self.gate(),
            "planner": Planner(ActionRegistry()),
            "executor": FakeExecutor(),
            "interactive": False,
            "max_iterations": 8,
            "approve_plan": True,
        }
        values.update(overrides)
        controller = MissionController(**values)
        if getattr(controller.executor, "out_dir", None) is None:
            controller.executor.out_dir = controller.out_dir
        return controller

    def test_skip_nuclei_is_forwarded_to_action_executor(self):
        controller = self.controller(
            planner=None,
            executor=None,
            skip_nuclei=True,
        )

        self.assertTrue(controller.executor.skip_nuclei)

    def test_plan_approval_required_by_default(self):
        controller = self.controller(goal="FOOTHOLD", approve_plan=None)
        state = controller.run()

        self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(state.pending_action, "plan")
        self.assertTrue(state.pending_approval_id)
        self.assertEqual(controller.executor.calls, [])
        self.assertTrue(controller.execution_path.exists())
        self.assertFalse((controller.mission_dir / "contract.json").exists())
        pending = controller.gate.approval_channel.get(state.pending_approval_id)
        self.assertEqual(pending.kind, "plan")

    def test_approved_plan_runs_full_chain_and_execution_manifest(self):
        controller = self.controller(goal="FOOTHOLD")
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertEqual(
            state.completed_actions,
            [
                "recon.surface",
                "scan.discovery",
                "vuln.assess",
                "exploit.validate",
                "report.generate",
            ],
        )
        self.assertEqual(controller.executor.calls[-1], "report.generate")
        self.assertEqual(state.iteration, 5)
        self.assertTrue(controller.execution_path.exists())
        self.assertFalse((controller.mission_dir / "contract.json").exists())
        self.assertTrue(state.human_authorization)
        self.assertTrue(state.session_id)

        self.assertTrue(controller.profile_path.exists())
        self.assertTrue(controller.coverage_path.exists())
        profile = json.loads(controller.profile_path.read_text())
        self.assertEqual(profile["host"], "example.com")
        self.assertIn("sqli", profile["capabilities"])
        self.assertEqual(state.target_profile["host"], "example.com")
        coverage = json.loads(controller.coverage_path.read_text())
        self.assertEqual(len(coverage["entries"]), 5)
        self.assertTrue(
            all(item["status"] == "covered" for item in coverage["entries"])
        )
        self.assertEqual(len(state.coverage["entries"]), 5)

        execution = json.loads(controller.execution_path.read_text())
        self.assertEqual(execution["session_id"], state.session_id)
        self.assertEqual(execution["mission_id"], state.mission_id)
        self.assertEqual(execution["status"], "done")
        self.assertIn("scope", execution)
        self.assertTrue(execution["human_authorization"])
        self.assertEqual(execution["target_profile"]["host"], "example.com")
        self.assertEqual(len(execution["coverage"]["entries"]), 5)

        summary = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("Mission Control", summary)
        self.assertIn("Session & Scope", summary)
        self.assertIn("Target Profile", summary)
        self.assertIn("Coverage Matrix", summary)
        self.assertIn("Human Authorization", summary)
        self.assertIn("OODA Timeline", summary)
        self.assertNotIn("Trust Contract", summary)

    def test_web_skill_pack_extends_coverage_without_duplicate_actions(self):
        controller = self.controller(planner=None, skill_packs=["web"])
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertEqual(state.skill_packs, ["core", "web"])
        self.assertEqual(
            state.completed_actions,
            [
                "recon.surface",
                "scan.discovery",
                "web.http_surface",
                "web.tls_posture",
                "vuln.assess",
                "exploit.validate",
                "report.generate",
            ],
        )
        self.assertIsNotNone(controller.registry.get("web.http_surface"))
        coverage = {
            item["technique_id"]: item
            for item in json.loads(controller.coverage_path.read_text())["entries"]
        }
        self.assertIn("web.http_surface", coverage)
        self.assertIn("web.tls_posture", coverage)
        self.assertEqual(coverage["web.http_surface"]["status"], "covered")
        self.assertEqual(coverage["web.auth_flow"]["status"], "not_applicable")
        execution = json.loads(controller.execution_path.read_text())
        self.assertEqual(execution["skill_packs"], ["core", "web"])
        summary = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("Skill packs:", summary)
        self.assertIn("core, web", summary)

    def test_blocked_pack_action_does_not_suppress_core_checks(self):
        controller = self.controller(planner=None, skill_packs=["web"])
        coverage = CoverageMatrix(
            entries={
                "web.http_surface": CoverageEntry(
                    "web.http_surface",
                    "web",
                    "web.http_surface",
                    status="blocked",
                )
            }
        )

        controller.coverage = coverage
        controller._refresh_technique_actions()
        self.assertNotIn("web.http_surface", controller.executor.technique_actions)

        coverage.entries["web.http_surface"].status = "uncovered"
        controller._refresh_technique_actions()
        self.assertIn("web.http_surface", controller.executor.technique_actions)

    def test_all_skill_packs_register_executable_actions(self):
        controller = self.controller(planner=None, skill_packs=["all"])

        self.assertIsNone(ActionRegistry().get("web.http_surface"))
        for action_id in (
            "web.http_surface",
            "web.tls_posture",
            "web.auth_flow",
            "api.schema",
            "api.authz",
            "cloud.metadata",
            "cloud.storage",
            "infra.remote_access",
            "infra.network_services",
        ):
            self.assertIsNotNone(controller.registry.get(action_id))

    def test_autonomy_full_runs_without_plan_approval(self):
        controller = self.controller(
            approve_plan=None,
            autonomy="auto_pilot",
            gate=self.gate(auto_pilot=True),
        )
        self.activate_auto(controller)
        self.assertEqual(controller.autonomy, "auto_pilot")
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertIsNone(state.human_authorization)
        self.assertEqual(controller.executor.calls[-1], "report.generate")

    def test_circuit_stop_notifies_and_downgrades_confirmed_auto_mode(self):
        controller = self.controller(
            autonomy="auto_pilot",
            gate=self.gate(auto_pilot=True),
        )
        self.activate_auto(controller)
        state = controller._load_state()
        controller.gate.circuit_breaker_status = lambda: {
            "branch_id": "main",
            "state": "stopped",
            "reason_code": "budget_exhausted",
            "reason": "branch budget exhausted",
            "transition_seq": 12,
            "budget_remaining": 0,
            "budget_limit": 100,
            "action_required": "operator review",
            "scope": "branch:main",
        }
        self.assertFalse(controller._sync_circuit_state(state))
        self.assertEqual(state.status, "budget_exhausted")
        rows, errors = notifications.inspect_notifications_readonly(
            notifications.default_notification_path(controller.mission_dir),
            mission_id=state.mission_id,
        )
        self.assertEqual(errors, [])
        self.assertTrue(
            any(row["event_type"] == "budget_exhausted" for row in rows)
        )
        store = ModeStore.for_mission_dir(
            controller.mission_dir, mission_id=state.mission_id
        )
        self.assertEqual(store.snapshot_readonly()["value"], "co_pilot")
        self.assertTrue(
            any(row["event_type"] == "mode_changed" for row in rows)
        )

    def test_resume_plan_with_explicit_approval_id(self):
        controller = self.controller(approve_plan=None)
        paused = controller.run()
        approval_id = paused.pending_approval_id
        self.assertTrue(approval_id)

        ledger = ApprovalLedger(controller.gate.approval_channel.ledger.path)
        ledger.decide(approval_id, "approve", actor="operator", source="unittest")

        resumed = self.controller(
            out_dir=paused.out_dir,
            gate=self.gate(ledger_root=paused.out_dir),
            approve_plan=None,
            approval_id=approval_id,
        ).run()

        self.assertEqual(resumed.status, "done")
        self.assertIn("exploit.validate", resumed.completed_actions)
        self.assertEqual(resumed.pending_approval_id, "")
        self.assertEqual(resumed.pending_action, "")
        self.assertTrue(resumed.human_authorization)

    def test_denied_plan_halts_mission(self):
        controller = self.controller(approve_plan=None)
        paused = controller.run()
        approval_id = paused.pending_approval_id
        ledger = ApprovalLedger(controller.gate.approval_channel.ledger.path)
        ledger.decide(approval_id, "deny", actor="operator", source="unittest")

        with self.assertRaises(ValueError):
            self.controller(
                out_dir=paused.out_dir,
                gate=self.gate(ledger_root=paused.out_dir),
                approve_plan=None,
                approval_id=approval_id,
            ).run()

    def test_action_approval_pauses_and_resumes_via_cli_preapproval(self):
        gate = self.gate(auto_pilot=True)
        executor = ActionGateExecutor(gate)
        controller = self.controller(
            gate=gate,
            executor=executor,
            registry=self.persistence_registry(),
            planner=Planner(self.persistence_registry()),
            approve_plan=None,
            autonomy="auto_pilot",
            goal="DATA_READ",
        )
        self.activate_auto(controller)
        paused = controller.run()

        self.assertEqual(paused.status, "awaiting_approval")
        self.assertEqual(paused.pending_action, "exploit.validate")
        self.assertNotIn("exploit.validate", paused.completed_actions)
        self.assertTrue(paused.pending_approval_id)
        self.assertEqual(paused.action_history[-1]["status"], "blocked")

        resumed_gate = self.gate(ledger_root=paused.out_dir, auto_pilot=True)
        resumed_executor = ActionGateExecutor(resumed_gate)
        resumed_executor.rows = list(executor.rows)
        resumed = self.controller(
            out_dir=paused.out_dir,
            gate=resumed_gate,
            executor=resumed_executor,
            registry=self.persistence_registry(),
            planner=Planner(self.persistence_registry()),
            approve_plan=None,
            autonomy="auto_pilot",
            goal="DATA_READ",
            approve_actions=["EXPLOIT_SQLI"],
        ).run()

        self.assertEqual(resumed.status, "done")
        self.assertIn("exploit.validate", resumed.completed_actions)
        self.assertTrue(resumed.human_authorizations)
        self.assertEqual(resumed.pending_approval_id, "")

    def test_resume_action_with_explicit_approval_id(self):
        gate = self.gate(auto_pilot=True)
        executor = ActionGateExecutor(gate)
        controller = self.controller(
            gate=gate,
            executor=executor,
            registry=self.persistence_registry(),
            planner=Planner(self.persistence_registry()),
            approve_plan=None,
            autonomy="auto_pilot",
            goal="DATA_READ",
        )
        self.activate_auto(controller)
        paused = controller.run()
        approval_id = paused.pending_approval_id
        self.assertTrue(approval_id)

        ledger = ApprovalLedger(gate.approval_channel.ledger.path)
        ledger.decide(approval_id, "approve", actor="operator", source="unittest")

        resumed_gate = self.gate(ledger_root=paused.out_dir, auto_pilot=True)
        resumed_executor = ActionGateExecutor(resumed_gate)
        resumed_executor.rows = list(executor.rows)
        resumed = self.controller(
            out_dir=paused.out_dir,
            gate=resumed_gate,
            executor=resumed_executor,
            registry=self.persistence_registry(),
            planner=Planner(self.persistence_registry()),
            approve_plan=None,
            autonomy="auto_pilot",
            goal="DATA_READ",
            approval_id=approval_id,
        ).run()

        self.assertEqual(resumed.status, "done")
        self.assertIn("exploit.validate", resumed.completed_actions)
        decision_ids = [
            row.get("decision", {}).get("approval_id")
            for row in resumed.action_history
            if row.get("action_id") == "exploit.validate"
        ]
        self.assertIn(approval_id, decision_ids)

    def test_resume_with_tampered_ledger_fails_closed(self):
        controller = self.controller(approve_plan=None)
        paused = controller.run()
        approval_id = paused.pending_approval_id
        self.assertTrue(approval_id)
        ledger_path = controller.gate.approval_channel.ledger.path
        ledger = ApprovalLedger(ledger_path)
        ledger.decide(approval_id, "approve", actor="operator", source="unittest")

        rows = Path(ledger_path).read_text().splitlines()
        first = json.loads(rows[0])
        first["request"]["goal"] = "PERSISTENCE"
        rows[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        Path(ledger_path).write_text("\n".join(rows) + "\n")

        resumed = self.controller(
            out_dir=paused.out_dir,
            gate=self.gate(ledger_root=paused.out_dir),
            approve_plan=None,
            approval_id=approval_id,
        )
        with self.assertRaises(ApprovalIntegrityError):
            resumed.run()
        self.assertEqual(resumed.executor.calls, [])

    def test_wait_approval_plan_resumes_after_http_api_approval(self):
        controller = self.controller(
            approve_plan=None,
            wait_approval=True,
            approval_timeout=20,
            approval_poll_interval=0.02,
        )
        token_path = self.out / "api-token"
        init_token(token_path)
        api = ApprovalApiServer(
            controller.gate.approval_channel.ledger,
            port=0,
            operator="e2e-operator",
            source="unittest",
            token_path=token_path,
        )
        api.start()
        self.addCleanup(api.stop)
        client = ApprovalApiClient(api.url, token_path=token_path)
        results = []
        errors = []

        def run_mission():
            try:
                results.append(controller.run())
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=run_mission, daemon=True)
        worker.start()
        deadline = time.monotonic() + 10
        pending = []
        while time.monotonic() < deadline and worker.is_alive():
            pending = client.list(status="pending", kind="plan")
            if pending:
                break
            time.sleep(0.02)
        self.assertTrue(pending)
        approval_id = pending[0]["approval_id"]
        client.approve(approval_id, reason="approved over HTTP API")
        worker.join(timeout=30)

        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, "done")
        self.assertEqual(results[0].human_authorization["approval_id"], approval_id)
        self.assertIn("exploit.validate", results[0].completed_actions)

    def test_wait_approval_plan_denial_halts(self):
        controller = self.controller(
            approve_plan=None,
            wait_approval=True,
            approval_timeout=5,
            approval_poll_interval=0.02,
        )
        ledger = ApprovalLedger(controller.gate.approval_channel.ledger.path)

        def deny_when_pending():
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                pending = ledger.list(status="pending", kind="plan")
                if pending:
                    ledger.decide(
                        pending[0].approval_id,
                        "deny",
                        actor="operator",
                        source="unittest",
                    )
                    return
                time.sleep(0.02)

        worker = threading.Thread(target=deny_when_pending, daemon=True)
        worker.start()
        state = controller.run()
        worker.join(timeout=3)

        self.assertEqual(state.status, "halted")
        self.assertIn("denied", state.stop_reason)

    def test_wait_approval_plan_timeout_keeps_mission_paused(self):
        controller = self.controller(
            approve_plan=None,
            wait_approval=True,
            approval_timeout=1,
            approval_poll_interval=0.05,
        )
        state = controller.run()

        self.assertEqual(state.status, "awaiting_approval")
        self.assertIn("timed out", state.stop_reason)
        self.assertTrue(state.pending_approval_id)

    def test_safe_mode_with_plan_approval_allows_exploit(self):
        controller = self.controller(safe_mode=True)
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertIn("exploit.validate", state.completed_actions)
        self.assertIn("report.generate", state.completed_actions)

    def test_no_exploit_skips_exploit_even_with_plan_approval(self):
        controller = self.controller(no_exploit=True)
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertNotIn("exploit.validate", state.completed_actions)
        self.assertIn("report.generate", state.completed_actions)
        coverage = json.loads(controller.coverage_path.read_text())
        exploit = {
            item["technique_id"]: item
            for item in coverage["entries"]
        }["exploit.validate"]
        self.assertEqual(exploit["status"], "not_applicable")
        self.assertIn("no-exploit", exploit["reason"])

    def test_target_port_is_in_scope_context(self):
        controller = self.controller(target_port=8443)
        state = controller.run()

        self.assertEqual(controller.context.base_url, "https://example.com:8443")
        self.assertIn(8443, state.scope_context["ports"])
        self.assertEqual(state.status, "done")

    def test_scope_is_enforced_by_context_and_gate(self):
        # ADR-0002: exclusions and out-of-scope targets are denied by both
        # RunContext and RiskGate, including when a plan is approved.
        controller = self.controller(
            super_audit=True,
            scope=["example.com"],
            excluded=["api.example.com"],
        )
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertEqual(state.scope_context["scope"], ["example.com"])
        self.assertEqual(state.scope_context["excluded"], ["api.example.com"])
        self.assertEqual(controller.context.scope, ["example.com"])
        self.assertFalse(controller.context.allows_host("api.example.com"))
        self.assertFalse(controller.context.allows_host("third.test"))
        self.assertTrue(controller.context.allows_host("app.example.com"))
        decision = controller.gate.evaluate("PASSIVE", "RECON", target="api.example.com")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.authorization_source, "scope_denied")

    def test_session_manifest_is_created_and_can_be_reused(self):
        controller = self.controller()
        controller.run()
        session_id = controller.session.session_id
        workspace = controller.out_dir

        self.assertTrue((workspace / SESSION_FILENAME).exists())
        self.assertTrue((self.out / "sessions" / session_id / SESSION_FILENAME).exists())
        self.assertEqual(controller.state_path, workspace / "mission" / "state.json")

        resumed = self.controller(session_id=session_id)
        state = resumed.run()
        self.assertEqual(resumed.session.session_id, session_id)
        self.assertEqual(resumed.out_dir, workspace)
        self.assertEqual(state.status, "done")

    def test_legacy_output_mission_adopts_output_as_workspace(self):
        legacy_dir = self.out / "mission"
        MissionState(
            mission_id="legacy-1",
            target="https://example.com",
            goal="RECON",
            out_dir=str(self.out),
            status="done",
            stop_reason="already done",
        ).save(legacy_dir / "state.json")

        controller = self.controller()
        state = controller.run()

        self.assertEqual(state.mission_id, "legacy-1")
        self.assertEqual(controller.session.workspace, str(self.out))
        self.assertEqual(controller.out_dir, self.out)

    def test_state_round_trip_with_session_and_authorization(self):
        path = self.out / "mission" / "state.json"
        state = MissionState(
            mission_id="m1",
            target="https://example.com",
            goal="RECON",
            out_dir=str(self.out),
            session_id="session-1",
            completed_actions=["recon.surface"],
            status="running",
            scope_context={"scope": ["example.com"], "ports": [443]},
            human_authorization={"approval_id": "approval-1", "scope": "mission"},
            human_authorizations=[
                {"approval_id": "approval-1", "authorization": {"scope": "mission"}}
            ],
            target_profile={"host": "example.com", "capabilities": ["sqli"]},
            coverage={"entries": [{"technique_id": "recon.surface"}]},
            skill_packs=["core", "web"],
        )

        state.save(path)
        loaded = MissionState.load(path)

        self.assertEqual(loaded.mission_id, "m1")
        self.assertEqual(loaded.session_id, "session-1")
        self.assertEqual(loaded.completed_actions, ["recon.surface"])
        self.assertEqual(loaded.scope_context["ports"], [443])
        self.assertEqual(loaded.human_authorization["approval_id"], "approval-1")
        self.assertEqual(len(loaded.human_authorizations), 1)
        self.assertEqual(loaded.target_profile["host"], "example.com")
        self.assertEqual(len(loaded.coverage["entries"]), 1)
        self.assertEqual(loaded.skill_packs, ["core", "web"])
        self.assertFalse((path.parent / "state.json.tmp").exists())

    def test_session_store_lists_and_resolves_by_prefix(self):
        controller = self.controller()
        controller.run()
        store = SessionStore(self.out / "sessions")
        rows = store.list()
        self.assertEqual(len(rows), 1)
        resolved = store.resolve(controller.session.session_id[:8])
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.session_id, controller.session.session_id)
        self.assertEqual(store.latest().session_id, controller.session.session_id)


    def test_unsettled_action_journal_decision_is_recovered_as_suspended(self):
        controller = self.controller()
        state = controller.run()
        self.assertEqual(state.status, "done")

        journal = ActionJournal(
            controller.journal_path,
            mission_id=state.mission_id,
        )
        decision = journal.record_decision(
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="https://example.com",
            status="pending",
        )

        resumed = self.controller(session=controller.session, resume=True)
        resumed_state = resumed.run()

        self.assertEqual(resumed_state.status, "halted")
        self.assertTrue(resumed_state.safe_mode)
        self.assertIn("interrupted action decision", resumed_state.stop_reason)
        recovered = ActionJournal(
            controller.journal_path,
            mission_id=state.mission_id,
        ).replay()
        self.assertEqual(len(recovered), 2)
        self.assertEqual(recovered[0]["event_id"], decision["event_id"])
        self.assertEqual(recovered[1]["status"], SUSPENDED)
        self.assertEqual(recovered[1]["decision_event_id"], decision["event_id"])

    def test_calibration_fallback_runs_before_actions_and_is_persisted(self):
        class FailingCalibrator:
            def __init__(self):
                self.calls = 0

            def run(self):
                self.calls += 1
                return CalibrationResult.fallback_result(
                    reason="target calibration failed",
                    elapsed_seconds=1.5,
                )

        calibrator = FailingCalibrator()
        controller = self.controller(calibrator=calibrator)
        state = controller.run()

        self.assertEqual(calibrator.calls, 1)
        self.assertEqual(state.status, "done")
        self.assertTrue(state.calibration["fallback"])
        self.assertEqual(state.calibration["state"], "failed")
        self.assertEqual(state.calibration["rate_limit"], 1.0)
        self.assertEqual(state.calibration["concurrency"], 1)
        self.assertEqual(state.calibration["reason"], "target calibration failed")
        self.assertTrue(controller.gate.calibration_status()["fallback"])
        notices = [
            item
            for item in state.operator_notices
            if item.get("action_id") == "calibration.baseline"
        ]
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["mode"], "degraded")
        self.assertIn("1 request/second, concurrency 1", notices[0]["notice"])
        execution = json.loads(controller.execution_path.read_text())
        self.assertEqual(execution["calibration"]["state"], "failed")
        self.assertTrue(execution["calibration"]["fallback"])
        summary = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("## Baseline Calibration", summary)
        self.assertIn("`True`", summary)
        self.assertIn("target calibration failed", summary)

    def test_successful_calibration_records_baseline_without_fallback_notice(self):
        class SuccessfulCalibrator:
            def run(self):
                return CalibrationResult(
                    state="completed",
                    fallback=False,
                    samples=(
                        CalibrationSample(
                            method="GET",
                            url="https://example.com/",
                            status_code=200,
                            latency_ms=25.0,
                        ),
                    ),
                    elapsed_seconds=0.2,
                )

        controller = self.controller(calibrator=SuccessfulCalibrator())
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertTrue(state.calibration["completed"])
        self.assertFalse(state.calibration["fallback"])
        self.assertIsNone(state.calibration["rate_limit"])
        self.assertIsNone(state.calibration["concurrency"])
        self.assertFalse(controller.gate.calibration_status()["fallback"])
        self.assertFalse(
            any(
                item.get("action_id") == "calibration.baseline"
                for item in state.operator_notices
            )
        )

    def test_calibrator_exception_falls_back_and_mission_continues(self):
        class RaisingCalibrator:
            def run(self):
                raise RuntimeError("transport unavailable")

        controller = self.controller(calibrator=RaisingCalibrator())
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertTrue(state.calibration["fallback"])
        self.assertIn("RuntimeError", state.calibration["reason"])
        self.assertTrue(controller.gate.calibration_status()["fallback"])
        self.assertEqual(state.calibration["rate_limit"], 1.0)
        self.assertEqual(state.calibration["concurrency"], 1)

    def test_missing_calibrator_applies_deterministic_fallback(self):
        controller = self.controller()
        state = controller.run()

        self.assertEqual(state.status, "done")
        self.assertTrue(state.calibration["fallback"])
        self.assertEqual(state.calibration["state"], "failed")
        self.assertEqual(state.calibration["reason"], "calibration unavailable")
        self.assertEqual(state.calibration["rate_limit"], 1.0)
        self.assertEqual(state.calibration["concurrency"], 1)
        self.assertTrue(controller.gate.calibration_status()["fallback"])
        evaluation = controller.gate.evaluate(
            "SCAN", "RECON", target="example.com"
        )
        self.assertEqual(evaluation.profile.concurrency, 1)
        self.assertLessEqual(evaluation.profile.rate_limit, 1.0)

    def test_invalid_stored_calibration_can_be_replaced_by_new_calibration(self):
        controller = self.controller(calibrator=type(
            "C", (), {"run": lambda self: CalibrationResult.fallback_result(reason="x")}
        )())
        state = controller.run()
        self.assertTrue(state.calibration["fallback"])

        class RecoveryCalibrator:
            def run(self):
                return CalibrationResult(
                    state="completed",
                    fallback=False,
                    elapsed_seconds=0.1,
                )

        resumed = self.controller(
            session=controller.session,
            resume=True,
            calibrator=RecoveryCalibrator(),
        )
        loaded = resumed._load_state()
        loaded.calibration = {"state": "corrupted"}
        resumed._run_calibration(loaded)

        self.assertTrue(loaded.calibration["completed"])
        self.assertFalse(loaded.calibration["fallback"])
        self.assertFalse(resumed.gate.calibration_status()["fallback"])
        self.assertEqual(loaded.calibration["state"], "completed")

    def test_invalid_stored_calibration_is_replaced_with_fallback(self):
        controller = self.controller()
        state = self.controller(calibrator=type(
            "C", (), {"run": lambda self: CalibrationResult.fallback_result(reason="x")}
        )()).run()
        resumed = self.controller(session=controller.session, resume=True)
        loaded = resumed._load_state()
        loaded.calibration = {"state": "corrupted"}
        resumed._run_calibration(loaded)

        self.assertTrue(loaded.calibration["fallback"])
        self.assertEqual(loaded.calibration["reason"], "invalid calibration state")
        self.assertTrue(resumed.gate.calibration_status()["fallback"])
        self.assertTrue(
            any(
                item.get("action_id") == "calibration.baseline"
                and "invalid" in item.get("notice", "")
                for item in loaded.operator_notices
            )
        )

    def test_corrupt_action_journal_halts_mission(self):
        controller = self.controller()
        state = controller.run()
        self.assertEqual(state.status, "done")

        journal = ActionJournal(
            controller.journal_path,
            mission_id=state.mission_id,
        )
        decision = journal.record_decision(
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="https://example.com",
        )
        journal.record_settlement(
            decision_event_id=decision["event_id"],
            action_id="recon.surface",
            decision="allow",
            tier="Low",
            target="https://example.com",
            status="Executed",
        )
        lines = controller.journal_path.read_text(encoding="utf-8").splitlines()
        changed = json.loads(lines[0])
        changed["status"] = "Denied"
        lines[0] = json.dumps(changed, sort_keys=True, separators=(",", ":"))
        controller.journal_path.write_text(
            "\n".join(lines) + "\n",
            encoding="utf-8",
        )

        resumed = self.controller(session=controller.session, resume=True)
        resumed_state = resumed.run()

        self.assertEqual(resumed_state.status, "halted")
        self.assertTrue(resumed_state.safe_mode)
        self.assertIn("integrity error", resumed_state.stop_reason)
        self.assertIn("actions.jsonl", resumed_state.operator_notices[-1]["notice"])

    def test_graph_performance_budget_degraded_is_explicit(self):
        with mock.patch.dict(
            os.environ, {"PENTX_GRAPH_LOAD_PLAN_BUDGET_MS": "0.001"}
        ):
            controller = self.controller()
        state = controller.run()

        self.assertEqual(state.status, "done")
        graph_meta = state.metadata["graph"]
        performance = graph_meta["performance"]
        self.assertEqual(performance["mode"], "degraded")
        self.assertIn("graph_load_plan_budget", performance["reasons"])
        self.assertIn("last_violation", performance)
        self.assertEqual(
            performance["last_violation"]["reason_code"],
            "graph_load_plan_budget",
        )
        self.assertTrue(graph_meta["degraded"])
        self.assertTrue(graph_meta["graph_degraded"])
        planner_meta = state.metadata["planner"]
        self.assertTrue(planner_meta["degraded"])
        self.assertTrue(planner_meta["graph_degraded"])
        self.assertEqual(planner_meta["fallback_reason"], "graph_degraded")
        notices = [
            item
            for item in state.operator_notices
            if item.get("reason_code") == "graph_performance_degraded"
        ]
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["mode"], "degraded")
        self.assertEqual(notices[0]["impact_class"], "performance")
        self.assertIn("cached plan costs", notices[0]["notice"])
        self.assertIn("preserving safety checks", notices[0]["notice"])
        graph_notices = [
            item
            for item in state.operator_notices
            if item.get("reason_code") == "graph_degraded"
        ]
        self.assertEqual(len(graph_notices), 1)
        self.assertEqual(graph_notices[0]["mode"], "degraded")
        planner_notices = [
            item
            for item in state.operator_notices
            if item.get("reason_code") == "planner_degraded_fallback"
        ]
        self.assertEqual(len(planner_notices), 1)
        self.assertEqual(planner_notices[0]["mode"], "degraded")
        summary = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("| Performance mode | `degraded` |", summary)
        self.assertIn("| Graph degraded | `True` |", summary)
        self.assertIn("| Planner degraded | `True` |", summary)
        self.assertIn("| Planner fallback | `graph_degraded` |", summary)
        self.assertIn("| Load+plan budget |", summary)
        self.assertIn("graph_load_plan_budget", summary)
        self.assertTrue(controller.graph_export_path.exists())

    def test_finalized_graph_export_is_written_and_secret_free(self):
        controller = self.controller()
        state = controller.run()

        export_path = controller.graph_export_path
        self.assertTrue(export_path.exists())
        self.assertEqual(stat.S_IMODE(export_path.stat().st_mode), 0o600)
        payload = json.loads(export_path.read_text())
        graph_meta = state.metadata["graph"]
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["mission_id"], state.mission_id)
        self.assertEqual(payload["graph_version"], graph_meta["graph_version"])
        self.assertEqual(len(payload["nodes"]), graph_meta["nodes"])
        self.assertEqual(len(payload["edges"]), graph_meta["edges"])
        self.assertEqual(graph_meta["export"]["status"], "written")
        self.assertEqual(graph_meta["export"]["path"], str(export_path))
        self.assertEqual(graph_meta["export"]["format"], "canonical-json")
        self.assertNotIn("Authorization", export_path.read_text())
        leftovers = [
            path.name
            for path in controller.graph_dir.iterdir()
            if path.name.startswith(".graph-export.json.")
        ]
        self.assertEqual(leftovers, [])
        summary = (controller.mission_dir / "summary.md").read_text()
        self.assertIn("| Export status | `written` |", summary)
        self.assertIn(str(export_path), summary)

    def test_resume_branch_restores_persisted_engagement_mode(self):
        controller = self.controller(engagement_mode="lab")
        saved = controller.run()
        self.assertEqual(saved.engagement_mode, "lab")
        raw = json.loads(controller.state_path.read_text(encoding="utf-8"))
        self.assertEqual(raw["engagement_mode"], "lab")

        executor = ModeRecordingExecutor()
        resumed = self.controller(session=controller.session, executor=executor)
        state = resumed.resume_branch("alice", "reviewed suspension")

        self.assertEqual(state.engagement_mode, "lab")
        self.assertEqual(resumed.engagement_mode, "lab")
        self.assertEqual(executor.engagement_modes, ["lab"])
        self.assertEqual(
            resumed.context.execution_metadata()["engagement_mode"], "lab"
        )
        persisted = MissionState.load(controller.state_path)
        self.assertEqual(persisted.engagement_mode, "lab")

    def test_legacy_state_without_engagement_mode_stays_unset(self):
        controller = self.controller()
        controller.run()
        raw = json.loads(controller.state_path.read_text(encoding="utf-8"))
        raw.pop("engagement_mode", None)
        controller.state_path.write_text(json.dumps(raw), encoding="utf-8")

        executor = ModeRecordingExecutor()
        resumed = self.controller(session=controller.session, executor=executor)
        loaded = resumed._load_state()

        self.assertIsNone(loaded.engagement_mode)
        self.assertIsNone(resumed.engagement_mode)
        self.assertEqual(executor.engagement_modes, [None])
        self.assertEqual(
            resumed.context.execution_metadata()["engagement_mode"], ""
        )

    def test_explicit_engagement_mode_is_adopted_for_legacy_state(self):
        controller = self.controller()
        controller.run()
        raw = json.loads(controller.state_path.read_text(encoding="utf-8"))
        raw.pop("engagement_mode", None)
        controller.state_path.write_text(json.dumps(raw), encoding="utf-8")

        executor = ModeRecordingExecutor()
        resumed = self.controller(
            session=controller.session, executor=executor, engagement_mode="client"
        )
        loaded = resumed._load_state()
        resumed._save_state(loaded)

        self.assertEqual(loaded.engagement_mode, "client")
        self.assertEqual(resumed.engagement_mode, "client")
        self.assertEqual(executor.engagement_modes[-1], "client")
        self.assertEqual(
            MissionState.load(controller.state_path).engagement_mode, "client"
        )

    def test_resume_branch_refuses_conflicting_engagement_mode(self):
        controller = self.controller(engagement_mode="lab")
        controller.run()
        original = controller.state_path.read_text(encoding="utf-8")
        executor = ModeRecordingExecutor()
        conflicting = self.controller(
            session=controller.session, executor=executor, engagement_mode="client"
        )
        executor.engagement_modes.clear()

        with self.assertRaisesRegex(ValueError, "engagement_mode conflict"):
            conflicting.resume_branch("alice", "reviewed suspension")

        self.assertEqual(controller.state_path.read_text(encoding="utf-8"), original)
        self.assertEqual(executor.engagement_modes, [])
        self.assertEqual(
            conflicting.context.execution_metadata().get("engagement_mode", ""), ""
        )

    def test_invalid_stored_engagement_mode_fails_closed(self):
        controller = self.controller(engagement_mode="lab")
        controller.run()
        raw = json.loads(controller.state_path.read_text(encoding="utf-8"))
        raw["engagement_mode"] = "internal"
        controller.state_path.write_text(json.dumps(raw), encoding="utf-8")

        resumed = self.controller(session=controller.session)

        with self.assertRaises(CompensationError):
            resumed._load_state()

    def test_graph_export_failure_degrades_and_notifies(self):
        with mock.patch.object(
            GraphLoader, "export", side_effect=OSError("disk full")
        ):
            controller = self.controller()
            state = controller.run()

        graph_meta = state.metadata["graph"]
        self.assertEqual(graph_meta["status"], "degraded")
        self.assertTrue(graph_meta["degraded"])
        self.assertIn("asset graph export failed", graph_meta["last_warning"])
        self.assertIn("disk full", graph_meta["last_warning"])
        notices = [
            item
            for item in state.operator_notices
            if item.get("reason_code") == "graph_export_failed"
        ]
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["impact_class"], "confidentiality")
        self.assertFalse(controller.graph_export_path.exists())
        self.assertEqual(state.status, "done")


if __name__ == "__main__":
    unittest.main()
