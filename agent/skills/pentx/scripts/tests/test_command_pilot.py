#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from action_registry import ActionRegistry
from command_pilot import (
    PILOT_MODULE_ID,
    RESUME_BRANCH_COMMAND,
    CommandBindingError,
    build_pilot_bindings,
    build_pilot_command_service,
)
from command_service import CommandExecutionError
from mission import MissionController, MissionState
from module_bindings import (
    DEFAULT_BINDING_PLAN,
    ModuleBindingValidationError,
)
from module_registry import (
    ModuleRegistry,
    ModuleCatalogLoadError,
)
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, OperatorGrant, RiskGate
from runtime_contracts import ActorRef, ExecutionContext, ModuleManifest
from test_branch_suspension import Clock, EmptyExecutor


class CommandPilotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.clock = Clock()

    def make_controller(self, *, branch_id="main", gate_enabled=True):
        gate = None
        if gate_enabled:
            gate = RiskGate(
                manager=RiskManager(),
                operator_grant=OperatorGrant(),
                audit=GateAudit(self.root / f"gate-audit-{branch_id}.jsonl"),
                approval_ledger_path=str(
                    self.root / "mission" / f"approvals-{branch_id}.jsonl"
                ),
                branch_id=branch_id,
                clock=self.clock,
                quick_approval_prompt=lambda request: True,
                risk_budget_path=str(self.root / f"risk-budget-{branch_id}.json"),
                mandate=fixture_mandate(),
                mandate_key=FIXTURE_KEY,
            )
        return MissionController(
            target="https://example.com",
            out_dir=self.root / "out",
            goal="RECON",
            gate=gate,
            planner=Planner(ActionRegistry()),
            executor=EmptyExecutor(),
            interactive=False,
            max_iterations=1,
            approve_plan=True,
        )

    def suspend_and_persist(self, controller, gate):
        gate.circuit_breaker.sync_budget(
            {
                "requests_limit": 5,
                "requests_committed": 4,
                "requests_remaining": 1,
            },
            autonomy_mode="co_pilot",
            now=self.clock(),
        )
        state = controller._load_state()
        self.assertFalse(controller._sync_circuit_state(state))
        self.assertEqual(state.branch_state, "suspended")
        controller._save_state(state)
        return state

    def test_resume_branch_command_closes_gate_and_replay_is_idempotent(self):
        controller = self.make_controller()
        gate = controller.gate
        state = self.suspend_and_persist(controller, gate)
        service = build_pilot_command_service(
            controller, mission_id=state.mission_id, clock=self.clock
        )
        actor = ActorRef("operator-alice", "operator")
        context = ExecutionContext(
            request_id="resume-1",
            mission_id=state.mission_id,
            branch_id="main",
            actor=actor,
        )
        lease = service.acquire_lease("main", actor)
        self.assertEqual(gate.circuit_breaker_status()["state"], "suspended")

        result = service.execute(
            RESUME_BRANCH_COMMAND,
            {"reason": "operator reviewed suspension"},
            context,
            lease=lease,
        )
        self.assertFalse(result.replayed)
        self.assertEqual(result.result["mission_id"], state.mission_id)
        self.assertEqual(result.result["branch_id"], "main")
        self.assertEqual(result.result["circuit_state"], "closed")
        self.assertEqual(result.result["reason_code"], "operator_resumed")
        self.assertEqual(gate.circuit_breaker_status()["state"], "closed")
        persisted = MissionState.load(controller.state_path)
        self.assertEqual(persisted.status, "running")
        self.assertEqual(persisted.branch_state, "active")
        notice_count = len(persisted.operator_notices)

        replay = service.execute(
            RESUME_BRANCH_COMMAND,
            {"reason": "operator reviewed suspension"},
            context,
            lease=lease,
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.result, result.result)
        reloaded = MissionState.load(controller.state_path)
        self.assertEqual(len(reloaded.operator_notices), notice_count)

    def test_binding_rejects_wrong_mission_and_branch(self):
        controller = self.make_controller()
        gate = controller.gate
        state = self.suspend_and_persist(controller, gate)
        with self.assertRaises(CommandBindingError):
            build_pilot_command_service(controller, mission_id="other-mission")
        service = build_pilot_command_service(
            controller, mission_id=state.mission_id, clock=self.clock
        )
        actor = ActorRef("operator-alice", "operator")
        context = ExecutionContext(
            request_id="resume-branch-mismatch",
            mission_id=state.mission_id,
            branch_id="other",
            actor=actor,
        )
        lease = service.acquire_lease("other", actor)
        with self.assertRaises(CommandExecutionError) as caught:
            service.execute(
                RESUME_BRANCH_COMMAND,
                {"reason": "wrong branch"},
                context,
                lease=lease,
            )
        self.assertEqual(caught.exception.code, "branch_mismatch")
        self.assertEqual(gate.circuit_breaker_status()["state"], "suspended")

    def test_missing_gate_fails_closed_without_marking_resumed(self):
        controller = self.make_controller(gate_enabled=False, branch_id="main")
        state = controller._load_state()
        controller._save_state(state)
        service = build_pilot_command_service(
            controller, mission_id=state.mission_id, clock=self.clock
        )
        actor = ActorRef("operator-alice", "operator")
        context = ExecutionContext(
            request_id="resume-no-gate",
            mission_id=state.mission_id,
            branch_id="main",
            actor=actor,
        )
        lease = service.acquire_lease("main", actor)
        with self.assertRaises(CommandExecutionError):
            service.execute(
                RESUME_BRANCH_COMMAND,
                {"reason": "cannot resume without gate"},
                context,
                lease=lease,
            )
        reloaded = MissionState.load(controller.state_path)
        self.assertNotEqual(reloaded.status, "running")
        self.assertNotIn("operator_resumed", str(reloaded.operator_notices))

    def test_pilot_binds_resume_spec_to_declared_module_and_default_plan(self):
        controller = self.make_controller(gate_enabled=False)
        state = controller._load_state()
        controller._save_state(state)
        bindings = build_pilot_bindings(controller)
        self.assertEqual(bindings.descriptors(), DEFAULT_BINDING_PLAN)
        self.assertEqual(bindings.commands(), (RESUME_BRANCH_COMMAND,))
        binding = bindings.get(RESUME_BRANCH_COMMAND)
        self.assertIsNotNone(binding)
        self.assertEqual(binding.module_id, PILOT_MODULE_ID)
        self.assertEqual(binding.spec.name, RESUME_BRANCH_COMMAND)
        self.assertEqual(
            bindings.command_registry().names(), (RESUME_BRANCH_COMMAND,)
        )

    def test_pilot_composition_rejects_incoherent_or_unavailable_catalog(self):
        controller = self.make_controller(gate_enabled=False)
        state = controller._load_state()
        controller._save_state(state)
        incoherent = ModuleRegistry(
            [ModuleManifest("core", "1", commands=("other.command",))]
        )
        with mock.patch(
            "command_pilot.load_module_registry", return_value=incoherent
        ):
            with self.assertRaises(ModuleBindingValidationError):
                build_pilot_command_service(
                    controller, mission_id=state.mission_id, clock=self.clock
                )
        with mock.patch(
            "command_pilot.load_module_registry",
            side_effect=ModuleCatalogLoadError("cannot load catalog"),
        ):
            with self.assertRaises(ModuleCatalogLoadError):
                build_pilot_command_service(
                    controller, mission_id=state.mission_id, clock=self.clock
                )

        default_module = ModuleManifest(
            "mission-core", "1", commands=(RESUME_BRANCH_COMMAND,)
        )
        with mock.patch(
            "command_pilot.load_module_registry",
            return_value=ModuleRegistry([default_module]),
        ), mock.patch(
            "command_pilot.validate_binding_plan", return_value=()
        ):
            with self.assertRaisesRegex(
                ModuleBindingValidationError,
                "do not match the default module binding plan",
            ):
                build_pilot_bindings(controller)


if __name__ == "__main__":
    unittest.main()
