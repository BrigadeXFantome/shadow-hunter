#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from graph_events import ensure_no_secrets
from runtime_contracts import (
    ACTOR_KINDS,
    CONTRACT_SCHEMA_VERSION,
    KNOWLEDGE_KINDS,
    ActorRef,
    AgentSpec,
    BranchLease,
    ExecutionContext,
    KnowledgeRef,
    ModuleManifest,
    RuntimeContract,
    RuntimeContractError,
    canonical_json,
    contract_digest,
    contract_from_dict,
)


AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
BEARER_SECRET = (
    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
)
SHA256 = "a" * 64
START = "2026-12-24T10:00:00Z"
EXPIRES = "2026-12-24T11:00:00Z"


def make_actor(kind="operator", actor_id="operator-alice"):
    return ActorRef(actor_id=actor_id, kind=kind)


def make_context(**overrides):
    values = {
        "request_id": "req-001",
        "mission_id": "mission-001",
        "branch_id": "branch-001",
        "actor": make_actor(),
        "session_ref": "session-001",
        "mandate_id": "mandate-001",
    }
    values.update(overrides)
    return ExecutionContext(**values)


def make_lease(**overrides):
    values = {
        "lease_id": "lease-001",
        "mission_id": "mission-001",
        "branch_id": "branch-001",
        "holder": make_actor("agent", "agent-planner"),
        "epoch": 7,
        "acquired_at": START,
        "expires_at": EXPIRES,
        "released_at": "",
    }
    values.update(overrides)
    return BranchLease(**values)


def make_agent(**overrides):
    values = {
        "agent_id": "agent-planner",
        "name": "Planner Agent",
        "version": "1.0.0",
        "capabilities": ("plan", "observe"),
        "module_ids": ("core", "reporting"),
        "description": "Plans scoped actions.",
    }
    values.update(overrides)
    return AgentSpec(**values)


def make_module(**overrides):
    values = {
        "module_id": "core",
        "version": "1.0.0",
        "commands": ("run", "status"),
        "capabilities": ("observe",),
        "dependencies": ("storage",),
        "description": "Core runtime module.",
    }
    values.update(overrides)
    return ModuleManifest(**values)


def make_knowledge(**overrides):
    values = {
        "ref_id": "evidence:sha256:aaa",
        "kind": "evidence",
        "sha256": SHA256,
        "mission_id": "mission-001",
        "source": "tool:nmap",
        "label": "Port scan evidence",
    }
    values.update(overrides)
    return KnowledgeRef(**values)


class ActorRefTests(unittest.TestCase):
    def test_all_kinds_and_operator_requirement(self):
        for kind in sorted(ACTOR_KINDS):
            with self.subTest(kind=kind):
                actor = ActorRef("actor-001", kind)
                self.assertEqual(actor.kind, kind)
                if kind == "operator":
                    self.assertTrue(actor.is_operator)
                    self.assertIs(actor.require_operator(), actor)
                else:
                    self.assertFalse(actor.is_operator)
                    with self.assertRaises(RuntimeContractError) as caught:
                        actor.require_operator()
                    self.assertIn("operator", str(caught.exception))

    def test_actor_identifier_does_not_grant_operator_authority(self):
        actor = ActorRef("operator-alice", "agent")
        self.assertFalse(actor.is_operator)
        with self.assertRaises(RuntimeContractError):
            actor.require_operator()

    def test_invalid_identity_fields_fail_closed(self):
        invalid = [
            ("", "operator"),
            (" actor-001", "operator"),
            ("actor 001", "operator"),
            ("../actor", "operator"),
            ("-actor", "operator"),
            ("a" * 129, "operator"),
            (123, "operator"),
            ("actor-001", ""),
            ("actor-001", "admin"),
            ("actor-001", 1),
        ]
        for actor_id, kind in invalid:
            with self.subTest(actor_id=actor_id, kind=kind):
                with self.assertRaises(RuntimeContractError):
                    ActorRef(actor_id, kind)

    def test_actor_is_frozen(self):
        actor = make_actor()
        with self.assertRaises(FrozenInstanceError):
            actor.actor_id = "operator-bob"

    def test_actor_roundtrip_and_canonical_json(self):
        actor = ActorRef("operator-alice", "operator")
        self.assertEqual(
            actor.to_dict(),
            {
                "contract": "ActorRef",
                "schema_version": CONTRACT_SCHEMA_VERSION,
                "actor_id": "operator-alice",
                "kind": "operator",
            },
        )
        raw = actor.to_dict()
        reordered = {
            "kind": raw["kind"],
            "schema_version": raw["schema_version"],
            "actor_id": raw["actor_id"],
            "contract": raw["contract"],
        }
        self.assertEqual(ActorRef.from_dict(reordered), actor)
        self.assertEqual(
            actor.canonical_json(),
            b'{"actor_id":"operator-alice","contract":"ActorRef",'
            b'"kind":"operator","schema_version":"1.0"}',
        )
        self.assertEqual(
            actor.digest(),
            "sha256:" + hashlib.sha256(actor.canonical_json()).hexdigest(),
        )

    def test_actor_secret_is_rejected_without_leak(self):
        with self.assertRaises(RuntimeContractError) as caught:
            ActorRef(AWS_KEY, "agent")
        self.assertNotIn(AWS_KEY, str(caught.exception))


class ExecutionContextTests(unittest.TestCase):
    def test_context_roundtrip_and_optional_defaults(self):
        context = make_context()
        self.assertEqual(context.branch_id, "branch-001")
        raw = context.to_dict()
        self.assertEqual(raw["actor"], make_actor().to_dict())
        self.assertEqual(raw["session_ref"], "session-001")
        self.assertEqual(ExecutionContext.from_dict(raw), context)
        self.assertEqual(contract_from_dict(raw), context)
        minimal = ExecutionContext(
            request_id="req-002",
            mission_id="mission-002",
            branch_id="main",
            actor=make_actor(),
        )
        self.assertEqual(minimal.session_ref, "")
        self.assertEqual(minimal.mandate_id, "")
        self.assertEqual(ExecutionContext.from_dict(minimal.to_dict()), minimal)

    def test_context_payload_is_safe_for_event_embedding(self):
        payload = make_context().to_dict()
        ensure_no_secrets({"event_payload": payload})
        self.assertIn("session_ref", payload)
        self.assertNotIn("session_id", payload)

    def test_context_requires_explicit_actor_and_identifiers(self):
        invalid_values = [
            {"actor": "operator-alice"},
            {"actor": make_actor().to_dict()},
            {"request_id": ""},
            {"mission_id": "../mission"},
            {"branch_id": "branch 001"},
            {"session_ref": None},
            {"session_ref": "bad session"},
            {"mandate_id": 42},
        ]
        for overrides in invalid_values:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RuntimeContractError):
                    make_context(**overrides)

    def test_context_rejects_secret_in_actor(self):
        with self.assertRaises(RuntimeContractError):
            make_context(actor=ActorRef(AWS_KEY, "agent"))


class BranchLeaseTests(unittest.TestCase):
    def test_active_lease_accepts_matching_writer(self):
        lease = make_lease()
        self.assertEqual(lease.fencing_token, "mission-001:branch-001:7")
        now = datetime(2026, 12, 24, 10, 30, tzinfo=timezone.utc)
        self.assertTrue(lease.is_active_at(now))
        result = lease.assert_active(
            now,
            actor=make_actor("agent", "agent-planner"),
            mission_id="mission-001",
            branch_id="branch-001",
            epoch=7,
        )
        self.assertIs(result, lease)

    def test_lease_boundaries_are_half_open(self):
        lease = make_lease()
        acquired = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
        expires = datetime(2026, 12, 24, 11, 0, tzinfo=timezone.utc)
        self.assertTrue(lease.is_active_at(acquired))
        self.assertTrue(lease.is_active_at(expires - timedelta(microseconds=1)))
        self.assertFalse(lease.is_active_at(expires))
        with self.assertRaises(RuntimeContractError) as caught:
            lease.assert_active(acquired - timedelta(seconds=1))
        self.assertIn("not active yet", str(caught.exception))
        with self.assertRaises(RuntimeContractError) as caught:
            lease.assert_active(expires)
        self.assertIn("expired", str(caught.exception))

    def test_lease_accepts_iso_strings_with_offsets(self):
        lease = make_lease()
        lease.assert_active("2026-12-24T11:30:00+01:00")
        self.assertFalse(lease.is_active_at("2026-12-24T12:00:00+01:00"))

    def test_released_lease_is_never_active(self):
        lease = make_lease(released_at="2026-12-24T10:30:00Z")
        self.assertFalse(lease.is_active_at("2026-12-24T10:15:00Z"))
        with self.assertRaises(RuntimeContractError) as caught:
            lease.assert_active("2026-12-24T10:15:00Z")
        self.assertIn("released", str(caught.exception))

    def test_lease_rejects_wrong_holder_mission_branch_or_epoch(self):
        lease = make_lease()
        now = "2026-12-24T10:30:00Z"
        invalid = [
            {"actor": make_actor("agent", "agent-other")},
            {"actor": "agent-planner"},
            {"mission_id": "mission-002"},
            {"mission_id": "../mission"},
            {"branch_id": "branch-002"},
            {"epoch": 8},
            {"epoch": 7.0},
            {"epoch": True},
            {"epoch": 0},
        ]
        for kwargs in invalid:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(RuntimeContractError):
                    lease.assert_active(now, **kwargs)

    def test_lease_normalizes_timestamps_and_rejects_bad_windows(self):
        lease = make_lease(
            acquired_at="2026-12-24T11:00:00+01:00",
            expires_at="2026-12-24T12:00:00+01:00",
            released_at="2026-12-24T11:30:00+01:00",
        )
        self.assertEqual(lease.acquired_at, "2026-12-24T10:00:00Z")
        self.assertEqual(lease.expires_at, "2026-12-24T11:00:00Z")
        self.assertEqual(lease.released_at, "2026-12-24T10:30:00Z")
        invalid = [
            {"expires_at": START},
            {"expires_at": "2026-12-24T09:59:59Z"},
            {"acquired_at": "2026-12-24T10:00:00"},
            {"acquired_at": "not-a-timestamp"},
            {"released_at": "2026-12-24T09:59:59Z"},
            {"released_at": None},
            {"acquired_at": 123},
        ]
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RuntimeContractError):
                    make_lease(**overrides)

    def test_lease_epoch_must_be_positive_integer(self):
        for epoch in (0, -1, True, "7", 7.0, 1_000_000_000_001):
            with self.subTest(epoch=epoch):
                with self.assertRaises(RuntimeContractError):
                    make_lease(epoch=epoch)

    def test_lease_rejects_invalid_holder_and_identity(self):
        invalid = [
            {"lease_id": ""},
            {"mission_id": "bad mission"},
            {"branch_id": "../branch"},
            {"holder": "agent-planner"},
            {"holder": {"actor_id": "x"}},
        ]
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RuntimeContractError):
                    make_lease(**overrides)

    def test_lease_now_requires_timezone(self):
        lease = make_lease()
        with self.assertRaises(RuntimeContractError):
            lease.is_active_at("2026-12-24T10:30:00")
        with self.assertRaises(RuntimeContractError):
            lease.assert_active(datetime(2026, 12, 24, 10, 30))
        with self.assertRaises(RuntimeContractError):
            lease.is_active_at(123)

    def test_lease_roundtrip_and_from_dict(self):
        lease = make_lease()
        raw = lease.to_dict()
        self.assertEqual(raw["holder"], make_actor("agent", "agent-planner").to_dict())
        self.assertEqual(BranchLease.from_dict(raw), lease)
        self.assertEqual(contract_from_dict(raw), lease)
        raw["holder"] = "agent-planner"
        with self.assertRaises(RuntimeContractError):
            BranchLease.from_dict(raw)

    def test_lease_is_frozen(self):
        lease = make_lease()
        with self.assertRaises(FrozenInstanceError):
            lease.epoch = 8


class AgentAndModuleContractTests(unittest.TestCase):
    def test_agent_normalizes_sorted_tuples_and_roundtrips(self):
        agent = AgentSpec(
            agent_id="agent-planner",
            name="Planner Agent",
            version="1.0.0",
            capabilities=("scan", "plan"),
            module_ids=("reporting", "core"),
            description="Plans scoped actions.",
        )
        self.assertEqual(agent.capabilities, ("plan", "scan"))
        self.assertEqual(agent.module_ids, ("core", "reporting"))
        raw = agent.to_dict()
        self.assertEqual(raw["capabilities"], ["plan", "scan"])
        self.assertEqual(AgentSpec.from_dict(raw), agent)
        self.assertEqual(contract_from_dict(raw), agent)
        self.assertIsInstance(agent.to_dict()["capabilities"], list)

    def test_agent_rejects_bad_lists_types_and_secrets(self):
        invalid = [
            {"capabilities": None},
            {"capabilities": ["plan", "plan"]},
            {"capabilities": "plan"},
            {"capabilities": ["bad capability"]},
            {"capabilities": [f"cap-{index}" for index in range(129)]},
            {"module_ids": ["module/path"]},
            {"name": ""},
            {"name": "Planner Agent" * 20},
            {"version": "1.0 beta"},
            {"description": BEARER_SECRET},
            {"description": None},
            {"agent_id": "../agent"},
        ]
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RuntimeContractError):
                    make_agent(**overrides)

    def test_module_normalizes_and_roundtrips(self):
        module = ModuleManifest(
            module_id="core",
            version="1.0.0",
            commands=("status", "run"),
            capabilities=("observe",),
            dependencies=("storage", "logging"),
            description="Core runtime module.",
        )
        self.assertEqual(module.commands, ("run", "status"))
        self.assertEqual(module.dependencies, ("logging", "storage"))
        raw = module.to_dict()
        self.assertEqual(ModuleManifest.from_dict(raw), module)
        self.assertEqual(contract_from_dict(raw), module)

    def test_module_rejects_self_dependency_and_duplicate_entries(self):
        invalid = [
            {"dependencies": ["core", "storage"]},
            {"dependencies": ["storage", "storage"]},
            {"commands": ["run", "run"]},
            {"commands": "run"},
            {"capabilities": ["bad cap"]},
            {"module_id": ""},
            {"description": "x" * 513},
        ]
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RuntimeContractError):
                    make_module(**overrides)

    def test_manifest_declarations_do_not_accept_entrypoints_or_paths(self):
        raw = make_agent().to_dict()
        raw["entrypoint"] = "evil.py"
        with self.assertRaises(RuntimeContractError) as caught:
            AgentSpec.from_dict(raw)
        self.assertIn("unknown fields", str(caught.exception))
        raw = make_module().to_dict()
        raw["path"] = "/tmp/evil.py"
        with self.assertRaises(RuntimeContractError) as caught:
            ModuleManifest.from_dict(raw)
        self.assertIn("unknown fields", str(caught.exception))

    def test_agent_and_module_are_frozen(self):
        with self.assertRaises(FrozenInstanceError):
            make_agent().name = "Other"
        with self.assertRaises(FrozenInstanceError):
            make_module().module_id = "other"


class KnowledgeRefTests(unittest.TestCase):
    def test_knowledge_ref_all_kinds_and_roundtrip(self):
        for kind in sorted(KNOWLEDGE_KINDS):
            with self.subTest(kind=kind):
                ref = make_knowledge(kind=kind)
                self.assertEqual(KnowledgeRef.from_dict(ref.to_dict()), ref)
                self.assertEqual(contract_from_dict(ref.to_dict()), ref)
                self.assertIs(ref.assert_for_mission("mission-001"), ref)

    def test_knowledge_ref_rejects_missing_invalid_or_leaky_pointers(self):
        invalid = [
            {"ref_id": ""},
            {"kind": "file"},
            {"kind": None},
            {"sha256": "A" * 64},
            {"sha256": "a" * 63},
            {"sha256": "g" * 64},
            {"sha256": 123},
            {"mission_id": "../mission"},
            {"source": "../outside/artifact"},
            {"source": "/etc/passwd"},
            {"label": BEARER_SECRET},
            {"label": None},
            {"label": "x" * 257},
        ]
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RuntimeContractError):
                    make_knowledge(**overrides)

    def test_knowledge_ref_mission_binding(self):
        ref = make_knowledge()
        self.assertEqual(ref.mission_id, "mission-001")
        with self.assertRaises(RuntimeContractError) as caught:
            ref.assert_for_mission("mission-002")
        self.assertIn("mission mismatch", str(caught.exception))
        with self.assertRaises(RuntimeContractError):
            ref.assert_for_mission("../mission")

    def test_knowledge_ref_optional_defaults_and_frozen(self):
        ref = KnowledgeRef(
            ref_id="finding-001",
            kind="finding",
            sha256=SHA256,
            mission_id="mission-001",
        )
        self.assertEqual(ref.source, "")
        self.assertEqual(ref.label, "")
        self.assertEqual(KnowledgeRef.from_dict(ref.to_dict()), ref)
        with self.assertRaises(FrozenInstanceError):
            ref.label = "other"


class ContractEnvelopeTests(unittest.TestCase):
    def test_all_contracts_roundtrip_through_factory_and_digest(self):
        contracts = [
            make_actor(),
            make_context(),
            make_lease(),
            make_agent(),
            make_module(),
            make_knowledge(),
        ]
        for contract in contracts:
            with self.subTest(contract=type(contract).__name__):
                raw = contract.to_dict()
                self.assertEqual(raw["contract"], type(contract).__name__)
                self.assertEqual(raw["schema_version"], CONTRACT_SCHEMA_VERSION)
                self.assertEqual(type(contract).from_dict(raw), contract)
                self.assertEqual(contract_from_dict(raw), contract)
                encoded = canonical_json(contract)
                self.assertEqual(contract.canonical_json(), encoded)
                self.assertEqual(
                    contract_digest(contract),
                    "sha256:" + hashlib.sha256(encoded).hexdigest(),
                )

    def test_canonical_json_roundtrips_through_json_parser(self):
        contracts = [
            make_actor(),
            make_context(),
            make_lease(),
            make_agent(),
            make_module(),
            make_knowledge(),
        ]
        for contract in contracts:
            with self.subTest(contract=type(contract).__name__):
                decoded = json.loads(contract.canonical_json().decode("utf-8"))
                self.assertEqual(contract_from_dict(decoded), contract)

    def test_envelope_rejects_missing_unknown_and_wrong_metadata(self):
        base = make_actor().to_dict()
        unknown_cases = []
        unknown_cases.append({**base, "extra": "x"})
        missing = dict(base)
        missing.pop("actor_id")
        unknown_cases.append(missing)
        unknown_cases.append({**base, "contract": "ExecutionContext"})
        unknown_cases.append({**base, "schema_version": "9.9"})
        unknown_cases.append([("actor_id", "x")])
        unknown_cases.append({**base, 1: "bad-key"})
        for raw in unknown_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(RuntimeContractError):
                    ActorRef.from_dict(raw)

    def test_factory_and_canonical_json_reject_non_contracts(self):
        for raw in (
            None,
            [],
            {},
            {"contract": "Unknown", "schema_version": "1.0"},
            {"contract": 1, "schema_version": "1.0"},
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(RuntimeContractError):
                    contract_from_dict(raw)
        with self.assertRaises(RuntimeContractError):
            canonical_json({"contract": "ActorRef"})
        with self.assertRaises(RuntimeContractError):
            contract_digest(RuntimeContract())


if __name__ == "__main__":
    unittest.main()
