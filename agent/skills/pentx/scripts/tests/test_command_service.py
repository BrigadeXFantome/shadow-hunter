#!/usr/bin/env python3
import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from command_service import (
    CommandAuthorizationError,
    CommandField,
    CommandIdempotencyError,
    CommandIntegrityError,
    CommandLeaseError,
    CommandRegistry,
    CommandRegistryError,
    CommandResultError,
    CommandService,
    CommandSpec,
    CommandValidationError,
    UnknownCommandError,
    inspect_command_runtime_readonly,
)
from runtime_contracts import ActorRef, ExecutionContext


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class CommandServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mission_dir = self.root / "mission"
        self.clock = Clock()
        self.calls = []

    def actor(self, actor_id="operator-alice", kind="operator"):
        return ActorRef(actor_id, kind)

    def context(self, request_id="req-1", *, kind="operator", branch="main"):
        return ExecutionContext(
            request_id=request_id,
            mission_id="mission-1",
            branch_id=branch,
            actor=self.actor(kind=kind),
        )

    def service(self, handler=None, *, fields=("reason",)):
        if handler is None:
            def handler(context, payload):
                self.calls.append(dict(payload))
                return {"ok": payload.get("reason", "")}

        registry = CommandRegistry([
            CommandSpec(
                "demo.run",
                handler,
                fields=tuple(CommandField(name) for name in fields),
                allowed_actor_kinds=("operator",),
                requires_lease=True,
            )
        ])
        return CommandService(
            self.mission_dir,
            mission_id="mission-1",
            registry=registry,
            clock=self.clock,
        )

    def test_registry_is_closed_and_rejects_bad_specs(self):
        spec = CommandSpec("demo.run", lambda c, p: {})
        registry = CommandRegistry([spec])
        self.assertIs(registry.get("demo.run"), spec)
        self.assertIsNone(registry.get("missing"))
        self.assertFalse(hasattr(registry, "register"))
        with self.assertRaises(CommandRegistryError):
            CommandRegistry([spec, CommandSpec("demo.run", lambda c, p: {})])
        with self.assertRaises(CommandRegistryError):
            CommandSpec("demo.bad", "not-callable")
        with self.assertRaises(CommandRegistryError):
            CommandSpec("secret_token", lambda c, p: {})
        with self.assertRaises(CommandRegistryError):
            CommandSpec("demo.run", lambda c, p: {}, fields=(CommandField("token"),))

    def test_happy_path_replay_and_durable_projection(self):
        service = self.service()
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        first = service.execute("demo.run", {"reason": "hello"}, context, lease=lease)
        self.assertEqual(first.result, {"ok": "hello"})
        self.assertFalse(first.replayed)
        self.assertTrue(first.result_digest.startswith("sha256:"))
        second = service.execute("demo.run", {"reason": "hello"}, context, lease=lease)
        self.assertTrue(second.replayed)
        self.assertEqual(second.result, first.result)
        self.assertEqual(len(self.calls), 1)

        projection = inspect_command_runtime_readonly(
            self.mission_dir, mission_id="mission-1", now=self.clock.now
        )
        self.assertEqual(projection["errors"], [])
        self.assertEqual(projection["commands"]["status"], "ok")
        self.assertEqual(projection["commands"]["completed"], 1)
        self.assertEqual(projection["commands"]["recent"][0]["status"], "succeeded")
        self.assertEqual(projection["leases"]["status"], "ok")
        self.assertEqual(projection["leases"]["active"][0]["fencing"], "mission-1:main:1")

    def test_validation_failure_writes_nothing(self):
        service = self.service()
        context = self.context()
        with self.assertRaises(CommandValidationError):
            service.execute("demo.run", {"reason": "x", "extra": 1}, context)
        with self.assertRaises(CommandValidationError):
            service.execute("demo.run", {"reason": ""}, context)
        with self.assertRaises(UnknownCommandError):
            service.execute("demo.unknown", {"reason": "x"}, context)
        self.assertFalse(self.mission_dir.exists())

    def test_lease_required_and_authorization_checked_before_audit(self):
        service = self.service()
        operator = self.context()
        with self.assertRaises(CommandLeaseError):
            service.execute("demo.run", {"reason": "x"}, operator)
        agent = self.context("req-agent", kind="agent")
        agent_lease = service.acquire_lease("main", agent.actor)
        with self.assertRaises(CommandAuthorizationError):
            service.execute("demo.run", {"reason": "x"}, agent, lease=agent_lease)
        self.assertFalse((self.mission_dir / "commands.jsonl").exists())
        self.assertEqual(self.calls, [])

    def test_idempotency_conflict_and_payload_requirement(self):
        service = self.service()
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        service.execute("demo.run", {"reason": "one"}, context, lease=lease)
        with self.assertRaises(CommandIdempotencyError):
            service.execute("demo.run", {"reason": "two"}, context, lease=lease)
        self.assertEqual(len(self.calls), 1)

    def test_handler_failure_is_audited_without_raw_message(self):
        def handler(context, payload):
            raise RuntimeError("boom sk-live-secret should not leak")

        service = self.service(handler)
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        with self.assertRaises(Exception) as caught:
            service.execute("demo.run", {"reason": "x"}, context, lease=lease)
        self.assertEqual(getattr(caught.exception, "code", ""), "handler_error")
        self.assertNotIn("sk-live-secret", str(caught.exception))
        audit = (self.mission_dir / "commands.jsonl").read_text()
        self.assertNotIn("sk-live-secret", audit)
        self.assertIn("command_failed", audit)
        projection = inspect_command_runtime_readonly(self.mission_dir, now=self.clock.now)
        self.assertEqual(projection["commands"]["failed"], 1)
        with self.assertRaises(CommandIdempotencyError):
            service.execute("demo.run", {"reason": "x"}, context, lease=lease)

    def test_invalid_handler_result_fails_closed(self):
        service = self.service(lambda c, p: {"bad": object()})
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        with self.assertRaises(CommandResultError):
            service.execute("demo.run", {"reason": "x"}, context, lease=lease)
        projection = inspect_command_runtime_readonly(self.mission_dir, now=self.clock.now)
        self.assertEqual(projection["commands"]["failed"], 1)
        self.assertEqual(projection["commands"]["recent"][0]["error_code"], "invalid_result")

    def test_payload_and_context_secrets_rejected(self):
        service = self.service(fields=("reason",))
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        with self.assertRaises(CommandValidationError):
            service.execute(
                "demo.run", {"reason": "api_key=sk-live-secret123"}, context, lease=lease
            )
        self.assertFalse((self.mission_dir / "commands.jsonl").exists())

    def test_lease_lifecycle_epoch_conflict_release_and_forgery(self):
        service = self.service()
        actor = self.actor()
        lease1 = service.acquire_lease("main", actor)
        self.assertEqual(lease1.epoch, 1)
        with self.assertRaises(CommandLeaseError) as conflict:
            service.acquire_lease("main", actor)
        self.assertEqual(conflict.exception.code, "lease_conflict")
        other = self.actor("operator-bob")
        with self.assertRaises(CommandLeaseError):
            service.release_lease(lease1, other)
        service.release_lease(lease1, actor)
        with self.assertRaises(CommandLeaseError):
            service.execute("demo.run", {"reason": "x"}, self.context(), lease=lease1)
        lease2 = service.acquire_lease("main", actor)
        self.assertEqual(lease2.epoch, 2)
        self.assertEqual(lease2.fencing_token, "mission-1:main:2")

    def test_expired_lease_cannot_execute_and_new_epoch_can(self):
        service = self.service()
        actor = self.actor()
        lease1 = service.acquire_lease("main", actor, ttl_seconds=60)
        self.clock.now += timedelta(seconds=60)
        with self.assertRaises(CommandLeaseError):
            service.execute("demo.run", {"reason": "x"}, self.context(), lease=lease1)
        lease2 = service.acquire_lease("main", actor)
        self.assertEqual(lease2.epoch, 2)
        result = service.execute("demo.run", {"reason": "x"}, self.context(), lease=lease2)
        self.assertFalse(result.replayed)

    def test_tampered_audit_fails_integrity_and_projection_is_readonly(self):
        service = self.service()
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        service.execute("demo.run", {"reason": "x"}, context, lease=lease)
        before = {
            str(p.relative_to(self.mission_dir)): p.read_bytes()
            for p in self.mission_dir.rglob("*")
            if p.is_file()
        }
        projection = inspect_command_runtime_readonly(
            self.mission_dir, mission_id="mission-1", now=self.clock.now
        )
        after = {
            str(p.relative_to(self.mission_dir)): p.read_bytes()
            for p in self.mission_dir.rglob("*")
            if p.is_file()
        }
        self.assertEqual(before, after)
        self.assertEqual(projection["errors"], [])

        path = self.mission_dir / "commands.jsonl"
        lines = path.read_text().splitlines()
        event = json.loads(lines[0])
        event["timestamp"] = "2026-12-24T12:00:01Z"
        lines[0] = json.dumps(event, separators=(",", ":"), sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        inspected = inspect_command_runtime_readonly(self.mission_dir, now=self.clock.now)
        self.assertEqual(inspected["commands"]["status"], "error")
        self.assertEqual(inspected["errors"][0]["section"], "commands")
        with self.assertRaises(CommandIntegrityError):
            service.execute("demo.run", {"reason": "y"}, self.context("req-2"), lease=lease)

    def test_base_exception_leaves_in_progress_and_blocks_retry(self):
        def crash(context, payload):
            raise KeyboardInterrupt()

        service = self.service(crash)
        context = self.context()
        lease = service.acquire_lease("main", context.actor)
        with self.assertRaises(KeyboardInterrupt):
            service.execute("demo.run", {"reason": "x"}, context, lease=lease)
        projection = inspect_command_runtime_readonly(
            self.mission_dir, mission_id="mission-1", now=self.clock.now
        )
        self.assertEqual(projection["commands"]["in_progress"], 1)
        with self.assertRaises(CommandIdempotencyError):
            service.execute("demo.run", {"reason": "x"}, context, lease=lease)


if __name__ == "__main__":
    unittest.main()
