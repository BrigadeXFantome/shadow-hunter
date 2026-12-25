#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from command_service import CommandRegistry, CommandSpec
from module_registry import (
    DEFAULT_MODULE_CATALOG_PATH,
    MAX_AGENTS,
    MAX_MODULES,
    MODULE_CATALOG_SCHEMA_VERSION,
    CommandRegistryCoherenceError,
    ModuleCatalogLoadError,
    ModuleRegistry,
    ModuleRegistryError,
    ModuleRegistryValidationError,
    clear_module_registry_cache,
    inspect_module_registry_readonly,
    load_module_registry,
    project_module_registry,
)
from runtime_contracts import AgentSpec, ModuleManifest

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def module_payload(**overrides):
    values = {
        "module_id": "core",
        "version": "1.0.0",
        "commands": ("run",),
        "capabilities": ("observe",),
        "dependencies": (),
        "description": "Core module.",
    }
    values.update(overrides)
    return ModuleManifest(**values).to_dict()


def agent_payload(**overrides):
    values = {
        "agent_id": "planner",
        "name": "Planner Agent",
        "version": "1.0.0",
        "capabilities": ("plan",),
        "module_ids": ("core",),
        "description": "Plans only.",
    }
    values.update(overrides)
    return AgentSpec(**values).to_dict()


def catalog_payload(*, modules=None, agents=None):
    return {
        "schema_version": MODULE_CATALOG_SCHEMA_VERSION,
        "modules": (
            [module_payload()] if modules is None else list(modules)
        ),
        "agents": [agent_payload()] if agents is None else list(agents),
    }


def command(name):
    return CommandSpec(name, lambda context, payload: {})


class ModuleRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write_catalog(self, payload, name="modules.json"):
        path = self.root / name
        if isinstance(payload, str):
            path.write_text(payload, encoding="utf-8")
        elif isinstance(payload, bytes):
            path.write_bytes(payload)
        else:
            path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_default_catalog_is_declarative_and_deterministic(self):
        registry = load_module_registry()
        self.assertEqual(registry.module_ids(), ("mission-core",))
        self.assertEqual(registry.agent_ids(), ("mission-operator",))
        self.assertEqual(registry.commands(), ("branch.resume",))
        self.assertEqual(
            registry.get_command_owner("branch.resume"), "mission-core"
        )
        self.assertIsNone(registry.get_command_owner("missing"))
        self.assertIsNone(registry.get_command_owner(42))
        module = registry.get_module("mission-core")
        self.assertIsNotNone(module)
        self.assertEqual(module.commands, ("branch.resume",))
        self.assertIsNone(registry.get_module("missing"))
        self.assertIsNone(registry.get_module(42))
        agent = registry.get_agent("mission-operator")
        self.assertIsNotNone(agent)
        self.assertEqual(agent.module_ids, ("mission-core",))
        self.assertIsNone(registry.get_agent("missing"))
        self.assertIsNone(registry.get_agent(42))
        self.assertNotIn("entrypoint", registry.to_dict()["modules"][0])
        self.assertTrue(DEFAULT_MODULE_CATALOG_PATH.is_file())

    def test_registry_is_closed_immutable_and_sorted(self):
        zulu = ModuleManifest("zulu", "1.0.0", dependencies=("alpha",))
        alpha = ModuleManifest("alpha", "1.0.0", commands=("b", "a"))
        agent_b = AgentSpec("b", "B", "1.0.0", module_ids=("zulu",))
        agent_a = AgentSpec("a", "A", "1.0.0", module_ids=("alpha", "zulu"))
        registry = ModuleRegistry([zulu, alpha], [agent_b, agent_a])
        self.assertEqual(registry.module_ids(), ("alpha", "zulu"))
        self.assertEqual(registry.agent_ids(), ("a", "b"))
        self.assertEqual(
            [item.module_id for item in registry.modules()], ["alpha", "zulu"]
        )
        self.assertEqual(
            [item.agent_id for item in registry.agents()], ["a", "b"]
        )
        self.assertEqual(
            [item.module_id for item in registry.topological_modules()],
            ["alpha", "zulu"],
        )
        self.assertEqual(registry.commands(), ("a", "b"))
        self.assertEqual(dict(registry.command_owners()), {"a": "alpha", "b": "alpha"})
        self.assertFalse(hasattr(registry, "register"))
        with self.assertRaises(TypeError):
            registry._owners["c"] = "alpha"

    def test_constructor_rejects_invalid_collections_and_entries(self):
        invalid_pairs = [
            (None, ()),
            ("core", ()),
            (1, ()),
            ((), None),
            ((), "planner"),
            ((), 1),
            ([{}], ()),
            ((), [{}]),
        ]
        for modules, agents in invalid_pairs:
            with self.subTest(modules=modules, agents=agents):
                with self.assertRaises(ModuleRegistryError):
                    ModuleRegistry(modules, agents)
        with self.assertRaises(ModuleRegistryValidationError):
            ModuleRegistry(
                [ModuleManifest("a", "1", commands=("x",)),
                 ModuleManifest("a", "2")]
            )
        with self.assertRaises(ModuleRegistryValidationError):
            ModuleRegistry(
                [], [AgentSpec("a", "A", "1"), AgentSpec("a", "B", "1")]
            )

    def test_missing_dependencies_cycles_and_duplicate_commands_fail(self):
        with self.assertRaisesRegex(
            ModuleRegistryValidationError, "depends on unknown module"
        ):
            ModuleRegistry(
                [ModuleManifest("a", "1", dependencies=("missing",))]
            )
        with self.assertRaisesRegex(
            ModuleRegistryValidationError, "dependency cycle"
        ):
            ModuleRegistry(
                [
                    ModuleManifest("a", "1", dependencies=("b",)),
                    ModuleManifest("b", "1", dependencies=("a",)),
                ]
            )
        with self.assertRaisesRegex(
            ModuleRegistryValidationError, "duplicate command declaration"
        ):
            ModuleRegistry(
                [
                    ModuleManifest("a", "1", commands=("same",)),
                    ModuleManifest("b", "1", commands=("same",)),
                ]
            )
        with self.assertRaisesRegex(
            ModuleRegistryValidationError, "references unknown module"
        ):
            ModuleRegistry(
                [ModuleManifest("a", "1")],
                [AgentSpec("planner", "Planner", "1", module_ids=("missing",))],
            )

    def test_limits_reject_oversized_registries(self):
        module = ModuleManifest("a", "1")
        agent = AgentSpec("a", "A", "1")
        with self.assertRaisesRegex(
            ModuleRegistryValidationError, "too many module"
        ):
            ModuleRegistry([module] * (MAX_MODULES + 1))
        with self.assertRaisesRegex(
            ModuleRegistryValidationError, "too many agent"
        ):
            ModuleRegistry([], [agent] * (MAX_AGENTS + 1))

    def test_command_registry_coherence_requires_exact_match(self):
        registry = ModuleRegistry([ModuleManifest("core", "1", commands=("run",))])
        command_registry = CommandRegistry([command("run")])
        self.assertIs(
            registry.validate_command_registry(command_registry),
            command_registry,
        )
        with self.assertRaises(CommandRegistryCoherenceError) as missing:
            registry.validate_command_registry(CommandRegistry())
        self.assertIn("missing from CommandRegistry: run", str(missing.exception))
        with self.assertRaises(CommandRegistryCoherenceError) as extra:
            registry.validate_command_registry(
                CommandRegistry([command("run"), command("extra")])
            )
        self.assertIn("not declared by modules: extra", str(extra.exception))
        with self.assertRaises(CommandRegistryCoherenceError):
            registry.validate_command_registry(object())

    def test_from_dict_roundtrip_and_instance_passthrough(self):
        registry = ModuleRegistry.from_dict(catalog_payload())
        self.assertEqual(
            [item.module_id for item in registry.modules()], ["core"]
        )
        self.assertEqual(
            [item.agent_id for item in registry.agents()], ["planner"]
        )
        self.assertEqual(
            registry.to_dict(),
            {
                "schema_version": MODULE_CATALOG_SCHEMA_VERSION,
                "modules": [module_payload()],
                "agents": [agent_payload()],
            },
        )
        self.assertIs(ModuleRegistry.from_dict(registry), registry)

    def test_catalog_envelope_and_declarations_fail_closed(self):
        valid = catalog_payload()
        cases = []
        cases.append("not-an-object")
        cases.append({**valid, "extra": True})
        cases.append({"schema_version": "1.0", "modules": []})
        cases.append({**valid, "schema_version": "2.0"})
        cases.append({**valid, "modules": "core"})
        cases.append({**valid, "agents": {}})
        cases.append({1: "bad", **valid})
        cases.append({**valid, "modules": [{}]})
        cases.append({**valid, "agents": [{}]})
        cases.append(
            {**valid, "modules": [module_payload()] * (MAX_MODULES + 1)}
        )
        cases.append(
            {**valid, "agents": [agent_payload()] * (MAX_AGENTS + 1)}
        )
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ModuleCatalogLoadError):
                    ModuleRegistry.from_dict(payload)

    def test_catalog_rejects_secret_without_echoing_it(self):
        payload = catalog_payload()
        payload["modules"][0]["description"] = AWS_KEY
        with self.assertRaises(ModuleCatalogLoadError) as caught:
            ModuleRegistry.from_dict(payload)
        self.assertNotIn(AWS_KEY, str(caught.exception))

    def test_strict_file_loader_rejects_io_utf8_duplicates_and_nonfinite(self):
        good = self.write_catalog(catalog_payload(), "good.json")
        loaded = load_module_registry(good)
        self.assertEqual(loaded.module_ids(), ("core",))

        with self.assertRaisesRegex(ModuleCatalogLoadError, "cannot read"):
            load_module_registry(self.root / "missing.json")
        bad_utf8 = self.write_catalog(b"\xff\xfe", "bad-utf8.json")
        with self.assertRaises(ModuleCatalogLoadError):
            load_module_registry(bad_utf8)
        bad_json = self.write_catalog("{not json", "bad-json.json")
        with self.assertRaises(ModuleCatalogLoadError):
            load_module_registry(bad_json)
        duplicate = self.write_catalog(
            '{"schema_version":"1.0","schema_version":"1.0",'
            '"modules":[],"agents":[]}',
            "duplicate.json",
        )
        with self.assertRaises(ModuleCatalogLoadError):
            load_module_registry(duplicate)
        nonfinite = self.write_catalog(
            '{"schema_version":"1.0","modules":[NaN],"agents":[]}',
            "nonfinite.json",
        )
        with self.assertRaises(ModuleCatalogLoadError):
            load_module_registry(nonfinite)
        oversized = self.write_catalog(
            b" " * (262_144 + 1), "oversized.json"
        )
        with self.assertRaisesRegex(ModuleCatalogLoadError, "too large"):
            load_module_registry(oversized)

    def test_default_loader_is_cached_until_cleared(self):
        clear_module_registry_cache()
        first = load_module_registry()
        second = load_module_registry()
        self.assertIs(first, second)
        clear_module_registry_cache()
        third = load_module_registry()
        self.assertIsNot(first, third)

    def test_readonly_inspection_projects_modules_agents_and_errors(self):
        registry = ModuleRegistry([ModuleManifest("core", "1")])
        self.assertEqual(
            project_module_registry(registry),
            {
                "modules": {
                    "status": "ok",
                    "total": 1,
                    "items": [ModuleManifest("core", "1").to_dict()],
                },
                "agents": {"status": "ok", "total": 0, "items": []},
            },
        )
        with self.assertRaises(ModuleRegistryValidationError):
            project_module_registry(object())
        good = self.write_catalog(catalog_payload(), "inspect-good.json")
        before = good.read_bytes()
        projection = inspect_module_registry_readonly(good)
        self.assertEqual(good.read_bytes(), before)
        self.assertEqual(projection["errors"], [])
        self.assertEqual(projection["modules"]["status"], "ok")
        self.assertEqual(projection["modules"]["total"], 1)
        self.assertEqual(
            projection["modules"]["items"][0]["module_id"], "core"
        )
        self.assertEqual(projection["agents"]["status"], "ok")
        self.assertEqual(projection["agents"]["total"], 1)
        self.assertEqual(
            projection["agents"]["items"][0]["agent_id"], "planner"
        )

        bad = self.write_catalog(
            {"schema_version": "9.9", "modules": [], "agents": []},
            "inspect-bad.json",
        )
        failed = inspect_module_registry_readonly(bad)
        self.assertEqual(failed["modules"]["status"], "error")
        self.assertEqual(failed["agents"]["status"], "error")
        self.assertEqual(failed["modules"]["total"], 0)
        self.assertEqual(failed["agents"]["items"], [])
        self.assertEqual(failed["errors"][0]["section"], "modules")
        self.assertEqual(failed["errors"][0]["severity"], "error")
        self.assertIn("integrity error", failed["errors"][0]["message"])


if __name__ == "__main__":
    unittest.main()
