#!/usr/bin/env python3
import ast
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import module_bindings
from command_service import CommandRegistry, CommandSpec
from module_bindings import (
    DEFAULT_BINDING_PLAN,
    MAX_BINDINGS,
    BindingDescriptor,
    ModuleBindingError,
    ModuleBindingRegistry,
    ModuleBindingValidationError,
    ModuleCommandBinding,
    inspect_module_bindings_readonly,
    validate_binding_plan,
)
from module_registry import ModuleRegistry, load_module_registry
from runtime_contracts import ModuleManifest

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def command(name):
    return CommandSpec(name, lambda context, payload: {})


def bound(module_id, spec):
    return ModuleCommandBinding(module_id, spec)


def descriptor(module_id, command_name):
    return BindingDescriptor(module_id, command_name)


class ModuleBindingsTests(unittest.TestCase):
    def make_registry(self):
        return ModuleRegistry(
            [
                ModuleManifest("beta", "1", commands=("scan",)),
                ModuleManifest("alpha", "1", commands=("status", "run")),
            ]
        )

    def valid_plan(self):
        return (
            descriptor("beta", "scan"),
            descriptor("alpha", "status"),
            descriptor("alpha", "run"),
        )

    def test_default_plan_matches_catalog_and_builds_pilot_binding(self):
        registry = load_module_registry()
        self.assertEqual(
            DEFAULT_BINDING_PLAN,
            (BindingDescriptor("mission-core", "branch.resume"),),
        )
        self.assertEqual(validate_binding_plan(registry), DEFAULT_BINDING_PLAN)
        spec = command("branch.resume")
        bindings = ModuleBindingRegistry(
            registry,
            (ModuleCommandBinding("mission-core", spec),),
        )
        self.assertEqual(bindings.descriptors(), DEFAULT_BINDING_PLAN)
        self.assertEqual(bindings.commands(), ("branch.resume",))
        self.assertEqual(bindings.specs(), (spec,))
        self.assertEqual(
            inspect_module_bindings_readonly(registry),
            {
                "bindings": {
                    "status": "ok",
                    "total": 1,
                    "items": [
                        {
                            "module_id": "mission-core",
                            "command": "branch.resume",
                        }
                    ],
                },
                "errors": [],
            },
        )

    def test_registry_exposes_exact_immutable_sorted_bindings(self):
        module_registry = self.make_registry()
        spec_a = command("run")
        spec_b = command("status")
        spec_c = command("scan")
        bindings = ModuleBindingRegistry(
            module_registry,
            (
                bound("beta", spec_c),
                bound("alpha", spec_b),
                bound("alpha", spec_a),
            ),
        )
        self.assertEqual(
            bindings.descriptors(),
            (
                descriptor("alpha", "run"),
                descriptor("alpha", "status"),
                descriptor("beta", "scan"),
            ),
        )
        self.assertEqual(
            [(item.module_id, item.spec.name) for item in bindings.bindings()],
            [
                ("alpha", "run"),
                ("alpha", "status"),
                ("beta", "scan"),
            ],
        )
        self.assertEqual(bindings.commands(), ("run", "status", "scan"))
        self.assertEqual(bindings.specs(), (spec_a, spec_b, spec_c))
        self.assertEqual(len(bindings), 3)
        self.assertIn("run", bindings)
        self.assertNotIn("missing", bindings)
        self.assertNotIn(42, bindings)
        resolved = bindings.get("run")
        self.assertIsNotNone(resolved)
        self.assertIs(resolved.spec, spec_a)
        self.assertIsNone(bindings.get("missing"))
        self.assertIsNone(bindings.get(42))
        self.assertEqual(
            [item.spec.name for item in bindings.get_module_bindings("alpha")],
            ["run", "status"],
        )
        self.assertEqual(bindings.get_module_bindings("missing"), ())
        self.assertEqual(bindings.get_module_bindings(42), ())
        self.assertFalse(hasattr(bindings, "register"))
        with self.assertRaises(TypeError):
            bindings._by_command["new"] = bound("alpha", command("new"))

        command_registry = bindings.command_registry()
        self.assertIsInstance(command_registry, CommandRegistry)
        self.assertEqual(command_registry.names(), ("run", "scan", "status"))
        self.assertIs(
            module_registry.validate_command_registry(command_registry),
            command_registry,
        )
        self.assertIs(command_registry.get("run"), spec_a)

        with self.assertRaises(FrozenInstanceError):
            resolved.module_id = "beta"
        self.assertEqual(
            ModuleCommandBinding("alpha", spec_a).descriptor,
            descriptor("alpha", "run"),
        )

    def test_empty_catalog_has_valid_empty_binding_registry(self):
        module_registry = ModuleRegistry([ModuleManifest("alpha", "1")])
        bindings = ModuleBindingRegistry(module_registry, ())
        self.assertEqual(bindings.descriptors(), ())
        self.assertEqual(bindings.commands(), ())
        projection = inspect_module_bindings_readonly(module_registry, ())
        self.assertEqual(
            projection["bindings"],
            {"status": "ok", "total": 0, "items": []},
        )
        self.assertEqual(projection["errors"], [])

    def test_descriptor_and_binding_values_fail_closed(self):
        spec = command("run")
        invalid_descriptors = [
            ("", "run"),
            ("core", ""),
            (None, "run"),
            ("core", None),
            (42, "run"),
            ("core", 42),
            ("bad space", "run"),
            ("../entry", "run"),
            ("core", "bad\ncommand"),
            ("core", "../../bin/sh"),
            ("a" * 129, "run"),
            ("core", "a" * 129),
        ]
        for module_id, name in invalid_descriptors:
            with self.subTest(module_id=module_id, name=name):
                with self.assertRaises(ModuleBindingError):
                    BindingDescriptor(module_id, name)
        with self.assertRaises(TypeError):
            BindingDescriptor("core", "run", "entrypoint")
        with self.assertRaises(TypeError):
            ModuleCommandBinding("core", spec, "path")

        invalid_bindings = [
            ("", spec),
            ("core", "not-a-spec"),
            ("core", None),
            (42, spec),
        ]
        for module_id, bad_spec in invalid_bindings:
            with self.subTest(module_id=module_id, bad_spec=bad_spec):
                with self.assertRaises(ModuleBindingError):
                    ModuleCommandBinding(module_id, bad_spec)

    def test_validation_rejects_unknown_extra_ambiguous_duplicate_and_missing(self):
        registry = self.make_registry()
        self.assertEqual(
            validate_binding_plan(registry, self.valid_plan()),
            (
                descriptor("alpha", "run"),
                descriptor("alpha", "status"),
                descriptor("beta", "scan"),
            ),
        )
        cases = [
            (
                (descriptor("ghost", "run"),) + self.valid_plan()[1:],
                "unknown module",
            ),
            (
                tuple(
                    descriptor("beta", "extra")
                    if item.command == "scan"
                    else item
                    for item in self.valid_plan()
                ),
                "not declared by a module",
            ),
            (
                (
                    descriptor("alpha", "status"),
                    descriptor("beta", "run"),
                    descriptor("beta", "scan"),
                ),
                "does not declare it",
            ),
            (
                (
                    descriptor("beta", "scan"),
                    descriptor("alpha", "run"),
                    descriptor("alpha", "run"),
                    descriptor("alpha", "status"),
                ),
                "duplicate command binding",
            ),
            (
                (
                    descriptor("alpha", "run"),
                    descriptor("beta", "scan"),
                ),
                "missing declared commands: status",
            ),
            (
                (descriptor("alpha", AWS_KEY),),
                "not declared by a module",
            ),
        ]
        for plan, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(
                    ModuleBindingValidationError, message
                ) as caught:
                    validate_binding_plan(registry, plan)
                self.assertNotIn(AWS_KEY, str(caught.exception))

    def test_plan_rejects_invalid_collections_limits_and_iteration_errors(self):
        registry = self.make_registry()
        for plan in (None, "not-a-plan", 42):
            with self.subTest(plan=plan):
                with self.assertRaisesRegex(
                    ModuleBindingValidationError, "must be an iterable"
                ):
                    validate_binding_plan(registry, plan)
        for plan in ([object()], [("alpha", "run")]):
            with self.subTest(plan=plan):
                with self.assertRaisesRegex(
                    ModuleBindingValidationError, "BindingDescriptor"
                ):
                    validate_binding_plan(registry, plan)
        too_many = tuple(
            descriptor("alpha", "run") for _ in range(MAX_BINDINGS + 1)
        )
        with self.assertRaisesRegex(
            ModuleBindingValidationError, "too many binding plan"
        ):
            validate_binding_plan(registry, too_many)

        def failing_plan():
            yield descriptor("alpha", "run")
            raise RuntimeError("do not leak this")

        with self.assertRaisesRegex(
            ModuleBindingValidationError, "iteration failed"
        ) as caught:
            validate_binding_plan(registry, failing_plan())
        self.assertNotIn("do not leak this", str(caught.exception))
        with self.assertRaisesRegex(
            ModuleBindingValidationError, "ModuleRegistry"
        ):
            validate_binding_plan(object(), self.valid_plan())

    def test_binding_registry_rejects_invalid_inputs_and_bad_assignments(self):
        registry = self.make_registry()
        spec = command("run")
        for invalid_registry in (None, object(), "registry"):
            with self.subTest(invalid_registry=invalid_registry):
                with self.assertRaisesRegex(
                    ModuleBindingValidationError, "ModuleRegistry"
                ):
                    ModuleBindingRegistry(invalid_registry, ())
        for invalid_bindings in (None, "bindings", 42):
            with self.subTest(invalid_bindings=invalid_bindings):
                with self.assertRaisesRegex(
                    ModuleBindingValidationError, "must be an iterable"
                ):
                    ModuleBindingRegistry(registry, invalid_bindings)
        for invalid_entry in ([object()], [("alpha", spec)]):
            with self.subTest(invalid_entry=invalid_entry):
                with self.assertRaisesRegex(
                    ModuleBindingValidationError, "ModuleCommandBinding"
                ):
                    ModuleBindingRegistry(registry, invalid_entry)
        too_many = (bound("alpha", spec),) * (MAX_BINDINGS + 1)
        with self.assertRaisesRegex(
            ModuleBindingValidationError, "too many binding"
        ):
            ModuleBindingRegistry(registry, too_many)

        def failing_bindings():
            yield bound("alpha", spec)
            raise RuntimeError("boom")

        with self.assertRaisesRegex(
            ModuleBindingValidationError, "iteration failed"
        ):
            ModuleBindingRegistry(registry, failing_bindings())

        with self.assertRaisesRegex(
            ModuleBindingValidationError, "does not declare it"
        ):
            ModuleBindingRegistry(
                registry, (bound("beta", spec),)
            )
        duplicate = command("run")
        with self.assertRaisesRegex(
            ModuleBindingValidationError, "duplicate command binding"
        ):
            ModuleBindingRegistry(
                registry,
                (
                    bound("alpha", spec),
                    bound("alpha", duplicate),
                    bound("alpha", command("status")),
                    bound("beta", command("scan")),
                ),
            )
        with self.assertRaisesRegex(
            ModuleBindingValidationError, "missing declared commands"
        ):
            ModuleBindingRegistry(registry, (bound("alpha", spec),))

    def test_readonly_inspection_reports_errors_without_untrusted_content(self):
        registry = self.make_registry()
        failed = inspect_module_bindings_readonly(registry, ())
        self.assertEqual(
            failed["bindings"],
            {"status": "error", "total": 0, "items": []},
        )
        self.assertEqual(len(failed["errors"]), 1)
        issue = failed["errors"][0]
        self.assertEqual(issue["section"], "bindings")
        self.assertEqual(issue["severity"], "error")
        self.assertIn("module binding integrity error", issue["message"])
        self.assertIn("missing declared commands", issue["message"])

        invalid_registry = inspect_module_bindings_readonly(None)
        self.assertEqual(invalid_registry["bindings"]["status"], "error")
        self.assertIn(
            "ModuleRegistry",
            invalid_registry["errors"][0]["message"],
        )

        with mock.patch(
            "module_bindings.validate_binding_plan",
            side_effect=ModuleBindingError("x" * 600),
        ):
            truncated = inspect_module_bindings_readonly(registry)
        self.assertLessEqual(len(truncated["errors"][0]["message"]), 500)
        self.assertTrue(truncated["errors"][0]["message"].endswith("…"))

        with mock.patch(
            "module_bindings.validate_binding_plan",
            side_effect=RuntimeError("secret-value"),
        ):
            unexpected = inspect_module_bindings_readonly(registry)
        self.assertEqual(
            unexpected["errors"][0]["message"],
            "module binding projection failed: RuntimeError",
        )
        self.assertNotIn("secret-value", str(unexpected))

    def test_module_has_no_dynamic_loading_or_execution_imports(self):
        source = Path(module_bindings.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                func = node.func
                name = (
                    func.id
                    if isinstance(func, ast.Name)
                    else func.attr
                    if isinstance(func, ast.Attribute)
                    else ""
                )
                self.assertNotIn(
                    name,
                    {
                        "__import__",
                        "eval",
                        "exec",
                        "import_module",
                        "popen",
                        "run",
                        "system",
                    },
                )
        self.assertEqual(
            imported,
            {
                "__future__",
                "command_service",
                "dataclasses",
                "module_registry",
                "re",
                "types",
                "typing",
            },
        )


if __name__ == "__main__":
    unittest.main()
