#!/usr/bin/env python3
"""Immutable module-to-command bindings over already registered command specs.

Bindings are metadata validation only: they never import modules, load paths,
execute entrypoints, register handlers, or grant authority. Command handlers
remain the explicit ``CommandSpec`` values composed in application code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from command_service import CommandRegistry, CommandSpec
from module_registry import ModuleRegistry


MAX_BINDINGS = 1024
MAX_IDENTIFIER_LENGTH = 128
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]*$")


class ModuleBindingError(ValueError):
    """Base error for invalid module command bindings."""

    code = "module_binding_invalid"


class ModuleBindingValidationError(ModuleBindingError):
    """Raised when module command bindings are unknown, missing, or ambiguous."""

    code = "module_binding_validation_failed"


def _require_identifier(value: Any, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > MAX_IDENTIFIER_LENGTH
        or _IDENTIFIER_RE.fullmatch(value) is None
    ):
        raise ModuleBindingError(f"{label} must be a canonical identifier")
    return value


@dataclass(frozen=True)
class BindingDescriptor:
    """Declarative association from one module to one declared command name."""

    module_id: str
    command: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "module_id", _require_identifier(self.module_id, "module_id")
        )
        object.__setattr__(
            self, "command", _require_identifier(self.command, "command")
        )

    def to_dict(self) -> Dict[str, str]:
        return {"module_id": self.module_id, "command": self.command}


@dataclass(frozen=True)
class ModuleCommandBinding:
    """Immutable binding between a module and an existing ``CommandSpec``."""

    module_id: str
    spec: CommandSpec

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "module_id", _require_identifier(self.module_id, "module_id")
        )
        if not isinstance(self.spec, CommandSpec):
            raise ModuleBindingError("binding spec must be a CommandSpec")

    @property
    def descriptor(self) -> BindingDescriptor:
        return BindingDescriptor(self.module_id, self.spec.name)


def _iter_bounded(
    values: Any,
    *,
    label: str,
    limit: int,
) -> Tuple[Any, ...]:
    if values is None or isinstance(values, (str, bytes)):
        raise ModuleBindingValidationError(
            f"{label} must be an iterable"
        )
    try:
        iterator = iter(values)
    except TypeError as exc:
        raise ModuleBindingValidationError(f"{label} must be an iterable") from exc
    items = []
    for index in range(limit + 1):
        try:
            item = next(iterator)
        except StopIteration:
            break
        except Exception as exc:
            raise ModuleBindingValidationError(
                f"{label} iteration failed"
            ) from exc
        if index >= limit:
            raise ModuleBindingValidationError(f"too many {label} entries")
        items.append(item)
    return tuple(items)


def _normalize_descriptors(
    module_registry: ModuleRegistry,
    plan: Iterable[BindingDescriptor],
) -> Tuple[BindingDescriptor, ...]:
    if not isinstance(module_registry, ModuleRegistry):
        raise ModuleBindingValidationError(
            "module registry must be a ModuleRegistry"
        )
    descriptors = _iter_bounded(
        plan,
        label="binding plan",
        limit=MAX_BINDINGS,
    )
    bound_commands = set()
    normalized = []
    for descriptor in descriptors:
        if not isinstance(descriptor, BindingDescriptor):
            raise ModuleBindingValidationError(
                "binding plan entries must be BindingDescriptor values"
            )
        if module_registry.get_module(descriptor.module_id) is None:
            raise ModuleBindingValidationError(
                "binding plan references an unknown module"
            )
        owner = module_registry.get_command_owner(descriptor.command)
        if owner is None:
            raise ModuleBindingValidationError(
                "binding plan references a command not declared by a module"
            )
        if owner != descriptor.module_id:
            raise ModuleBindingValidationError(
                "binding plan assigns a command to a module that does not declare it"
            )
        if descriptor.command in bound_commands:
            raise ModuleBindingValidationError(
                "binding plan contains a duplicate command binding"
            )
        bound_commands.add(descriptor.command)
        normalized.append(descriptor)
    missing = [
        command
        for command in module_registry.commands()
        if command not in bound_commands
    ]
    if missing:
        raise ModuleBindingValidationError(
            "binding plan is missing declared commands: " + ", ".join(missing)
        )
    return tuple(
        sorted(normalized, key=lambda item: (item.module_id, item.command))
    )


DEFAULT_BINDING_PLAN: Tuple[BindingDescriptor, ...] = (
    BindingDescriptor("mission-core", "branch.resume"),
)


def validate_binding_plan(
    module_registry: ModuleRegistry,
    plan: Iterable[BindingDescriptor] = DEFAULT_BINDING_PLAN,
) -> Tuple[BindingDescriptor, ...]:
    """Validate and deterministically normalize a descriptor-only plan."""
    return _normalize_descriptors(module_registry, plan)


class ModuleBindingRegistry:
    """Immutable, exhaustive map of module commands to bound ``CommandSpec``s."""

    def __init__(
        self,
        module_registry: ModuleRegistry,
        bindings: Iterable[ModuleCommandBinding] = (),
    ):
        if not isinstance(module_registry, ModuleRegistry):
            raise ModuleBindingValidationError(
                "module registry must be a ModuleRegistry"
            )
        entries = _iter_bounded(
            bindings,
            label="binding",
            limit=MAX_BINDINGS,
        )
        raw_pairs = []
        for entry in entries:
            if not isinstance(entry, ModuleCommandBinding):
                raise ModuleBindingValidationError(
                    "binding entries must be ModuleCommandBinding values"
                )
            raw_pairs.append((entry.descriptor, entry.spec))
        descriptors = _normalize_descriptors(
            module_registry,
            tuple(descriptor for descriptor, _spec in raw_pairs),
        )
        by_descriptor = {
            (descriptor.module_id, descriptor.command): spec
            for descriptor, spec in raw_pairs
        }
        ordered = tuple(
            ModuleCommandBinding(
                descriptor.module_id,
                by_descriptor[(descriptor.module_id, descriptor.command)],
            )
            for descriptor in descriptors
        )
        by_command = {binding.spec.name: binding for binding in ordered}
        by_module: Dict[str, list[ModuleCommandBinding]] = {}
        for binding in ordered:
            by_module.setdefault(binding.module_id, []).append(binding)

        self._descriptors = descriptors
        self._bindings = ordered
        self._by_command: Mapping[str, ModuleCommandBinding] = (
            MappingProxyType(by_command)
        )
        self._by_module: Mapping[str, Tuple[ModuleCommandBinding, ...]] = (
            MappingProxyType(
                {
                    module_id: tuple(module_bindings)
                    for module_id, module_bindings in by_module.items()
                }
            )
        )

    def descriptors(self) -> Tuple[BindingDescriptor, ...]:
        return self._descriptors

    def bindings(self) -> Tuple[ModuleCommandBinding, ...]:
        return self._bindings

    def commands(self) -> Tuple[str, ...]:
        return tuple(binding.spec.name for binding in self._bindings)

    def specs(self) -> Tuple[CommandSpec, ...]:
        return tuple(binding.spec for binding in self._bindings)

    def get(self, command: Any) -> Optional[ModuleCommandBinding]:
        if type(command) is not str:
            return None
        return self._by_command.get(command)

    def get_module_bindings(
        self,
        module_id: Any,
    ) -> Tuple[ModuleCommandBinding, ...]:
        if type(module_id) is not str:
            return ()
        return self._by_module.get(module_id, ())

    def command_registry(self) -> CommandRegistry:
        return CommandRegistry(self.specs())

    def __contains__(self, command: object) -> bool:
        return type(command) is str and command in self._by_command

    def __len__(self) -> int:
        return len(self._bindings)


def _empty_bindings_projection() -> Dict[str, Any]:
    return {"status": "error", "total": 0, "items": []}


def inspect_module_bindings_readonly(
    module_registry: ModuleRegistry,
    plan: Iterable[BindingDescriptor] = DEFAULT_BINDING_PLAN,
) -> Dict[str, Any]:
    """Project validated bindings without I/O, registration, or mutation."""
    try:
        descriptors = validate_binding_plan(module_registry, plan)
    except ModuleBindingError as exc:
        message = f"module binding integrity error: {exc}"
        if len(message) > 500:
            message = message[:499] + "…"
        return {
            "bindings": _empty_bindings_projection(),
            "errors": [
                {
                    "section": "bindings",
                    "severity": "error",
                    "message": message,
                }
            ],
        }
    except Exception as exc:
        return {
            "bindings": _empty_bindings_projection(),
            "errors": [
                {
                    "section": "bindings",
                    "severity": "error",
                    "message": (
                        "module binding projection failed: "
                        f"{type(exc).__name__}"
                    ),
                }
            ],
        }
    return {
        "bindings": {
            "status": "ok",
            "total": len(descriptors),
            "items": [descriptor.to_dict() for descriptor in descriptors],
        },
        "errors": [],
    }


__all__ = [
    "BindingDescriptor",
    "DEFAULT_BINDING_PLAN",
    "MAX_BINDINGS",
    "ModuleBindingError",
    "ModuleBindingRegistry",
    "ModuleBindingValidationError",
    "ModuleCommandBinding",
    "inspect_module_bindings_readonly",
    "validate_binding_plan",
]
