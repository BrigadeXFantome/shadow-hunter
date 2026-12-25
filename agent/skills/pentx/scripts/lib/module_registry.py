#!/usr/bin/env python3
"""Closed, declarative module and agent registry loaded from strict JSON."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Optional, Tuple

from command_service import CommandRegistry
from runtime_contracts import (
    AgentSpec,
    ModuleManifest,
    RuntimeContractError,
)


MODULE_CATALOG_SCHEMA_VERSION = "1.0"
DEFAULT_MODULE_CATALOG_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "modules.json"
)
MAX_MODULE_CATALOG_BYTES = 262_144
MAX_MODULES = 128
MAX_AGENTS = 128


class ModuleRegistryError(ValueError):
    """Base error for invalid or unavailable module registry data."""

    code = "module_registry_invalid"


class ModuleRegistryValidationError(ModuleRegistryError):
    """Raised when module or agent declarations are inconsistent."""

    code = "module_registry_validation_failed"


class ModuleCatalogLoadError(ModuleRegistryError):
    """Raised when the strict local module catalog cannot be loaded."""

    code = "module_catalog_load_failed"


class CommandRegistryCoherenceError(ModuleRegistryError):
    """Raised when declared module commands and CommandRegistry diverge."""

    code = "command_registry_incoherent"


def _strict_object(pairs: Iterable[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def _topological_order(
    by_id: Mapping[str, ModuleManifest],
) -> Tuple[str, ...]:
    pending = {
        module_id: set(manifest.dependencies)
        for module_id, manifest in by_id.items()
    }
    ordered = []
    while pending:
        ready = sorted(
            module_id
            for module_id, dependencies in pending.items()
            if not dependencies
        )
        if not ready:
            cycle = ", ".join(sorted(pending))
            raise ModuleRegistryValidationError(
                f"module dependency cycle detected among: {cycle}"
            )
        for module_id in ready:
            ordered.append(module_id)
            del pending[module_id]
        for dependencies in pending.values():
            dependencies.difference_update(ready)
    return tuple(ordered)


class ModuleRegistry:
    """Immutable registry of declarative modules, agents, and commands."""

    def __init__(
        self,
        modules: Iterable[ModuleManifest] = (),
        agents: Iterable[AgentSpec] = (),
    ):
        if modules is None or isinstance(modules, (str, bytes)):
            raise ModuleRegistryValidationError(
                "modules must be an iterable of ModuleManifest"
            )
        if agents is None or isinstance(agents, (str, bytes)):
            raise ModuleRegistryValidationError(
                "agents must be an iterable of AgentSpec"
            )
        try:
            module_items = tuple(modules)
            agent_items = tuple(agents)
        except TypeError as exc:
            raise ModuleRegistryValidationError(
                "modules and agents must be iterables"
            ) from exc
        if len(module_items) > MAX_MODULES:
            raise ModuleRegistryValidationError("too many module declarations")
        if len(agent_items) > MAX_AGENTS:
            raise ModuleRegistryValidationError("too many agent declarations")

        by_module: Dict[str, ModuleManifest] = {}
        for manifest in module_items:
            if not isinstance(manifest, ModuleManifest):
                raise ModuleRegistryValidationError(
                    "module entries must be ModuleManifest values"
                )
            if manifest.module_id in by_module:
                raise ModuleRegistryValidationError(
                    f"duplicate module_id in registry: {manifest.module_id}"
                )
            by_module[manifest.module_id] = manifest

        by_agent: Dict[str, AgentSpec] = {}
        for agent in agent_items:
            if not isinstance(agent, AgentSpec):
                raise ModuleRegistryValidationError(
                    "agent entries must be AgentSpec values"
                )
            if agent.agent_id in by_agent:
                raise ModuleRegistryValidationError(
                    f"duplicate agent_id in registry: {agent.agent_id}"
                )
            by_agent[agent.agent_id] = agent

        owners: Dict[str, str] = {}
        for module_id in sorted(by_module):
            manifest = by_module[module_id]
            for dependency in manifest.dependencies:
                if dependency not in by_module:
                    raise ModuleRegistryValidationError(
                        f"module {module_id} depends on unknown module: "
                        f"{dependency}"
                    )
            for command in manifest.commands:
                if command in owners:
                    raise ModuleRegistryValidationError(
                        f"duplicate command declaration: {command}"
                    )
                owners[command] = module_id

        for agent_id in sorted(by_agent):
            agent = by_agent[agent_id]
            for module_id in agent.module_ids:
                if module_id not in by_module:
                    raise ModuleRegistryValidationError(
                        f"agent {agent_id} references unknown module: "
                        f"{module_id}"
                    )

        order = _topological_order(by_module)
        self._modules = MappingProxyType(by_module)
        self._agents = MappingProxyType(by_agent)
        self._module_ids = tuple(sorted(by_module))
        self._agent_ids = tuple(sorted(by_agent))
        self._order = order
        self._owners = MappingProxyType(owners)
        self._commands = tuple(sorted(owners))

    @classmethod
    def from_dict(cls, raw: Any) -> "ModuleRegistry":
        if isinstance(raw, cls):
            return raw
        if not isinstance(raw, Mapping):
            raise ModuleCatalogLoadError("module catalog must be a JSON object")
        for key in raw:
            if type(key) is not str:
                raise ModuleCatalogLoadError(
                    "module catalog keys must be strings"
                )
        expected = {"schema_version", "modules", "agents"}
        unknown = sorted(set(raw) - expected)
        if unknown:
            raise ModuleCatalogLoadError(
                f"module catalog has unknown fields: {', '.join(unknown)}"
            )
        missing = sorted(expected - set(raw))
        if missing:
            raise ModuleCatalogLoadError(
                f"module catalog is missing fields: {', '.join(missing)}"
            )
        if raw["schema_version"] != MODULE_CATALOG_SCHEMA_VERSION:
            raise ModuleCatalogLoadError(
                "unsupported module catalog schema version"
            )

        raw_modules = raw["modules"]
        raw_agents = raw["agents"]
        if not isinstance(raw_modules, (list, tuple)):
            raise ModuleCatalogLoadError("modules must be a list")
        if not isinstance(raw_agents, (list, tuple)):
            raise ModuleCatalogLoadError("agents must be a list")
        if len(raw_modules) > MAX_MODULES:
            raise ModuleCatalogLoadError("too many module declarations")
        if len(raw_agents) > MAX_AGENTS:
            raise ModuleCatalogLoadError("too many agent declarations")

        modules = []
        for index, item in enumerate(raw_modules):
            try:
                modules.append(ModuleManifest.from_dict(item))
            except RuntimeContractError as exc:
                raise ModuleCatalogLoadError(
                    f"invalid module declaration at index {index}: {exc}"
                ) from exc
        agents = []
        for index, item in enumerate(raw_agents):
            try:
                agents.append(AgentSpec.from_dict(item))
            except RuntimeContractError as exc:
                raise ModuleCatalogLoadError(
                    f"invalid agent declaration at index {index}: {exc}"
                ) from exc
        return cls(modules, agents)

    @classmethod
    def from_path(cls, path: Optional[Any] = None) -> "ModuleRegistry":
        catalog_path = (
            DEFAULT_MODULE_CATALOG_PATH if path is None else Path(path)
        )
        try:
            raw = catalog_path.read_bytes()
        except OSError as exc:
            raise ModuleCatalogLoadError(
                "cannot read local module catalog"
            ) from exc
        if len(raw) > MAX_MODULE_CATALOG_BYTES:
            raise ModuleCatalogLoadError("local module catalog is too large")
        try:
            decoded = raw.decode("utf-8")
            payload = json.loads(
                decoded,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ModuleCatalogLoadError(
                "local module catalog is not strict UTF-8 JSON"
            ) from exc
        return cls.from_dict(payload)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": MODULE_CATALOG_SCHEMA_VERSION,
            "modules": [module.to_dict() for module in self.modules()],
            "agents": [agent.to_dict() for agent in self.agents()],
        }

    def module_ids(self) -> Tuple[str, ...]:
        return self._module_ids

    def agent_ids(self) -> Tuple[str, ...]:
        return self._agent_ids

    def modules(self) -> Tuple[ModuleManifest, ...]:
        return tuple(self._modules[key] for key in self._module_ids)

    def agents(self) -> Tuple[AgentSpec, ...]:
        return tuple(self._agents[key] for key in self._agent_ids)

    def get_module(self, module_id: Any) -> Optional[ModuleManifest]:
        if type(module_id) is not str:
            return None
        return self._modules.get(module_id)

    def get_agent(self, agent_id: Any) -> Optional[AgentSpec]:
        if type(agent_id) is not str:
            return None
        return self._agents.get(agent_id)

    def topological_modules(self) -> Tuple[ModuleManifest, ...]:
        return tuple(self._modules[key] for key in self._order)

    def commands(self) -> Tuple[str, ...]:
        return self._commands

    def command_owners(self) -> Mapping[str, str]:
        return self._owners

    def get_command_owner(self, command: Any) -> Optional[str]:
        if type(command) is not str:
            return None
        return self._owners.get(command)

    def validate_command_registry(
        self,
        registry: CommandRegistry,
    ) -> CommandRegistry:
        """Require exact equality between declared and registered commands."""
        if not isinstance(registry, CommandRegistry):
            raise CommandRegistryCoherenceError(
                "registry must be a CommandRegistry"
            )
        registered = set(registry.names())
        declared = set(self._commands)
        missing = sorted(declared - registered)
        undeclared = sorted(registered - declared)
        if missing or undeclared:
            details = []
            if missing:
                details.append(
                    "missing from CommandRegistry: " + ", ".join(missing)
                )
            if undeclared:
                details.append(
                    "not declared by modules: " + ", ".join(undeclared)
                )
            raise CommandRegistryCoherenceError(
                "module commands and CommandRegistry are incoherent ("
                + "; ".join(details)
                + ")"
            )
        return registry


@lru_cache(maxsize=1)
def _cached_default_registry() -> ModuleRegistry:
    return ModuleRegistry.from_path()


def load_module_registry(path: Optional[Any] = None) -> ModuleRegistry:
    if path is None:
        return _cached_default_registry()
    return ModuleRegistry.from_path(path)


def clear_module_registry_cache() -> None:
    _cached_default_registry.cache_clear()


def _empty_projection(status: str) -> Dict[str, Any]:
    return {"status": status, "total": 0, "items": []}


def project_module_registry(registry: ModuleRegistry) -> Dict[str, Any]:
    """Project an already validated registry without any I/O."""
    if not isinstance(registry, ModuleRegistry):
        raise ModuleRegistryValidationError(
            "registry must be a ModuleRegistry"
        )
    return {
        "modules": {
            "status": "ok",
            "total": len(registry.module_ids()),
            "items": [module.to_dict() for module in registry.modules()],
        },
        "agents": {
            "status": "ok",
            "total": len(registry.agent_ids()),
            "items": [agent.to_dict() for agent in registry.agents()],
        },
    }


def inspect_module_registry_readonly(
    path: Optional[Any] = None,
) -> Dict[str, Any]:
    """Return module and agent projections without writing any state."""
    try:
        registry = load_module_registry(path)
    except ModuleRegistryError as exc:
        message = f"module registry integrity error: {exc}"
        if len(message) > 500:
            message = message[:499] + "…"
        return {
            "modules": _empty_projection("error"),
            "agents": _empty_projection("error"),
            "errors": [
                {
                    "section": "modules",
                    "severity": "error",
                    "message": message,
                }
            ],
        }
    projection = project_module_registry(registry)
    projection["errors"] = []
    return projection


__all__ = [
    "CommandRegistryCoherenceError",
    "DEFAULT_MODULE_CATALOG_PATH",
    "MAX_AGENTS",
    "MAX_MODULE_CATALOG_BYTES",
    "MAX_MODULES",
    "MODULE_CATALOG_SCHEMA_VERSION",
    "ModuleCatalogLoadError",
    "ModuleRegistry",
    "ModuleRegistryError",
    "ModuleRegistryValidationError",
    "clear_module_registry_cache",
    "inspect_module_registry_readonly",
    "load_module_registry",
    "project_module_registry",
]
