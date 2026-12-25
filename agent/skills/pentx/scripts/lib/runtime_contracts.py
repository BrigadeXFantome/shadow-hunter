#!/usr/bin/env python3
"""Shared immutable runtime contracts for commands and observation (ADR-0013)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional, Tuple

from graph_events import (
    GraphValidationError,
    canonical_json as graph_canonical_json,
    ensure_no_secrets,
    require_text,
    validate_json_value,
)


CONTRACT_SCHEMA_VERSION = "1.0"
MAX_ID_LENGTH = 128
MAX_NAME_LENGTH = 128
MAX_LABEL_LENGTH = 256
MAX_DESCRIPTION_LENGTH = 512
MAX_TIMESTAMP_LENGTH = 64
MAX_VERSION_LENGTH = 64
MAX_LIST_ITEMS = 128
MAX_EPOCH = 1_000_000_000_000

ACTOR_KINDS = frozenset({"operator", "agent", "service", "system"})
KNOWLEDGE_KINDS = frozenset(
    {"evidence", "finding", "knowledge", "graph_node", "graph_edge"}
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RuntimeContractError(ValueError):
    """Raised when a runtime contract is malformed or unsafe."""

    code = "runtime_contract_invalid"


class RuntimeContract:
    """Base behavior shared by frozen runtime contract values."""

    def to_dict(self) -> Dict[str, Any]:
        raise NotImplementedError

    def canonical_json(self) -> bytes:
        return canonical_json(self)

    def digest(self) -> str:
        return contract_digest(self)


def _ensure_safe_text(value: str, name: str) -> None:
    try:
        ensure_no_secrets(value)
    except GraphValidationError as exc:
        raise RuntimeContractError(f"{name} must not contain secrets") from exc


def _text(
    value: Any,
    name: str,
    *,
    max_length: int,
    allow_empty: bool = False,
) -> str:
    try:
        parsed = require_text(
            value,
            name,
            max_length=max_length,
            allow_empty=allow_empty,
        )
    except GraphValidationError as exc:
        raise RuntimeContractError(str(exc)) from exc
    if parsed:
        _ensure_safe_text(parsed, name)
    return parsed


def _optional_text(value: Any, name: str, *, max_length: int) -> str:
    if type(value) is not str:
        raise RuntimeContractError(f"{name} must be a string")
    if value == "":
        return ""
    return _text(value, name, max_length=max_length)


def _token(value: Any, name: str, *, max_length: int = MAX_ID_LENGTH) -> str:
    parsed = _text(value, name, max_length=max_length)
    if _IDENTIFIER_RE.fullmatch(parsed) is None:
        raise RuntimeContractError(f"{name} must be a canonical identifier")
    return parsed


def _optional_token(value: Any, name: str, *, max_length: int = MAX_ID_LENGTH) -> str:
    if type(value) is not str:
        raise RuntimeContractError(f"{name} must be a string")
    if value == "":
        return ""
    return _token(value, name, max_length=max_length)


def _positive_int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise RuntimeContractError(f"{name} must be an integer")
    if value < 1 or value > MAX_EPOCH:
        raise RuntimeContractError(
            f"{name} must be between 1 and {MAX_EPOCH}"
        )
    return value


def _token_tuple(
    value: Any,
    name: str,
    *,
    max_items: int = MAX_LIST_ITEMS,
) -> Tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise RuntimeContractError(f"{name} must be a list of identifiers")
    if len(value) > max_items:
        raise RuntimeContractError(f"{name} has too many items")
    result = []
    seen = set()
    for index, item in enumerate(value):
        token = _token(item, f"{name}[{index}]")
        if token in seen:
            raise RuntimeContractError(f"{name} contains duplicate value: {token}")
        seen.add(token)
        result.append(token)
    return tuple(sorted(result))


def _parse_timestamp(value: Any, name: str) -> datetime:
    if type(value) is not str:
        raise RuntimeContractError(f"{name} must be an ISO-8601 timestamp")
    text = _text(value, name, max_length=MAX_TIMESTAMP_LENGTH)
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise RuntimeContractError(
            f"{name} must be an ISO-8601 timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise RuntimeContractError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _format_timestamp(value: datetime) -> str:
    return (
        value.astimezone(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _utc_timestamp(value: Any, name: str) -> str:
    return _format_timestamp(_parse_timestamp(value, name))


def _coerce_now(value: Any, name: str = "now") -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise RuntimeContractError(f"{name} must include a timezone")
        return value.astimezone(timezone.utc)
    if type(value) is str:
        return _parse_timestamp(value, name)
    raise RuntimeContractError(f"{name} must be a timestamp or datetime")


def _envelope(
    raw: Any,
    contract: str,
    field_names: Tuple[str, ...],
) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise RuntimeContractError(f"{contract} must be a JSON object")
    for key in raw:
        if type(key) is not str:
            raise RuntimeContractError("contract keys must be strings")
    expected = set(field_names) | {"contract", "schema_version"}
    unknown = sorted(set(raw) - expected)
    if unknown:
        raise RuntimeContractError(
            f"{contract} has unknown fields: {', '.join(unknown)}"
        )
    missing = sorted(expected - set(raw))
    if missing:
        raise RuntimeContractError(
            f"{contract} is missing fields: {', '.join(missing)}"
        )
    if raw["contract"] != contract:
        raise RuntimeContractError(f"contract must be {contract}")
    if raw["schema_version"] != CONTRACT_SCHEMA_VERSION:
        raise RuntimeContractError("unsupported runtime contract schema version")
    return raw


def _payload(contract: str, **fields: Any) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "contract": contract,
        "schema_version": CONTRACT_SCHEMA_VERSION,
    }
    result.update(fields)
    return result


def _actor_from_value(value: Any, name: str = "actor") -> "ActorRef":
    if not isinstance(value, Mapping):
        raise RuntimeContractError(f"{name} must be an ActorRef object")
    return ActorRef.from_dict(value)


@dataclass(frozen=True)
class ActorRef(RuntimeContract):
    """Explicit identity of an operator, agent, service, or system caller."""

    actor_id: str
    kind: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "actor_id", _token(self.actor_id, "actor_id")
        )
        if type(self.kind) is not str or self.kind not in ACTOR_KINDS:
            raise RuntimeContractError(
                "kind must be one of: operator, agent, service, system"
            )
        _ensure_safe_text(self.kind, "kind")

    @property
    def is_operator(self) -> bool:
        return self.kind == "operator"

    def require_operator(self) -> "ActorRef":
        if not self.is_operator:
            raise RuntimeContractError(
                "actor is not an operator; operator authority must be explicit"
            )
        return self

    def to_dict(self) -> Dict[str, Any]:
        return _payload(
            "ActorRef",
            actor_id=self.actor_id,
            kind=self.kind,
        )

    @classmethod
    def from_dict(cls, raw: Any) -> "ActorRef":
        data = _envelope(raw, "ActorRef", ("actor_id", "kind"))
        return cls(actor_id=data["actor_id"], kind=data["kind"])


@dataclass(frozen=True)
class ExecutionContext(RuntimeContract):
    """Per-command context; no identity or mission is inherited implicitly."""

    request_id: str
    mission_id: str
    branch_id: str
    actor: ActorRef
    session_ref: str = ""
    mandate_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "request_id", _token(self.request_id, "request_id")
        )
        object.__setattr__(
            self, "mission_id", _token(self.mission_id, "mission_id")
        )
        object.__setattr__(
            self, "branch_id", _token(self.branch_id, "branch_id")
        )
        if not isinstance(self.actor, ActorRef):
            raise RuntimeContractError("actor must be an ActorRef")
        object.__setattr__(
            self,
            "session_ref",
            _optional_token(self.session_ref, "session_ref"),
        )
        object.__setattr__(
            self,
            "mandate_id",
            _optional_token(self.mandate_id, "mandate_id"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return _payload(
            "ExecutionContext",
            request_id=self.request_id,
            mission_id=self.mission_id,
            branch_id=self.branch_id,
            actor=self.actor.to_dict(),
            session_ref=self.session_ref,
            mandate_id=self.mandate_id,
        )

    @classmethod
    def from_dict(cls, raw: Any) -> "ExecutionContext":
        data = _envelope(
            raw,
            "ExecutionContext",
            (
                "request_id",
                "mission_id",
                "branch_id",
                "actor",
                "session_ref",
                "mandate_id",
            ),
        )
        return cls(
            request_id=data["request_id"],
            mission_id=data["mission_id"],
            branch_id=data["branch_id"],
            actor=_actor_from_value(data["actor"]),
            session_ref=data["session_ref"],
            mandate_id=data["mandate_id"],
        )


@dataclass(frozen=True)
class BranchLease(RuntimeContract):
    """Single-writer lease for one mission branch with fencing epoch."""

    lease_id: str
    mission_id: str
    branch_id: str
    holder: ActorRef
    epoch: int
    acquired_at: str
    expires_at: str
    released_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "lease_id", _token(self.lease_id, "lease_id")
        )
        object.__setattr__(
            self, "mission_id", _token(self.mission_id, "mission_id")
        )
        object.__setattr__(
            self, "branch_id", _token(self.branch_id, "branch_id")
        )
        if not isinstance(self.holder, ActorRef):
            raise RuntimeContractError("holder must be an ActorRef")
        object.__setattr__(self, "epoch", _positive_int(self.epoch, "epoch"))
        acquired = _utc_timestamp(self.acquired_at, "acquired_at")
        expires = _utc_timestamp(self.expires_at, "expires_at")
        if _parse_timestamp(expires, "expires_at") <= _parse_timestamp(
            acquired, "acquired_at"
        ):
            raise RuntimeContractError("expires_at must be after acquired_at")
        released = ""
        if self.released_at != "":
            if type(self.released_at) is not str:
                raise RuntimeContractError("released_at must be a string")
            released = _utc_timestamp(self.released_at, "released_at")
            if _parse_timestamp(released, "released_at") < _parse_timestamp(
                acquired, "acquired_at"
            ):
                raise RuntimeContractError(
                    "released_at must not precede acquired_at"
                )
        object.__setattr__(self, "acquired_at", acquired)
        object.__setattr__(self, "expires_at", expires)
        object.__setattr__(self, "released_at", released)

    @property
    def fencing_token(self) -> str:
        return f"{self.mission_id}:{self.branch_id}:{self.epoch}"

    def is_active_at(self, now: Any) -> bool:
        current = _coerce_now(now)
        if self.released_at:
            return False
        acquired = _parse_timestamp(self.acquired_at, "acquired_at")
        expires = _parse_timestamp(self.expires_at, "expires_at")
        return acquired <= current < expires

    def assert_active(
        self,
        now: Any,
        *,
        actor: Optional[ActorRef] = None,
        mission_id: Optional[str] = None,
        branch_id: Optional[str] = None,
        epoch: Optional[int] = None,
    ) -> "BranchLease":
        current = _coerce_now(now)
        if self.released_at:
            raise RuntimeContractError("branch lease is released")
        acquired = _parse_timestamp(self.acquired_at, "acquired_at")
        expires = _parse_timestamp(self.expires_at, "expires_at")
        if current < acquired:
            raise RuntimeContractError("branch lease is not active yet")
        if current >= expires:
            raise RuntimeContractError("branch lease is expired")
        if actor is not None:
            if not isinstance(actor, ActorRef):
                raise RuntimeContractError("actor must be an ActorRef")
            if self.holder != actor:
                raise RuntimeContractError("branch lease holder mismatch")
        if mission_id is not None:
            if self.mission_id != _token(mission_id, "mission_id"):
                raise RuntimeContractError("branch lease mission mismatch")
        if branch_id is not None:
            if self.branch_id != _token(branch_id, "branch_id"):
                raise RuntimeContractError("branch lease branch mismatch")
        if epoch is not None:
            expected_epoch = _positive_int(epoch, "epoch")
            if self.epoch != expected_epoch:
                raise RuntimeContractError(
                    "branch lease epoch mismatch (stale writer)"
                )
        return self

    def to_dict(self) -> Dict[str, Any]:
        return _payload(
            "BranchLease",
            lease_id=self.lease_id,
            mission_id=self.mission_id,
            branch_id=self.branch_id,
            holder=self.holder.to_dict(),
            epoch=self.epoch,
            acquired_at=self.acquired_at,
            expires_at=self.expires_at,
            released_at=self.released_at,
        )

    @classmethod
    def from_dict(cls, raw: Any) -> "BranchLease":
        data = _envelope(
            raw,
            "BranchLease",
            (
                "lease_id",
                "mission_id",
                "branch_id",
                "holder",
                "epoch",
                "acquired_at",
                "expires_at",
                "released_at",
            ),
        )
        return cls(
            lease_id=data["lease_id"],
            mission_id=data["mission_id"],
            branch_id=data["branch_id"],
            holder=_actor_from_value(data["holder"], "holder"),
            epoch=data["epoch"],
            acquired_at=data["acquired_at"],
            expires_at=data["expires_at"],
            released_at=data["released_at"],
        )


@dataclass(frozen=True)
class AgentSpec(RuntimeContract):
    """Declarative agent metadata; never grants authority or capability."""

    agent_id: str
    name: str
    version: str
    capabilities: Tuple[str, ...] = ()
    module_ids: Tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "agent_id", _token(self.agent_id, "agent_id")
        )
        object.__setattr__(
            self,
            "name",
            _text(self.name, "name", max_length=MAX_NAME_LENGTH),
        )
        object.__setattr__(
            self,
            "version",
            _token(
                self.version,
                "version",
                max_length=MAX_VERSION_LENGTH,
            ),
        )
        object.__setattr__(
            self,
            "capabilities",
            _token_tuple(self.capabilities, "capabilities"),
        )
        object.__setattr__(
            self,
            "module_ids",
            _token_tuple(self.module_ids, "module_ids"),
        )
        object.__setattr__(
            self,
            "description",
            _optional_text(
                self.description,
                "description",
                max_length=MAX_DESCRIPTION_LENGTH,
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return _payload(
            "AgentSpec",
            agent_id=self.agent_id,
            name=self.name,
            version=self.version,
            capabilities=list(self.capabilities),
            module_ids=list(self.module_ids),
            description=self.description,
        )

    @classmethod
    def from_dict(cls, raw: Any) -> "AgentSpec":
        data = _envelope(
            raw,
            "AgentSpec",
            (
                "agent_id",
                "name",
                "version",
                "capabilities",
                "module_ids",
                "description",
            ),
        )
        return cls(
            agent_id=data["agent_id"],
            name=data["name"],
            version=data["version"],
            capabilities=data["capabilities"],
            module_ids=data["module_ids"],
            description=data["description"],
        )


@dataclass(frozen=True)
class ModuleManifest(RuntimeContract):
    """Declarative module metadata without executable entrypoints or paths."""

    module_id: str
    version: str
    commands: Tuple[str, ...] = ()
    capabilities: Tuple[str, ...] = ()
    dependencies: Tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "module_id", _token(self.module_id, "module_id")
        )
        object.__setattr__(
            self,
            "version",
            _token(
                self.version,
                "version",
                max_length=MAX_VERSION_LENGTH,
            ),
        )
        object.__setattr__(
            self, "commands", _token_tuple(self.commands, "commands")
        )
        object.__setattr__(
            self,
            "capabilities",
            _token_tuple(self.capabilities, "capabilities"),
        )
        dependencies = _token_tuple(self.dependencies, "dependencies")
        if self.module_id in dependencies:
            raise RuntimeContractError("module must not depend on itself")
        object.__setattr__(self, "dependencies", dependencies)
        object.__setattr__(
            self,
            "description",
            _optional_text(
                self.description,
                "description",
                max_length=MAX_DESCRIPTION_LENGTH,
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return _payload(
            "ModuleManifest",
            module_id=self.module_id,
            version=self.version,
            commands=list(self.commands),
            capabilities=list(self.capabilities),
            dependencies=list(self.dependencies),
            description=self.description,
        )

    @classmethod
    def from_dict(cls, raw: Any) -> "ModuleManifest":
        data = _envelope(
            raw,
            "ModuleManifest",
            (
                "module_id",
                "version",
                "commands",
                "capabilities",
                "dependencies",
                "description",
            ),
        )
        return cls(
            module_id=data["module_id"],
            version=data["version"],
            commands=data["commands"],
            capabilities=data["capabilities"],
            dependencies=data["dependencies"],
            description=data["description"],
        )


@dataclass(frozen=True)
class KnowledgeRef(RuntimeContract):
    """Content-addressed pointer to mission knowledge, never its content."""

    ref_id: str
    kind: str
    sha256: str
    mission_id: str
    source: str = ""
    label: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "ref_id", _token(self.ref_id, "ref_id")
        )
        if type(self.kind) is not str or self.kind not in KNOWLEDGE_KINDS:
            raise RuntimeContractError(
                "kind must be one of: evidence, finding, knowledge, "
                "graph_node, graph_edge"
            )
        _ensure_safe_text(self.kind, "kind")
        if type(self.sha256) is not str or _SHA256_RE.fullmatch(self.sha256) is None:
            raise RuntimeContractError(
                "sha256 must be a lowercase 64-character hex digest"
            )
        object.__setattr__(
            self, "mission_id", _token(self.mission_id, "mission_id")
        )
        object.__setattr__(
            self, "source", _optional_token(self.source, "source")
        )
        object.__setattr__(
            self,
            "label",
            _optional_text(
                self.label,
                "label",
                max_length=MAX_LABEL_LENGTH,
            ),
        )

    def assert_for_mission(self, mission_id: str) -> "KnowledgeRef":
        expected = _token(mission_id, "mission_id")
        if self.mission_id != expected:
            raise RuntimeContractError("knowledge reference mission mismatch")
        return self

    def to_dict(self) -> Dict[str, Any]:
        return _payload(
            "KnowledgeRef",
            ref_id=self.ref_id,
            kind=self.kind,
            sha256=self.sha256,
            mission_id=self.mission_id,
            source=self.source,
            label=self.label,
        )

    @classmethod
    def from_dict(cls, raw: Any) -> "KnowledgeRef":
        data = _envelope(
            raw,
            "KnowledgeRef",
            (
                "ref_id",
                "kind",
                "sha256",
                "mission_id",
                "source",
                "label",
            ),
        )
        return cls(
            ref_id=data["ref_id"],
            kind=data["kind"],
            sha256=data["sha256"],
            mission_id=data["mission_id"],
            source=data["source"],
            label=data["label"],
        )


_CONTRACT_TYPES = (
    ActorRef,
    ExecutionContext,
    BranchLease,
    AgentSpec,
    ModuleManifest,
    KnowledgeRef,
)

_CONTRACT_FACTORIES = {
    contract_type.__name__: contract_type.from_dict
    for contract_type in _CONTRACT_TYPES
}


def contract_from_dict(raw: Any) -> RuntimeContract:
    if not isinstance(raw, Mapping):
        raise RuntimeContractError("runtime contract must be a JSON object")
    name = raw.get("contract")
    factory = _CONTRACT_FACTORIES.get(name) if isinstance(name, str) else None
    if factory is None:
        raise RuntimeContractError("unsupported runtime contract")
    return factory(raw)


def canonical_json(contract: RuntimeContract) -> bytes:
    if type(contract) not in _CONTRACT_TYPES:
        raise RuntimeContractError("value must be a runtime contract")
    payload = contract.to_dict()
    validate_json_value(payload)
    try:
        return graph_canonical_json(payload)
    except GraphValidationError as exc:
        raise RuntimeContractError(str(exc)) from exc


def contract_digest(contract: RuntimeContract) -> str:
    digest = hashlib.sha256(canonical_json(contract)).hexdigest()
    return f"sha256:{digest}"


__all__ = [
    "ACTOR_KINDS",
    "AgentSpec",
    "ActorRef",
    "BranchLease",
    "CONTRACT_SCHEMA_VERSION",
    "ExecutionContext",
    "KNOWLEDGE_KINDS",
    "KnowledgeRef",
    "ModuleManifest",
    "RuntimeContract",
    "RuntimeContractError",
    "canonical_json",
    "contract_digest",
    "contract_from_dict",
]
