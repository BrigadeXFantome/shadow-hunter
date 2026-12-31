#!/usr/bin/env python3
"""Immutable, versioned scope history and proposal workflow (ADR-0019).

The store is append-only and hash-chained.  It is deliberately kept outside the
gate hot path: proposals perform evidence/artifact checks and operator
transitions, while the gate only reads the active version and evaluates each
request locally without network I/O.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import ipaddress
import json
import os
import re
import stat
import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union, cast
from urllib.parse import urlparse

from graph_events import (
    GraphSecretError,
    GraphValidationError,
    canonical_json as graph_canonical_json,
    ensure_no_secrets,
    require_text,
)
from mandate import (
    MandateError,
    VerifiedMandate,
    parse_mandate,
    validate_mandate_payload,
    verify_mandate,
)
from runtime_contracts import ActorRef, RuntimeContractError
from scope_resolver import (
    ScopeDecision,
    ScopeResolutionError,
    ScopeResolver,
    ScopeRoot,
    canonical_host,
    canonical_root,
)


INTEGRITY_ERROR = "Integrity-Error"
EVENT_SCHEMA_VERSION = "1.0"
VERSION_SCHEMA_VERSION = "1.0"
PROPOSAL_SCHEMA_VERSION = "1.0"
DECISION_SCHEMA_VERSION = "1.0"
POLICY_SCHEMA_VERSION = "1.0"
DEFAULT_SCOPE_FILENAME = "scope_versions.jsonl"
DEFAULT_PROPOSAL_TTL_SECONDS = 900
DEFAULT_EVIDENCE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60
DEFAULT_EVIDENCE_FUTURE_SKEW_SECONDS = 300
DEFAULT_SCOPE_POLICY_VERSION = "1"
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_TARGETS = 32
MAX_EVIDENCE_ITEMS = 32
MAX_PORTS = 128
MAX_PROTOCOLS = 32
MAX_TEXT_LENGTH = 4096
GENESIS_HASH = "sha256:" + "0" * 64
HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]*$")
PROTOCOL_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
EVENT_TYPES = frozenset(
    {
        "initial_version",
        "proposal",
        "proposal_transition",
        "activation",
        "rollback",
        "policy",
    }
)
VERSION_SOURCES = frozenset({"initial_mandate", "operator_approval", "rollback"})
PROPOSAL_STATUSES = frozenset(
    {"pending", "approved", "rejected", "expired", "withdrawn"}
)
TERMINAL_PROPOSAL_STATUSES = frozenset({"rejected", "expired", "withdrawn"})
DECISION_OPERATIONS = frozenset(
    {
        "propose",
        "approve",
        "reject",
        "expire",
        "withdraw",
        "activate",
        "rollback",
    }
)
DEFAULT_INITIAL_PORTS = (80, 443)
DEFAULT_INITIAL_PROTOCOLS = ("http", "https")
SPECIAL_EXCLUSIONS = frozenset(
    {
        "metadata",
        "loopback",
        "link_local",
        "link-local",
        "unspecified",
        "multicast",
        "broadcast",
    }
)
METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
FORBIDDEN_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
POLICY_EXCLUSION_KEYS = (
    "excluded",
    "excluded_roots",
    "scope_excluded",
    "scope_exclusions",
    "denylist",
    "denied_roots",
    "forbidden",
    "forbidden_roots",
    "forbidden_zones",
    "domain_denylist",
    "ip_denylist",
    "blocked",
    "blocked_roots",
)
AUTO_INCLUDE_KEYS = (
    "auto_include",
    "auto_include_initial_targets",
    "auto_include_within_initial_mandate",
    "allow_auto_include",
    "scope_auto_include",
)


class ScopeVersionError(ValueError):
    """Base class for scope version/proposal failures."""


class ScopeValidationError(ScopeVersionError):
    """A proposal, target, evidence, or policy input is invalid."""


class ScopeNotFound(ScopeVersionError):
    """A proposal or version does not exist."""


class ScopeConflict(ScopeVersionError):
    """A transition is stale, concurrent, ambiguous, or otherwise conflicting."""


class ScopeIntegrityError(ScopeVersionError):
    """Persisted scope history is missing, corrupt, or inconsistent."""

    def __init__(self, message: Any):
        text = str(message)
        if not text.startswith(INTEGRITY_ERROR):
            text = f"{INTEGRITY_ERROR}: {text}" if text else INTEGRITY_ERROR
        super().__init__(text)


ScopeError = ScopeVersionError
ScopeProposalError = ScopeValidationError
ScopeVersionConflict = ScopeConflict
ScopeVersionIntegrityError = ScopeIntegrityError
ScopeVersionNotFound = ScopeNotFound


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_ts(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _coerce_now(value: Any = None) -> datetime:
    if value is None:
        return _utc_now()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    return _parse_timestamp(value, "timestamp")


def _parse_timestamp(value: Any, name: str = "timestamp") -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ScopeValidationError(f"{name} must include a timezone")
        return value.astimezone(timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise ScopeValidationError(f"{name} must be an ISO-8601 timestamp")
    text = value.strip()
    if len(text) > 64:
        raise ScopeValidationError(f"{name} is too long")
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ScopeValidationError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ScopeValidationError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _sha256_payload(value: Any) -> str:
    try:
        encoded = graph_canonical_json(value)
    except GraphValidationError as exc:
        raise ScopeValidationError(str(exc)) from exc
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _hash_text(value: Any, name: str, *, allow_bare: bool = False) -> str:
    text = _safe_text(value, name, max_length=128)
    if HASH_RE.fullmatch(text):
        return text
    if allow_bare and HEX_HASH_RE.fullmatch(text):
        return "sha256:" + text
    raise ScopeValidationError(f"{name} must be a sha256:<hex> digest")


def _safe_text(
    value: Any,
    name: str,
    *,
    max_length: int = MAX_TEXT_LENGTH,
    allow_empty: bool = False,
) -> str:
    try:
        parsed = require_text(
            value,
            name,
            max_length=max_length,
            allow_empty=allow_empty,
        )
        ensure_no_secrets(parsed)
    except GraphValidationError as exc:
        raise ScopeValidationError(str(exc)) from exc
    if not isinstance(parsed, str):
        raise ScopeValidationError(f"{name} must be a string")
    return parsed


def _identifier(value: Any, name: str) -> str:
    text = _safe_text(value, name, max_length=128)
    if IDENTIFIER_RE.fullmatch(text) is None:
        raise ScopeValidationError(f"{name} must be a canonical identifier")
    return text


def _coerce_actor(
    value: Any,
    *,
    default_id: str = "agent",
    default_kind: str = "agent",
    require_operator: bool = False,
) -> ActorRef:
    try:
        if isinstance(value, ActorRef):
            actor = value
        elif isinstance(value, Mapping):
            raw = dict(value)
            if raw.get("contract") == "ActorRef" or "schema_version" in raw:
                actor = ActorRef.from_dict(raw)
            else:
                actor_id = (
                    raw.get("actor_id")
                    or raw.get("id")
                    or raw.get("name")
                    or default_id
                )
                kind = raw.get("kind") or default_kind
                if kind == "operator" and isinstance(actor_id, str) and ":" in actor_id:
                    prefix, rest = actor_id.split(":", 1)
                    if prefix in {"operator", "agent", "service", "system"}:
                        kind = prefix
                        actor_id = rest
                actor = ActorRef(actor_id=actor_id, kind=kind)
        elif value is None or value == "":
            actor = ActorRef(actor_id=default_id, kind=default_kind)
        elif isinstance(value, str):
            text = _safe_text(value, "actor", max_length=128)
            if ":" in text:
                prefix, rest = text.split(":", 1)
                if prefix in {"operator", "agent", "service", "system"}:
                    actor = ActorRef(actor_id=rest, kind=prefix)
                else:
                    actor = ActorRef(actor_id=text, kind=default_kind)
            elif text in {"operator", "agent", "service", "system"}:
                actor = ActorRef(actor_id=text, kind=text)
            else:
                actor = ActorRef(actor_id=text, kind=default_kind)
        else:
            raise ScopeValidationError("actor must be an ActorRef, object, or identifier")
    except (RuntimeContractError, GraphValidationError) as exc:
        raise ScopeValidationError(str(exc)) from exc
    if require_operator and not actor.is_operator:
        raise ScopeValidationError(
            "operator actor is required for this scope transition"
        )
    return actor


def _coerce_actor_list(value: Any) -> List[ActorRef]:
    if isinstance(value, (ActorRef, str)):
        return [_coerce_actor(value)]
    if isinstance(value, Mapping):
        try:
            return [ActorRef.from_dict(dict(value))]
        except (RuntimeContractError, GraphValidationError) as exc:
            raise ScopeValidationError(str(exc)) from exc
    return [_coerce_actor(item) for item in value or []]


def _normalize_ports(value: Any) -> Tuple[int, ...]:
    if value is None:
        return ()
    items = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
    result = set()
    for index, item in enumerate(items):
        if isinstance(item, bool):
            raise ScopeValidationError(f"ports[{index}] must be an integer")
        if isinstance(item, str) and item.strip().isdigit():
            item = int(item.strip())
        if not isinstance(item, int) or item < 1 or item > 65535:
            raise ScopeValidationError(f"ports[{index}] must be between 1 and 65535")
        result.add(int(item))
    if len(result) > MAX_PORTS:
        raise ScopeValidationError("too many ports in proposal")
    return tuple(sorted(result))


def _normalize_protocols(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items: Sequence[Any] = [part for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
    else:
        items = [value]
    result = set()
    for index, item in enumerate(items):
        text = _safe_text(item, f"protocols[{index}]", max_length=32).lower()
        if PROTOCOL_RE.fullmatch(text) is None:
            raise ScopeValidationError(
                f"protocols[{index}] must be a canonical protocol name"
            )
        result.add(text)
    if len(result) > MAX_PROTOCOLS:
        raise ScopeValidationError("too many protocols in proposal")
    return tuple(sorted(result))


def _special_exclusion(token: str) -> str:
    text = str(token or "").strip().lower()
    if text == "link-local":
        return "link_local"
    return text if text in SPECIAL_EXCLUSIONS else ""


def _extract_exclusion_values(raw: Any) -> List[str]:
    values: List[str] = []
    if raw is None:
        return values
    if isinstance(raw, Mapping):
        for key in ("value", "root", "target", "host", "cidr", "ip", "pattern"):
            if key in raw and raw.get(key) not in (None, ""):
                values.extend(_extract_exclusion_values(raw.get(key)))
        for key in ("roots", "values", "items", "domains", "hosts", "networks"):
            if key in raw:
                values.extend(_extract_exclusion_values(raw.get(key)))
        return values
    if isinstance(raw, (list, tuple, set, frozenset)):
        for item in raw:
            values.extend(_extract_exclusion_values(item))
        return values
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return values
        if text.startswith("[") and text.endswith("]"):
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = None
            if isinstance(parsed, list):
                return _extract_exclusion_values(parsed)
        values.append(text)
    return values


def _policy_raw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return value
    if value is None:
        return {}
    if hasattr(value, "to_dict"):
        try:
            converted = value.to_dict()
            if isinstance(converted, Mapping):
                return converted
        except Exception:
            pass
    result: Dict[str, Any] = {}
    for key in (
        "policy_version",
        "version",
        "policy_hash",
        "hash",
        *POLICY_EXCLUSION_KEYS,
        *AUTO_INCLUDE_KEYS,
    ):
        if hasattr(value, key):
            result[key] = getattr(value, key)
    return result


def _auto_include_allowed(policy: Mapping[str, Any]) -> bool:
    flag = policy.get("auto_include")
    if isinstance(flag, bool):
        return flag
    if isinstance(flag, Mapping):
        for key in ("enabled", "auto_include", "initial_mandate", "within_root"):
            if key in flag:
                return _auto_include_allowed({"auto_include": flag.get(key)})
        return False
    if isinstance(flag, (list, tuple, set, frozenset)):
        tokens = {str(item).strip().lower() for item in flag}
        return bool(tokens & {"initial_mandate", "within_root", "all", "*", "enabled"})
    if isinstance(flag, str):
        return flag.strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
            "initial_mandate",
            "within_initial_mandate",
            "within_root",
        }
    for key in AUTO_INCLUDE_KEYS[1:]:
        if key in policy:
            nested = _auto_include_allowed({"auto_include": policy.get(key)})
            if nested:
                return True
    return False


def normalize_policy(
    value: Any = None,
    *,
    default_version: str = "",
    default_hash: str = "",
) -> Dict[str, Any]:
    """Return a canonical policy snapshot used by proposals and versions."""

    raw = _policy_raw(value)
    version = ""
    for key in ("policy_version", "version", "policyVersion"):
        candidate = raw.get(key)
        if isinstance(candidate, (str, int, float)) and not isinstance(candidate, bool):
            version = str(candidate).strip()
            if version:
                break
    version = version or str(default_version or DEFAULT_SCOPE_POLICY_VERSION)
    version = _safe_text(version, "policy_version", max_length=128)

    provided_hash = ""
    for key in ("policy_hash", "hash", "policyHash"):
        candidate = raw.get(key)
        if isinstance(candidate, str) and candidate.strip():
            provided_hash = candidate.strip()
            if HASH_RE.fullmatch(provided_hash):
                pass
            elif HEX_HASH_RE.fullmatch(provided_hash):
                provided_hash = "sha256:" + provided_hash
            else:
                provided_hash = _safe_text(candidate, "policy_hash", max_length=128)
            break

    excluded: set = set()
    for key in POLICY_EXCLUSION_KEYS:
        if key not in raw:
            continue
        for text in _extract_exclusion_values(raw.get(key)):
            lowered = text.strip().lower()
            special = _special_exclusion(lowered)
            if special:
                excluded.add("special:" + special)
                continue
            canonical = canonical_root(text)
            if not canonical:
                raise ScopeValidationError(
                    f"policy {key} contains an invalid scope exclusion {text!r}"
                )
            excluded.add(canonical)
    excluded_sorted = sorted(excluded)
    auto_include = _auto_include_allowed(raw)
    content = {
        "version": version,
        "auto_include": bool(auto_include),
        "excluded": excluded_sorted,
    }
    policy_hash = provided_hash or str(default_hash or "")
    if not policy_hash:
        policy_hash = _sha256_payload(content)
    return {
        "schema_version": POLICY_SCHEMA_VERSION,
        "version": version,
        "policy_hash": policy_hash,
        "auto_include": bool(auto_include),
        "excluded": excluded_sorted,
    }


def _policy_payload(policy: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "schema_version": POLICY_SCHEMA_VERSION,
        "version": str(policy.get("version", "")),
        "policy_hash": str(policy.get("policy_hash", "")),
        "auto_include": bool(policy.get("auto_include", False)),
        "excluded": sorted(str(item) for item in policy.get("excluded", [])),
    }


def _policy_excluded_list(policy: Mapping[str, Any]) -> Tuple[List[str], List[str]]:
    special: List[str] = []
    roots: List[str] = []
    for item in policy.get("excluded", []) or []:
        text = str(item)
        if text.startswith("special:"):
            special.append(text[len("special:"):])
        elif text:
            roots.append(text)
    return roots, special


def policy_allows_auto_include(policy: Any) -> bool:
    raw = _policy_raw(policy)
    return _auto_include_allowed(raw)


def _mandate_context(baseline: "InitialMandateBaseline") -> Mapping[str, Any]:
    context = baseline.mandate.get("context")
    return context if isinstance(context, Mapping) else {}


def _mandate_context_ports(baseline: "InitialMandateBaseline") -> Tuple[int, ...]:
    context = _mandate_context(baseline)
    for key in ("scope_ports", "ports", "initial_ports"):
        value = context.get(key)
        if value is not None:
            try:
                ports = _normalize_ports(value)
            except ScopeVersionError:
                ports = ()
            if ports:
                return ports
    return ()


def _mandate_context_protocols(baseline: "InitialMandateBaseline") -> Tuple[str, ...]:
    context = _mandate_context(baseline)
    for key in ("scope_protocols", "protocols", "initial_protocols"):
        value = context.get(key)
        if value is not None:
            try:
                protocols = _normalize_protocols(value)
            except ScopeVersionError:
                protocols = ()
            if protocols:
                return protocols
    return ()


def _target_root(raw: Any, mode: str = "active") -> Dict[str, Any]:
    if isinstance(raw, Mapping):
        allowed = {"value", "mode", "ephemeral", "notes"}
        unknown = set(raw) - allowed
        if unknown:
            raise ScopeValidationError(
                f"target has unknown keys: {sorted(unknown)}"
            )
        value = raw.get("value")
        root_mode = raw.get("mode", mode)
        ephemeral = raw.get("ephemeral", False)
        notes = raw.get("notes", "")
    else:
        value = raw
        root_mode = mode
        ephemeral = False
        notes = ""
    try:
        root = ScopeRoot.parse(
            {
                "value": value,
                "mode": root_mode,
                "ephemeral": ephemeral,
                "notes": notes,
            },
            default_mode=mode,
        )
    except ScopeResolutionError as exc:
        raise ScopeValidationError(str(exc)) from exc
    result = {
        "value": root.value,
        "mode": root.mode,
        "ephemeral": bool(root.ephemeral),
        "notes": root.notes,
    }
    _safe_text(result["notes"], "notes", max_length=512, allow_empty=True)
    return result


def _extract_url_port_and_validate(raw: Any) -> Optional[int]:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        raise ScopeValidationError("target must not be empty")
    if "://" not in text:
        if any(ch in text for ch in ("/", "?", "#", "@")) and not text.startswith("*."):
            if "/" in text and not _looks_like_cidr(text):
                raise ScopeValidationError(
                    f"target {raw!r} is ambiguous; provide a canonical host or CIDR"
                )
        if "@" in text or "?" in text or "#" in text:
            raise ScopeValidationError(
                f"target {raw!r} is ambiguous; provide a canonical host or CIDR"
            )
        candidate = f"//{text}"
    else:
        candidate = text
    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname or ""
        port = parsed.port
    except ValueError as exc:
        raise ScopeValidationError(f"target {raw!r} is invalid: {exc}") from exc
    if parsed.username is not None or parsed.password is not None:
        raise ScopeValidationError(
            f"target {raw!r} must not contain credentials or userinfo"
        )
    if parsed.query or parsed.fragment:
        raise ScopeValidationError(
            f"target {raw!r} must not contain a query or fragment"
        )
    if "://" in text and parsed.path not in ("", "/"):
        raise ScopeValidationError(
            f"target {raw!r} must not contain a URL path"
        )
    if port is not None and (port < 1 or port > 65535):
        raise ScopeValidationError(f"target {raw!r} has an invalid port")
    if not hostname:
        raise ScopeValidationError(f"target {raw!r} has no valid host")
    lowered = hostname.lower().strip(".")
    if re.fullmatch(r"[0-9.]+", lowered) and not _looks_like_valid_ipv4(lowered):
        raise ScopeValidationError(
            f"target {raw!r} is an ambiguous numeric host; use a canonical IP"
        )
    if "%" in hostname:
        raise ScopeValidationError(
            f"target {raw!r} must not contain an IPv6 zone identifier"
        )
    return port


def _looks_like_cidr(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def _looks_like_valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def _canonical_target_value(value: Any) -> Tuple[str, Optional[int]]:
    text = str(value or "").strip()
    if not text:
        raise ScopeValidationError("target must not be empty")
    if text.startswith("*."):
        if any(ch in text for ch in ("/", "?", "#", "@", ":", " ")):
            raise ScopeValidationError(f"wildcard target {value!r} is ambiguous")
        suffix = canonical_host(text[2:])
        if not suffix or suffix.startswith("*."):
            raise ScopeValidationError(f"wildcard target {value!r} is invalid")
        return f"*.{suffix}", None
    if "://" not in text:
        if "/" in text:
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                network = None
            if network is not None:
                if (
                    isinstance(network, ipaddress.IPv6Network)
                    and network.network_address.ipv4_mapped
                ):
                    mapped = network.network_address.ipv4_mapped
                    prefix = max(0, network.prefixlen - 96)
                    return str(ipaddress.ip_network(f"{mapped}/{prefix}", strict=False)), None
                return str(network), None
        else:
            try:
                address = ipaddress.ip_address(text.strip("[]"))
            except ValueError:
                address = None
            if address is not None:
                if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                    address = address.ipv4_mapped
                return address.compressed, None
    port = _extract_url_port_and_validate(text)
    candidate = text if "://" in text else f"//{text}"
    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname or ""
    except ValueError:
        hostname = ""
    if "/" in text and "://" not in text and _looks_like_cidr(text):
        try:
            return str(ipaddress.ip_network(text, strict=False)), port
        except ValueError as exc:
            raise ScopeValidationError(f"invalid CIDR target {value!r}") from exc
    canonical = canonical_host(hostname)
    if not canonical:
        raise ScopeValidationError(f"invalid canonical target {value!r}")
    try:
        address = ipaddress.ip_address(canonical)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            canonical = address.ipv4_mapped.compressed
    except ValueError:
        pass
    return canonical, port


def _targets_ambiguous(targets: Sequence[Mapping[str, Any]]) -> None:
    seen: Dict[str, Tuple[str, bool]] = {}
    for item in targets:
        value = item["value"]
        key_attrs = (item["mode"], bool(item["ephemeral"]))
        if value in seen and seen[value] != key_attrs:
            raise ScopeValidationError(
                f"target {value!r} appears with conflicting scope attributes"
            )
        seen[value] = key_attrs


def _normalize_targets(
    targets: Any,
    *,
    default_mode: str = "active",
) -> Tuple[Tuple[Dict[str, Any], ...], Tuple[int, ...]]:
    if targets is None:
        raise ScopeValidationError("at least one canonical target is required")
    if isinstance(targets, (str, Mapping)):
        raw_targets: Sequence[Any] = [targets]
    elif isinstance(targets, (list, tuple, set, frozenset)):
        raw_targets = list(targets)
    else:
        raise ScopeValidationError("targets must be a list of canonical targets")
    if not raw_targets:
        raise ScopeValidationError("at least one canonical target is required")
    if len(raw_targets) > MAX_TARGETS:
        raise ScopeValidationError("too many targets in proposal")
    result: List[Dict[str, Any]] = []
    ports: set = set()
    for index, raw in enumerate(raw_targets):
        if isinstance(raw, Mapping):
            raw_value = raw.get("value")
        else:
            raw_value = raw
        canonical_value, port = _canonical_target_value(raw_value)
        if port is not None:
            ports.add(port)
        item = _target_root(
            {"value": canonical_value, **({"mode": raw.get("mode", default_mode), "ephemeral": raw.get("ephemeral", False), "notes": raw.get("notes", "")} if isinstance(raw, Mapping) else {"mode": default_mode})},
            default_mode,
        )
        result.append(item)
    _targets_ambiguous(result)
    deduped: Dict[str, Dict[str, Any]] = {}
    for item in result:
        if item["value"] in deduped:
            existing = deduped[item["value"]]
            if not existing.get("notes") and item.get("notes"):
                deduped[item["value"]] = item
        else:
            deduped[item["value"]] = item
    ordered = tuple(
        deduped[value]
        for value in sorted(deduped)
    )
    return ordered, tuple(sorted(ports))


def _forbidden_zone_reason(target: Mapping[str, Any]) -> str:
    value = str(target.get("value", ""))
    if value.startswith("*."):
        suffix = value[2:]
        if suffix in FORBIDDEN_HOSTS or suffix.endswith(".localhost"):
            return "forbidden zone"
        return ""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        network = None
    if network is not None:
        for forbidden in METADATA_NETWORKS:
            if network.version == forbidden.version and network.overlaps(forbidden):
                return "metadata"
        if network.is_loopback:
            return "loopback"
        if network.is_link_local:
            return "link_local"
        if network.is_unspecified:
            return "unspecified"
        if network.is_multicast:
            return "multicast"
        if network.version == 4 and network.overlaps(ipaddress.ip_network("255.255.255.255/32")):
            return "broadcast"
        return ""
    canonical = canonical_host(value)
    if not canonical:
        return "invalid"
    try:
        address = ipaddress.ip_address(canonical)
    except ValueError:
        if canonical in FORBIDDEN_HOSTS or canonical.endswith(".localhost"):
            return "forbidden zone"
        return ""
    effective = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
    for forbidden in METADATA_NETWORKS:
        if effective.version == forbidden.version and effective in forbidden:
            return "metadata"
    if effective.is_loopback:
        return "loopback"
    if effective.is_link_local:
        return "link_local"
    if effective.is_unspecified:
        return "unspecified"
    if effective.is_multicast:
        return "multicast"
    if str(effective) == "255.255.255.255":
        return "broadcast"
    return ""


def _special_matches(special: str, target: Mapping[str, Any]) -> bool:
    value = str(target.get("value", ""))
    if value.startswith("*."):
        if special == "loopback":
            return value[2:] == "localhost" or value[2:].endswith(".localhost")
        if special == "metadata":
            return value[2:] == "metadata.google.internal"
        return False
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        network = None
    if network is not None:
        if special == "metadata":
            return any(network.version == n.version and network.overlaps(n) for n in METADATA_NETWORKS)
        if special == "loopback":
            return network.is_loopback
        if special == "link_local":
            return network.is_link_local
        if special == "unspecified":
            return network.is_unspecified
        if special == "multicast":
            return network.is_multicast
        if special == "broadcast":
            return network.version == 4 and network.overlaps(ipaddress.ip_network("255.255.255.255/32"))
        return False
    canonical = canonical_host(value)
    if not canonical:
        return False
    try:
        address = ipaddress.ip_address(canonical)
    except ValueError:
        if special == "loopback":
            return canonical == "localhost" or canonical.endswith(".localhost")
        if special == "metadata":
            return canonical in {"metadata", "metadata.google.internal"}
        return False
    effective = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
    if special == "metadata":
        return any(effective.version == n.version and effective in n for n in METADATA_NETWORKS)
    if special == "loopback":
        return effective.is_loopback
    if special == "link_local":
        return effective.is_link_local
    if special == "unspecified":
        return effective.is_unspecified
    if special == "multicast":
        return effective.is_multicast
    if special == "broadcast":
        return str(effective) == "255.255.255.255"
    return False


def _target_matches_exclusion(target: Mapping[str, Any], exclusion: str) -> bool:
    special = _special_exclusion(exclusion)
    if special:
        return _special_matches(special, target)
    value = str(target.get("value", ""))
    if value.startswith("*."):
        suffix = value[2:]
        # A denied parent covers the wildcard; a denied subdomain is also inside
        # the wildcard and must block accepting the broader wildcard.
        if exclusion == value or exclusion == suffix:
            return True
        try:
            ex_root = ScopeRoot.parse(exclusion, default_mode="active")
            if ex_root.kind in ("hostname", "wildcard"):
                return ex_root.value == suffix or suffix.endswith("." + ex_root.value) or (
                    ex_root.kind == "wildcard"
                    and (suffix == ex_root.value or suffix.endswith("." + ex_root.value))
                )
            if ex_root.kind == "wildcard" and suffix == ex_root.value:
                return True
            # If the exclusion is under the wildcard, accepting *.suffix would
            # include the denied subdomain.
            probe = f"probe.{suffix}"
            resolver = ScopeResolver(roots=[{"value": probe, "mode": "active"}], excluded=[exclusion], allow_unresolved=True)
            if not resolver.resolve(probe, active=True).allowed:
                return True
            # Check if exclusion host is inside the wildcard suffix.
            return ex_root.value.endswith("." + suffix)
        except Exception:
            return True
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        network = None
    if network is not None:
        try:
            ex_net = ipaddress.ip_network(exclusion, strict=False)
            return network.version == ex_net.version and network.overlaps(ex_net)
        except ValueError:
            return False
    try:
        resolver = ScopeResolver(
            roots=[{"value": value, "mode": "active"}],
            excluded=[exclusion],
            allow_unresolved=True,
        )
        decision = resolver.resolve(value, active=True)
        if not decision.allowed:
            return decision.reason_code == "scope_excluded"
        # Also reject if the exclusion itself is below this target (for example
        # a hostname root with an excluded subdomain).
        probe = str(exclusion)
        if probe and not probe.startswith("special:"):
            try:
                ex_resolver = ScopeResolver(
                    roots=[{"value": value, "mode": "active"}],
                    excluded=[],
                    allow_unresolved=True,
                )
                if ex_resolver.resolve(probe, active=True).allowed:
                    return True
            except Exception:
                return True
        return False
    except ScopeResolutionError:
        return True


def _target_denied_by_policy(
    target: Mapping[str, Any],
    policy: Mapping[str, Any],
    baseline: "InitialMandateBaseline",
) -> str:
    forbidden = _forbidden_zone_reason(target)
    if forbidden:
        return f"target {target.get('value')!r} is in a forbidden zone ({forbidden})"
    roots, specials = _policy_excluded_list(policy)
    for exclusion in roots:
        if _target_matches_exclusion(target, str(exclusion)):
            return f"target {target.get('value')!r} is denied by policy exclusion {exclusion}"
    for special in specials:
        if _special_matches(special, target):
            return f"target {target.get('value')!r} is denied by policy denylist ({special})"
    for exclusion in baseline.scope_exclusions:
        if _target_matches_exclusion(target, exclusion):
            return f"target {target.get('value')!r} is excluded by initial signed mandate"
    return ""


def _targets_of_roots(roots: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    result = []
    for item in roots:
        result.append(
            {
                "value": str(item.get("value", "")),
                "mode": str(item.get("mode", "active")),
                "ephemeral": bool(item.get("ephemeral", False)),
                "notes": str(item.get("notes", "")),
            }
        )
    return result


def _merge_roots(
    base: Sequence[Mapping[str, Any]],
    additions: Sequence[Mapping[str, Any]],
) -> Tuple[Dict[str, Any], ...]:
    merged: Dict[str, Dict[str, Any]] = {}
    for item in list(base) + list(additions):
        root: Dict[str, Any] = {
            "value": str(item.get("value", "")),
            "mode": str(item.get("mode", "active")),
            "ephemeral": bool(item.get("ephemeral", False)),
            "notes": str(item.get("notes", "")),
        }
        existing = merged.get(root["value"])
        if existing is not None:
            if (
                existing["mode"] != root["mode"]
                or existing["ephemeral"] != root["ephemeral"]
            ):
                raise ScopeConflict(
                    f"scope root {root['value']!r} has conflicting mode or ephemeral attributes"
                )
            if not existing["notes"] and root["notes"]:
                merged[root["value"]] = root
        else:
            merged[root["value"]] = root
    return tuple(merged[value] for value in sorted(merged))


@dataclass(frozen=True)
class InitialMandateBaseline:
    mandate_id: str
    mission_id: str
    operator: str
    goal: str
    policy_version: str
    policy_hash: str
    issued_at: str
    expires_at: str
    nonce: str
    scope_roots: Tuple[Dict[str, Any], ...]
    scope_exclusions: Tuple[str, ...]
    mandate: Dict[str, Any]
    content_hash: str
    schema_version: str = VERSION_SCHEMA_VERSION

    @classmethod
    def from_mandate(
        cls,
        mandate: Any,
        *,
        key: Any = None,
        key_path: Any = None,
        now: Any = None,
    ) -> "InitialMandateBaseline":
        raw: Dict[str, Any]
        if isinstance(mandate, VerifiedMandate):
            raw = {
                "schema_version": mandate.schema_version,
                "mandate_id": mandate.mandate_id,
                "mission_id": mandate.mission_id,
                "operator": mandate.operator,
                "goal": mandate.goal,
                "scope_roots": copy.deepcopy(mandate.scope_roots),
                "tier_limits": copy.deepcopy(mandate.tier_limits),
                "budget": copy.deepcopy(mandate.budget),
                "issued_at": mandate.issued_at,
                "expires_at": mandate.expires_at,
                "nonce": mandate.nonce,
                "policy_version": mandate.policy_version,
                "policy_hash": mandate.policy_hash,
                "plan_hash": mandate.plan_hash,
                "signature": mandate.signature,
            }
            if mandate.scope_exclusions:
                raw["scope_exclusions"] = copy.deepcopy(mandate.scope_exclusions)
            if mandate.autonomy:
                raw["autonomy"] = copy.deepcopy(mandate.autonomy)
            if mandate.context:
                raw["context"] = copy.deepcopy(mandate.context)
            if mandate.amendments:
                raw["amendments"] = copy.deepcopy(mandate.amendments)
        else:
            try:
                parsed = parse_mandate(mandate)
            except MandateError as exc:
                raise ScopeValidationError(f"initial signed mandate is invalid: {exc}") from exc
            raw = dict(parsed)
            try:
                validate_mandate_payload(raw)
            except MandateError as exc:
                raise ScopeValidationError(
                    f"initial signed mandate is invalid: {exc}"
                ) from exc
            if key is not None or key_path is not None:
                try:
                    verified = verify_mandate(
                        raw,
                        key,
                        now=now if now is not None else _utc_now(),
                        policy_hash=str(raw.get("policy_hash", "")),
                        key_path=key_path,
                        clock_skew_seconds=0,
                    )
                except MandateError as exc:
                    raise ScopeValidationError(
                        f"initial signed mandate failed signature/validity check: {exc}"
                    ) from exc
                raw = {
                    "schema_version": verified.schema_version,
                    "mandate_id": verified.mandate_id,
                    "mission_id": verified.mission_id,
                    "operator": verified.operator,
                    "goal": verified.goal,
                    "scope_roots": copy.deepcopy(verified.scope_roots),
                    "tier_limits": copy.deepcopy(verified.tier_limits),
                    "budget": copy.deepcopy(verified.budget),
                    "issued_at": verified.issued_at,
                    "expires_at": verified.expires_at,
                    "nonce": verified.nonce,
                    "policy_version": verified.policy_version,
                    "policy_hash": verified.policy_hash,
                    "plan_hash": verified.plan_hash,
                    "signature": verified.signature,
                }
                if verified.scope_exclusions:
                    raw["scope_exclusions"] = copy.deepcopy(verified.scope_exclusions)
                if verified.autonomy:
                    raw["autonomy"] = copy.deepcopy(verified.autonomy)
                if verified.context:
                    raw["context"] = copy.deepcopy(verified.context)
                if verified.amendments:
                    raw["amendments"] = copy.deepcopy(verified.amendments)
        try:
            ensure_no_secrets(raw)
            content_hash = _sha256_payload(raw)
        except (GraphValidationError, ScopeValidationError) as exc:
            raise ScopeValidationError(f"initial mandated baseline is unsafe: {exc}") from exc
        roots_raw = raw.get("scope_roots", [])
        if not isinstance(roots_raw, (list, tuple)) or not roots_raw:
            raise ScopeValidationError("initial signed mandate has no scope roots")
        roots = tuple(_target_root(item, "active") for item in roots_raw)
        exclusions_raw = raw.get("scope_exclusions", []) or []
        exclusions: List[str] = []
        for item in exclusions_raw:
            value = item.get("value") if isinstance(item, Mapping) else item
            canonical = canonical_root(value)
            if not canonical:
                raise ScopeValidationError(
                    f"initial signed mandate has invalid scope exclusion {value!r}"
                )
            if canonical not in exclusions:
                exclusions.append(canonical)
        for field_name in ("mandate_id", "mission_id", "policy_version", "policy_hash"):
            if not isinstance(raw.get(field_name), str) or not raw.get(field_name):
                raise ScopeValidationError(
                    f"initial signed mandate has no {field_name}"
                )
        try:
            issued_at = _format_ts(_parse_timestamp(raw.get("issued_at"), "issued_at"))
            expires_at = _format_ts(_parse_timestamp(raw.get("expires_at"), "expires_at"))
        except ScopeValidationError:
            raise
        return cls(
            mandate_id=str(raw["mandate_id"]),
            mission_id=str(raw["mission_id"]),
            operator=str(raw.get("operator", "")),
            goal=str(raw.get("goal", "")),
            policy_version=str(raw["policy_version"]),
            policy_hash=str(raw["policy_hash"]),
            issued_at=issued_at,
            expires_at=expires_at,
            nonce=str(raw.get("nonce", "")),
            scope_roots=roots,
            scope_exclusions=tuple(sorted(set(exclusions))),
            mandate=raw,
            content_hash=content_hash,
        )

    @property
    def initial_mandate_hash(self) -> str:
        return self.content_hash

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "mandate_id": self.mandate_id,
            "mission_id": self.mission_id,
            "operator": self.operator,
            "goal": self.goal,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "scope_roots": _targets_of_roots(self.scope_roots),
            "scope_exclusions": list(self.scope_exclusions),
            "mandate": copy.deepcopy(self.mandate),
            "content_hash": self.content_hash,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "InitialMandateBaseline":
        if not isinstance(raw, Mapping):
            raise ScopeIntegrityError("initial mandate baseline must be an object")
        mandate = raw.get("mandate")
        if not isinstance(mandate, Mapping):
            raise ScopeIntegrityError("initial mandate baseline has no mandate object")
        try:
            expected = _sha256_payload(dict(mandate))
        except ScopeValidationError as exc:
            raise ScopeIntegrityError(str(exc)) from exc
        if raw.get("content_hash") != expected:
            raise ScopeIntegrityError("initial mandate baseline hash mismatch")
        try:
            baseline = cls.from_mandate(dict(mandate))
        except ScopeValidationError as exc:
            raise ScopeIntegrityError(str(exc)) from exc
        if baseline.content_hash != expected:
            raise ScopeIntegrityError("initial mandate baseline is inconsistent")
        for field_name in ("mandate_id", "mission_id", "policy_version", "policy_hash"):
            if raw.get(field_name) != getattr(baseline, field_name):
                raise ScopeIntegrityError(
                    f"initial mandate baseline {field_name} mismatch"
                )
        if list(raw.get("scope_roots", [])) != _targets_of_roots(baseline.scope_roots):
            raise ScopeIntegrityError("initial mandate baseline scope roots mismatch")
        if list(raw.get("scope_exclusions", [])) != list(baseline.scope_exclusions):
            raise ScopeIntegrityError(
                "initial mandate baseline scope exclusions mismatch"
            )
        return baseline

    def covers(self, target: Mapping[str, Any], policy: Mapping[str, Any]) -> bool:
        if _target_denied_by_policy(target, policy, self):
            return False
        initial_roots = [
            {"value": item["value"], "mode": "active", "ephemeral": False, "notes": item.get("notes", "")}
            for item in self.scope_roots
        ]
        excluded = list(self.scope_exclusions)
        policy_roots, policy_specials = _policy_excluded_list(policy)
        excluded.extend(policy_roots)
        for special in policy_specials:
            if _special_matches(special, target):
                return False
        try:
            if target["value"].startswith("*."):
                value = target["value"]
                if any(item["value"] == value for item in self.scope_roots):
                    return True
                suffix = value[2:]
                resolver = ScopeResolver(
                    roots=initial_roots,
                    excluded=excluded,
                    allow_unresolved=True,
                )
                return bool(resolver.resolve(suffix, active=True).allowed)
            if any(
                item["value"] == target["value"]
                for item in self.scope_roots
            ):
                return True
            resolver = ScopeResolver(
                roots=initial_roots,
                excluded=excluded,
                allow_unresolved=True,
            )
            return bool(
                resolver.resolve(target["value"], active=True).allowed
            )
        except ScopeResolutionError:
            return False

    def assert_active(self, now: datetime) -> None:
        expires = _parse_timestamp(self.expires_at, "expires_at")
        if now >= expires:
            raise ScopeValidationError(
                "initial signed mandate has expired; a signed mandate change is required"
            )


@dataclass(frozen=True)
class ScopeVersion:
    version: int
    scope_roots: Tuple[Dict[str, Any], ...]
    mission_id: str
    branch_id: str
    mandate_id: str
    initial_mandate_hash: str
    policy_version: str
    policy_hash: str
    source: str
    parent_version: int
    parent_hash: str
    provenance: Dict[str, Any]
    created_at: str
    excluded: Tuple[str, ...] = ()
    ports: Tuple[int, ...] = DEFAULT_INITIAL_PORTS
    protocols: Tuple[str, ...] = DEFAULT_INITIAL_PROTOCOLS
    content_hash: str = ""
    schema_version: str = VERSION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ScopeValidationError("version must be a positive integer")
        if isinstance(self.parent_version, bool) or not isinstance(self.parent_version, int) or self.parent_version < 0:
            raise ScopeValidationError("parent_version must be a non-negative integer")
        if self.parent_version >= self.version and self.version > 1:
            raise ScopeValidationError("parent_version must precede version")
        if self.version == 1 and self.parent_version != 0:
            raise ScopeValidationError("initial scope version must have parent 0")
        if self.source not in VERSION_SOURCES:
            raise ScopeValidationError(f"unsupported scope version source {self.source!r}")
        if self.source == "rollback" and self.version == 1:
            raise ScopeValidationError("rollback cannot be the initial scope version")
        mission = _identifier(self.mission_id, "mission_id")
        branch = _identifier(self.branch_id, "branch_id")
        mandate = _identifier(self.mandate_id, "mandate_id")
        initial = _hash_text(self.initial_mandate_hash, "initial_mandate_hash")
        policy_version = _safe_text(self.policy_version, "policy_version", max_length=128)
        policy_hash = _safe_text(self.policy_hash, "policy_hash", max_length=128)
        if not self.scope_roots:
            raise ScopeValidationError("scope version must contain at least one root")
        roots_list: List[Dict[str, Any]] = []
        for item in self.scope_roots:
            root = _target_root(item, "active")
            roots_list.append(root)
        roots_list.sort(key=lambda item: item["value"])
        _targets_ambiguous(roots_list)
        for root in roots_list:
            forbidden = _forbidden_zone_reason(root)
            if forbidden:
                raise ScopeValidationError(
                    f"scope version root {root['value']!r} is forbidden ({forbidden})"
                )
        normalized_excluded = tuple(
            sorted(
                {
                    canonical_root(item)
                    for item in (self.excluded or ())
                    if canonical_root(item)
                }
            )
        )
        ports = _normalize_ports(list(self.ports))
        protocols = _normalize_protocols(list(self.protocols))
        parent_hash = ""
        if self.parent_hash:
            parent_hash = _hash_text(self.parent_hash, "parent_hash")
        created = _format_ts(_parse_timestamp(self.created_at, "created_at"))
        provenance = copy.deepcopy(dict(self.provenance or {}))
        try:
            ensure_no_secrets(provenance)
            graph_canonical_json(provenance)
        except (GraphValidationError, ScopeValidationError) as exc:
            raise ScopeValidationError(f"invalid version provenance: {exc}") from exc
        object.__setattr__(self, "mission_id", mission)
        object.__setattr__(self, "branch_id", branch)
        object.__setattr__(self, "mandate_id", mandate)
        object.__setattr__(self, "initial_mandate_hash", initial)
        object.__setattr__(self, "policy_version", policy_version)
        object.__setattr__(self, "policy_hash", policy_hash)
        object.__setattr__(self, "scope_roots", tuple(roots_list))
        object.__setattr__(self, "excluded", normalized_excluded)
        object.__setattr__(self, "ports", ports)
        object.__setattr__(self, "protocols", protocols)
        object.__setattr__(self, "parent_hash", parent_hash)
        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "provenance", provenance)
        expected = _sha256_payload(self._content_payload())
        if self.content_hash:
            if self.content_hash != expected:
                raise ScopeIntegrityError("scope version content_hash mismatch")
        else:
            object.__setattr__(self, "content_hash", expected)

    def _content_payload(self) -> Dict[str, Any]:
        return {
            "version": int(self.version),
            "scope_roots": _targets_of_roots(self.scope_roots),
            "excluded": list(self.excluded),
            "ports": list(self.ports),
            "protocols": list(self.protocols),
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "mandate_id": self.mandate_id,
            "initial_mandate_hash": self.initial_mandate_hash,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "source": self.source,
            "parent_version": int(self.parent_version),
            "parent_hash": self.parent_hash,
            "provenance": copy.deepcopy(self.provenance),
            "created_at": self.created_at,
        }

    @property
    def content(self) -> Dict[str, Any]:
        payload = self._content_payload()
        payload["content_hash"] = self.content_hash
        return payload

    @property
    def version_hash(self) -> str:
        return self.content_hash

    @property
    def hash(self) -> str:
        return self.content_hash

    @property
    def roots(self) -> List[Dict[str, Any]]:
        return _targets_of_roots(self.scope_roots)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "version": int(self.version),
            "scope_roots": _targets_of_roots(self.scope_roots),
            "excluded": list(self.excluded),
            "ports": list(self.ports),
            "protocols": list(self.protocols),
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "mandate_id": self.mandate_id,
            "initial_mandate_hash": self.initial_mandate_hash,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "source": self.source,
            "parent_version": int(self.parent_version),
            "parent_hash": self.parent_hash,
            "provenance": copy.deepcopy(self.provenance),
            "created_at": self.created_at,
            "content_hash": self.content_hash,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ScopeVersion":
        if not isinstance(raw, Mapping):
            raise ScopeIntegrityError("scope version must be an object")
        schema = raw.get("schema_version", VERSION_SCHEMA_VERSION)
        if schema != VERSION_SCHEMA_VERSION:
            raise ScopeIntegrityError(
                f"unsupported scope version schema {schema!r}"
            )
        try:
            return cls(
                version=cast(int, raw.get("version")),
                scope_roots=tuple(raw.get("scope_roots", raw.get("roots", [])) or ()),
                excluded=tuple(raw.get("excluded", []) or ()),
                ports=tuple(raw.get("ports", DEFAULT_INITIAL_PORTS) or ()),
                protocols=tuple(raw.get("protocols", DEFAULT_INITIAL_PROTOCOLS) or ()),
                mission_id=raw.get("mission_id", ""),
                branch_id=raw.get("branch_id", ""),
                mandate_id=raw.get("mandate_id", ""),
                initial_mandate_hash=raw.get("initial_mandate_hash", ""),
                policy_version=raw.get("policy_version", ""),
                policy_hash=raw.get("policy_hash", ""),
                source=raw.get("source", ""),
                parent_version=raw.get("parent_version", 0),
                parent_hash=raw.get("parent_hash", ""),
                provenance=dict(raw.get("provenance", {}) or {}),
                created_at=raw.get("created_at", ""),
                content_hash=raw.get("content_hash", ""),
            )
        except ScopeVersionError as exc:
            if isinstance(exc, ScopeIntegrityError):
                raise
            raise ScopeIntegrityError(str(exc)) from exc
        except Exception as exc:
            raise ScopeIntegrityError(f"invalid scope version: {exc}") from exc


@dataclass(frozen=True)
class ScopeDecisionRecord:
    decision_id: str
    operation: str
    proposal_id: str
    version: int
    version_hash: str
    requested_version_hash: str
    base_version: int
    base_version_hash: str
    actor: ActorRef
    reason: str
    timestamp: str
    result: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = DECISION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.operation not in DECISION_OPERATIONS:
            raise ScopeValidationError(f"invalid scope decision operation {self.operation!r}")
        if not isinstance(self.actor, ActorRef):
            actor = _coerce_actor(self.actor)
            object.__setattr__(self, "actor", actor)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 0:
            raise ScopeValidationError("decision version must be a non-negative integer")
        if isinstance(self.base_version, bool) or not isinstance(self.base_version, int) or self.base_version < 0:
            raise ScopeValidationError("decision base_version must be a non-negative integer")
        for field_name in ("version_hash", "requested_version_hash", "base_version_hash"):
            value = getattr(self, field_name)
            if value:
                object.__setattr__(self, field_name, _hash_text(value, field_name))
        if not self.decision_id:
            object.__setattr__(self, "decision_id", uuid.uuid4().hex)
        object.__setattr__(self, "decision_id", _identifier(self.decision_id, "decision_id"))
        object.__setattr__(self, "proposal_id", str(self.proposal_id or "")[:128])
        object.__setattr__(self, "reason", _safe_text(self.reason, "reason", max_length=2000, allow_empty=True))
        object.__setattr__(self, "timestamp", _format_ts(_parse_timestamp(self.timestamp, "timestamp")))
        object.__setattr__(self, "result", _safe_text(self.result, "result", max_length=128))
        metadata = copy.deepcopy(dict(self.metadata or {}))
        try:
            ensure_no_secrets(metadata)
            graph_canonical_json(metadata)
        except (GraphValidationError, ScopeValidationError) as exc:
            raise ScopeValidationError(f"invalid decision metadata: {exc}") from exc
        object.__setattr__(self, "metadata", metadata)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "decision_id": self.decision_id,
            "operation": self.operation,
            "proposal_id": self.proposal_id,
            "version": int(self.version),
            "version_hash": self.version_hash,
            "requested_version_hash": self.requested_version_hash,
            "base_version": int(self.base_version),
            "base_version_hash": self.base_version_hash,
            "actor": self.actor.to_dict(),
            "reason": self.reason,
            "timestamp": self.timestamp,
            "result": self.result,
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ScopeDecisionRecord":
        if not isinstance(raw, Mapping):
            raise ScopeIntegrityError("scope decision record must be an object")
        try:
            actor = ActorRef.from_dict(raw.get("actor"))
        except (RuntimeContractError, GraphValidationError) as exc:
            raise ScopeIntegrityError(f"invalid scope decision actor: {exc}") from exc
        try:
            return cls(
                decision_id=str(raw.get("decision_id", "")),
                operation=str(raw.get("operation", "")),
                proposal_id=str(raw.get("proposal_id", "")),
                version=raw.get("version", 0),
                version_hash=str(raw.get("version_hash", "")),
                requested_version_hash=str(raw.get("requested_version_hash", "")),
                base_version=raw.get("base_version", 0),
                base_version_hash=str(raw.get("base_version_hash", "")),
                actor=actor,
                reason=str(raw.get("reason", "")),
                timestamp=str(raw.get("timestamp", "")),
                result=str(raw.get("result", "")),
                metadata=dict(raw.get("metadata", {}) or {}),
            )
        except ScopeVersionError as exc:
            if isinstance(exc, ScopeIntegrityError):
                raise
            raise ScopeIntegrityError(str(exc)) from exc


@dataclass(frozen=True)
class ScopeProposal:
    proposal_id: str
    mission_id: str
    branch_id: str
    request_id: str
    actor: ActorRef
    targets: Tuple[Dict[str, Any], ...]
    justification: str
    evidence: Tuple[Dict[str, Any], ...]
    ports: Tuple[int, ...]
    protocols: Tuple[str, ...]
    scope_basis: str
    policy_version: str
    policy_hash: str
    initial_mandate_hash: str
    base_version: int
    base_version_hash: str
    requested_version_hash: str
    planned_version: Dict[str, Any]
    requires_approval: bool
    auto_eligible: bool
    status: str = "pending"
    created_at: str = ""
    expires_at: str = ""
    updated_at: str = ""
    decision_id: str = ""
    decision_reason: str = ""
    activated_version: int = 0
    activated_at: str = ""
    activated_by: str = ""
    proposal_hash: str = ""
    schema_version: str = PROPOSAL_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.proposal_id:
            object.__setattr__(self, "proposal_id", uuid.uuid4().hex)
        object.__setattr__(self, "proposal_id", _identifier(self.proposal_id, "proposal_id"))
        mission = _identifier(self.mission_id, "mission_id")
        branch = _identifier(self.branch_id, "branch_id")
        request = _identifier(self.request_id, "request_id")
        if not isinstance(self.actor, ActorRef):
            actor = _coerce_actor(self.actor)
        else:
            actor = self.actor
        if isinstance(self.targets, Mapping) or isinstance(self.targets, str):
            raw_targets: Sequence[Any] = [self.targets]
        else:
            raw_targets = list(self.targets or [])
        if not raw_targets:
            raise ScopeValidationError("proposal requires at least one target")
        if len(raw_targets) > MAX_TARGETS:
            raise ScopeValidationError("too many targets in proposal")
        normalized_targets: List[Dict[str, Any]] = []
        for item in raw_targets:
            normalized_targets.append(_target_root(item, "active"))
        normalized_targets.sort(key=lambda item: item["value"])
        _targets_ambiguous(normalized_targets)
        if len({item["value"] for item in normalized_targets}) != len(normalized_targets):
            raise ScopeValidationError("proposal contains duplicate targets")
        justification = _safe_text(
            self.justification,
            "justification",
            max_length=MAX_TEXT_LENGTH,
        )
        evidence_items: Any = self.evidence
        if isinstance(evidence_items, (str, Mapping)):
            evidence_items = [evidence_items]
        normalized_evidence: List[Dict[str, Any]] = []
        for item in evidence_items or []:
            if not isinstance(item, Mapping):
                raise ScopeValidationError("normalized evidence entries must be objects")
            normalized_evidence.append(_normalize_evidence_item(item))
        if not normalized_evidence:
            raise ScopeValidationError("proposal requires at least one verifiable evidence reference")
        if len(normalized_evidence) > MAX_EVIDENCE_ITEMS:
            raise ScopeValidationError("too many evidence references in proposal")
        if self.status not in PROPOSAL_STATUSES:
            raise ScopeValidationError(f"invalid proposal status {self.status!r}")
        if isinstance(self.base_version, bool) or not isinstance(self.base_version, int) or self.base_version < 1:
            raise ScopeValidationError("proposal base_version must be positive")
        if isinstance(self.activated_version, bool) or not isinstance(self.activated_version, int) or self.activated_version < 0:
            raise ScopeValidationError("activated_version must be non-negative")
        for field_name in ("base_version_hash", "requested_version_hash", "initial_mandate_hash"):
            value = getattr(self, field_name)
            if not value:
                raise ScopeValidationError(f"{field_name} is required")
            object.__setattr__(self, field_name, _hash_text(value, field_name))
        if self.proposal_hash:
            _hash_text(self.proposal_hash, "proposal_hash")
        created = _format_ts(_parse_timestamp(self.created_at or _format_ts(_utc_now()), "created_at"))
        expires = self.expires_at or _format_ts(
            _parse_timestamp(created) + timedelta(seconds=DEFAULT_PROPOSAL_TTL_SECONDS)
        )
        expires = _format_ts(_parse_timestamp(expires, "expires_at"))
        if _parse_timestamp(expires) <= _parse_timestamp(created):
            raise ScopeValidationError("proposal expires_at must be after created_at")
        updated = self.updated_at or created
        updated = _format_ts(_parse_timestamp(updated, "updated_at"))
        planned = self.planned_version
        if isinstance(planned, ScopeVersion):
            planned_dict = planned.to_dict()
        elif isinstance(planned, Mapping):
            planned_dict = copy.deepcopy(dict(planned))
            planned_obj = ScopeVersion.from_dict(planned_dict)
            planned_dict = planned_obj.to_dict()
        else:
            raise ScopeValidationError("proposal requires a planned version")
        if planned_dict.get("content_hash") != self.requested_version_hash:
            raise ScopeValidationError(
                "requested_version_hash does not match planned version content_hash"
            )
        if int(planned_dict.get("version", 0)) != self.base_version + 1:
            raise ScopeValidationError("planned version must immediately follow base_version")
        if planned_dict.get("parent_hash") != self.base_version_hash:
            raise ScopeValidationError("planned version parent_hash does not match base version hash")
        ports = _normalize_ports(list(self.ports))
        protocols = _normalize_protocols(list(self.protocols))
        policy_version = _safe_text(self.policy_version, "policy_version", max_length=128)
        policy_hash = _safe_text(self.policy_hash, "policy_hash", max_length=128)
        scope_basis = _safe_text(self.scope_basis, "scope_basis", max_length=128)
        if not isinstance(self.requires_approval, bool) or not isinstance(self.auto_eligible, bool):
            raise ScopeValidationError("proposal eligibility flags must be booleans")
        for field_name in ("decision_id", "decision_reason", "activated_at", "activated_by"):
            value = getattr(self, field_name)
            if value:
                validate_text = _safe_text(value, field_name, max_length=2000)
                object.__setattr__(self, field_name, validate_text)
        if self.activated_at:
            object.__setattr__(self, "activated_at", _format_ts(_parse_timestamp(self.activated_at, "activated_at")))
        try:
            ensure_no_secrets(normalized_evidence)
            graph_canonical_json(normalized_evidence)
        except (GraphValidationError, ScopeValidationError) as exc:
            raise ScopeValidationError(f"proposal evidence is unsafe: {exc}") from exc
        object.__setattr__(self, "mission_id", mission)
        object.__setattr__(self, "branch_id", branch)
        object.__setattr__(self, "request_id", request)
        object.__setattr__(self, "actor", actor)
        object.__setattr__(self, "targets", tuple(normalized_targets))
        object.__setattr__(self, "justification", justification)
        object.__setattr__(self, "evidence", tuple(normalized_evidence))
        object.__setattr__(self, "ports", ports)
        object.__setattr__(self, "protocols", protocols)
        object.__setattr__(self, "scope_basis", scope_basis)
        object.__setattr__(self, "policy_version", policy_version)
        object.__setattr__(self, "policy_hash", policy_hash)
        object.__setattr__(self, "planned_version", planned_dict)
        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "expires_at", expires)
        object.__setattr__(self, "updated_at", updated)
        expected_hash = _sha256_payload(self._immutable_payload())
        if self.proposal_hash:
            if self.proposal_hash != expected_hash:
                raise ScopeIntegrityError("scope proposal_hash mismatch")
        else:
            object.__setattr__(self, "proposal_hash", expected_hash)

    def _immutable_payload(self) -> Dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "request_id": self.request_id,
            "actor": self.actor.to_dict(),
            "targets": _targets_of_roots(self.targets),
            "justification": self.justification,
            "evidence": [copy.deepcopy(item) for item in self.evidence],
            "ports": list(self.ports),
            "protocols": list(self.protocols),
            "scope_basis": self.scope_basis,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "initial_mandate_hash": self.initial_mandate_hash,
            "base_version": int(self.base_version),
            "base_version_hash": self.base_version_hash,
            "requested_version_hash": self.requested_version_hash,
            "planned_version": copy.deepcopy(self.planned_version),
            "requires_approval": bool(self.requires_approval),
            "auto_eligible": bool(self.auto_eligible),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }

    @property
    def target(self) -> str:
        return self.targets[0]["value"] if self.targets else ""

    @property
    def scope_roots(self) -> List[Dict[str, Any]]:
        return _targets_of_roots(self.targets)

    @property
    def proposed_roots(self) -> List[Dict[str, Any]]:
        return self.scope_roots

    @property
    def proposal_hash_value(self) -> str:
        return self.proposal_hash

    def effective_status(self, now: datetime) -> str:
        if self.status == "pending" and now >= _parse_timestamp(self.expires_at, "expires_at"):
            return "expired"
        return self.status

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "proposal_id": self.proposal_id,
            "mission_id": self.mission_id,
            "branch_id": self.branch_id,
            "request_id": self.request_id,
            "actor": self.actor.to_dict(),
            "targets": _targets_of_roots(self.targets),
            "target": self.target,
            "scope_basis": self.scope_basis,
            "justification": self.justification,
            "evidence": [copy.deepcopy(item) for item in self.evidence],
            "ports": list(self.ports),
            "protocols": list(self.protocols),
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "initial_mandate_hash": self.initial_mandate_hash,
            "base_version": int(self.base_version),
            "base_version_hash": self.base_version_hash,
            "requested_version_hash": self.requested_version_hash,
            "planned_version": copy.deepcopy(self.planned_version),
            "requires_approval": bool(self.requires_approval),
            "auto_eligible": bool(self.auto_eligible),
            "status": self.status,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "updated_at": self.updated_at,
            "decision_id": self.decision_id,
            "decision_reason": self.decision_reason,
            "activated_version": int(self.activated_version),
            "activated_at": self.activated_at,
            "activated_by": self.activated_by,
            "proposal_hash": self.proposal_hash,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ScopeProposal":
        if not isinstance(raw, Mapping):
            raise ScopeIntegrityError("scope proposal must be an object")
        if raw.get("schema_version", PROPOSAL_SCHEMA_VERSION) != PROPOSAL_SCHEMA_VERSION:
            raise ScopeIntegrityError("unsupported scope proposal schema version")
        try:
            actor = ActorRef.from_dict(raw.get("actor"))
        except (RuntimeContractError, GraphValidationError) as exc:
            raise ScopeIntegrityError(f"invalid proposal actor: {exc}") from exc
        try:
            return cls(
                proposal_id=str(raw.get("proposal_id", "")),
                mission_id=str(raw.get("mission_id", "")),
                branch_id=str(raw.get("branch_id", "")),
                request_id=str(raw.get("request_id", "")),
                actor=actor,
                targets=tuple(raw.get("targets", raw.get("scope_roots", [])) or ()),
                justification=str(raw.get("justification", "")),
                evidence=tuple(raw.get("evidence", []) or ()),
                ports=tuple(raw.get("ports", []) or ()),
                protocols=tuple(raw.get("protocols", []) or ()),
                scope_basis=str(raw.get("scope_basis", "")),
                policy_version=str(raw.get("policy_version", "")),
                policy_hash=str(raw.get("policy_hash", "")),
                initial_mandate_hash=str(raw.get("initial_mandate_hash", "")),
                base_version=raw.get("base_version", 0),
                base_version_hash=str(raw.get("base_version_hash", "")),
                requested_version_hash=str(raw.get("requested_version_hash", "")),
                planned_version=dict(raw.get("planned_version", {}) or {}),
                requires_approval=bool(raw.get("requires_approval", False)),
                auto_eligible=bool(raw.get("auto_eligible", False)),
                status=str(raw.get("status", "pending")),
                created_at=str(raw.get("created_at", "")),
                expires_at=str(raw.get("expires_at", "")),
                updated_at=str(raw.get("updated_at", "")),
                decision_id=str(raw.get("decision_id", "")),
                decision_reason=str(raw.get("decision_reason", "")),
                activated_version=int(raw.get("activated_version", 0) or 0),
                activated_at=str(raw.get("activated_at", "")),
                activated_by=str(raw.get("activated_by", "")),
                proposal_hash=str(raw.get("proposal_hash", "")),
            )
        except ScopeVersionError as exc:
            if isinstance(exc, ScopeIntegrityError):
                raise
            raise ScopeIntegrityError(str(exc)) from exc
        except Exception as exc:
            raise ScopeIntegrityError(f"invalid scope proposal: {exc}") from exc


def _normalize_evidence_item(item: Mapping[str, Any]) -> Dict[str, Any]:
    raw = dict(item)
    kind = ""
    for key in ("type", "kind", "source_type", "category"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            kind = _safe_text(value, "evidence type", max_length=64)
            break
    ref = ""
    for key in (
        "ref",
        "id",
        "artifact",
        "artifact_id",
        "observation_id",
        "graph_fact_id",
        "fact_id",
        "uri",
        "url",
        "path",
        "artifact_path",
        "name",
    ):
        value = raw.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
            ref = _safe_text(str(value), "evidence reference", max_length=512)
            break
    if not ref:
        raise ScopeValidationError("evidence reference has no identifier or ref")
    if not kind:
        kind = "artifact" if any(
            key in raw for key in ("path", "artifact_path", "artifact", "artifact_id")
        ) else "reference"
    digest = ""
    for key in ("sha256", "hash", "digest", "content_hash", "artifact_hash", "checksum"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            digest = _hash_text(value, f"evidence {key}", allow_bare=True)
            break
    path_value = raw.get("path") or raw.get("artifact_path") or raw.get("file")
    computed = ""
    size: Optional[int] = None
    if path_value is not None:
        if not isinstance(path_value, (str, Path)):
            raise ScopeValidationError("evidence path must be a string")
        path_text = _safe_text(str(path_value), "evidence path", max_length=1024)
        path = Path(path_text).expanduser()
        if not path.exists():
            raise ScopeValidationError(f"evidence artifact not found: {path_text}")
        try:
            info = path.lstat()
        except OSError as exc:
            raise ScopeValidationError(f"cannot inspect evidence artifact: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ScopeValidationError("evidence artifact must be a regular non-symlink file")
        if info.st_size > MAX_EVIDENCE_BYTES:
            raise ScopeValidationError("evidence artifact is too large")
        hasher = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    hasher.update(chunk)
        except OSError as exc:
            raise ScopeValidationError(f"cannot read evidence artifact: {exc}") from exc
        computed = "sha256:" + hasher.hexdigest()
        size = int(info.st_size)
        if digest and digest != computed:
            raise ScopeValidationError("evidence artifact digest mismatch")
        digest = computed
        ref = path_text
    if not digest:
        raise ScopeValidationError(
            "evidence reference requires a sha256 digest or a readable artifact"
        )
    result: Dict[str, Any] = {
        "type": kind,
        "ref": ref,
        "sha256": digest,
    }
    if "source" in raw and raw.get("source") is not None:
        source_text = _safe_text(str(raw.get("source")), "evidence source", max_length=128)
        if source_text and source_text != kind:
            result["source"] = source_text
    if path_value is not None:
        result["path"] = ref
        if size is not None:
            result["size"] = size
    observation_name = raw.get("observation") or raw.get("observation_ref")
    if observation_name is not None:
        observation_text = _safe_text(str(observation_name), "evidence observation", max_length=256)
        if observation_text:
            result["observation"] = observation_text
    target_value = raw.get("target") or raw.get("host") or raw.get("scope_target")
    if target_value is not None:
        canonical, _ = _canonical_target_value(target_value)
        result["target"] = canonical
    timestamp_value = None
    for key in ("observed_at", "timestamp", "at", "collected_at", "created_at"):
        if raw.get(key) not in (None, ""):
            timestamp_value = raw.get(key)
            break
    if timestamp_value is not None:
        result["observed_at"] = _format_ts(
            _parse_timestamp(timestamp_value, "evidence timestamp")
        )
    try:
        ensure_no_secrets(result)
        graph_canonical_json(result)
    except (GraphValidationError, ScopeVersionError) as exc:
        raise ScopeValidationError(f"evidence reference is unsafe: {exc}") from exc
    return result


def _evidence_target_matches(evidence_target: str, targets: Sequence[Mapping[str, Any]]) -> bool:
    target_spec = _target_root(evidence_target, "active")
    for proposed in targets:
        if proposed["value"] == target_spec["value"]:
            return True
        try:
            if proposed["value"].startswith("*."):
                suffix = proposed["value"][2:]
                if target_spec["value"] == suffix or target_spec["value"].endswith("." + suffix):
                    return True
            else:
                resolver = ScopeResolver(
                    roots=[{"value": proposed["value"], "mode": "active"}],
                    excluded=[],
                    allow_unresolved=True,
                )
                if resolver.resolve(target_spec["value"], active=True).allowed:
                    return True
        except Exception:
            continue
    return False


def _validate_evidence(
    evidence: Any,
    targets: Sequence[Mapping[str, Any]],
    *,
    now: datetime,
    max_age_seconds: int,
    future_skew_seconds: int,
) -> Tuple[Dict[str, Any], ...]:
    if evidence is None:
        raise ScopeValidationError(
            "proposal requires a verifiable evidence reference"
        )
    raw_items = evidence if isinstance(evidence, (list, tuple)) else [evidence]
    if not raw_items:
        raise ScopeValidationError(
            "proposal requires a verifiable evidence reference"
        )
    if len(raw_items) > MAX_EVIDENCE_ITEMS:
        raise ScopeValidationError("too many evidence references in proposal")
    normalized = []
    for raw in raw_items:
        if isinstance(raw, str):
            text = raw.strip()
            if not text:
                raise ScopeValidationError("evidence reference must not be empty")
            candidate: Mapping[str, Any] = {"type": "reference", "ref": text}
            if HASH_RE.fullmatch(text) or HEX_HASH_RE.fullmatch(text):
                candidate = {"type": "digest", "ref": text, "sha256": text}
            elif Path(text).expanduser().exists():
                candidate = {"type": "artifact", "path": text}
            normalized.append(_normalize_evidence_item(candidate))
        elif isinstance(raw, Mapping):
            normalized.append(_normalize_evidence_item(raw))
        else:
            raise ScopeValidationError("evidence reference must be an object or string")
    for item in normalized:
        observed_text = item.get("observed_at")
        if observed_text:
            observed = _parse_timestamp(observed_text, "evidence timestamp")
            if observed > now + timedelta(seconds=max(0, future_skew_seconds)):
                raise ScopeValidationError("evidence timestamp is in the future")
            if now - observed > timedelta(seconds=max(1, max_age_seconds)):
                raise ScopeValidationError("evidence is stale")
        evidence_target = item.get("target")
        if evidence_target and not _evidence_target_matches(str(evidence_target), targets):
            raise ScopeValidationError(
                f"evidence target {evidence_target!r} does not match proposed target"
            )
    return tuple(normalized)


def _record_miner(event: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        dict(event),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


@dataclass
class _ScopeState:
    initialized: bool = False
    initial_mandate: Optional[InitialMandateBaseline] = None
    policy: Dict[str, Any] = field(default_factory=dict)
    versions: Dict[int, ScopeVersion] = field(default_factory=dict)
    versions_by_hash: Dict[str, int] = field(default_factory=dict)
    proposals: Dict[str, ScopeProposal] = field(default_factory=dict)
    decisions: List[ScopeDecisionRecord] = field(default_factory=list)
    active_version: int = 0
    events: List[Dict[str, Any]] = field(default_factory=list)
    activated_proposals: Dict[str, int] = field(default_factory=dict)


class ScopeVersionStore:
    """Append-only, hash-chained, fail-closed scope version store."""

    def __init__(
        self,
        path: Any = None,
        *,
        mission_id: str = "",
        branch_id: str = "",
        clock: Optional[Any] = None,
        policy: Any = None,
        evidence_max_age_seconds: int = DEFAULT_EVIDENCE_MAX_AGE_SECONDS,
        proposal_ttl_seconds: float = DEFAULT_PROPOSAL_TTL_SECONDS,
        cache_max_entries: int = 8,
    ):
        if path is None:
            path = Path("output") / "mission" / DEFAULT_SCOPE_FILENAME
        candidate = Path(path).expanduser()
        if candidate.exists() and candidate.is_dir():
            candidate = candidate / DEFAULT_SCOPE_FILENAME
        elif not candidate.suffix and not candidate.exists():
            candidate = candidate / DEFAULT_SCOPE_FILENAME
        self.path = candidate
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.clock = clock or _utc_now
        self._lock = threading.RLock()
        self._cache: "OrderedDict[Tuple[Any, ...], _ScopeState]" = OrderedDict()
        self._cache_max_entries = max(1, int(cache_max_entries))
        self._mission_id = str(mission_id or "")
        self._branch_id = str(branch_id or "")
        self._explicit_policy = policy is not None
        self._policy_input = copy.deepcopy(policy) if isinstance(policy, Mapping) else policy
        self.evidence_max_age_seconds = max(1, int(evidence_max_age_seconds))
        self.proposal_ttl_seconds = max(1.0, float(proposal_ttl_seconds))
        self._registered_actor: Optional[ActorRef] = None
        if self._mission_id:
            self._mission_id = _identifier(self._mission_id, "mission_id")
        if self._branch_id:
            self._branch_id = _identifier(self._branch_id, "branch_id")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Locking and persistence
    # ------------------------------------------------------------------
    @contextlib.contextmanager
    def _file_lock(self):
        self.lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle = None
        try:
            try:
                handle = os.open(
                    str(self.lock_path),
                    os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
            except OSError as exc:
                raise ScopeIntegrityError(
                    f"cannot open scope history lock {self.lock_path}: {exc}"
                ) from exc
            try:
                os.fchmod(handle, 0o600)
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX)
            except (ImportError, OSError) as exc:
                os.close(handle)
                handle = None
                raise ScopeIntegrityError(
                    f"cannot lock scope history {self.lock_path}: {exc}"
                ) from exc
            yield
        finally:
            if handle is not None:
                try:
                    try:
                        import fcntl

                        fcntl.flock(handle, fcntl.LOCK_UN)
                    except (ImportError, OSError):
                        pass
                finally:
                    os.close(handle)

    def _cache_key(self, info: os.stat_result) -> Tuple[Any, ...]:
        return (
            str(self.path.resolve()) if self.path.exists() else str(self.path),
            int(info.st_ino),
            int(info.st_size),
            int(info.st_mtime_ns),
        )

    def _cache_get(self, key: Tuple[Any, ...]) -> Optional[_ScopeState]:
        state = self._cache.get(key)
        if state is not None:
            self._cache.move_to_end(key)
        return state

    def _cache_put(self, key: Tuple[Any, ...], state: _ScopeState) -> None:
        self._cache[key] = state
        self._cache.move_to_end(key)
        while len(self._cache) > self._cache_max_entries:
            self._cache.popitem(last=False)

    def _inspect_text(self, text: str) -> _ScopeState:
        state = _ScopeState()
        prev_hash = GENESIS_HASH
        expected_seq = 1
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except Exception as exc:
                raise ScopeIntegrityError(
                    f"record {line_no} is invalid JSON: {exc}"
                ) from exc
            if not isinstance(event, dict):
                raise ScopeIntegrityError(f"record {line_no} is not an object")
            expected_keys = {
                "schema_version",
                "seq",
                "type",
                "at",
                "payload",
                "prev_hash",
                "hash",
            }
            if set(event) != expected_keys:
                raise ScopeIntegrityError(
                    f"record {line_no} has invalid event fields"
                )
            if event.get("schema_version") != EVENT_SCHEMA_VERSION:
                raise ScopeIntegrityError(
                    f"record {line_no} has unsupported event schema"
                )
            if event.get("seq") != expected_seq:
                raise ScopeIntegrityError(
                    f"record {line_no} sequence mismatch"
                )
            if event.get("prev_hash") != prev_hash:
                raise ScopeIntegrityError(
                    f"record {line_no} prev_hash mismatch"
                )
            actual_hash = event.get("hash")
            if not isinstance(actual_hash, str) or not HASH_RE.fullmatch(actual_hash):
                raise ScopeIntegrityError(f"record {line_no} has invalid hash")
            expected_hash = _record_miner(
                {key: value for key, value in event.items() if key != "hash"}
            )
            if actual_hash != expected_hash:
                raise ScopeIntegrityError(f"record {line_no} hash mismatch")
            try:
                _parse_timestamp(event.get("at"), "event timestamp")
                ensure_no_secrets(event)
            except (ScopeVersionError, GraphValidationError) as exc:
                raise ScopeIntegrityError(f"record {line_no} is invalid: {exc}") from exc
            self._apply_event(state, event)
            state.events.append(event)
            prev_hash = actual_hash
            expected_seq += 1
        return state

    def _load_locked(self, *, require_file: bool = False) -> _ScopeState:
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            if require_file:
                raise ScopeIntegrityError(
                    f"scope history is missing at {self.path}"
                ) from None
            return _ScopeState()
        except OSError as exc:
            raise ScopeIntegrityError(
                f"cannot inspect scope history {self.path}: {exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ScopeIntegrityError(
                f"scope history {self.path} must be a regular file"
            )
        key = self._cache_key(info)
        cached = self._cache_get(key)
        if cached is not None:
            return cached
        try:
            text = self.path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ScopeIntegrityError(
                f"cannot read scope history {self.path}: {exc}"
            ) from exc
        state = self._inspect_text(text)
        self._cache_put(key, state)
        return state

    def _copy_state_for_write(self, state: _ScopeState) -> _ScopeState:
        new_state = _ScopeState(
            initialized=state.initialized,
            initial_mandate=state.initial_mandate,
            policy=copy.deepcopy(state.policy),
            versions=dict(state.versions),
            versions_by_hash=dict(state.versions_by_hash),
            proposals=copy.deepcopy(state.proposals),
            decisions=list(state.decisions),
            active_version=state.active_version,
            events=[dict(event) for event in state.events],
            activated_proposals=dict(state.activated_proposals),
        )
        return new_state

    def _append_locked(
        self,
        state: _ScopeState,
        event_type: str,
        payload: Mapping[str, Any],
        at: datetime,
    ) -> Dict[str, Any]:
        if event_type not in EVENT_TYPES:
            raise ScopeValidationError(f"unsupported scope event type {event_type!r}")
        prev_hash = (
            str(state.events[-1].get("hash", "")) if state.events else GENESIS_HASH
        )
        event = {
            "schema_version": EVENT_SCHEMA_VERSION,
            "seq": len(state.events) + 1,
            "type": event_type,
            "at": _format_ts(at),
            "payload": copy.deepcopy(dict(payload)),
            "prev_hash": prev_hash,
        }
        try:
            ensure_no_secrets(event)
            graph_canonical_json(event)
        except (GraphValidationError, ScopeVersionError) as exc:
            raise ScopeValidationError(f"scope event is invalid: {exc}") from exc
        event["hash"] = _record_miner(event)
        # Verify replay before writing anything durable.
        test_state = self._copy_state_for_write(state)
        self._apply_event(test_state, event)
        line = json.dumps(
            event,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ) + "\n"
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self.path.exists():
                info = self.path.lstat()
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    raise ScopeIntegrityError(
                        f"scope history {self.path} must be a regular file"
                    )
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(self.path, 0o600)
            try:
                dir_fd = os.open(str(self.path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except ScopeIntegrityError:
            raise
        except OSError as exc:
            raise ScopeIntegrityError(
                f"cannot append scope history {self.path}: {exc}"
            ) from exc
        # Invalidate cache and reload to guarantee the on-disk view matches.
        self._cache.clear()
        loaded = self._load_locked(require_file=True)
        return loaded.events[-1]

    # ------------------------------------------------------------------
    # Event replay
    # ------------------------------------------------------------------
    def _apply_event(self, state: _ScopeState, event: Mapping[str, Any]) -> None:
        try:
            event_type = str(event.get("type", ""))
            at = _parse_timestamp(event.get("at"), "event timestamp")
            payload = event.get("payload")
            if not isinstance(payload, Mapping):
                raise ScopeIntegrityError("event payload must be an object")
            if event_type not in EVENT_TYPES:
                raise ScopeIntegrityError(
                    f"unknown scope event type {event_type!r}"
                )
            if event_type == "initial_version":
                self._apply_initial(state, payload, at)
            elif event_type == "proposal":
                self._apply_proposal(state, payload, at)
            elif event_type == "proposal_transition":
                self._apply_transition(state, payload, at)
            elif event_type == "activation":
                self._apply_activation(state, payload, at)
            elif event_type == "rollback":
                self._apply_rollback(state, payload, at)
            elif event_type == "policy":
                self._apply_policy(state, payload, at)
        except ScopeIntegrityError:
            raise
        except ScopeVersionError as exc:
            raise ScopeIntegrityError(str(exc)) from exc
        except Exception as exc:
            raise ScopeIntegrityError(f"invalid scope event: {exc}") from exc

    def _decisions_from_payload(self, payload: Mapping[str, Any]) -> List[ScopeDecisionRecord]:
        raw_decisions = payload.get("decisions")
        if raw_decisions is None:
            raw_decisions = [payload.get("decision")] if payload.get("decision") else []
        if not isinstance(raw_decisions, list):
            raise ScopeIntegrityError("event decisions must be a list")
        decisions = []
        for raw in raw_decisions:
            if not isinstance(raw, Mapping):
                raise ScopeIntegrityError("decision record must be an object")
            decisions.append(ScopeDecisionRecord.from_dict(raw))
        return decisions

    def _apply_initial(
        self,
        state: _ScopeState,
        payload: Mapping[str, Any],
        at: datetime,
    ) -> None:
        if state.initialized:
            raise ScopeIntegrityError("duplicate initial scope version")
        baseline = InitialMandateBaseline.from_dict(
            cast(Mapping[str, Any], payload.get("initial_mandate"))
        )
        raw_version = payload.get("version")
        version = ScopeVersion.from_dict(cast(Mapping[str, Any], raw_version))
        if version.version != 1 or version.source != "initial_mandate" or version.parent_version != 0:
            raise ScopeIntegrityError("initial scope version is malformed")
        if version.initial_mandate_hash != baseline.content_hash:
            raise ScopeIntegrityError("initial scope version baseline hash mismatch")
        if version.mission_id != baseline.mission_id:
            raise ScopeIntegrityError("initial scope version mission mismatch")
        policy = normalize_policy(
            payload.get("policy"),
            default_version=baseline.policy_version,
            default_hash=baseline.policy_hash,
        )
        if version.policy_hash != policy["policy_hash"] and payload.get("policy") is not None:
            # A policy snapshot persisted at init must bind the version exactly.
            if version.policy_hash != str(payload.get("policy", {}).get("policy_hash", "")):
                raise ScopeIntegrityError("initial scope policy hash mismatch")
        decisions = self._decisions_from_payload(payload)
        if not any(item.operation == "activate" for item in decisions):
            raise ScopeIntegrityError("initial scope version has no activation record")
        state.initialized = True
        state.initial_mandate = baseline
        state.policy = policy
        state.versions[version.version] = version
        state.versions_by_hash[version.content_hash] = version.version
        state.active_version = version.version
        state.decisions.extend(decisions)
        if not self._mission_id:
            self._mission_id = baseline.mission_id
        if self._mission_id != baseline.mission_id:
            raise ScopeIntegrityError("scope store mission mismatch")
        if not self._branch_id:
            self._branch_id = version.branch_id
        if self._branch_id != version.branch_id:
            raise ScopeIntegrityError("scope store branch mismatch")

    def _apply_policy(
        self, state: _ScopeState, payload: Mapping[str, Any], at: datetime
    ) -> None:
        if not state.initialized:
            raise ScopeIntegrityError("policy event before scope initialization")
        policy = normalize_policy(
            payload.get("policy"),
            default_version=state.policy.get("version", ""),
            default_hash=state.policy.get("policy_hash", ""),
        )
        if payload.get("policy_hash") and payload.get("policy_hash") != policy["policy_hash"]:
            raise ScopeIntegrityError("policy event hash mismatch")
        state.policy = policy

    def _apply_proposal(
        self, state: _ScopeState, payload: Mapping[str, Any], at: datetime
    ) -> None:
        if not state.initialized:
            raise ScopeIntegrityError("proposal before scope initialization")
        raw = payload.get("proposal")
        proposal = ScopeProposal.from_dict(cast(Mapping[str, Any], raw))
        if proposal.status != "pending" or proposal.activated_version:
            raise ScopeIntegrityError("proposal creation event must be pending")
        if proposal.proposal_id in state.proposals:
            raise ScopeIntegrityError("duplicate proposal id")
        initial_mandate = state.initial_mandate
        if initial_mandate is None:
            raise ScopeIntegrityError("scope history has no initial mandate")
        if proposal.mission_id != initial_mandate.mission_id or proposal.mission_id != self._mission_id:
            raise ScopeIntegrityError("proposal mission mismatch")
        if proposal.branch_id != state.versions[state.active_version].branch_id:
            raise ScopeIntegrityError("proposal branch mismatch")
        if proposal.initial_mandate_hash != initial_mandate.content_hash:
            raise ScopeIntegrityError("proposal initial mandate mismatch")
        active = state.versions[state.active_version]
        if proposal.base_version != active.version or proposal.base_version_hash != active.content_hash:
            raise ScopeIntegrityError("proposal base version is not the active version")
        planned = ScopeVersion.from_dict(proposal.planned_version)
        if (
            planned.version != active.version + 1
            or planned.parent_version != active.version
            or planned.parent_hash != active.content_hash
            or planned.content_hash != proposal.requested_version_hash
            or planned.initial_mandate_hash != proposal.initial_mandate_hash
            or planned.mission_id != proposal.mission_id
            or planned.branch_id != proposal.branch_id
        ):
            raise ScopeIntegrityError("proposal planned version is inconsistent")
        if planned.policy_hash != proposal.policy_hash or planned.policy_version != proposal.policy_version:
            raise ScopeIntegrityError("proposal planned version policy mismatch")
        active_roots = {item["value"] for item in active.scope_roots}
        planned_roots = {item["value"] for item in planned.scope_roots}
        target_roots = {item["value"] for item in proposal.targets}
        if not active_roots.issubset(planned_roots) or not target_roots.issubset(planned_roots):
            raise ScopeIntegrityError("proposal planned scope roots are inconsistent")
        if planned.source == "initial_mandate":
            if not proposal.auto_eligible or proposal.scope_basis != "initial_mandate":
                raise ScopeIntegrityError("initial_mandate source requires auto-eligible proposal")
            if planned.ports != active.ports or planned.protocols != active.protocols:
                raise ScopeIntegrityError("auto-inclusion cannot expand ports or protocols")
            policy = state.policy
            if not all(initial_mandate.covers(item, policy) for item in proposal.targets):
                raise ScopeIntegrityError("auto-inclusion target is outside initial mandate")
        elif planned.source != "operator_approval":
            raise ScopeIntegrityError("proposal creation has invalid planned source")
        elif proposal.requires_approval is not True:
            raise ScopeIntegrityError("operator-approval proposal must require approval")
        decisions = self._decisions_from_payload(payload)
        propose_records = [item for item in decisions if item.operation == "propose"]
        if len(propose_records) != 1:
            raise ScopeIntegrityError("proposal requires one propose decision")
        state.proposals[proposal.proposal_id] = proposal
        state.decisions.extend(decisions)

    def _apply_transition(
        self, state: _ScopeState, payload: Mapping[str, Any], at: datetime
    ) -> None:
        if not state.initialized:
            raise ScopeIntegrityError("proposal transition before initialization")
        proposal = ScopeProposal.from_dict(cast(Mapping[str, Any], payload.get("proposal")))
        previous = state.proposals.get(proposal.proposal_id)
        if previous is None:
            raise ScopeIntegrityError("transition for unknown proposal")
        if previous.status != "pending":
            raise ScopeIntegrityError("transition on non-pending proposal")
        if proposal.status not in TERMINAL_PROPOSAL_STATUSES | {"approved"}:
            raise ScopeIntegrityError("proposal transition has invalid target status")
        if proposal._immutable_payload() != previous._immutable_payload():
            raise ScopeIntegrityError("proposal transition changed immutable fields")
        if proposal.proposal_hash != previous.proposal_hash:
            raise ScopeIntegrityError("proposal transition changed proposal hash")
        if proposal.activated_version or proposal.activated_at:
            raise ScopeIntegrityError("proposal transition activated a version")
        decisions = self._decisions_from_payload(payload)
        if not decisions:
            raise ScopeIntegrityError("proposal transition has no decision record")
        expected_operation = {
            "approved": "approve",
            "rejected": "reject",
            "expired": "expire",
            "withdrawn": "withdraw",
        }[proposal.status]
        if not any(item.operation == expected_operation for item in decisions):
            raise ScopeIntegrityError("proposal transition decision operation mismatch")
        state.proposals[proposal.proposal_id] = proposal
        state.decisions.extend(decisions)

    def _apply_activation(
        self, state: _ScopeState, payload: Mapping[str, Any], at: datetime
    ) -> None:
        if not state.initialized:
            raise ScopeIntegrityError("activation before scope initialization")
        proposal = ScopeProposal.from_dict(cast(Mapping[str, Any], payload.get("proposal")))
        previous = state.proposals.get(proposal.proposal_id)
        if previous is None:
            raise ScopeIntegrityError("activation of unknown proposal")
        if proposal.status != "approved":
            raise ScopeIntegrityError("activation requires approved proposal")
        if previous.status not in {"pending", "approved"}:
            raise ScopeIntegrityError("activation requires a pending or approved proposal")
        if proposal.proposal_hash != previous.proposal_hash:
            raise ScopeIntegrityError("activation changed proposal hash")
        if previous.activated_version:
            raise ScopeIntegrityError("proposal activated twice")
        if proposal._immutable_payload() != previous._immutable_payload():
            raise ScopeIntegrityError("activation changed immutable proposal fields")
        if not proposal.activated_at or not proposal.activated_by:
            raise ScopeIntegrityError("activation proposal lacks activation metadata")
        active = state.versions[state.active_version]
        if (
            active.content_hash != previous.base_version_hash
            or active.version != previous.base_version
        ):
            raise ScopeIntegrityError("activation CAS mismatch in history")
        version = ScopeVersion.from_dict(cast(Mapping[str, Any], payload.get("version")))
        if (
            version.content_hash != previous.requested_version_hash
            or version.version != active.version + 1
            or version.parent_version != active.version
            or version.parent_hash != active.content_hash
        ):
            raise ScopeIntegrityError("activation version does not match approved proposal")
        if proposal.activated_version != version.version:
            raise ScopeIntegrityError("activation proposal version mismatch")
        decisions = self._decisions_from_payload(payload)
        if not any(item.operation == "activate" for item in decisions):
            raise ScopeIntegrityError("activation has no activate decision")
        if previous.status == "pending" and not any(
            item.operation == "approve" for item in decisions
        ):
            raise ScopeIntegrityError("direct activation lacks an approve decision")
        if proposal.proposal_hash != previous.proposal_hash:
            raise ScopeIntegrityError("activation changed proposal hash")
        state.proposals[proposal.proposal_id] = proposal
        state.versions[version.version] = version
        state.versions_by_hash[version.content_hash] = version.version
        state.active_version = version.version
        state.activated_proposals[proposal.proposal_id] = version.version
        state.decisions.extend(decisions)

    def _apply_rollback(
        self, state: _ScopeState, payload: Mapping[str, Any], at: datetime
    ) -> None:
        if not state.initialized:
            raise ScopeIntegrityError("rollback before scope initialization")
        active = state.versions[state.active_version]
        version = ScopeVersion.from_dict(cast(Mapping[str, Any], payload.get("version")))
        if version.source != "rollback":
            raise ScopeIntegrityError("rollback event version has wrong source")
        if (
            version.version != active.version + 1
            or version.parent_version != active.version
            or version.parent_hash != active.content_hash
        ):
            raise ScopeIntegrityError("rollback version parent mismatch")
        restored = version.provenance.get("restored_version")
        if not isinstance(restored, int) or restored not in state.versions:
            raise ScopeIntegrityError("rollback provenance has invalid restored_version")
        decisions = self._decisions_from_payload(payload)
        if not any(item.operation == "rollback" for item in decisions):
            raise ScopeIntegrityError("rollback has no rollback decision")
        state.versions[version.version] = version
        state.versions_by_hash[version.content_hash] = version.version
        state.active_version = version.version
        state.decisions.extend(decisions)

    # ------------------------------------------------------------------
    # Read API
    # ------------------------------------------------------------------
    @property
    def initialized(self) -> bool:
        with self._lock:
            with self._file_lock():
                return self._load_locked().initialized

    @property
    def initial_mandate(self) -> Optional[InitialMandateBaseline]:
        with self._lock:
            with self._file_lock():
                return self._load_locked().initial_mandate

    @property
    def policy(self) -> Dict[str, Any]:
        with self._lock:
            with self._file_lock():
                state = self._load_locked()
                return copy.deepcopy(state.policy)

    @property
    def active_version(self) -> ScopeVersion:
        return self.current_version()

    def current_version(self) -> ScopeVersion:
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                if not state.initialized or state.active_version not in state.versions:
                    raise ScopeIntegrityError("active scope version is missing")
                return state.versions[state.active_version]

    def active_version_hash(self) -> str:
        return self.current_version().content_hash

    def active_snapshot(self) -> Dict[str, Any]:
        version = self.current_version()
        return {
            "version": version.version,
            "content_hash": version.content_hash,
            "content": version.content,
            "to_dict": version.to_dict(),
        }

    def get_version(self, version: Any) -> ScopeVersion:
        state = self._read_state()
        if isinstance(version, str):
            if HASH_RE.fullmatch(version):
                number = state.versions_by_hash.get(version)
                if number is None:
                    raise ScopeNotFound(f"scope version hash not found: {version}")
                return state.versions[number]
            try:
                version = int(version)
            except ValueError as exc:
                raise ScopeNotFound(f"scope version not found: {version}") from exc
        if isinstance(version, bool) or not isinstance(version, int):
            raise ScopeValidationError("version must be an integer or content hash")
        if version not in state.versions:
            raise ScopeNotFound(f"scope version not found: {version}")
        return state.versions[version]

    def list_versions(self) -> List[ScopeVersion]:
        state = self._read_state()
        return [state.versions[key] for key in sorted(state.versions)]

    def versions(self) -> List[ScopeVersion]:
        return self.list_versions()

    def get_proposal(self, proposal_id: str) -> ScopeProposal:
        state = self._read_state()
        proposal = state.proposals.get(str(proposal_id))
        if proposal is None:
            raise ScopeNotFound(f"scope proposal not found: {proposal_id}")
        return proposal

    def list_proposals(self, status: Optional[str] = None) -> List[ScopeProposal]:
        state = self._read_state()
        now = _coerce_now(self.clock())
        rows = []
        for proposal in state.proposals.values():
            if status is not None:
                effective = proposal.effective_status(now)
                if effective != str(status).lower():
                    continue
            rows.append(proposal)
        rows.sort(key=lambda item: item.created_at)
        return rows

    def proposals(self, status: Optional[str] = None) -> List[ScopeProposal]:
        return self.list_proposals(status)

    def decision_records(self) -> List[ScopeDecisionRecord]:
        return list(self._read_state().decisions)

    def decisions(self) -> List[ScopeDecisionRecord]:
        return self.decision_records()

    def _read_state(self) -> _ScopeState:
        with self._lock:
            with self._file_lock():
                return self._load_locked()

    def verify_chain(self) -> List[str]:
        with self._lock:
            with self._file_lock():
                try:
                    self._load_locked()
                    return []
                except ScopeIntegrityError as exc:
                    return [str(exc)]

    def assert_integrity(self) -> None:
        with self._lock:
            with self._file_lock():
                self._load_locked(require_file=True)

    verify = verify_chain

    # ------------------------------------------------------------------
    # Initialization and policy
    # ------------------------------------------------------------------
    def initialize(
        self,
        initial_mandate: Any = None,
        *,
        mandate: Any = None,
        actor: Any = None,
        policy: Any = None,
        key: Any = None,
        key_path: Any = None,
        now: Any = None,
        ports: Any = None,
        protocols: Any = None,
        mission_id: str = "",
        branch_id: str = "",
        initial_roots: Any = None,
    ) -> ScopeVersion:
        if initial_mandate is None:
            initial_mandate = mandate
        if initial_mandate is None:
            raise ScopeValidationError("initial signed mandate is required")
        observed = _coerce_now(now if now is not None else self.clock())
        baseline = InitialMandateBaseline.from_mandate(
            initial_mandate,
            key=key,
            key_path=key_path,
            now=observed,
        )
        baseline.assert_active(observed)
        mission = (
            _identifier(mission_id, "mission_id")
            if mission_id
            else self._mission_id or baseline.mission_id
        )
        if mission != baseline.mission_id:
            raise ScopeConflict(
                f"scope store mission {mission!r} does not match mandate mission {baseline.mission_id!r}"
            )
        branch = (
            _identifier(branch_id, "branch_id")
            if branch_id
            else self._branch_id or "main"
        )
        if initial_roots is not None:
            roots_raw, embedded_ports = _normalize_targets(initial_roots)
            # Roots may only be narrower than or equal to the signed mandate.
            for root in roots_raw:
                if not baseline.covers(root, {"excluded": [], "auto_include": False}):
                    raise ScopeValidationError(
                        f"initial scope root {root['value']!r} is outside the signed mandate"
                    )
        else:
            roots_raw = tuple(_target_root(item, "active") for item in baseline.scope_roots)
            embedded_ports = ()
        if not roots_raw:
            raise ScopeValidationError("initial scope version needs at least one scope root")
        initial_ports = (
            _normalize_ports(ports)
            if ports is not None
            else (
                embedded_ports
                or _mandate_context_ports(baseline)
                or DEFAULT_INITIAL_PORTS
            )
        )
        initial_protocols = (
            _normalize_protocols(protocols)
            if protocols is not None
            else (_mandate_context_protocols(baseline) or DEFAULT_INITIAL_PROTOCOLS)
        )
        if "auto_include" in baseline.mandate.get("context", {}) and policy is None:
            policy_source: Any = baseline.mandate.get("context", {})
        else:
            policy_source = policy if policy is not None else (
                self._policy_input
                if self._explicit_policy
                else baseline.mandate.get("context", {})
            )
        policy_obj = normalize_policy(
            policy_source if policy_source is not None else {},
            default_version=baseline.policy_version,
            default_hash=baseline.policy_hash,
        )
        self._validate_initial_policy(baseline, policy_obj)
        excluded = list(baseline.scope_exclusions)
        for item in policy_obj.get("excluded", []):
            if not str(item).startswith("special:"):
                canonical = canonical_root(item)
                if canonical and canonical not in excluded:
                    excluded.append(canonical)
        created = _format_ts(observed)
        version = ScopeVersion(
            version=1,
            scope_roots=tuple(roots_raw),
            excluded=tuple(sorted(excluded)),
            ports=initial_ports,
            protocols=initial_protocols,
            mission_id=baseline.mission_id,
            branch_id=branch,
            mandate_id=baseline.mandate_id,
            initial_mandate_hash=baseline.content_hash,
            policy_version=policy_obj["version"],
            policy_hash=policy_obj["policy_hash"],
            source="initial_mandate",
            parent_version=0,
            parent_hash="",
            provenance={
                "mandate_id": baseline.mandate_id,
                "mandate_nonce": baseline.nonce,
                "mandate_signature_hash": _sha256_payload(
                    str(baseline.mandate.get("signature", ""))
                ),
            },
            created_at=created,
        )
        actor_value = _coerce_actor(
            actor if actor is not None else baseline.operator,
            default_id="operator",
            default_kind="system",
        )
        decision = ScopeDecisionRecord(
            decision_id=uuid.uuid4().hex,
            operation="activate",
            proposal_id="",
            version=1,
            version_hash=version.content_hash,
            requested_version_hash=version.content_hash,
            base_version=0,
            base_version_hash="",
            actor=actor_value,
            reason="initial scope version from signed mandate",
            timestamp=created,
            result="active",
            metadata={"source": "initial_mandate"},
        )
        payload = {
            "initial_mandate": baseline.to_dict(),
            "version": version.to_dict(),
            "policy": _policy_payload(policy_obj),
            "decisions": [decision.to_dict()],
        }
        with self._lock:
            with self._file_lock():
                existing = self._load_locked()
                if existing.initialized:
                    if (
                        existing.initial_mandate is not None
                        and existing.initial_mandate.content_hash == baseline.content_hash
                    ):
                        return existing.versions[existing.active_version]
                    raise ScopeConflict("scope history is already initialized")
                self._mission_id = baseline.mission_id
                self._branch_id = branch
                self._append_locked(_ScopeState(), "initial_version", payload, observed)
                loaded = self._load_locked(require_file=True)
                return loaded.versions[loaded.active_version]

    def _validate_initial_policy(
        self, baseline: InitialMandateBaseline, policy: Mapping[str, Any]
    ) -> None:
        explicit_hash = ""
        raw_policy = policy.get("policy_hash", "")
        if raw_policy and raw_policy != baseline.policy_hash:
            # Explicit policy changes at initialization must still carry the
            # signed policy hash; otherwise fail closed.
            raise ScopeValidationError(
                "initial scope policy_hash must match the signed mandate policy_hash"
            )
        del explicit_hash, policy

    def configure_policy(
        self,
        policy: Any,
        *,
        actor: Any = None,
        reason: str = "",
        now: Any = None,
    ) -> Dict[str, Any]:
        observed = _coerce_now(now if now is not None else self.clock())
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                if not state.initialized or state.initial_mandate is None:
                    raise ScopeIntegrityError("scope history is not initialized")
                actor_value = _coerce_actor(
                    actor if actor is not None else "system",
                    default_id="system",
                    default_kind="system",
                )
                if actor_value.kind not in {"operator", "system", "service"}:
                    raise ScopeValidationError(
                        "policy changes require an explicit operator/system actor"
                    )
                normalized = normalize_policy(
                    policy,
                    default_version=state.policy.get("version", ""),
                    default_hash="",
                )
                payload = {
                    "policy": _policy_payload(normalized),
                    "reason": _safe_text(reason, "reason", max_length=1000, allow_empty=True),
                    "actor": actor_value.to_dict(),
                }
                self._append_locked(state, "policy", payload, observed)
                return copy.deepcopy(normalized)

    set_policy = configure_policy

    # ------------------------------------------------------------------
    # Proposal and transition API
    # ------------------------------------------------------------------
    def propose(
        self,
        targets: Any = None,
        justification: Any = "",
        evidence: Any = None,
        *,
        target: Any = None,
        actor: Any = None,
        mission_id: str = "",
        branch_id: str = "",
        request_id: str = "",
        ports: Any = None,
        protocols: Any = None,
        mode: str = "active",
        policy: Any = None,
        auto_include: bool = False,
        expires_at: Any = None,
        now: Any = None,
        evidence_max_age_seconds: Optional[int] = None,
        future_skew_seconds: Optional[int] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> ScopeProposal:
        if targets is None and target is not None:
            targets = target
        if targets is None:
            raise ScopeValidationError("at least one canonical target is required")
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor,
            default_id="agent",
            default_kind="agent",
        )
        policy_obj: Optional[Dict[str, Any]] = None
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                if not state.initialized or state.initial_mandate is None:
                    raise ScopeIntegrityError("scope history is not initialized")
                baseline = state.initial_mandate
                baseline.assert_active(observed)
                active = state.versions[state.active_version]
                if policy is not None:
                    active_policy = copy.deepcopy(state.policy)
                    policy_obj = normalize_policy(
                        policy,
                        default_version=str(active_policy.get("version", "")),
                        default_hash=str(active_policy.get("policy_hash", "")),
                    )
                    if (
                        bool(policy_obj.get("auto_include"))
                        != bool(active_policy.get("auto_include"))
                        or list(policy_obj.get("excluded", []))
                        != list(active_policy.get("excluded", []))
                        or str(policy_obj.get("version", ""))
                        != str(active_policy.get("version", ""))
                        or str(policy_obj.get("policy_hash", ""))
                        != str(active_policy.get("policy_hash", ""))
                    ):
                        raise ScopeConflict(
                            "scope proposal cannot modify the active scope policy"
                        )
                proposal_mission = (
                    _identifier(mission_id, "mission_id")
                    if mission_id
                    else baseline.mission_id
                )
                if proposal_mission != baseline.mission_id:
                    raise ScopeValidationError("proposal mission_id does not match scope history")
                proposal_branch = (
                    _identifier(branch_id, "branch_id")
                    if branch_id
                    else active.branch_id
                )
                if proposal_branch != active.branch_id:
                    raise ScopeConflict("proposal branch_id does not match active scope branch")
                request = (
                    _identifier(request_id, "request_id")
                    if request_id
                    else uuid.uuid4().hex
                )
                effective_policy = (
                    policy_obj
                    if policy_obj is not None
                    else copy.deepcopy(state.policy)
                )
                normalized_targets, embedded_ports = _normalize_targets(
                    targets, default_mode=mode
                )
                for item in normalized_targets:
                    denial = _target_denied_by_policy(item, effective_policy, baseline)
                    if denial:
                        raise ScopeValidationError(denial)
                evidence_list = _validate_evidence(
                    evidence,
                    normalized_targets,
                    now=observed,
                    max_age_seconds=(
                        self.evidence_max_age_seconds
                        if evidence_max_age_seconds is None
                        else max(1, int(evidence_max_age_seconds))
                    ),
                    future_skew_seconds=(
                        DEFAULT_EVIDENCE_FUTURE_SKEW_SECONDS
                        if future_skew_seconds is None
                        else max(0, int(future_skew_seconds))
                    ),
                )
                requested_ports = (
                    _normalize_ports(ports)
                    if ports is not None
                    else embedded_ports
                )
                effective_ports = tuple(
                    sorted(set(active.ports) | set(requested_ports))
                )
                requested_protocols = _normalize_protocols(protocols)
                effective_protocols = tuple(
                    sorted(set(active.protocols) | set(requested_protocols))
                )
                ports_expanded = effective_ports != active.ports
                protocols_expanded = effective_protocols != active.protocols
                all_covered = all(
                    baseline.covers(item, effective_policy)
                    for item in normalized_targets
                )
                policy_auto = bool(effective_policy.get("auto_include", False))
                auto_eligible = bool(
                    all_covered and not ports_expanded and not protocols_expanded
                )
                can_auto = bool(auto_eligible and policy_auto)
                planned_source = (
                    "initial_mandate"
                    if (can_auto and bool(auto_include))
                    else "operator_approval"
                )
                scope_basis = _safe_text(
                    "initial_mandate" if auto_eligible else "operator_approval",
                    "scope_basis",
                    max_length=128,
                )
                proposal_id = uuid.uuid4().hex
                created = _format_ts(observed)
                if expires_at is None:
                    expiry = observed + timedelta(seconds=self.proposal_ttl_seconds)
                else:
                    expiry = _parse_timestamp(expires_at, "expires_at")
                    if expiry <= observed:
                        raise ScopeValidationError("proposal expires_at must be in the future")
                merged_roots = _merge_roots(active.scope_roots, normalized_targets)
                excluded = set(active.excluded) | set(baseline.scope_exclusions)
                for item in effective_policy.get("excluded", []):
                    if not str(item).startswith("special:"):
                        canonical = canonical_root(item)
                        if canonical:
                            excluded.add(canonical)
                planned_version = ScopeVersion(
                    version=active.version + 1,
                    scope_roots=merged_roots,
                    excluded=tuple(sorted(excluded)),
                    ports=effective_ports,
                    protocols=effective_protocols,
                    mission_id=baseline.mission_id,
                    branch_id=active.branch_id,
                    mandate_id=baseline.mandate_id,
                    initial_mandate_hash=baseline.content_hash,
                    policy_version=str(effective_policy.get("version", "")),
                    policy_hash=str(effective_policy.get("policy_hash", "")),
                    source=planned_source,
                    parent_version=active.version,
                    parent_hash=active.content_hash,
                    provenance={
                        "proposal_id": proposal_id,
                        "request_id": request,
                        "actor": actor_value.to_dict(),
                        "initial_mandate_hash": baseline.content_hash,
                        "policy_hash": str(effective_policy.get("policy_hash", "")),
                    },
                    created_at=created,
                )
                proposal = ScopeProposal(
                    proposal_id=proposal_id,
                    mission_id=baseline.mission_id,
                    branch_id=active.branch_id,
                    request_id=request,
                    actor=actor_value,
                    targets=normalized_targets,
                    justification=justification,
                    evidence=evidence_list,
                    ports=requested_ports,
                    protocols=requested_protocols,
                    scope_basis=scope_basis,
                    policy_version=str(effective_policy.get("version", "")),
                    policy_hash=str(effective_policy.get("policy_hash", "")),
                    initial_mandate_hash=baseline.content_hash,
                    base_version=active.version,
                    base_version_hash=active.content_hash,
                    requested_version_hash=planned_version.content_hash,
                    planned_version=planned_version.to_dict(),
                    requires_approval=not (can_auto and bool(auto_include)),
                    auto_eligible=auto_eligible,
                    status="pending",
                    created_at=created,
                    expires_at=_format_ts(expiry),
                    updated_at=created,
                )
                proposed_decision = ScopeDecisionRecord(
                    decision_id=uuid.uuid4().hex,
                    operation="propose",
                    proposal_id=proposal.proposal_id,
                    version=active.version + 1,
                    version_hash=proposal.requested_version_hash,
                    requested_version_hash=proposal.requested_version_hash,
                    base_version=active.version,
                    base_version_hash=active.content_hash,
                    actor=actor_value,
                    reason=_safe_text(
                        justification,
                        "justification",
                        max_length=MAX_TEXT_LENGTH,
                    ),
                    timestamp=created,
                    result="pending",
                    metadata={
                        "proposal_hash": proposal.proposal_hash,
                        "auto_eligible": auto_eligible,
                        "requires_approval": not (can_auto and bool(auto_include)),
                        **({
                            "client_metadata": dict(metadata)
                        } if metadata else {}),
                    },
                )
                payload = {
                    "proposal": proposal.to_dict(),
                    "decisions": [proposed_decision.to_dict()],
                }
                self._append_locked(state, "proposal", payload, observed)
                current_state = self._load_locked(require_file=True)
                stored = current_state.proposals[proposal.proposal_id]
                if auto_include and not stored.requires_approval and stored.auto_eligible:
                    system_actor = ActorRef(actor_id="scope_policy", kind="system")
                    return self._activate_locked(
                        current_state,
                        stored,
                        actor=system_actor,
                        reason=(
                            "auto-included: target is covered by the initial signed "
                            "mandate and policy allows automatic inclusion"
                        ),
                        approval_actor=None,
                        observed=observed,
                        auto=True,
                    )
                return stored

    def scope_propose(self, *args: Any, **kwargs: Any) -> ScopeProposal:
        return self.propose(*args, **kwargs)

    def _transition_locked(
        self,
        state: _ScopeState,
        proposal_id: str,
        *,
        new_status: str,
        operation: str,
        actor: ActorRef,
        reason: str,
        observed: datetime,
    ) -> ScopeProposal:
        proposal = state.proposals.get(str(proposal_id))
        if proposal is None:
            raise ScopeNotFound(f"scope proposal not found: {proposal_id}")
        effective = proposal.effective_status(observed)
        if effective == "expired" and proposal.status == "pending":
            proposal = self._mark_expired_locked(state, proposal, observed)
        if proposal.status != "pending":
            raise ScopeConflict(
                f"scope proposal {proposal_id} is {proposal.status}; transition is terminal"
            )
        if new_status not in TERMINAL_PROPOSAL_STATUSES:
            raise ScopeValidationError(f"invalid terminal proposal status {new_status!r}")
        decision = ScopeDecisionRecord(
            decision_id=uuid.uuid4().hex,
            operation=operation,
            proposal_id=proposal.proposal_id,
            version=proposal.planned_version.get("version", proposal.base_version + 1),
            version_hash=proposal.requested_version_hash,
            requested_version_hash=proposal.requested_version_hash,
            base_version=proposal.base_version,
            base_version_hash=proposal.base_version_hash,
            actor=actor,
            reason=_safe_text(reason, "reason", max_length=2000, allow_empty=True),
            timestamp=_format_ts(observed),
            result=new_status,
            metadata={"proposal_hash": proposal.proposal_hash},
        )
        updated = self._replace_proposal(
            proposal,
            status=new_status,
            updated_at=_format_ts(observed),
            decision_id=decision.decision_id,
            decision_reason=decision.reason,
        )
        self._append_locked(
            state,
            "proposal_transition",
            {
                "proposal": updated.to_dict(),
                "decisions": [decision.to_dict()],
            },
            observed,
        )
        return self._load_locked(require_file=True).proposals[proposal.proposal_id]

    def _mark_expired_locked(
        self, state: _ScopeState, proposal: ScopeProposal, observed: datetime
    ) -> ScopeProposal:
        decision = ScopeDecisionRecord(
            decision_id=uuid.uuid4().hex,
            operation="expire",
            proposal_id=proposal.proposal_id,
            version=proposal.planned_version.get("version", proposal.base_version + 1),
            version_hash=proposal.requested_version_hash,
            requested_version_hash=proposal.requested_version_hash,
            base_version=proposal.base_version,
            base_version_hash=proposal.base_version_hash,
            actor=ActorRef(actor_id="system", kind="system"),
            reason="proposal expired",
            timestamp=_format_ts(observed),
            result="expired",
            metadata={"proposal_hash": proposal.proposal_hash},
        )
        updated = self._replace_proposal(
            proposal,
            status="expired",
            updated_at=_format_ts(observed),
            decision_id=decision.decision_id,
            decision_reason=decision.reason,
        )
        self._append_locked(
            state,
            "proposal_transition",
            {
                "proposal": updated.to_dict(),
                "decisions": [decision.to_dict()],
            },
            observed,
        )
        return updated

    def _replace_proposal(self, proposal: ScopeProposal, **changes: Any) -> ScopeProposal:
        raw = proposal.to_dict()
        # Recompute mutable proposal_hash is not allowed; immutable fields stay.
        raw["proposal_hash"] = ""
        raw.update(changes)
        # Build with original hash after computing; verify against original.
        rebuilt = ScopeProposal.__new__(ScopeProposal)
        for field_name in proposal.__dataclass_fields__:
            object.__setattr__(rebuilt, field_name, copy.deepcopy(getattr(proposal, field_name)))
        for key, value in changes.items():
            object.__setattr__(rebuilt, key, value)
        # Validate mutable fields by constructing a fresh instance and checking
        # immutable payload/hash identity.
        raw_check = rebuilt.to_dict()
        raw_check["proposal_hash"] = proposal.proposal_hash
        validated = ScopeProposal.from_dict(raw_check)
        if validated._immutable_payload() != proposal._immutable_payload():
            raise ScopeIntegrityError("proposal transition changed immutable payload")
        if validated.proposal_hash != proposal.proposal_hash:
            raise ScopeIntegrityError("proposal transition changed proposal hash")
        return validated

    def reject(
        self,
        proposal_id: str,
        *,
        actor: Any = None,
        reason: str = "",
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor, default_id="operator", default_kind="operator", require_operator=True
        )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                return self._transition_locked(
                    state,
                    proposal_id,
                    new_status="rejected",
                    operation="reject",
                    actor=actor_value,
                    reason=reason,
                    observed=observed,
                )

    def withdraw(
        self,
        proposal_id: str,
        *,
        actor: Any = None,
        reason: str = "",
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor, default_id="agent", default_kind="agent"
        )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                return self._transition_locked(
                    state,
                    proposal_id,
                    new_status="withdrawn",
                    operation="withdraw",
                    actor=actor_value,
                    reason=reason,
                    observed=observed,
                )

    def expire(
        self,
        proposal_id: str,
        *,
        actor: Any = None,
        reason: str = "proposal expired",
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor, default_id="system", default_kind="system"
        )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                proposal = state.proposals.get(str(proposal_id))
                if proposal is None:
                    raise ScopeNotFound(f"scope proposal not found: {proposal_id}")
                if proposal.status != "pending":
                    raise ScopeConflict(
                        f"scope proposal {proposal_id} is {proposal.status}; cannot expire"
                    )
                if observed < _parse_timestamp(proposal.expires_at, "expires_at"):
                    raise ScopeConflict("scope proposal has not expired yet")
                return self._transition_locked(
                    state,
                    proposal_id,
                    new_status="expired",
                    operation="expire",
                    actor=actor_value,
                    reason=reason,
                    observed=observed,
                )

    def mark_approved(
        self,
        proposal_id: str,
        *,
        actor: Any = None,
        reason: str = "",
        approval_id: str = "",
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor, default_id="operator", default_kind="operator", require_operator=True
        )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                proposal = self._validate_approval_locked(
                    state,
                    proposal_id,
                    observed=observed,
                    expected_version_hash=expected_version_hash,
                    expected_proposal_hash=expected_proposal_hash,
                    policy=policy,
                )
                if proposal.status != "pending":
                    raise ScopeConflict(
                        f"scope proposal {proposal_id} is {proposal.status}; "
                        "only a pending proposal can be approved"
                    )
                decision = ScopeDecisionRecord(
                    decision_id=uuid.uuid4().hex,
                    operation="approve",
                    proposal_id=proposal.proposal_id,
                    version=proposal.planned_version.get("version", proposal.base_version + 1),
                    version_hash=proposal.requested_version_hash,
                    requested_version_hash=proposal.requested_version_hash,
                    base_version=proposal.base_version,
                    base_version_hash=proposal.base_version_hash,
                    actor=actor_value,
                    reason=_safe_text(reason, "reason", max_length=2000, allow_empty=True),
                    timestamp=_format_ts(observed),
                    result="approved",
                    metadata={
                        "proposal_hash": proposal.proposal_hash,
                        "approval_id": str(approval_id or ""),
                    },
                )
                updated = self._replace_proposal(
                    proposal,
                    status="approved",
                    updated_at=_format_ts(observed),
                    decision_id=decision.decision_id,
                    decision_reason=decision.reason,
                )
                self._append_locked(
                    state,
                    "proposal_transition",
                    {
                        "proposal": updated.to_dict(),
                        "decisions": [decision.to_dict()],
                    },
                    observed,
                )
                return self._load_locked(require_file=True).proposals[proposal.proposal_id]

    approve_only = mark_approved

    def _validate_approval_locked(
        self,
        state: _ScopeState,
        proposal_id: str,
        *,
        observed: datetime,
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
    ) -> ScopeProposal:
        proposal = state.proposals.get(str(proposal_id))
        if proposal is None:
            raise ScopeNotFound(f"scope proposal not found: {proposal_id}")
        effective = proposal.effective_status(observed)
        if effective == "expired" and proposal.status == "pending":
            self._mark_expired_locked(state, proposal, observed)
            raise ScopeConflict(f"scope proposal {proposal_id} is expired")
        if proposal.status in TERMINAL_PROPOSAL_STATUSES:
            raise ScopeConflict(
                f"scope proposal {proposal_id} is {proposal.status}; transition is terminal"
            )
        if proposal.status == "approved" and proposal.activated_version:
            raise ScopeConflict(f"scope proposal {proposal_id} is already activated")
        if proposal.activated_version:
            raise ScopeConflict(f"scope proposal {proposal_id} is already activated")
        if proposal.effective_status(observed) == "expired":
            raise ScopeConflict(f"scope proposal {proposal_id} is expired")
        if proposal.base_version != state.active_version:
            raise ScopeConflict(
                "stale scope proposal: active version changed; re-approval is required"
            )
        active = state.versions[state.active_version]
        if proposal.base_version_hash != active.content_hash:
            raise ScopeConflict(
                "stale scope proposal: base version hash does not match active version"
            )
        if expected_version_hash:
            expected = _hash_text(expected_version_hash, "expected_version_hash")
            if expected != proposal.requested_version_hash:
                raise ScopeConflict("approval requested_version_hash does not match proposal")
        if expected_proposal_hash:
            expected_proposal = _hash_text(expected_proposal_hash, "expected_proposal_hash")
            if expected_proposal != proposal.proposal_hash:
                raise ScopeConflict("approval proposal_hash does not match proposal")
        baseline = state.initial_mandate
        if baseline is None:
            raise ScopeIntegrityError("scope history has no initial mandate")
        baseline.assert_active(observed)
        effective_policy = copy.deepcopy(state.policy)
        if policy is not None:
            supplied_policy = normalize_policy(policy)
            if (
                supplied_policy.get("policy_hash") != effective_policy.get("policy_hash")
                or supplied_policy.get("version") != effective_policy.get("version")
            ):
                raise ScopeConflict(
                    "policy argument does not match configured scope policy; "
                    "use configure_policy for an explicit policy change"
                )
        if proposal.policy_hash != effective_policy.get("policy_hash"):
            raise ScopeConflict(
                "policy changed since proposal creation; re-propose against the current policy"
            )
        if proposal.policy_version != effective_policy.get("version"):
            raise ScopeConflict(
                "policy version changed since proposal creation; re-propose against the current policy"
            )
        for item in proposal.targets:
            denial = _target_denied_by_policy(item, effective_policy, baseline)
            if denial:
                raise ScopeValidationError(denial)
        planned = ScopeVersion.from_dict(proposal.planned_version)
        if planned.policy_hash != effective_policy.get("policy_hash"):
            raise ScopeConflict("planned version policy binding is stale")
        # Mandate coverage: auto-inclusion only within initial signed mandate.
        # Operator approvals may expand outside the initial mandate, but never
        # into denylist/forbidden zones (already checked).
        if planned.source == "initial_mandate":
            for item in proposal.targets:
                if not baseline.covers(item, effective_policy):
                    raise ScopeConflict(
                        "auto-inclusion target is outside the initial signed mandate"
                    )
        return proposal

    def _activate_locked(
        self,
        state: _ScopeState,
        proposal: ScopeProposal,
        *,
        actor: ActorRef,
        reason: str,
        observed: datetime,
        approval_actor: Optional[ActorRef] = None,
        approval_reason: str = "",
        approval_id: str = "",
        auto: bool = False,
    ) -> ScopeProposal:
        current = state.proposals.get(proposal.proposal_id)
        if current is None:
            raise ScopeNotFound(f"scope proposal not found: {proposal.proposal_id}")
        if current.status not in {"pending", "approved"}:
            raise ScopeConflict(
                f"scope proposal {current.proposal_id} is {current.status}; cannot activate"
            )
        if current.activated_version:
            raise ScopeConflict(f"scope proposal {current.proposal_id} is already activated")
        if current.status == "approved" and not auto:
            pass
        active = state.versions.get(state.active_version)
        if active is None:
            raise ScopeIntegrityError("active scope version is missing")
        if (
            current.base_version != active.version
            or current.base_version_hash != active.content_hash
        ):
            raise ScopeConflict(
                "stale scope proposal: active version changed; re-approval is required"
            )
        planned = ScopeVersion.from_dict(current.planned_version)
        if (
            planned.version != active.version + 1
            or planned.parent_version != active.version
            or planned.parent_hash != active.content_hash
            or planned.content_hash != current.requested_version_hash
        ):
            raise ScopeConflict("planned scope version no longer matches the active version")
        decisions: List[ScopeDecisionRecord] = []
        approve_decision_id = ""
        if current.status == "pending":
            approve_actor = approval_actor or actor
            approve_text = (
                approval_reason
                if approval_reason
                else (
                    reason
                    if reason
                    else "auto-included within initial signed mandate"
                    if auto
                    else "scope proposal approved"
                )
            )
            approve_decision = ScopeDecisionRecord(
                decision_id=uuid.uuid4().hex,
                operation="approve",
                proposal_id=current.proposal_id,
                version=planned.version,
                version_hash=planned.content_hash,
                requested_version_hash=current.requested_version_hash,
                base_version=current.base_version,
                base_version_hash=current.base_version_hash,
                actor=approve_actor,
                reason=_safe_text(
                    approve_text, "reason", max_length=2000, allow_empty=True
                ),
                timestamp=_format_ts(observed),
                result="approved",
                metadata={
                    "proposal_hash": current.proposal_hash,
                    "approval_id": str(approval_id or ""),
                    "auto": bool(auto),
                },
            )
            decisions.append(approve_decision)
            approve_decision_id = approve_decision.decision_id
        activate_decision = ScopeDecisionRecord(
            decision_id=uuid.uuid4().hex,
            operation="activate",
            proposal_id=current.proposal_id,
            version=planned.version,
            version_hash=planned.content_hash,
            requested_version_hash=current.requested_version_hash,
            base_version=current.base_version,
            base_version_hash=current.base_version_hash,
            actor=actor,
            reason=_safe_text(
                reason, "reason", max_length=2000, allow_empty=True
            ),
            timestamp=_format_ts(observed),
            result="active",
            metadata={
                "proposal_hash": current.proposal_hash,
                "approval_id": str(approval_id or ""),
                "auto": bool(auto),
                **({"approve_decision_id": approve_decision_id} if approve_decision_id else {}),
            },
        )
        decisions.append(activate_decision)
        updated = self._replace_proposal(
            current,
            status="approved",
            updated_at=_format_ts(observed),
            decision_id=activate_decision.decision_id,
            decision_reason=activate_decision.reason,
            activated_version=planned.version,
            activated_at=_format_ts(observed),
            activated_by=actor.actor_id,
        )
        self._append_locked(
            state,
            "activation",
            {
                "proposal": updated.to_dict(),
                "version": planned.to_dict(),
                "decisions": [item.to_dict() for item in decisions],
            },
            observed,
        )
        return self._load_locked(require_file=True).proposals[current.proposal_id]

    def _preflight_locked(
        self,
        state: _ScopeState,
        proposal_id: str,
        *,
        observed: datetime,
        required_status: str = "",
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
    ) -> ScopeProposal:
        proposal = state.proposals.get(str(proposal_id))
        if proposal is None:
            raise ScopeNotFound(f"scope proposal not found: {proposal_id}")
        if proposal.status == "pending" and proposal.effective_status(observed) == "expired":
            raise ScopeConflict(f"scope proposal {proposal_id} is expired")
        if required_status and proposal.status != required_status:
            if required_status == "pending":
                raise ScopeConflict(
                    f"scope proposal {proposal_id} is {proposal.status}; cannot approve"
                )
            raise ScopeConflict(
                f"scope proposal {proposal_id} is {proposal.status}; cannot activate"
            )
        return self._validate_approval_locked(
            state,
            proposal_id,
            observed=observed,
            expected_version_hash=expected_version_hash,
            expected_proposal_hash=expected_proposal_hash,
            policy=policy,
        )

    def preflight_approval(
        self,
        proposal_id: str,
        *,
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                return self._preflight_locked(
                    state,
                    proposal_id,
                    observed=observed,
                    required_status="pending",
                    expected_version_hash=expected_version_hash,
                    expected_proposal_hash=expected_proposal_hash,
                    policy=policy,
                )

    def validate_activation(
        self,
        proposal_id: str,
        *,
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                return self._preflight_locked(
                    state,
                    proposal_id,
                    observed=observed,
                    required_status="approved",
                    expected_version_hash=expected_version_hash,
                    expected_proposal_hash=expected_proposal_hash,
                    policy=policy,
                )

    def approve(
        self,
        proposal_id: str,
        *,
        actor: Any = None,
        reason: str = "",
        approval_id: str = "",
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
        activate: bool = True,
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor, default_id="operator", default_kind="operator", require_operator=True
        )
        if not activate:
            return self.mark_approved(
                proposal_id,
                actor=actor_value,
                reason=reason,
                approval_id=approval_id,
                expected_version_hash=expected_version_hash,
                expected_proposal_hash=expected_proposal_hash,
                policy=policy,
                now=observed,
            )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                proposal = self._preflight_locked(
                    state,
                    proposal_id,
                    observed=observed,
                    required_status="pending",
                    expected_version_hash=expected_version_hash,
                    expected_proposal_hash=expected_proposal_hash,
                    policy=policy,
                )
                return self._activate_locked(
                    state,
                    proposal,
                    actor=actor_value,
                    reason=reason,
                    observed=observed,
                    approval_actor=actor_value,
                    approval_reason=reason,
                    approval_id=approval_id,
                    auto=False,
                )

    def activate(
        self,
        proposal_id: str,
        *,
        actor: Any = None,
        reason: str = "",
        approval_id: str = "",
        expected_version_hash: str = "",
        expected_proposal_hash: str = "",
        policy: Any = None,
        now: Any = None,
    ) -> ScopeProposal:
        observed = _coerce_now(now if now is not None else self.clock())
        actor_value = _coerce_actor(
            actor, default_id="operator", default_kind="operator"
        )
        if actor_value.kind not in {"operator", "system"}:
            raise ScopeValidationError(
                "scope activation requires an operator or system actor"
            )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                proposal = self._preflight_locked(
                    state,
                    proposal_id,
                    observed=observed,
                    required_status="approved",
                    expected_version_hash=expected_version_hash,
                    expected_proposal_hash=expected_proposal_hash,
                    policy=policy,
                )
                return self._activate_locked(
                    state,
                    proposal,
                    actor=actor_value,
                    reason=reason,
                    observed=observed,
                    approval_id=approval_id,
                    auto=False,
                )

    def rollback(
        self,
        version: Any = None,
        *,
        target: Any = None,
        target_version: Any = None,
        version_or_hash: Any = None,
        to_version: Any = None,
        actor: Any = None,
        reason: str = "",
        policy: Any = None,
        current_mandate: Any = None,
        key: Any = None,
        key_path: Any = None,
        now: Any = None,
    ) -> ScopeVersion:
        observed = _coerce_now(now if now is not None else self.clock())
        requested = version
        if requested is None:
            requested = (
                target
                if target is not None
                else target_version
                if target_version is not None
                else version_or_hash
                if version_or_hash is not None
                else to_version
            )
        if requested is None:
            raise ScopeValidationError("rollback requires a target version or content hash")
        actor_value = _coerce_actor(
            actor, default_id="operator", default_kind="operator", require_operator=True
        )
        with self._lock:
            with self._file_lock():
                state = self._load_locked(require_file=True)
                if not state.initialized or state.initial_mandate is None:
                    raise ScopeIntegrityError("scope history is not initialized")
                active = state.versions.get(state.active_version)
                if active is None:
                    raise ScopeIntegrityError("active scope version is missing")
                restored: Optional[ScopeVersion]
                if isinstance(requested, str):
                    if HASH_RE.fullmatch(requested):
                        number = state.versions_by_hash.get(requested)
                        if number is None:
                            raise ScopeNotFound(
                                f"scope version hash not found: {requested}"
                            )
                        restored = state.versions[number]
                    else:
                        try:
                            requested_number = int(requested)
                        except ValueError as exc:
                            raise ScopeNotFound(
                                f"scope version not found: {requested}"
                            ) from exc
                        restored = state.versions.get(requested_number)
                elif isinstance(requested, bool) or not isinstance(requested, int):
                    raise ScopeValidationError(
                        "rollback version must be an integer or content hash"
                    )
                else:
                    restored = state.versions.get(requested)
                if restored is None:
                    raise ScopeNotFound(f"scope version not found: {requested}")
                if restored.version == active.version:
                    raise ScopeConflict("scope version is already active")
                if current_mandate is not None:
                    baseline = InitialMandateBaseline.from_mandate(
                        current_mandate,
                        key=key,
                        key_path=key_path,
                        now=observed,
                    )
                    if baseline.mission_id != state.initial_mandate.mission_id:
                        raise ScopeConflict(
                            "current signed mandate mission does not match scope history"
                        )
                else:
                    baseline = state.initial_mandate
                baseline.assert_active(observed)
                effective_policy = copy.deepcopy(state.policy)
                if policy is not None:
                    supplied_policy = normalize_policy(policy)
                    if (
                        supplied_policy.get("policy_hash") != effective_policy.get("policy_hash")
                        or supplied_policy.get("version") != effective_policy.get("version")
                    ):
                        raise ScopeConflict(
                            "policy argument does not match configured scope policy"
                        )
                for root in restored.scope_roots:
                    if _forbidden_zone_reason(root):
                        raise ScopeValidationError(
                            "rollback cannot restore forbidden-zone roots"
                        )
                    denial = _target_denied_by_policy(
                        root, effective_policy, baseline
                    )
                    if denial:
                        raise ScopeValidationError(denial)
                    if not baseline.covers(root, effective_policy):
                        raise ScopeValidationError(
                            "rollback target is outside the current signed mandate"
                        )
                excluded = set(restored.excluded) | set(baseline.scope_exclusions)
                for item in effective_policy.get("excluded", []):
                    if not str(item).startswith("special:"):
                        canonical = canonical_root(item)
                        if canonical:
                            excluded.add(canonical)
                created = _format_ts(observed)
                new_version = ScopeVersion(
                    version=active.version + 1,
                    scope_roots=restored.scope_roots,
                    excluded=tuple(sorted(excluded)),
                    ports=restored.ports,
                    protocols=restored.protocols,
                    mission_id=active.mission_id,
                    branch_id=active.branch_id,
                    mandate_id=(
                        baseline.mandate_id
                        if current_mandate is not None
                        else active.mandate_id
                    ),
                    initial_mandate_hash=active.initial_mandate_hash,
                    policy_version=str(effective_policy.get("version", "")),
                    policy_hash=str(effective_policy.get("policy_hash", "")),
                    source="rollback",
                    parent_version=active.version,
                    parent_hash=active.content_hash,
                    provenance={
                        "restored_version": restored.version,
                        "restored_hash": restored.content_hash,
                        "rollback_reason": _safe_text(
                            reason, "reason", max_length=2000, allow_empty=True
                        ),
                        "requested_by": actor_value.to_dict(),
                        "mandate_id": baseline.mandate_id,
                        "policy_hash": str(effective_policy.get("policy_hash", "")),
                    },
                    created_at=created,
                )
                decision = ScopeDecisionRecord(
                    decision_id=uuid.uuid4().hex,
                    operation="rollback",
                    proposal_id="",
                    version=new_version.version,
                    version_hash=new_version.content_hash,
                    requested_version_hash=new_version.content_hash,
                    base_version=active.version,
                    base_version_hash=active.content_hash,
                    actor=actor_value,
                    reason=_safe_text(
                        reason, "reason", max_length=2000, allow_empty=True
                    ),
                    timestamp=created,
                    result="active",
                    metadata={
                        "restored_version": restored.version,
                        "restored_hash": restored.content_hash,
                    },
                )
                self._append_locked(
                    state,
                    "rollback",
                    {
                        "version": new_version.to_dict(),
                        "decisions": [decision.to_dict()],
                    },
                    observed,
                )
                return self._load_locked(require_file=True).versions[new_version.version]

    # ------------------------------------------------------------------
    # Compatibility aliases
    # ------------------------------------------------------------------
    def propose_scope(self, *args: Any, **kwargs: Any) -> ScopeProposal:
        return self.propose(*args, **kwargs)

    def submit_proposal(self, *args: Any, **kwargs: Any) -> ScopeProposal:
        return self.propose(*args, **kwargs)

    def snapshot(self) -> Dict[str, Any]:
        return self.active_snapshot()

    def proposal(self, proposal_id: str) -> ScopeProposal:
        return self.get_proposal(proposal_id)

    def version(self, value: Any) -> ScopeVersion:
        return self.get_version(value)


class ScopeProposalService(ScopeVersionStore):
    """Compatibility facade for scope proposal services."""


ScopeStore = ScopeVersionStore
ScopeHistory = ScopeVersionStore

__all__ = [
    "DECISION_SCHEMA_VERSION",
    "DEFAULT_EVIDENCE_FUTURE_SKEW_SECONDS",
    "DEFAULT_EVIDENCE_MAX_AGE_SECONDS",
    "DEFAULT_INITIAL_PORTS",
    "DEFAULT_INITIAL_PROTOCOLS",
    "DEFAULT_PROPOSAL_TTL_SECONDS",
    "DEFAULT_SCOPE_FILENAME",
    "DEFAULT_SCOPE_POLICY_VERSION",
    "EVENT_SCHEMA_VERSION",
    "EVENT_TYPES",
    "GENESIS_HASH",
    "INTEGRITY_ERROR",
    "InitialMandateBaseline",
    "POLICY_SCHEMA_VERSION",
    "PROPOSAL_SCHEMA_VERSION",
    "ScopeConflict",
    "ScopeDecisionRecord",
    "ScopeError",
    "ScopeHistory",
    "ScopeIntegrityError",
    "ScopeNotFound",
    "ScopeProposal",
    "ScopeProposalError",
    "ScopeProposalService",
    "ScopeStore",
    "ScopeValidationError",
    "ScopeVersion",
    "ScopeVersionConflict",
    "ScopeVersionError",
    "ScopeVersionIntegrityError",
    "ScopeVersionNotFound",
    "ScopeVersionStore",
    "VERSION_SCHEMA_VERSION",
    "normalize_policy",
    "policy_allows_auto_include",
]
