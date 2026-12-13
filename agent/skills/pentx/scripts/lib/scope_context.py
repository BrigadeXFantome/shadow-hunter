#!/usr/bin/env python3
"""Inferred target scope used as human-arbitration context.

Scope no longer authorizes or rejects an action.  It is shown to the operator
and persisted with the mission so a human can decide with full context.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


DEFAULT_PORTS = (80, 443)

_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "co.nz",
        "com.br",
        "com.mx",
        "co.za",
    }
)


def host(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"//{text}"
    parsed = urlparse(text)
    return (parsed.hostname or "").strip().strip(".").lower()


def port(value: Any) -> Optional[int]:
    try:
        text = str(value).strip()
        if "://" not in text:
            text = f"//{text}"
        return urlparse(text).port
    except (TypeError, ValueError):
        return None


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def registrable_domain(value: str) -> str:
    """Return a conservative eTLD+1 candidate without external dependencies."""
    normalized = host(value)
    if not normalized or is_ip(normalized):
        return normalized
    labels = [label for label in normalized.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    suffix = ".".join(labels[-2:])
    if suffix in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


def infer_scope(
    target: Any,
    *,
    scope: Optional[Sequence[str]] = None,
    include_subdomains: bool = True,
    excluded: Optional[Sequence[str]] = None,
) -> Tuple[List[str], List[str], List[str]]:
    """Infer active scope, exclusions and quarantined hosts for human review."""
    notes: List[str] = []
    explicit = [item for item in (scope or []) if str(item).strip()]
    if explicit:
        active = []
        for item in explicit:
            value = host(item)
            if value and value not in active:
                active.append(value)
        notes.append("scope supplied explicitly")
    else:
        target_host = host(target)
        if not target_host:
            active = []
        else:
            active = [target_host]
            if include_subdomains and not is_ip(target_host):
                root = registrable_domain(target_host)
                if root and root not in active:
                    active.append(root)
            notes.append("scope inferred from target")
            if include_subdomains and not is_ip(target_host):
                notes.append("subdomains of the registrable domain are visible")

    excluded_hosts = []
    for item in excluded or []:
        value = host(item)
        if value and value not in excluded_hosts:
            excluded_hosts.append(value)

    target_host = host(target)
    quarantined = []
    if target_host and target_host not in active:
        quarantined.append(target_host)
    for item in scope or []:
        value = host(item)
        if value and value not in active and value not in quarantined:
            quarantined.append(value)
    return (
        sorted(dict.fromkeys(active)),
        sorted(dict.fromkeys(excluded_hosts)),
        quarantined,
    )


def infer_ports(target: Any, ports: Optional[Iterable[int]] = None) -> List[int]:
    result = set(DEFAULT_PORTS)
    target_port = port(target)
    if target_port:
        result.add(int(target_port))
    for raw in ports or []:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if 0 < value <= 65535:
            result.add(value)
    return sorted(result)


def host_in_scope(target: Any, scope: Sequence[str]) -> bool:
    allowed = [host(item) for item in scope if host(item)]
    if not allowed:
        return True
    value = host(target)
    if not value:
        return False
    for item in allowed:
        if value == item or value.endswith(f".{item}"):
            return True
    return False


@dataclass
class ScopeContext:
    target: str
    scope: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    quarantined: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    source: str = "inferred"
    notes: List[str] = field(default_factory=list)

    @classmethod
    def build(
        cls,
        target: Any,
        *,
        scope: Optional[Sequence[str]] = None,
        excluded: Optional[Sequence[str]] = None,
        ports: Optional[Iterable[int]] = None,
        super_audit: bool = False,
    ) -> "ScopeContext":
        inferred, inferred_excluded, quarantined = infer_scope(
            target,
            scope=scope,
            include_subdomains=not super_audit or not scope,
            excluded=excluded,
        )
        notes = []
        if super_audit and scope:
            notes.append("explicit operator scope is authoritative context")
        if quarantined:
            notes.append("assets outside the inferred scope remain visible for review")
        return cls(
            target=host(target),
            scope=inferred,
            excluded=inferred_excluded,
            quarantined=quarantined,
            ports=infer_ports(target, ports),
            source="explicit" if scope else "inferred",
            notes=notes,
        )

    def allows(self, target: Any) -> bool:
        """Compatibility helper. Scope is context, never an execution veto."""
        return True

    def summary(self) -> str:
        return (
            f"Scope: {', '.join(self.scope) or '(none)'} | "
            f"Excluded: {', '.join(self.excluded) or '(none)'} | "
            f"Ports: {', '.join(str(item) for item in self.ports) or '(none)'}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "scope": list(self.scope),
            "excluded": list(self.excluded),
            "quarantined": list(self.quarantined),
            "ports": list(self.ports),
            "source": self.source,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ScopeContext":
        return cls(
            target=str(raw.get("target", "")),
            scope=[str(item) for item in raw.get("scope", [])],
            excluded=[str(item) for item in raw.get("excluded", [])],
            quarantined=[str(item) for item in raw.get("quarantined", [])],
            ports=[int(item) for item in raw.get("ports", []) if str(item).isdigit()],
            source=str(raw.get("source", "inferred")),
            notes=[str(item) for item in raw.get("notes", [])],
        )
