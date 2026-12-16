#!/usr/bin/env python3
"""Fail-closed target scope resolution for pentx.

Scope is a non-overridable precondition for any action.  Hostnames are
canonicalized with IDNA 2008, addresses are classified with ``ipaddress``,
and resolved address sets are pinned in the decision context so a later DNS
change is denied instead of silently rebinding the action.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

import idna


SCOPE_POLICY_VERSION = "1"
DEFAULT_SCOPE_MODE = "active"
SCOPE_MODES = frozenset({"active", "passive", "contextual", "out"})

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

_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_BROADCAST_NETWORKS = (
    ipaddress.ip_network("255.255.255.255/32"),
)

ExcludedReason = str
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _extract_host(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if "://" not in text:
        candidate = text.strip("[]")
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            pass
        text = f"//{text}"
    try:
        parsed = urlparse(text)
        raw = parsed.hostname or ""
    except ValueError:
        return ""
    return raw.strip()


def _canonical_hostname(value: Any) -> str:
    raw = _extract_host(value)
    if not raw:
        return ""
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or raw.endswith(".") or "%" in raw:
        return ""
    try:
        return ipaddress.ip_address(raw).compressed.lower()
    except ValueError:
        pass
    try:
        return idna.encode(raw, uts46=True, std3_rules=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError, ValueError):
        return ""


def host(value: Any) -> str:
    """Return the canonical ASCII hostname or IP for a target/root value."""
    return _canonical_hostname(value)


def _parse_ip(value: Any) -> Optional[IPAddress]:
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text or "%" in text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _effective_ip(address: IPAddress) -> IPAddress:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _in_networks(
    address: IPAddress,
    networks: Sequence[IPNetwork],
) -> bool:
    return any(
        address.version == network.version and address in network
        for network in networks
    )


def _ip_excluded_reason(address: IPAddress) -> ExcludedReason:
    effective = _effective_ip(address)
    if _in_networks(effective, _METADATA_NETWORKS):
        return "metadata"
    if effective.is_loopback:
        return "loopback"
    if effective.is_link_local:
        return "link_local"
    if effective.is_unspecified:
        return "unspecified"
    if effective.is_multicast:
        return "multicast"
    if _in_networks(effective, _BROADCAST_NETWORKS):
        return "broadcast"
    if _in_networks(effective, _PRIVATE_NETWORKS):
        return "private"
    return ""


def canonical_root(value: Any) -> str:
    """Canonicalize a scope root (hostname, wildcard, IP, or CIDR)."""
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if text.startswith("*."):
        suffix = _canonical_hostname(text[2:])
        return f"*.{suffix}" if suffix else ""
    if "://" not in text and "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
            return str(network)
        except ValueError:
            pass
    return _canonical_hostname(text)


def port(value: Any) -> Optional[int]:
    try:
        text = str(value).strip()
        if "://" not in text:
            text = f"//{text}"
        return urlparse(text).port
    except (TypeError, ValueError):
        return None


def is_ip(value: str) -> bool:
    return _parse_ip(value) is not None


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


def _root_parts(root: str) -> Tuple[str, Any]:
    if "/" in root:
        try:
            return "cidr", ipaddress.ip_network(root, strict=False)
        except ValueError:
            pass
    address = _parse_ip(root)
    if address is not None:
        return "ip", address
    if root.startswith("*."):
        return "wildcard", root[2:]
    return "hostname", root


def _root_matches(
    canonical: str,
    target_ip: Optional[IPAddress],
    root: str,
) -> bool:
    kind, value = _root_parts(root)
    if kind == "cidr":
        return (
            target_ip is not None
            and target_ip.version == value.version
            and target_ip in value
        )
    if kind == "ip":
        effective_target = _effective_ip(target_ip) if target_ip else None
        effective_value = _effective_ip(value)
        return effective_target is not None and effective_target == effective_value
    if target_ip is not None:
        return False
    if kind == "wildcard":
        return canonical != value and canonical.endswith(f".{value}")
    return canonical == value or canonical.endswith(f".{value}")


def _match_specificity(
    canonical: str,
    target_ip: Optional[IPAddress],
    root: str,
) -> Optional[Tuple[int, int]]:
    if not _root_matches(canonical, target_ip, root):
        return None
    kind, value = _root_parts(root)
    if kind == "ip":
        return (5, 0)
    if kind == "cidr":
        return (4, int(value.prefixlen))
    if kind == "wildcard":
        return (2, len(str(value)))
    if canonical == value:
        return (3, len(str(value)))
    return (1, len(str(value)))


def _is_explicit_host_root(canonical: str, roots: Sequence[str]) -> bool:
    for root in roots:
        kind, value = _root_parts(root)
        if kind == "hostname" and canonical == value:
            return True
        if kind == "wildcard" and canonical != value and canonical.endswith(f".{value}"):
            return True
    return False


def infer_scope(
    target: Any,
    *,
    scope: Optional[Sequence[str]] = None,
    include_subdomains: bool = True,
    excluded: Optional[Sequence[str]] = None,
) -> Tuple[List[str], List[str], List[str]]:
    """Infer active roots, exclusions and quarantined hosts.

    Explicit roots are authoritative.  Without explicit roots only the exact
    target host is active; registrable domains and wildcards are never
    inferred.
    """
    del include_subdomains
    target_host = host(target)
    active: List[str] = []
    for item in scope or []:
        if not str(item).strip():
            continue
        root = canonical_root(item)
        if root and root not in active:
            active.append(root)
    if not active and target_host:
        active = [target_host]

    excluded_roots: List[str] = []
    for item in excluded or []:
        if not str(item).strip():
            continue
        root = canonical_root(item)
        if root and root not in excluded_roots:
            excluded_roots.append(root)

    quarantined: List[str] = []
    if target_host:
        target_ip = _parse_ip(target_host)
        if not any(_root_matches(target_host, target_ip, root) for root in active):
            quarantined.append(target_host)
    return (
        sorted(dict.fromkeys(active)),
        sorted(dict.fromkeys(excluded_roots)),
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
    roots = [canonical_root(item) for item in scope if canonical_root(item)]
    if not roots:
        return False
    value = host(target)
    if not value:
        return False
    target_ip = _parse_ip(value)
    return any(_root_matches(value, target_ip, root) for root in roots)


def _coerce_resolution(value: Any) -> Tuple[List[str], List[str]]:
    raw_aliases: Any = []
    raw_addresses: Any = []
    if hasattr(value, "keys") and hasattr(value, "get"):
        raw_aliases = (
            value.get("cname_chain")
            or value.get("aliases")
            or value.get("cnames")
            or []
        )
        if value.get("cname") and not raw_aliases:
            raw_aliases = [value.get("cname")]
        raw_addresses = (
            value.get("addresses")
            or value.get("ips")
            or value.get("pinned_ips")
            or []
        )
        if not raw_addresses:
            for key in ("a", "aaaa", "address"):
                item = value.get(key)
                if isinstance(item, (list, tuple, set)):
                    raw_addresses.extend(item)
                elif item:
                    raw_addresses.append(item)
    elif hasattr(value, "addresses"):
        raw_aliases = (
            getattr(value, "cname_chain", [])
            or getattr(value, "aliases", [])
            or getattr(value, "cnames", [])
            or []
        )
        if getattr(value, "cname", None) and not raw_aliases:
            raw_aliases = [getattr(value, "cname")]
        raw_addresses = getattr(value, "addresses", []) or []
    elif (
        isinstance(value, (list, tuple))
        and len(value) == 2
        and all(isinstance(item, (list, tuple, set)) for item in value)
    ):
        raw_aliases, raw_addresses = value
    elif isinstance(value, (list, tuple, set)):
        raw_addresses = list(value)
    elif isinstance(value, str):
        raw_addresses = [value]

    aliases: List[str] = []
    if isinstance(raw_aliases, str):
        raw_aliases = [raw_aliases]
    for item in raw_aliases or []:
        canonical = _canonical_hostname(item)
        if canonical and canonical not in aliases:
            aliases.append(canonical)

    addresses: List[str] = []
    if isinstance(raw_addresses, str):
        raw_addresses = [raw_addresses]
    for item in raw_addresses or []:
        address = _parse_ip(item)
        if address is not None:
            canonical = address.compressed
            if canonical not in addresses:
                addresses.append(canonical)
    return aliases, addresses


@dataclass
class ScopeDecision:
    allowed: bool
    mode: str
    matched_root: str
    canonical_host: str
    pinned_ips: List[str] = field(default_factory=list)
    reason_code: str = ""
    reason: str = ""
    excluded_reason: str = ""
    policy_version: str = SCOPE_POLICY_VERSION
    epoch: int = 0
    cname_chain: List[str] = field(default_factory=list)
    resolved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": bool(self.allowed),
            "mode": self.mode,
            "matched_root": self.matched_root,
            "canonical_host": self.canonical_host,
            "pinned_ips": list(self.pinned_ips),
            "reason_code": self.reason_code,
            "reason": self.reason,
            "excluded_reason": self.excluded_reason,
            "policy_version": self.policy_version,
            "epoch": int(self.epoch),
            "cname_chain": list(self.cname_chain),
            "resolved": bool(self.resolved),
        }


@dataclass
class ScopeContext:
    target: str
    scope: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    quarantined: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    source: str = "inferred"
    notes: List[str] = field(default_factory=list)
    mode: str = DEFAULT_SCOPE_MODE
    pinned_ips: List[str] = field(default_factory=list)
    resolved: bool = False
    matched_root: str = ""
    policy_version: str = SCOPE_POLICY_VERSION
    epoch: int = 0
    cname_chain: List[str] = field(default_factory=list)
    resolution_error: str = ""
    _resolver: Any = field(default=None, repr=False, compare=False)

    @classmethod
    def build(
        cls,
        target: Any,
        *,
        scope: Optional[Sequence[str]] = None,
        excluded: Optional[Sequence[str]] = None,
        ports: Optional[Iterable[int]] = None,
        super_audit: bool = False,
        mode: str = DEFAULT_SCOPE_MODE,
        policy_version: str = SCOPE_POLICY_VERSION,
        epoch: int = 0,
        resolver: Optional[Callable[[str], Any]] = None,
    ) -> "ScopeContext":
        inferred, inferred_excluded, quarantined = infer_scope(
            target,
            scope=scope,
            excluded=excluded,
        )
        notes = []
        if super_audit and scope:
            notes.append("explicit operator scope is authoritative")
        if quarantined:
            notes.append("target is outside the active scope and quarantined")
        if policy_version != SCOPE_POLICY_VERSION:
            notes.append(f"scope policy version={policy_version}")
        return cls(
            target=host(target),
            scope=inferred,
            excluded=inferred_excluded,
            quarantined=quarantined,
            ports=infer_ports(target, ports),
            source="explicit" if scope else "inferred",
            notes=notes,
            mode=str(mode or DEFAULT_SCOPE_MODE),
            policy_version=str(policy_version or SCOPE_POLICY_VERSION),
            epoch=int(epoch),
            _resolver=resolver,
        )

    def _deny(
        self,
        *,
        canonical: str,
        matched_root: str,
        reason_code: str,
        reason: str,
        excluded_reason: str = "",
        cname_chain: Optional[Sequence[str]] = None,
        resolved: bool = False,
        pinned_ips: Optional[Sequence[str]] = None,
    ) -> ScopeDecision:
        return ScopeDecision(
            allowed=False,
            mode=self.mode,
            matched_root=matched_root,
            canonical_host=canonical,
            pinned_ips=list(pinned_ips or []),
            reason_code=reason_code,
            reason=reason,
            excluded_reason=excluded_reason,
            policy_version=self.policy_version,
            epoch=int(self.epoch),
            cname_chain=list(cname_chain or []),
            resolved=bool(resolved),
        )

    def evaluate(
        self,
        target: Any = None,
        *,
        action: str = "",
        resolver: Optional[Callable[[str], Any]] = None,
        active: bool = True,
    ) -> ScopeDecision:
        raw_target = self.target if target is None else target
        canonical = host(raw_target)
        roots = [
            root
            for root in (canonical_root(item) for item in self.scope)
            if root
        ]
        resolved_roots = list(dict.fromkeys(roots))

        if self.mode not in SCOPE_MODES:
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_invalid",
                reason=f"unsupported scope mode {self.mode!r}",
            )
        if active and self.mode != "active":
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_mode_denied",
                reason=f"active action requires active scope mode, got {self.mode}",
            )
        if not active and self.mode == "out":
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_mode_denied",
                reason="out mode denies passive enrichment too",
            )
        if not resolved_roots:
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_unresolved",
                reason="no active scope root is configured",
            )
        if not canonical or canonical.startswith("*."):
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_unresolved",
                reason="target has no valid canonical host",
            )

        excluded_roots = [
            root
            for root in (canonical_root(item) for item in self.excluded)
            if root
        ]
        target_ip = _parse_ip(canonical)
        for excluded_root in excluded_roots:
            if _root_matches(canonical, target_ip, excluded_root):
                return self._deny(
                    canonical=canonical,
                    matched_root=excluded_root,
                    reason_code="scope_excluded",
                    reason=f"target matches excluded root {excluded_root}",
                    excluded_reason="excluded_root",
                )

        matches: List[Tuple[Tuple[int, int], str]] = []
        for root in resolved_roots:
            specificity = _match_specificity(canonical, target_ip, root)
            if specificity is not None:
                matches.append((specificity, root))
        if not matches:
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_denied",
                reason="target is outside the active scope roots",
            )
        matches.sort(key=lambda item: (item[0][0], item[0][1], len(item[1])), reverse=True)
        matched_root = matches[0][1]
        matched_kind, _ = _root_parts(matched_root)

        if target_ip is not None:
            excluded_reason = _ip_excluded_reason(target_ip)
            if excluded_reason:
                allowed_private = (
                    excluded_reason == "private"
                    and matched_kind in ("ip", "cidr")
                )
                if not allowed_private:
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root,
                        reason_code="scope_excluded",
                        reason=(
                            f"address {target_ip.compressed} is excluded "
                            f"({excluded_reason})"
                        ),
                        excluded_reason=excluded_reason,
                    )
            pinned = [target_ip.compressed]
            self.matched_root = matched_root
            self.pinned_ips = pinned
            self.resolved = True
            self.resolution_error = ""
            return ScopeDecision(
                allowed=True,
                mode=self.mode,
                matched_root=matched_root,
                canonical_host=canonical,
                pinned_ips=pinned,
                reason_code="scope_allowed",
                reason=f"target matched {matched_root}",
                policy_version=self.policy_version,
                epoch=int(self.epoch),
                cname_chain=list(self.cname_chain),
                resolved=True,
            )

        selected_resolver = resolver if resolver is not None else self._resolver
        cname_chain: List[str] = list(self.cname_chain)
        if selected_resolver is not None:
            try:
                raw_resolution = selected_resolver(canonical)
            except Exception as exc:
                self.resolution_error = f"resolver error: {type(exc).__name__}"
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root,
                    reason_code="scope_unresolved",
                    reason=f"resolution failed for {canonical}",
                    cname_chain=cname_chain,
                )
            cname_chain, addresses = _coerce_resolution(raw_resolution)
            if not addresses:
                self.resolution_error = "no addresses returned"
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root,
                    reason_code="scope_unresolved",
                    reason=f"hostname {canonical} did not resolve to an address",
                    cname_chain=cname_chain,
                )
        else:
            addresses = list(self.pinned_ips)
            if addresses:
                validated: List[str] = []
                for address in addresses:
                    parsed = _parse_ip(address)
                    if parsed is None:
                        return self._deny(
                            canonical=canonical,
                            matched_root=matched_root,
                            reason_code="scope_unresolved",
                            reason=f"pinned address {address!r} is invalid",
                            cname_chain=cname_chain,
                            resolved=True,
                        )
                    validated.append(parsed.compressed)
                addresses = sorted(dict.fromkeys(validated))

        for alias in cname_chain:
            alias_ip = _parse_ip(alias)
            if not any(
                _root_matches(alias, alias_ip, root) for root in resolved_roots
            ):
                if not _is_explicit_host_root(canonical, resolved_roots):
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root,
                        reason_code="scope_denied",
                        reason=(
                            f"CNAME target {alias} is outside the active scope"
                        ),
                        cname_chain=cname_chain,
                        resolved=bool(addresses),
                        pinned_ips=addresses,
                    )

        parsed_addresses: List[IPAddress] = []
        for address in addresses:
            parsed = _parse_ip(address)
            if parsed is None:
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root,
                    reason_code="scope_unresolved",
                    reason=f"resolved address {address!r} is invalid",
                    cname_chain=cname_chain,
                    resolved=True,
                    pinned_ips=addresses,
                )
            parsed_addresses.append(parsed)
        new_pinned = sorted({item.compressed for item in parsed_addresses})

        explicit_host = _is_explicit_host_root(canonical, resolved_roots)
        for parsed in parsed_addresses:
            excluded_reason = _ip_excluded_reason(parsed)
            if not excluded_reason:
                continue
            if excluded_reason == "private":
                explicit_network = any(
                    _root_parts(root)[0] in ("ip", "cidr")
                    and _root_matches(parsed.compressed, parsed, root)
                    for root in resolved_roots
                )
                if explicit_host and explicit_network:
                    continue
            return self._deny(
                canonical=canonical,
                matched_root=matched_root,
                reason_code="scope_excluded",
                reason=(
                    f"resolved address {parsed.compressed} is excluded "
                    f"({excluded_reason})"
                ),
                excluded_reason=excluded_reason,
                cname_chain=cname_chain,
                resolved=True,
                pinned_ips=new_pinned,
            )

        if self.pinned_ips:
            previous = sorted(
                {
                    parsed.compressed
                    for parsed in (
                        _parse_ip(item) for item in self.pinned_ips
                    )
                    if parsed is not None
                }
            )
            if previous != new_pinned:
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root,
                    reason_code="scope_changed",
                    reason=(
                        f"pinned addresses changed from {previous} to {new_pinned}"
                    ),
                    cname_chain=cname_chain,
                    resolved=True,
                    pinned_ips=previous,
                )

        if selected_resolver is not None:
            self.pinned_ips = new_pinned
            self.cname_chain = cname_chain
            self.resolved = True
            self.matched_root = matched_root
            self.resolution_error = ""
        elif new_pinned:
            self.resolved = True
            self.matched_root = matched_root

        return ScopeDecision(
            allowed=True,
            mode=self.mode,
            matched_root=matched_root,
            canonical_host=canonical,
            pinned_ips=new_pinned,
            reason_code="scope_allowed",
            reason=f"target matched {matched_root}",
            policy_version=self.policy_version,
            epoch=int(self.epoch),
            cname_chain=cname_chain,
            resolved=bool(new_pinned) or self.resolved,
        )

    def allows(self, target: Any = None, *, action: str = "", active: bool = True) -> bool:
        try:
            return self.evaluate(
                target,
                action=action,
                active=active,
            ).allowed
        except Exception:
            return False

    def summary(self) -> str:
        pinned = ", ".join(self.pinned_ips) or "(unresolved)"
        return (
            f"Scope: {', '.join(self.scope) or '(none)'} | "
            f"Mode: {self.mode} | Excluded: {', '.join(self.excluded) or '(none)'} | "
            f"Pinned: {pinned} | "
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
            "mode": self.mode,
            "pinned_ips": list(self.pinned_ips),
            "resolved": bool(self.resolved),
            "matched_root": self.matched_root,
            "policy_version": self.policy_version,
            "epoch": int(self.epoch),
            "cname_chain": list(self.cname_chain),
            "resolution_error": self.resolution_error,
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
            mode=str(raw.get("mode", DEFAULT_SCOPE_MODE) or DEFAULT_SCOPE_MODE),
            pinned_ips=[str(item) for item in raw.get("pinned_ips", [])],
            resolved=bool(raw.get("resolved", False)),
            matched_root=str(raw.get("matched_root", "")),
            policy_version=str(
                raw.get("policy_version", SCOPE_POLICY_VERSION)
                or SCOPE_POLICY_VERSION
            ),
            epoch=int(raw.get("epoch", 0) or 0),
            cname_chain=[str(item) for item in raw.get("cname_chain", [])],
            resolution_error=str(raw.get("resolution_error", "")),
        )
